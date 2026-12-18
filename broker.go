package vayu

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// BrokerMessage is the envelope delivered by an interchangeable Broker.
type BrokerMessage struct {
	ID        string
	Topic     string
	Queue     string
	Payload   any
	Headers   map[string]string
	Timestamp time.Time
}

// PublishOptions configures a Publish call on a Publisher/Broker.
type PublishOptions struct {
	ID      string
	Topic   string
	Headers map[string]string
}

// PublishOption mutates PublishOptions.
type PublishOption func(*PublishOptions)

func WithBrokerTopic(topic string) PublishOption {
	return func(o *PublishOptions) { o.Topic = topic }
}
func WithBrokerHeaders(h map[string]string) PublishOption {
	return func(o *PublishOptions) { o.Headers = h }
}
func WithBrokerMessageID(id string) PublishOption {
	return func(o *PublishOptions) { o.ID = id }
}

// WorkerConfig configures a background Consumer worker.
type WorkerConfig struct {
	Name        string
	Queue       string
	Topic       string
	Concurrency int // defaults to 1
}

// ConsumerHandler processes a delivered BrokerMessage.
type ConsumerHandler func(ctx context.Context, msg BrokerMessage) error

// Publisher publishes background jobs/events to a queue or topic.
type Publisher interface {
	Publish(ctx context.Context, queue string, payload any, opts ...PublishOption) error
}

// Consumer subscribes background workers to queues/topics.
type Consumer interface {
	Subscribe(ctx context.Context, cfg WorkerConfig, handler ConsumerHandler) (unsubscribe func(), err error)
}

// Broker is the interchangeable background messaging and worker engine.
type Broker interface {
	Publisher
	Consumer
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
}

// BuiltinBroker is Vayu's zero-dependency in-memory Broker implementation.
type BuiltinBroker struct {
	mu      sync.Mutex
	bufSize int
	queues  map[string]chan BrokerMessage
	started bool
	stopped bool
	done    chan struct{}
	wg      sync.WaitGroup
	seq     atomic.Uint64
}

// NewBuiltinBroker creates an in-memory Broker with optional per-queue buffer size.
func NewBuiltinBroker(bufferSize ...int) *BuiltinBroker {
	sz := 1024
	if len(bufferSize) > 0 && bufferSize[0] > 0 {
		sz = bufferSize[0]
	}
	return &BuiltinBroker{
		bufSize: sz,
		queues:  make(map[string]chan BrokerMessage),
		done:    make(chan struct{}),
	}
}

func (b *BuiltinBroker) queueChan(name string) (chan BrokerMessage, chan struct{}, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.queues == nil {
		b.queues = make(map[string]chan BrokerMessage)
	}
	ch, ok := b.queues[name]
	if !ok {
		ch = make(chan BrokerMessage, b.bufSize)
		b.queues[name] = ch
	}
	return ch, b.done, b.stopped
}

// Start marks the broker active.
func (b *BuiltinBroker) Start(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		b.done = make(chan struct{})
		b.stopped = false
	}
	b.started = true
	return nil
}

// Stop signals all worker goroutines to exit and waits for them to finish.
func (b *BuiltinBroker) Stop(ctx context.Context) error {
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return nil
	}
	b.stopped = true
	close(b.done)
	b.mu.Unlock()

	ch := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(ch)
	}()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Publish enqueues payload onto queue.
func (b *BuiltinBroker) Publish(ctx context.Context, queue string, payload any, opts ...PublishOption) error {
	var po PublishOptions
	for _, o := range opts {
		o(&po)
	}
	if po.ID == "" {
		po.ID = fmt.Sprintf("msg-%d", b.seq.Add(1))
	}
	msg := BrokerMessage{
		ID:        po.ID,
		Topic:     po.Topic,
		Queue:     queue,
		Payload:   payload,
		Headers:   po.Headers,
		Timestamp: time.Now(),
	}
	ch, done, stopped := b.queueChan(queue)
	if stopped {
		return fmt.Errorf("vayu broker stopped")
	}
	select {
	case ch <- msg:
		return nil
	case <-done:
		return fmt.Errorf("vayu broker stopped")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Subscribe launches cfg.Concurrency worker goroutines reading from cfg.Queue.
func (b *BuiltinBroker) Subscribe(ctx context.Context, cfg WorkerConfig, handler ConsumerHandler) (func(), error) {
	if cfg.Queue == "" {
		cfg.Queue = cfg.Topic
	}
	if cfg.Queue == "" {
		return nil, fmt.Errorf("vayu broker: queue or topic is required")
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 1
	}
	ch, done, stopped := b.queueChan(cfg.Queue)
	if stopped {
		return nil, fmt.Errorf("vayu broker stopped")
	}
	subDone := make(chan struct{})
	var once sync.Once

	for i := 0; i < cfg.Concurrency; i++ {
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			for {
				select {
				case <-done:
					return
				case <-subDone:
					return
				case <-ctx.Done():
					return
				case msg := <-ch:
					_ = handler(ctx, msg)
				}
			}
		}()
	}

	return func() {
		once.Do(func() { close(subDone) })
	}, nil
}

type brokerHolder struct {
	broker Broker
}

// SetBroker configures the server's interchangeable background Broker.
func (a *App) SetBroker(b Broker) *App {
	if a == nil {
		return nil
	}
	a.broker.Store(&brokerHolder{broker: b})
	return a
}

// Broker returns the configured Broker, initializing BuiltinBroker by default.
func (a *App) Broker() Broker {
	if a == nil {
		return NewBuiltinBroker()
	}
	if h := a.broker.Load(); h != nil && h.broker != nil {
		return h.broker
	}
	b := NewBuiltinBroker()
	_ = b.Start(context.Background())
	if a.broker.CompareAndSwap(nil, &brokerHolder{broker: b}) {
		return b
	}
	if h := a.broker.Load(); h != nil && h.broker != nil {
		return h.broker
	}
	return b
}

// Publisher returns the app's Broker as a Publisher.
func (a *App) Publisher() Publisher { return a.Broker() }

// Consumer returns the app's Broker as a Consumer.
func (a *App) Consumer() Consumer { return a.Broker() }

// Worker registers a background worker on the app's Consumer/Broker.
func (a *App) Worker(cfg WorkerConfig, handler ConsumerHandler) (func(), error) {
	return a.Consumer().Subscribe(context.Background(), cfg, handler)
}
