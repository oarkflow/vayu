package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oarkflow/broker"
	"github.com/oarkflow/vayu"
)

// oarkBroker adapts github.com/oarkflow/broker to vayu.Broker, vayu.Publisher, and vayu.Consumer.
type oarkBroker struct {
	b *broker.Broker
}

func newOarkBroker() *oarkBroker {
	b := broker.MustNew(broker.Config{
		Name: "vayu-automation",
		Mode: broker.ModeEmbedded,
	})
	return &oarkBroker{b: b}
}

func (o *oarkBroker) Start(ctx context.Context) error {
	return o.b.Start(ctx)
}

func (o *oarkBroker) Stop(ctx context.Context) error {
	return o.b.Stop(ctx)
}

func (o *oarkBroker) Publish(ctx context.Context, queue string, payload any, opts ...vayu.PublishOption) error {
	var vo vayu.PublishOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&vo)
		}
	}
	topic := vo.Topic
	if topic == "" {
		topic = queue
	}
	var bopts []broker.PublishOption
	if queue != "" {
		bopts = append(bopts, broker.WithQueue(queue))
	}
	if vo.ID != "" {
		bopts = append(bopts, broker.WithMessageID(vo.ID))
	}
	if len(vo.Headers) > 0 {
		bopts = append(bopts, broker.WithHeaders(vo.Headers))
	}
	_, err := o.b.Publisher().Publish(ctx, topic, payload, bopts...)
	return err
}

func (o *oarkBroker) Subscribe(ctx context.Context, cfg vayu.WorkerConfig, handler vayu.ConsumerHandler) (func(), error) {
	queue := cfg.Queue
	if queue == "" {
		queue = cfg.Topic
	}
	topic := cfg.Topic
	if topic == "" {
		topic = queue
	}
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 1
	}
	sub, err := o.b.Subscribe(ctx, broker.ConsumerConfig{
		Name:        cfg.Name,
		Group:       cfg.Name,
		Queue:       queue,
		Topic:       topic,
		Concurrency: concurrency,
	}, func(cctx context.Context, d broker.Delivery) error {
		var payload any = d.Message.Payload
		if len(d.Message.Payload) > 0 {
			var decoded any
			if err := json.Unmarshal(d.Message.Payload, &decoded); err == nil {
				payload = decoded
			}
		}
		return handler(cctx, vayu.BrokerMessage{
			ID:        d.Message.ID,
			Topic:     d.Message.Topic,
			Queue:     d.Message.Queue,
			Payload:   payload,
			Headers:   d.Message.Headers,
			Timestamp: time.Now(),
		})
	})
	if err != nil {
		return nil, err
	}
	return sub.Stop, nil
}
