//go:build darwin

package vayu

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// kqueue reactor (macOS/BSD): same model as the Linux epoll reactor —
// one reactor goroutine multiplexes accept+read, workers serve.
// Enable with Config{Reactor: "epoll"} (name kept for config parity)
// or "kqueue". Compile-verified via GOOS=darwin cross-build; runtime
// validation requires a Mac.

type kqueueConn struct {
	fd   int
	conn net.Conn
	buf  []byte
	mu   sync.Mutex
	dead atomic.Bool
}

type kqueueReactor struct {
	app      *App
	kq       int
	listener net.Listener
	lfd      int
	mu       sync.Mutex
	conns    map[int]*kqueueConn
}

func (a *App) startEpoll(addr string) error { return a.startKqueue(addr) }

func (a *App) startKqueue(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	lfd, err := connFD(ln)
	if err != nil {
		ln.Close()
		return err
	}
	kq, err := syscall.Kqueue()
	if err != nil {
		ln.Close()
		return err
	}
	if err := syscall.SetNonblock(lfd, true); err != nil {
		ln.Close()
		return err
	}
	r := &kqueueReactor{app: a, kq: kq, listener: ln, lfd: lfd,
		conns: map[int]*kqueueConn{}}
	ev := syscall.Kevent_t{
		Ident:  uint64(lfd),
		Filter: syscall.EVFILT_READ,
		Flags:  syscall.EV_ADD | syscall.EV_ENABLE,
	}
	if _, err := syscall.Kevent(kq, []syscall.Kevent_t{ev}, nil, nil); err != nil {
		ln.Close()
		return err
	}
	a.registerListener(ln)
	go r.loop()
	return nil
}

func (r *kqueueReactor) loop() {
	events := make([]syscall.Kevent_t, 256)
	timeout := syscall.Timespec{Sec: 0, Nsec: 200 * 1000 * 1000}
	for !r.app.isClosing() {
		n, err := syscall.Kevent(r.kq, nil, events, &timeout)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		for i := 0; i < n; i++ {
			fd := int(events[i].Ident)
			if fd == r.lfd {
				r.acceptAll()
				continue
			}
			r.mu.Lock()
			kc := r.conns[fd]
			r.mu.Unlock()
			if kc != nil {
				r.onReadable(kc)
			}
		}
	}
	_ = syscall.Close(r.kq)
}

func (r *kqueueReactor) acceptAll() {
	for {
		nfd, _, err := syscall.Accept(r.lfd)
		if err != nil {
			return
		}
		_ = syscall.SetNonblock(nfd, true)
		file := os.NewFile(uintptr(nfd), "vayu-conn")
		conn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			syscall.Close(nfd)
			continue
		}
		fd, err := connFD(conn)
		if err != nil {
			conn.Close()
			continue
		}
		kc := &kqueueConn{fd: fd, conn: conn}
		r.mu.Lock()
		r.conns[fd] = kc
		r.mu.Unlock()
		r.app.mu.Lock()
		r.app.active[conn] = true
		r.app.mu.Unlock()
		ev := syscall.Kevent_t{
			Ident:  uint64(fd),
			Filter: syscall.EVFILT_READ,
			Flags:  syscall.EV_ADD | syscall.EV_ENABLE,
		}
		if _, err := syscall.Kevent(r.kq, []syscall.Kevent_t{ev}, nil, nil); err != nil {
			r.closeConn(kc)
		}
	}
}

func (r *kqueueReactor) closeConn(kc *kqueueConn) {
	if !kc.dead.CompareAndSwap(false, true) {
		return
	}
	r.mu.Lock()
	delete(r.conns, kc.fd)
	r.mu.Unlock()
	r.app.mu.Lock()
	delete(r.app.active, kc.conn)
	r.app.mu.Unlock()
	kc.conn.Close()
}

func (r *kqueueReactor) onReadable(kc *kqueueConn) {
	kc.mu.Lock()
	defer kc.mu.Unlock()
	tmp := make([]byte, 16384)
	for {
		n, err := syscall.Read(kc.fd, tmp)
		if n > 0 {
			kc.buf = append(kc.buf, tmp[:n]...)
		}
		if err == syscall.EAGAIN {
			break
		}
		if err != nil || n == 0 {
			if len(kc.buf) == 0 {
				r.closeConn(kc)
				return
			}
			break
		}
	}
	r.tryDispatch(kc)
}

func (r *kqueueReactor) tryDispatch(kc *kqueueConn) {
	c, consumed, keepAlive, complete, err := r.app.parseBuffered(kc.conn, kc.buf)
	if err != nil {
		bw := bufio.NewWriter(kc.conn)
		writeSimpleError(bw, err)
		r.closeConn(kc)
		return
	}
	if !complete {
		return
	}
	leftover := append([]byte{}, kc.buf[consumed:]...)
	kc.buf = nil
	r.app.conns.Add(1)
	go r.serve(kc, c, leftover, keepAlive)
}

func (r *kqueueReactor) serve(kc *kqueueConn, c *ctx, leftover []byte, keepAlive bool) {
	defer r.app.conns.Done()
	_ = syscall.SetNonblock(kc.fd, false)
	_ = kc.conn.SetDeadline(time.Time{})
	c.bufReader = io.MultiReader(bytes.NewReader(leftover), kc.conn)
	c.flushFn = func(b []byte) error {
		_, err := kc.conn.Write(b)
		return err
	}
	r.app.dispatch(c)
	if c.streaming || c.ws != nil {
		r.closeConn(kc)
		return
	}
	bw := bufio.NewWriterSize(kc.conn, 8192)
	if err := r.app.writeResponse(bw, c, keepAlive); err != nil {
		r.closeConn(kc)
		return
	}
	if err := bw.Flush(); err != nil || !keepAlive {
		r.closeConn(kc)
		return
	}
	_ = syscall.SetNonblock(kc.fd, true)
	kc.mu.Lock()
	kc.buf = leftover
	if len(leftover) > 0 {
		r.tryDispatch(kc)
	}
	kc.mu.Unlock()
}
