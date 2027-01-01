//go:build linux

package vayu

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Epoll reactor (phase 3): one reactor goroutine per cell multiplexes
// accept+read for thousands of connections with raw epoll syscalls —
// no goroutine per idle connection. Complete requests are dispatched to
// worker goroutines (handlers may block; WebSocket/SSE work unchanged),
// responses are written by the worker, then the connection is re-armed
// for the next keep-alive request. Enable with Config{Reactor: "epoll"}
// (plaintext HTTP/1.1; TLS listeners keep the goroutine engine).

var reactorDebug = os.Getenv("VAYU_DEBUG") != ""

type epollConn struct {
	fd   int
	conn net.Conn
	buf  []byte
	tmp  []byte
	bw   *bufio.Writer
	mu   sync.Mutex
	dead atomic.Bool
}

type fdWriter struct{ fd int }

// writeFlushFD is ctx.flush's epoll target (see vayu.go).
func writeFlushFD(fd int, b []byte) error {
	_, err := fdWriter{fd}.Write(b)
	return err
}

func (w fdWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := syscall.Write(w.fd, p)
		if n > 0 {
			total += n
			p = p[n:]
		}
		if err == syscall.EAGAIN {
			// Small responses fit socket buffer; brief spin then
			// fall back to blocking toggle for large writes.
			_ = syscall.SetNonblock(w.fd, false)
			n, err = syscall.Write(w.fd, p)
			_ = syscall.SetNonblock(w.fd, true)
			if n > 0 {
				total += n
				p = p[n:]
			}
			if err != nil {
				return total, err
			}
			continue
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

type reactor struct {
	app      *App
	epfd     int
	listener net.Listener
	lfd      int
	mu       sync.Mutex
	conns    map[int]*epollConn
}

func (a *App) startEpoll(addr string) error {
	n := a.cellCount()
	// First listener resolves :0; reuseport joins the rest when n > 1.
	var first net.Listener
	var err error
	if n > 1 {
		first, err = listenBacklog(addr, a.cfg.ListenBacklog, true)
	} else {
		first, err = listenBacklog(addr, a.cfg.ListenBacklog, false)
	}
	if err != nil {
		return err
	}
	a.registerListener(first)
	if err := a.runReactor(first); err != nil {
		return err
	}
	realAddr := first.Addr().String()
	for i := 1; i < n; i++ {
		ln, err := listenBacklog(realAddr, a.cfg.ListenBacklog, true)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.listeners = append(a.listeners, ln)
		a.mu.Unlock()
		if err := a.runReactor(ln); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) runReactor(ln net.Listener) error {
	lfd, err := connFD(ln)
	if err != nil {
		return err
	}
	epfd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	if err := syscall.SetNonblock(lfd, true); err != nil {
		return err
	}
	r := &reactor{app: a, epfd: epfd, listener: ln, lfd: lfd,
		conns: map[int]*epollConn{}}
	ev := syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(lfd)}
	if err := syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, lfd, &ev); err != nil {
		return err
	}
	go r.loop()
	return nil
}

func (r *reactor) loop() {
	events := make([]syscall.EpollEvent, 256)
	for !r.app.isClosing() {
		n, err := syscall.EpollWait(r.epfd, events, 200)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		if reactorDebug {
			log.Printf("epoll wait n=%d err=%v", n, err)
		}
		for i := 0; i < n; i++ {
			fd := int(events[i].Fd)
			if reactorDebug {
				log.Printf("event fd=%d events=%d lfd=%d", fd, events[i].Events, r.lfd)
			}
			if fd == r.lfd {
				r.acceptAll()
				continue
			}
			r.mu.Lock()
			ec := r.conns[fd]
			r.mu.Unlock()
			if ec != nil {
				r.onReadable(ec)
			}
		}
	}
	_ = syscall.Close(r.epfd)
}

func (r *reactor) acceptAll() {
	for {
		// Raw accept4: net.Listener.Accept would park in Go's netpoller
		// and stall the reactor loop.
		nfd, _, err := syscall.Accept4(r.lfd, syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC)
		if reactorDebug {
			log.Printf("accept4 fd=%d err=%v", nfd, err)
		}
		if err != nil {
			return // EAGAIN or closing
		}
		file := os.NewFile(uintptr(nfd), "vayu-conn")
		conn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			syscall.Close(nfd)
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		fd, err := connFD(conn)
		if err != nil {
			conn.Close()
			continue
		}
		_ = syscall.SetNonblock(fd, true)
		if !r.app.admitConn(conn) {
			conn.Close()
			continue
		}
		ec := &epollConn{fd: fd, conn: conn, tmp: make([]byte, 16384)}
		r.mu.Lock()
		r.conns[fd] = ec
		r.mu.Unlock()
		ev := syscall.EpollEvent{Events: syscall.EPOLLIN | syscall.EPOLLRDHUP, Fd: int32(fd)}
		if err := syscall.EpollCtl(r.epfd, syscall.EPOLL_CTL_ADD, fd, &ev); err != nil {
			r.closeConn(ec)
		}
	}
}

func (r *reactor) closeConn(ec *epollConn) {
	if !ec.dead.CompareAndSwap(false, true) {
		return
	}
	_ = syscall.EpollCtl(r.epfd, syscall.EPOLL_CTL_DEL, ec.fd, nil)
	r.mu.Lock()
	delete(r.conns, ec.fd)
	r.mu.Unlock()
	r.app.forgetConn(ec.conn)
	ec.conn.Close()
}

func (r *reactor) onReadable(ec *epollConn) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	for {
		// Read directly into buffer spare capacity (no tmp copy).
		if cap(ec.buf)-len(ec.buf) < 4096 {
			nb := make([]byte, len(ec.buf), max(16384, cap(ec.buf)*2))
			copy(nb, ec.buf)
			ec.buf = nb
		}
		space := ec.buf[len(ec.buf):cap(ec.buf)]
		n, err := syscall.Read(ec.fd, space)
		if n > 0 {
			ec.buf = ec.buf[:len(ec.buf)+n]
			if len(ec.buf) > int(r.app.cfg.MaxBodyBytes)+r.app.cfg.MaxHeaderBytes {
				r.closeConn(ec)
				return
			}
		}
		if err == syscall.EAGAIN {
			return
		}
		if err != nil || n == 0 {
			if len(ec.buf) == 0 {
				r.closeConn(ec)
				return
			}
			r.tryDispatch(ec)
			return
		}
		// h2c prior-knowledge: hand connection to custom H2 server.
		if len(ec.buf) >= 3 && string(ec.buf[:3]) == "PRI" && r.app.cfg.Protocols&HTTP2 != 0 && !r.app.cfg.DisableH2C {
			buf := append([]byte{}, ec.buf...)
			_ = syscall.EpollCtl(r.epfd, syscall.EPOLL_CTL_DEL, ec.fd, nil)
			r.mu.Lock()
			delete(r.conns, ec.fd)
			r.mu.Unlock()
			_ = syscall.SetNonblock(ec.fd, false)
			go r.app.serveHTTP2Custom(&bufferedConn{Conn: ec.conn, buf: buf})
			return
		}
		// Complete request? Dispatch without an extra EAGAIN read.
		if r.tryDispatch(ec) {
			return
		}
		// Incomplete: only read more if buffer was filled.
		if n < len(space) {
			return
		}
	}
}

// tryDispatch parses one complete request from the buffer, if present.
func (r *reactor) tryDispatch(ec *epollConn) bool {
	c, consumed, keepAlive, complete, err := r.app.parseBuffered(ec.conn, ec.buf)
	if err != nil {
		bw := bufio.NewWriter(ec.conn)
		writeSimpleError(bw, err)
		r.closeConn(ec)
		return true
	}
	if !complete {
		return false // wait for more bytes
	}
	var leftover []byte
	if consumed < len(ec.buf) {
		leftover = append([]byte{}, ec.buf[consumed:]...)
	}
	ec.buf = ec.buf[:0]
	// Adaptive execution: simple handlers run inline on the event
	// loop; routes marked .Blocking()/.Streaming() are promoted to
	// their own goroutine so they cannot stall the loop.
	if r.app.cfg.ReactorInline && !r.app.routeNeedsPromotion(c) {
		r.serve(ec, c, leftover, keepAlive, true)
		return true
	}
	// Stop read events while a worker owns the connection.
	ev := syscall.EpollEvent{Events: 0, Fd: int32(ec.fd)}
	_ = syscall.EpollCtl(r.epfd, syscall.EPOLL_CTL_MOD, ec.fd, &ev)
	r.app.conns.Add(1)
	go r.serve(ec, c, leftover, keepAlive, false)
	return true
}

func (r *reactor) serve(ec *epollConn, c *ctx, leftover []byte, keepAlive bool, inline bool) {
	if !inline {
		defer r.app.conns.Done()
	}
	if !inline {
		// Blocking mode for handler writes / WS / SSE.
		_ = syscall.SetNonblock(ec.fd, false)
		_ = ec.conn.SetDeadline(time.Time{})
	}
	if len(leftover) > 0 {
		c.bufReader = io.MultiReader(bytes.NewReader(leftover), ec.conn)
	} else {
		c.bufReader = ec.conn
	}
	c.flushFD, c.flushFDSet = ec.fd, true
	r.app.dispatch(c)
	if c.streaming || c.ws != nil {
		r.closeConn(ec)
		return
	}
	keepAlive = keepAlive && !c.wantsClose()
	if err := r.app.writeResponse(fdWriter{ec.fd}, c, keepAlive); err != nil || !keepAlive {
		r.closeConn(ec)
		return
	}
	// Re-arm for next keep-alive request; leftover may already hold it.
	if !inline {
		ec.mu.Lock()
	}
	ec.buf = leftover
	if !inline {
		ec.mu.Unlock()
	}
	if !inline {
		if err := syscall.SetNonblock(ec.fd, true); err != nil {
			r.closeConn(ec)
			return
		}
	}
	if !inline {
		ev := syscall.EpollEvent{Events: syscall.EPOLLIN | syscall.EPOLLRDHUP, Fd: int32(ec.fd)}
		if err := syscall.EpollCtl(r.epfd, syscall.EPOLL_CTL_MOD, ec.fd, &ev); err != nil {
			r.closeConn(ec)
			return
		}
	}
	if len(leftover) > 0 {
		if inline {
			r.tryDispatch(ec)
		} else {
			ec.mu.Lock()
			r.tryDispatch(ec)
			ec.mu.Unlock()
		}
	}
}
