//go:build windows

package vayu

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Windows IOCP reactor: accept loop + I/O completion port with
// overlapped WSARecv. Compile-verified (GOOS=windows); runtime
// validation needs a Windows host. Selected via
// Config{Reactor: "epoll"} for config parity with Linux/macOS.

func (a *App) startEpoll(addr string) error { return a.startIOCP(addr) }

type iocpConn struct {
	conn   net.Conn
	handle syscall.Handle
	buf    []byte
	mu     sync.Mutex
	closed bool
}

type iocpOp struct {
	ov     syscall.Overlapped
	ic     *iocpConn
	buf    []byte
	wsaBuf syscall.WSABuf
}

type iocpReactor struct {
	app  *App
	port syscall.Handle
	ln   net.Listener
}

func (a *App) startIOCP(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	port, err := syscall.CreateIoCompletionPort(syscall.InvalidHandle, 0, 0, 0)
	if err != nil {
		ln.Close()
		return err
	}
	a.mu.Lock()
	a.listeners = append(a.listeners, ln)
	a.mu.Unlock()
	r := &iocpReactor{app: a, port: port, ln: ln}
	go r.completionLoop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-a.done:
				return nil
			default:
				return err
			}
		}
		ic := &iocpConn{conn: conn}
		sc, ok := conn.(syscall.Conn)
		if !ok {
			conn.Close()
			continue
		}
		raw, err := sc.SyscallConn()
		if err != nil {
			conn.Close()
			continue
		}
		var handle syscall.Handle
		_ = raw.Control(func(fd uintptr) { handle = syscall.Handle(fd) })
		ic.handle = handle
		if _, err := syscall.CreateIoCompletionPort(handle, port, 0, 0); err != nil {
			conn.Close()
			continue
		}
		a.mu.Lock()
		if a.active == nil {
			a.active = map[net.Conn]bool{}
		}
		a.active[conn] = true
		a.mu.Unlock()
		r.armRecv(ic)
	}
}

func (r *iocpReactor) armRecv(ic *iocpConn) {
	op := &iocpOp{ic: ic, buf: make([]byte, 16384)}
	op.wsaBuf = syscall.WSABuf{Len: uint32(len(op.buf)), Buf: &op.buf[0]}
	var recvd, flags uint32
	err := syscall.WSARecv(ic.handle, &op.wsaBuf, 1, &recvd, &flags, &op.ov, nil)
	if err != nil && !errors.Is(err, syscall.ERROR_IO_PENDING) {
		r.closeConn(ic)
	}
}

func (r *iocpReactor) completionLoop() {
	for {
		var qty, key uint32
		var ov *syscall.Overlapped
		err := syscall.GetQueuedCompletionStatus(r.port, &qty, &key, &ov, syscall.INFINITE)
		if ov == nil {
			if err != nil {
				return
			}
			continue
		}
		op := (*iocpOp)(unsafe.Pointer(ov))
		ic := op.ic
		if err != nil || qty == 0 {
			r.closeConn(ic)
			continue
		}
		ic.mu.Lock()
		ic.buf = append(ic.buf, op.buf[:qty]...)
		ic.mu.Unlock()
		r.tryDispatch(ic)
	}
}

func (r *iocpReactor) closeConn(ic *iocpConn) {
	ic.mu.Lock()
	if ic.closed {
		ic.mu.Unlock()
		return
	}
	ic.closed = true
	ic.mu.Unlock()
	r.app.mu.Lock()
	delete(r.app.active, ic.conn)
	r.app.mu.Unlock()
	ic.conn.Close()
}

func (r *iocpReactor) tryDispatch(ic *iocpConn) {
	ic.mu.Lock()
	c, consumed, keepAlive, complete, err := r.app.parseBuffered(ic.conn, ic.buf)
	if err != nil {
		ic.mu.Unlock()
		bw := bufio.NewWriter(ic.conn)
		writeSimpleError(bw, err)
		_ = bw.Flush()
		r.closeConn(ic)
		return
	}
	if !complete {
		ic.mu.Unlock()
		r.armRecv(ic)
		return
	}
	leftover := append([]byte{}, ic.buf[consumed:]...)
	ic.buf = nil
	ic.mu.Unlock()
	r.app.conns.Add(1)
	go r.serve(ic, c, leftover, keepAlive)
}

func (r *iocpReactor) serve(ic *iocpConn, c *ctx, leftover []byte, keepAlive bool) {
	defer r.app.conns.Done()
	_ = ic.conn.SetDeadline(time.Time{})
	c.bufReader = io.MultiReader(bytes.NewReader(leftover), ic.conn)
	c.flushFn = func(b []byte) error {
		_, err := ic.conn.Write(b)
		return err
	}
	r.app.dispatch(c)
	if c.streaming || c.ws != nil {
		r.closeConn(ic)
		return
	}
	bw := bufio.NewWriterSize(ic.conn, 8192)
	if err := r.app.writeResponse(bw, c, keepAlive); err != nil {
		r.closeConn(ic)
		return
	}
	if err := bw.Flush(); err != nil || !keepAlive {
		r.closeConn(ic)
		return
	}
	ic.mu.Lock()
	ic.buf = leftover
	ic.mu.Unlock()
	if len(leftover) > 0 {
		r.tryDispatch(ic)
	} else {
		r.armRecv(ic)
	}
}
