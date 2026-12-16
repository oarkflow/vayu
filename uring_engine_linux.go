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
	"unsafe"
)

// io_uring reactor engine (opt-in Config{Reactor: "io_uring"}):
// accept + recv completions via a raw io_uring ring, dispatch to
// worker goroutines like the epoll reactor. If ring setup fails
// (old kernel, seccomp/sandbox EPERM), Start falls back to epoll.

const (
	ioringOpAccept = 13
	ioringOpRecv   = 27
	// IORING_ACCEPT_MULTISHOT (kernel >= 5.19): one SQE produces a
	// CQE per accepted connection; IORING_CQE_F_MORE on the CQE
	// means the multishot request is still armed.
	ioringAcceptMultishot = 1 << 0
	ioringCQEFMore        = 1 << 1
)

type ioRing struct {
	fd     int
	params ioUringParams
	sqRing []byte
	cqRing []byte
	sqes   []byte
}

func setupIORing(entries uint32) (*ioRing, error) {
	var params ioUringParams
	fd, _, errno := syscall.Syscall(sysIOUringSetup, uintptr(entries),
		uintptr(unsafe.Pointer(&params)), 0)
	if errno != 0 {
		return nil, errno
	}
	r := &ioRing{fd: int(fd), params: params}
	sqSize := params.SQOff.Array + params.SQEntries*4
	cqSize := params.CQOff.CQEs + params.CQEntries*16
	var err error
	r.sqRing, err = syscall.Mmap(r.fd, ioringOffSQRing, int(sqSize),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_POPULATE)
	if err != nil {
		syscall.Close(r.fd)
		return nil, err
	}
	r.cqRing, err = syscall.Mmap(r.fd, ioringOffCQRing, int(cqSize),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_POPULATE)
	if err != nil {
		syscall.Close(r.fd)
		return nil, err
	}
	r.sqes, err = syscall.Mmap(r.fd, ioringOffSQEs,
		int(params.SQEntries)*int(unsafe.Sizeof(ioUringSQE{})),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_POPULATE)
	if err != nil {
		syscall.Close(r.fd)
		return nil, err
	}
	return r, nil
}

func (r *ioRing) u32At(b []byte, off uint32) *uint32 {
	return (*uint32)(unsafe.Pointer(&b[off]))
}

// submit queues one SQE and enters the kernel.
func (r *ioRing) submit(sqe ioUringSQE) error {
	sqTail := r.u32At(r.sqRing, r.params.SQOff.Tail)
	sqHead := r.u32At(r.sqRing, r.params.SQOff.Head)
	mask := *r.u32At(r.sqRing, r.params.SQOff.RingMask)
	tail := atomic.LoadUint32(sqTail)
	if tail-atomic.LoadUint32(sqHead) >= r.params.SQEntries {
		return syscall.EAGAIN
	}
	idx := tail & mask
	dst := (*ioUringSQE)(unsafe.Pointer(&r.sqes[int(idx)*int(unsafe.Sizeof(ioUringSQE{}))]))
	*dst = sqe
	sqArray := (*[1 << 20]uint32)(unsafe.Pointer(&r.sqRing[r.params.SQOff.Array]))
	sqArray[idx] = idx
	atomic.StoreUint32(sqTail, tail+1)
	_, _, errno := syscall.Syscall6(sysIOUringEnter, uintptr(r.fd), 1, 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// waitCQEs blocks for completions and returns them.
func (r *ioRing) waitCQEs() []ioUringCQE {
	_, _, _ = syscall.Syscall6(sysIOUringEnter, uintptr(r.fd), 0, 1,
		ioringEnterGetEvents, 0, 0)
	cqHead := r.u32At(r.cqRing, r.params.CQOff.Head)
	cqTail := r.u32At(r.cqRing, r.params.CQOff.Tail)
	mask := *r.u32At(r.cqRing, r.params.CQOff.RingMask)
	head := atomic.LoadUint32(cqHead)
	tail := atomic.LoadUint32(cqTail)
	var out []ioUringCQE
	for head != tail {
		cqe := (*ioUringCQE)(unsafe.Pointer(&r.cqRing[r.params.CQOff.CQEs+(head&mask)*16]))
		out = append(out, *cqe)
		head++
	}
	atomic.StoreUint32(cqHead, head)
	return out
}

type uringConn struct {
	fd      int
	conn    net.Conn
	buf     []byte
	recvBuf []byte
	mu      sync.Mutex
	dead    atomic.Bool
}

type uringReactor struct {
	app       *App
	ring      *ioRing
	listener  net.Listener
	lfd       int
	mu        sync.Mutex
	conns     map[int]*uringConn
	multishot bool
}

func (a *App) startIOUring(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	ring, err := setupIORing(256)
	if err != nil {
		ln.Close()
		return err
	}
	lfd, err := connFD(ln)
	if err != nil {
		ln.Close()
		return err
	}
	_ = syscall.SetNonblock(lfd, true)
	a.registerListener(ln)
	r := &uringReactor{app: a, ring: ring, listener: ln, lfd: lfd,
		conns: map[int]*uringConn{}, multishot: true}
	if err := r.submitAccept(); err != nil {
		return err
	}
	go r.loop()
	return nil
}

func (r *uringReactor) submitAccept() error {
	flags := uint32(syscall.SOCK_NONBLOCK | syscall.SOCK_CLOEXEC)
	if r.multishot {
		flags |= ioringAcceptMultishot
	}
	return r.ring.submit(ioUringSQE{
		Opcode:   ioringOpAccept,
		Fd:       int32(r.lfd),
		OpFlags:  flags,
		UserData: 1,
	})
}

func (r *uringReactor) submitRecv(uc *uringConn) error {
	if uc.recvBuf == nil {
		uc.recvBuf = make([]byte, 16384)
	}
	return r.ring.submit(ioUringSQE{
		Opcode:   ioringOpRecv,
		Fd:       int32(uc.fd),
		Addr:     uint64(uintptr(unsafe.Pointer(&uc.recvBuf[0]))),
		Len:      uint32(len(uc.recvBuf)),
		UserData: uint64(uc.fd)<<8 | 2,
	})
}

func (r *uringReactor) loop() {
	for !r.app.isClosing() {
		cqes := r.ring.waitCQEs()
		for _, cqe := range cqes {
			switch {
			case cqe.UserData == 1: // accept
				if cqe.Res >= 0 {
					r.onAccept(int(cqe.Res))
				} else if r.multishot && (cqe.Res == -int32(syscall.EINVAL) || cqe.Res == -int32(syscall.ENOSYS)) {
					// Old kernel without multishot accept: fall back
					// to one-shot accept resubmission permanently.
					r.multishot = false
					_ = r.submitAccept()
					continue
				}
				if cqe.Flags&ioringCQEFMore == 0 {
					_ = r.submitAccept()
				}
			case cqe.UserData&0xff == 2: // recv
				fd := int(cqe.UserData >> 8)
				r.mu.Lock()
				uc := r.conns[fd]
				r.mu.Unlock()
				if uc == nil {
					continue
				}
				if cqe.Res <= 0 {
					r.closeConn(uc)
					continue
				}
				uc.mu.Lock()
				uc.buf = append(uc.buf, uc.recvBuf[:cqe.Res]...)
				r.tryDispatch(uc)
				uc.mu.Unlock()
			}
		}
	}
}

func (r *uringReactor) onAccept(nfd int) {
	file := os.NewFile(uintptr(nfd), "vayu-uring-conn")
	conn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		syscall.Close(nfd)
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	fd, err := connFD(conn)
	if err != nil {
		conn.Close()
		return
	}
	_ = syscall.SetNonblock(fd, true)
	uc := &uringConn{fd: fd, conn: conn}
	r.mu.Lock()
	r.conns[fd] = uc
	r.mu.Unlock()
	r.app.mu.Lock()
	r.app.active[conn] = true
	r.app.mu.Unlock()
	_ = r.submitRecv(uc)
}

func (r *uringReactor) closeConn(uc *uringConn) {
	if !uc.dead.CompareAndSwap(false, true) {
		return
	}
	r.mu.Lock()
	delete(r.conns, uc.fd)
	r.mu.Unlock()
	r.app.mu.Lock()
	delete(r.app.active, uc.conn)
	r.app.mu.Unlock()
	uc.conn.Close()
}

// tryDispatch is called with uc.mu held.
func (r *uringReactor) tryDispatch(uc *uringConn) {
	c, consumed, keepAlive, complete, err := r.app.parseBuffered(uc.conn, uc.buf)
	if err != nil {
		bw := bufio.NewWriter(uc.conn)
		writeSimpleError(bw, err)
		r.closeConn(uc)
		return
	}
	if !complete {
		_ = r.submitRecv(uc)
		return
	}
	leftover := append([]byte{}, uc.buf[consumed:]...)
	uc.buf = nil
	r.app.conns.Add(1)
	go r.serve(uc, c, leftover, keepAlive)
}

func (r *uringReactor) serve(uc *uringConn, c *ctx, leftover []byte, keepAlive bool) {
	defer r.app.conns.Done()
	_ = syscall.SetNonblock(uc.fd, false)
	_ = uc.conn.SetDeadline(time.Time{})
	c.bufReader = io.MultiReader(bytes.NewReader(leftover), uc.conn)
	c.flushFn = func(b []byte) error {
		_, err := uc.conn.Write(b)
		return err
	}
	r.app.dispatch(c)
	if c.streaming || c.ws != nil {
		r.closeConn(uc)
		return
	}
	bw := bufio.NewWriterSize(uc.conn, 8192)
	if err := r.app.writeResponse(bw, c, keepAlive); err != nil {
		r.closeConn(uc)
		return
	}
	if err := bw.Flush(); err != nil || !keepAlive {
		r.closeConn(uc)
		return
	}
	_ = syscall.SetNonblock(uc.fd, true)
	uc.mu.Lock()
	uc.buf = leftover
	if len(leftover) > 0 {
		r.tryDispatch(uc)
	} else {
		_ = r.submitRecv(uc)
	}
	uc.mu.Unlock()
}

var _ = log.Printf
