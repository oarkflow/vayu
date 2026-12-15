//go:build linux

package vayu

import (
	"errors"
	"syscall"
	"unsafe"
)

// io_uring foundation (phase 4): raw syscall ring setup + NOP
// submission/completion round-trip, proving the ring machinery on the
// running kernel. The full io_uring reactor (multishot accept/recv)
// builds on this; the epoll reactor remains the production reactor
// until then (see STATUS.md).

const (
	sysIOUringSetup      = 425
	sysIOUringEnter      = 426
	ioringOffSQRing      = 0
	ioringOffCQRing      = 0x8000000
	ioringOffSQEs        = 0x10000000
	ioringOpNop          = 0
	ioringEnterGetEvents = 1
)

type ioUringParams struct {
	SQEntries    uint32
	CQEntries    uint32
	Flags        uint32
	SQThreadCPU  uint32
	SQThreadIdle uint32
	Features     uint32
	WQFd         uint32
	Resv         [3]uint32
	SQOff        ioSqringOffsets
	CQOff        ioCqringOffsets
}

type ioSqringOffsets struct {
	Head        uint32
	Tail        uint32
	RingMask    uint32
	RingEntries uint32
	Flags       uint32
	Dropped     uint32
	Array       uint32
	Resv1       uint32
	UserAddr    uint64
}

type ioCqringOffsets struct {
	Head        uint32
	Tail        uint32
	RingMask    uint32
	RingEntries uint32
	Overflow    uint32
	CQEs        uint32
	Flags       uint32
	Resv1       uint32
	UserAddr    uint64
}

type ioUringSQE struct {
	Opcode      uint8
	Flags       uint8
	Ioprio      uint16
	Fd          int32
	Off         uint64
	Addr        uint64
	Len         uint32
	OpFlags     uint32
	UserData    uint64
	BufIndex    uint16
	Personality uint16
	SpliceFdIn  int32
	Pad2        [2]uint64
}

type ioUringCQE struct {
	UserData uint64
	Res      int32
	Flags    uint32
}

// IOUringProbe sets up a ring, submits a NOP, and waits for its
// completion. Returns nil if io_uring works on this kernel.
func IOUringProbe() error {
	var params ioUringParams
	fd, _, errno := syscall.Syscall(sysIOUringSetup, 8,
		uintptr(unsafe.Pointer(&params)), 0)
	if errno != 0 {
		return errno
	}
	ringFd := int(fd)
	defer syscall.Close(ringFd)

	sqRingSize := params.SQOff.Array + params.SQEntries*4
	cqRingSize := params.CQOff.CQEs + params.CQEntries*16
	sqRing, err := syscall.Mmap(ringFd, ioringOffSQRing, int(sqRingSize),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer syscall.Munmap(sqRing)
	cqRing, err := syscall.Mmap(ringFd, ioringOffCQRing, int(cqRingSize),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer syscall.Munmap(cqRing)
	sqes, err := syscall.Mmap(ringFd, ioringOffSQEs,
		int(params.SQEntries)*int(unsafe.Sizeof(ioUringSQE{})),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer syscall.Munmap(sqes)

	u32At := func(b []byte, off uint32) *uint32 {
		return (*uint32)(unsafe.Pointer(&b[off]))
	}
	sqTail := u32At(sqRing, params.SQOff.Tail)
	sqMask := *u32At(sqRing, params.SQOff.RingMask)
	sqArray := (*[1 << 20]uint32)(unsafe.Pointer(&sqRing[params.SQOff.Array]))

	// Prepare one NOP SQE at index tail&mask.
	idx := *sqTail & sqMask
	sqe := (*ioUringSQE)(unsafe.Pointer(&sqes[int(idx)*int(unsafe.Sizeof(ioUringSQE{}))]))
	*sqe = ioUringSQE{Opcode: ioringOpNop, UserData: 0xC0FFEE}
	sqArray[idx] = idx
	*sqTail++

	_, _, errno = syscall.Syscall6(sysIOUringEnter, uintptr(ringFd), 1, 1,
		ioringEnterGetEvents, 0, 0)
	if errno != 0 {
		return errno
	}
	cqHead := u32At(cqRing, params.CQOff.Head)
	cqTail := u32At(cqRing, params.CQOff.Tail)
	cqMask := *u32At(cqRing, params.CQOff.RingMask)
	if *cqHead == *cqTail {
		return errors.New("vayu: io_uring NOP produced no completion")
	}
	cqe := (*ioUringCQE)(unsafe.Pointer(&cqRing[params.CQOff.CQEs+(*cqHead&cqMask)*16]))
	if cqe.UserData != 0xC0FFEE || cqe.Res != 0 {
		return errors.New("vayu: io_uring NOP completion mismatch")
	}
	*cqHead++
	return nil
}
