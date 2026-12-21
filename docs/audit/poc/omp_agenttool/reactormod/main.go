//go:build wasip1

package main

import (
	"time"
	"unsafe"
)

var keepalive = time.NewTicker(time.Hour)

//go:wasmexport salp_alloc
func salp_alloc(n uint32) uint32 {
	b := make([]byte, n)
	if n == 0 {
		return 0
	}
	return uint32(uintptr(unsafe.Pointer(&b[0])))
}

//go:wasmexport echo
func echo(inPtr, inLen uint32) int64 {
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), int(inLen))
	out := make([]byte, 0, len(in)+16)
	out = append(out, '{', '"', 'e', '"', ':')
	out = append(out, in...)
	out = append(out, '}')
	return int64(uintptr(unsafe.Pointer(&out[0])))<<32 | int64(uint32(len(out)))
}

func main() {
	// Reactor pattern: a pending timer keeps the scheduler non-empty so the
	// Go deadlock detector does not fire; main blocks forever; the module
	// stays open for host calls.
	<-make(chan struct{})
	_ = keepalive
}
