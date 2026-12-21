//go:build wasip1

// Minimal Salp community agent-tool WASM plugin compiled with standard Go
// wasip1. It uses the canonical lifecycle: //go:wasmexport exports and an
// empty main() (no blocking loops, sleeps, or select{}).
package main

import "unsafe"

var (
	liveAllocs = map[uint32][]byte{}
	lastOut    []byte
)

//go:wasmexport salp_alloc
func salpAlloc(size uint32) uint32 {
	if size == 0 {
		return 0
	}
	buf := make([]byte, size)
	ptr := uint32(uintptr(unsafe.Pointer(&buf[0])))
	liveAllocs[ptr] = buf
	return ptr
}

//go:wasmexport salp_free
func salpFree(ptr, _ uint32) {
	delete(liveAllocs, ptr)
}

//go:wasmexport echo
func echo(inPtr, inLen uint32) int64 {
	if inLen == 0 {
		return 0
	}
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), int(inLen))
	out := make([]byte, len(in))
	copy(out, in)
	// Retain out until the next call so Go GC cannot reclaim it before the host
	// finishes reading from linear memory.
	lastOut = out
	return int64(uintptr(unsafe.Pointer(&out[0])))<<32 | int64(uint32(len(out)))
}

func main() {}
