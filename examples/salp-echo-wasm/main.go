//go:build wasip1

// Minimal Salp community plugin: echoes bytes it receives on its own protocol
// stream. It has no filesystem or socket access; all I/O goes through the
// host-provided "salp" import module.
package main

import "unsafe"

//go:wasmimport salp salp_self_identity
func selfIdentity(outPtr, outCap uint32) int32

//go:wasmimport salp salp_stream_read
func streamRead(handle, bufPtr, bufLen uint32) int32

//go:wasmimport salp salp_stream_write
func streamWrite(handle, bufPtr, bufLen uint32) int32

//go:wasmimport salp salp_stream_close
func streamClose(handle uint32) int32

//go:wasmexport salp_plugin_handle_stream
func salp_plugin_handle_stream(handle uint32) int32 {
	buf := make([]byte, 1024)
	for {
		n := streamRead(handle, uint32(uintptr(unsafePointer(buf))), uint32(len(buf)))
		if n <= 0 {
			break
		}
		if streamWrite(handle, uint32(uintptr(unsafePointer(buf))), uint32(n)) < 0 {
			break
		}
	}
	streamClose(handle)
	return 0
}

func unsafePointer(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&b[0]))
}

func main() {}
