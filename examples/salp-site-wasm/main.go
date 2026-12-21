//go:build wasip1

// Package main demonstrates a community decentralized full-stack website running
// inside Salp's wazero WASM sandbox (Go 1.24+: GOOS=wasip1 GOARCH=wasm go build -o plugin.wasm .).
// Dynamic routes read/write isolated PluginKV while static assets are served from multi-terminal CAS.
package main

import (
	"fmt"
	"strconv"
	"unsafe"
)

//go:wasmimport salp salp_kv_get
func salpKVGet(keyPtr, keyLen, outPtr, outCap uint32) int32

//go:wasmimport salp salp_kv_put
func salpKVPut(keyPtr, keyLen, valPtr, valLen uint32) int32

//go:wasmimport salp salp_http_register_site
func salpHTTPRegisterSite(namePtr, nameLen uint32, mode int32) int32

//go:wasmimport salp salp_http_respond
func salpHTTPRespond(reqID uint32, status int32, hdrPtr, hdrLen, bodyPtr, bodyLen uint32) int32

func strPtr(s string) (uint32, uint32) {
	if len(s) == 0 {
		return 0, 0
	}
	b := []byte(s)
	return uint32(uintptr(unsafe.Pointer(&b[0]))), uint32(len(b))
}

func bytesPtr(b []byte) (uint32, uint32) {
	if len(b) == 0 {
		return 0, 0
	}
	return uint32(uintptr(unsafe.Pointer(&b[0]))), uint32(len(b))
}

var liveAllocs = map[uint32][]byte{}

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

//go:wasmexport salp_on_http_request
func salpOnHTTPRequest(reqID, methodPtr, methodLen, pathPtr, pathLen, _ uint32, _ uint32) int32 {
	_ = methodPtr
	_ = methodLen
	path := "/"
	if pathLen > 0 {
		path = unsafe.String((*byte)(unsafe.Pointer(uintptr(pathPtr))), int(pathLen))
	}

	// Increment persistent page view counter inside isolated PluginKV
	kPtr, kLen := strPtr("site:views")
	valBuf := make([]byte, 32)
	n := salpKVGet(kPtr, kLen, uint32(uintptr(unsafe.Pointer(&valBuf[0]))), uint32(len(valBuf)))
	views := 0
	if n > 0 {
		views, _ = strconv.Atoi(string(valBuf[:n]))
	}
	views++
	nextRaw := []byte(strconv.Itoa(views))
	vPtr, vLen := bytesPtr(nextRaw)
	_ = salpKVPut(kPtr, kLen, vPtr, vLen)

	hdrs := []byte(`{"Content-Type":"text/html; charset=utf-8"}`)
	html := []byte(fmt.Sprintf(
		"<!doctype html><html><head><meta charset='utf-8'><title>Salp Decentralized Site</title></head>"+
			"<body><h1>Salp WASM Decentralized Site</h1><p>Path: %s</p><p>Isolated KV Views: %d</p></body></html>",
		path, views,
	))
	hPtr, hLen := bytesPtr(hdrs)
	bPtr, bLen := bytesPtr(html)
	return salpHTTPRespond(reqID, 200, hPtr, hLen, bPtr, bLen)
}

func main() {
	nPtr, nLen := strPtr("myblog")
	// mode=1 registers a publicly reachable HTTP-over-Salp website (/pub/<pubkey_prefix>/myblog/1.0)
	_ = salpHTTPRegisterSite(nPtr, nLen, 1)
}
