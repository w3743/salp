//go:build wasip1

// Spin module: exports salp_on_http_request that never returns.
package main

var sink uint32

//go:wasmexport salp_on_http_request
func salp_on_http_request(reqID, mPtr, mLen, pPtr, pLen, bPtr, bLen uint32) int32 {
	for {
		sink++ // global side effect: the compiler cannot elide this loop
	}
}

func main() {}
