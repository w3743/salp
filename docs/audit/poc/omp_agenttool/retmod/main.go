//go:build wasip1

package main

//go:wasmexport salp_on_http_request
func salp_on_http_request(reqID, mPtr, mLen, pPtr, pLen, bPtr, bLen uint32) int32 {
	return 0 // success, immediately
}

func main() {}
