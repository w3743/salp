//go:build wasip1

// StartLoop module: the start function (main) never returns, so
// InstantiateModule blocks while holding the engine lock.
package main

var sink uint32

func main() {
	for {
		sink++ // global side effect: cannot be elided
	}
}
