//go:build !windows

package easytier

import "net"

func reuseAddrListenConfig() net.ListenConfig {
	return net.ListenConfig{}
}
