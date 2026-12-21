//go:build !windows

package node

import "net"

func lanTCPReuseAddrListenConfig() net.ListenConfig {
	return net.ListenConfig{}
}
