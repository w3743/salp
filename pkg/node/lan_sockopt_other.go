//go:build !windows && !unix

package node

import "net"

func lanUDPListenConfig() net.ListenConfig {
	return net.ListenConfig{}
}
