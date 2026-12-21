//go:build !windows && !unix

package node

import "net"

func isPlatformAddrInUse(error) bool { return false }

func isPlatformPermissionError(error) bool { return false }

func lanUDPListenConfig() net.ListenConfig {
	return net.ListenConfig{}
}
