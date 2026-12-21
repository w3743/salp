package transport

import (
	"context"
	"errors"
	"net"
	"time"
)

const (
	// DefaultMaxDatagramPayload fits comfortably inside typical overlay MTUs so
	// datagrams avoid fragmentation and smoltcp's 16-segment reassembly limit
	// (easytier-go KNOWN_LIMITATIONS.md; SAFE_VIRTUAL_LAN_DESIGN.md §9.1).
	DefaultMaxDatagramPayload = 1400

	// MaxDatagramPayload is the maximum IPv4 UDP payload size.
	MaxDatagramPayload = 65507
)

// ErrDatagramTooLarge indicates a datagram payload exceeded the configured cap.
var ErrDatagramTooLarge = errors.New("transport: datagram exceeds max payload")

// PathType reports whether traffic to a peer currently traverses a direct P2P
// link or is relayed through another node.
type PathType string

const (
	PathUnknown PathType = ""
	PathDirect  PathType = "direct"
	PathRelay   PathType = "relay"
)

// DatagramPath describes the observed underlay path for a peer.
type DatagramPath struct {
	Type PathType      `json:"type"`
	RTT  time.Duration `json:"rtt"`
}

// DatagramMeta carries sender identity and path metadata for a received datagram.
type DatagramMeta struct {
	PeerID string
	Addr   net.Addr
	Path   DatagramPath
}

// DatagramConn is a peer-identified datagram socket with an enforced payload cap.
type DatagramConn interface {
	ReadDatagram(ctx context.Context, buf []byte) (int, DatagramMeta, error)
	WriteDatagram(ctx context.Context, peerID string, payload []byte) error
	MaxPayload() int
	LocalAddr() net.Addr
	Close() error
}

// DatagramTransport is an optional capability for OverlayBackend implementations
// that expose userspace UDP/datagram channels without creating a kernel TUN
// device. Backends are not required to implement it.
type DatagramTransport interface {
	ListenDatagram(ctx context.Context, bindAddr string, maxPayload int) (DatagramConn, error)
	PeerPath(ctx context.Context, peerID string) (DatagramPath, error)
}
