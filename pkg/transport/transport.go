// Package transport defines the pluggable overlay transport abstraction,
// stream multiplexing by protocol ID, and mTLS latency probing for Salp.
package transport

import (
	"context"
	"errors"
	"net"
	"time"
)

// ErrNotImplemented indicates an optional backend capability is unavailable.
var ErrNotImplemented = errors.New("transport: not implemented")

// ErrAddrInUse indicates a listener bind failed because the address/port is
// confirmed to be held by another socket.
var ErrAddrInUse = errors.New("transport: address already in use")

// ErrListenerStateUnknown indicates the embedded transport reported startup
// success without confirming that the requested listener actually bound.
var ErrListenerStateUnknown = errors.New("transport: listener state unknown")

// GlobalMeshConfig is the single global Salp overlay network configuration.
// The network secret only identifies the public global segment; identity and
// access control live in AdmissionCert and mTLS.
type GlobalMeshConfig struct {
	NetworkName        string   `json:"network_name"`
	NetworkSecret      string   `json:"network_secret"`
	Peers              []string `json:"peers,omitempty"`
	Listeners          []string `json:"listeners,omitempty"`
	IPv4               string   `json:"ipv4,omitempty"`
	Hostname           string   `json:"hostname,omitempty"`
	SecureMode         bool     `json:"secure_mode,omitempty"`
	Encryption         *bool    `json:"encryption,omitempty"`
	DisableP2P         bool     `json:"disable_p2p,omitempty"`
	ExclusiveListeners bool     `json:"exclusive_listeners,omitempty"`
}

// OverlayBackend abstracts a userspace overlay network implementation.
type OverlayBackend interface {
	Start(ctx context.Context, cfg GlobalMeshConfig) error
	Dial(ctx context.Context, addr string) (net.Conn, error)
	Listen(ctx context.Context, port uint16) (net.Listener, error)
	AddPeers(peers []string) error
	Close() error
}

// Stream is a single multiplexed protocol stream layered on a connection.
type Stream interface {
	net.Conn
	ProtocolID() string
	PeerID() string
}

// StreamHandler handles an inbound stream opened for a registered protocol.
type StreamHandler func(ctx context.Context, stream Stream) error

// StreamMux opens and dispatches encrypted streams keyed by protocol ID.
type StreamMux interface {
	OpenStream(ctx context.Context, peerID string, protocolID string) (Stream, error)
	RegisterProtocol(protocolID string, h StreamHandler) error
	UnregisterProtocol(protocolID string)
	Close() error
}

// ProbeResult is a locally measured round-trip latency sample for a peer.
type ProbeResult struct {
	PeerID    string
	Latency   time.Duration
	LatencyMs uint32
	Nonce     string
	Timestamp int64
	At        time.Time
}
