package drive

import (
	"context"
	"net"
)

// testPeerConn is a net.Conn carrying the authenticated remote peer id the
// way transport.Stream does in production.
type testPeerConn struct {
	net.Conn
	peerID string
}

func (c testPeerConn) PeerID() string { return c.peerID }

// pipeTo serves svc over one end of a net.Pipe and returns the client end.
// The server sees the caller as remoteID; the client end also reports
// remoteID through PeerIDOfConn, which ReplicateFile and VerifyReplicaPeer use
// to identify the holder they are talking to.
func pipeTo(ctx context.Context, svc *Service, remoteID string) (net.Conn, func()) {
	return pipeAs(ctx, svc, remoteID, remoteID)
}

// pipeAs serves svc over a pipe where svc attributes the connection to
// callerID, while the returned client end reports holderID as its peer.
func pipeAs(ctx context.Context, svc *Service, callerID, holderID string) (net.Conn, func()) {
	srv, cli := net.Pipe()
	go func() { _ = svc.Serve(ctx, testPeerConn{Conn: srv, peerID: callerID}) }()
	return testPeerConn{Conn: cli, peerID: holderID}, func() {
		_ = srv.Close()
		_ = cli.Close()
	}
}

// groupAuthorizer authorizes the given group/peer pairs.
func groupAuthorizer(allowed map[string]map[string]bool) func(groupID, peerID string) bool {
	return func(groupID, peerID string) bool {
		return allowed[groupID][peerID]
	}
}
