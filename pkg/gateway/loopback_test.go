package gateway

import (
	"context"
	"testing"
)

func TestStartLoopbackGatewayRefusesNonLoopback(t *testing.T) {
	gw := NewGateway(Config{})
	for _, addr := range []string{
		"0.0.0.0:0",
		"192.168.1.10:0",
		"[::]:0",
		"example.com:8080",
	} {
		ctx, cancel := context.WithCancel(context.Background())
		if _, err := gw.StartLoopbackGateway(ctx, addr); err == nil {
			cancel()
			t.Fatalf("expected non-loopback bind %q to be refused", addr)
		}
		cancel()
	}

	ctx, cancel := context.WithCancel(context.Background())
	bound, err := gw.StartLoopbackGateway(ctx, "127.0.0.1:0")
	if err != nil || bound == "" {
		cancel()
		t.Fatalf("expected loopback bind to succeed, bound=%q err=%v", bound, err)
	}
	cancel()
}
