//go:build e2e

package discovery

import (
	"context"
	"os"
	"testing"
	"time"
)

// Live check against the real Docker Engine API over the unix socket:
//
//	go test -tags e2e ./internal/discovery/ -run TestE2EDockerDiscovery -v
//
// Socket path from GATEPASS_E2E_DOCKER_SOCKET (default
// /var/run/docker.sock). Read-only: lists/inspects containers, exposes
// nothing.
func TestE2EDockerDiscovery(t *testing.T) {
	socket := os.Getenv("GATEPASS_E2E_DOCKER_SOCKET")
	if socket == "" {
		socket = DefaultSocket
	}
	if err := SocketExists(socket); err != nil {
		t.Skipf("docker socket unavailable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	candidates, err := Docker(ctx, socket)
	if err != nil {
		t.Fatalf("Docker discovery against real Engine API: %v", err)
	}
	t.Logf("discovered %d candidate(s)", len(candidates))
	for _, c := range candidates {
		if c.Source != "docker" || c.Name == "" {
			t.Fatalf("malformed candidate: %#v", c)
		}
	}
}
