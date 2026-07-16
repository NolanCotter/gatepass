package caddy

import (
	"github.com/gatepass/gatepass/internal/config"
	"github.com/gatepass/gatepass/internal/state"
	"strings"
	"testing"
)

func TestRouteStripsSpoofedHeaders(t *testing.T) {
	p := New(config.Default().Proxy)
	r := p.render(state.Share{ID: "x", Hostname: "map.example.com", RequireHTTPS: true}, state.Service{URL: "http://bluemap:8100"})
	for _, s := range []string{"forward_auth", "-X-GatePass-User", "reverse_proxy http://bluemap:8100"} {
		if !strings.Contains(r, s) {
			t.Fatalf("missing %s", s)
		}
	}
}
