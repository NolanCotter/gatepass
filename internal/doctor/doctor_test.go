package doctor

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/gatepass/internal/state"
)

func testStore(t *testing.T, shares ...state.Share) *state.Store {
	t.Helper()
	s, err := state.Open(filepath.Join(t.TempDir(), "gatepass.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for _, share := range shares {
		_ = s.AddService(context.Background(), state.Service{
			ID: share.ServiceID, Name: "svc", URL: "http://10.0.0.2", Source: "manual", CreatedAt: time.Now(),
		})
		if err := s.CreateShare(context.Background(), share, "route"); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func activeShare(id, host string) state.Share {
	return state.Share{
		ID: id, ServiceID: "svc-" + id, Hostname: host, Status: "active",
		CredentialHash: "hash", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		MaximumDevices: 1,
	}
}

func collectDNS(t *testing.T, r *Runner) []Check {
	t.Helper()
	var got []Check
	r.checkDNS(context.Background(), func(name, status, detail string) {
		got = append(got, Check{Name: name, Status: status, Detail: detail})
	})
	if len(got) != 1 || got[0].Name != "dns" {
		t.Fatalf("expected one dns check, got %#v", got)
	}
	return got
}

func TestCheckDNSResolvingHostsPass(t *testing.T) {
	store := testStore(t, activeShare("s1", "share.example.test"))
	r := &Runner{Store: store, LookupHost: func(context.Context, string) ([]string, error) {
		return []string{"10.0.0.5"}, nil
	}}
	got := collectDNS(t, r)
	if got[0].Status != StatusOK {
		t.Fatalf("expected ok, got %#v", got)
	}
}

func TestCheckDNSUnresolvedWarnsByName(t *testing.T) {
	store := testStore(t, activeShare("s1", "good.example.test"), activeShare("s2", "gone.example.test"))
	r := &Runner{Store: store, LookupHost: func(_ context.Context, host string) ([]string, error) {
		if host == "gone.example.test" {
			return nil, errors.New("no such host")
		}
		return []string{"10.0.0.5"}, nil
	}}
	got := collectDNS(t, r)
	if got[0].Status != StatusWarn || !strings.Contains(got[0].Detail, "gone.example.test") {
		t.Fatalf("expected warn naming unresolved host, got %#v", got)
	}
	// Detail lists only unresolved hosts after the colon.
	if idx := strings.Index(got[0].Detail, ": "); idx >= 0 && strings.Contains(got[0].Detail[idx:], "good.example.test") {
		t.Fatalf("resolved host listed as unresolved: %#v", got)
	}
}

func TestCheckDNSNoSharesWarns(t *testing.T) {
	r := &Runner{Store: testStore(t)}
	got := collectDNS(t, r)
	if got[0].Status != StatusWarn {
		t.Fatalf("expected warn with no shares, got %#v", got)
	}
}
