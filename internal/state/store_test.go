package state

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreRoundTrip(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	ctx := context.Background()
	if e = s.AddService(ctx, Service{ID: "svc", Name: "Test", URL: "http://10.0.0.2", Source: "manual", CreatedAt: time.Now()}); e != nil {
		t.Fatal(e)
	}
	if e = s.CreateShare(ctx, Share{ID: "share", ServiceID: "svc", Hostname: "test.example", Status: "active", CredentialHash: "x", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), MaximumDevices: 1}, "route"); e != nil {
		t.Fatal(e)
	}
	v, e := s.Share(ctx, "share")
	if e != nil || v.Hostname != "test.example" {
		t.Fatalf("%v %#v", e, v)
	}
}
