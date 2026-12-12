package config

import (
	"path/filepath"
	"testing"
)

func TestDefaultValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}
func TestInvalidTrustedProxy(t *testing.T) {
	c := Default()
	c.Security.TrustedProxies = []string{"wat"}
	if c.Validate() == nil {
		t.Fatal("expected validation error")
	}
}
func TestAdminAPIValidation(t *testing.T) {
	c := Default()
	c.Proxy.AdminAPI = "not a url"
	if c.Validate() == nil {
		t.Fatal("expected validation error")
	}
	c.Proxy.AdminAPI = ""
	if err := c.Validate(); err != nil {
		t.Fatalf("empty admin API should disable the JSON client: %v", err)
	}
	c.Proxy.AdminAPI = "https://caddy.example:2019"
	if err := c.Validate(); err != nil {
		t.Fatalf("https admin API should validate: %v", err)
	}
}
func TestManagedModeIsAcceptedAndBogusRejected(t *testing.T) {
	c := Default()
	c.Proxy.Mode = "managed"
	if err := c.Validate(); err != nil {
		t.Fatalf("managed mode should validate: %v", err)
	}
	c.Proxy.Mode = "bogus"
	if c.Validate() == nil {
		t.Fatal("expected bogus mode to be rejected")
	}
}
func TestDockerSocketRequiredWhenEnabled(t *testing.T) {
	c := Default()
	c.Discovery.DockerSocket = " "
	if c.Validate() == nil {
		t.Fatal("expected validation error")
	}
	c.Discovery.Docker = false
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled discovery should not require a socket: %v", err)
	}
}
func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gatepass.yaml")
	c := Default()
	c.Installation.ListenPort = 9999
	c.Proxy.AdminAPI = ""
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Installation.ListenPort != 9999 || got.Proxy.AdminAPI != "" {
		t.Fatalf("round trip mismatch: %#v", got)
	}
}
