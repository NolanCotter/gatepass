package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDaemonUnit(t *testing.T) {
	unit, err := DaemonUnit("/usr/local/bin/gatepass", "/home/op/.config/gatepass/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=/usr/local/bin/gatepass --config /home/op/.config/gatepass/config.yaml daemon",
		"Restart=on-failure",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("missing %q in:\n%s", want, unit)
		}
	}
	if _, err := DaemonUnit("relative/gatepass", "/abs/config.yaml"); err == nil {
		t.Fatal("expected relative binary rejection")
	}
	if _, err := DaemonUnit("/abs/gatepass", "relative/config.yaml"); err == nil {
		t.Fatal("expected relative config rejection")
	}
}

func TestCaddyUnit(t *testing.T) {
	unit, err := CaddyUnit("/usr/bin/caddy", "/etc/caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ExecStart=/usr/bin/caddy run --config /etc/caddy/Caddyfile", "ExecReload=", "CAP_NET_BIND_SERVICE"} {
		if !strings.Contains(unit, want) {
			t.Fatalf("missing %q in:\n%s", want, unit)
		}
	}
}

func TestWriteUnitRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "systemd", "user", "gatepass.service")
	if err := WriteUnit(path, "v1\n", false); err != nil {
		t.Fatal(err)
	}
	if err := WriteUnit(path, "v2\n", false); err == nil {
		t.Fatal("expected overwrite refusal")
	}
	if err := WriteUnit(path, "v2\n", true); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "v2\n" {
		t.Fatalf("after force: %q %v", b, err)
	}
}
