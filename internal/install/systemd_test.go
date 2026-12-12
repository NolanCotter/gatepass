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

func TestSystemUnitsUseMultiUserTarget(t *testing.T) {
	daemon, err := DaemonUnitSystem("/usr/local/bin/gatepass", "/etc/gatepass/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(daemon, "WantedBy=multi-user.target") || strings.Contains(daemon, "WantedBy=default.target") {
		t.Fatalf("system daemon unit has the wrong install target:\n%s", daemon)
	}
	caddy, err := CaddyUnitSystem("/usr/bin/caddy", "/etc/caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(caddy, "WantedBy=multi-user.target") || strings.Contains(caddy, "WantedBy=default.target") {
		t.Fatalf("system caddy unit has the wrong install target:\n%s", caddy)
	}
	if _, err := DaemonUnitSystem("relative/gatepass", "/etc/gatepass/config.yaml"); err == nil {
		t.Fatal("expected relative binary rejection for the system unit")
	}
	if _, err := CaddyUnitSystem("/usr/bin/caddy", "relative/Caddyfile"); err == nil {
		t.Fatal("expected relative caddyfile rejection for the system unit")
	}
}

func TestRequireRoot(t *testing.T) {
	if err := RequireRoot(0); err != nil {
		t.Fatalf("root rejected: %v", err)
	}
	err := RequireRoot(1000)
	if err == nil {
		t.Fatal("expected non-root refusal")
	}
	for _, want := range []string{"sudo", SystemUnitDir} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not mention %q", err, want)
		}
	}
}

func TestSystemUnitsWriteToStagingDir(t *testing.T) {
	// Non-root installs are exercised against a staging directory; the
	// real /etc/systemd/system is only written after RequireRoot(0).
	dir := t.TempDir()
	daemon, err := DaemonUnitSystem("/usr/local/bin/gatepass", "/etc/gatepass/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gatepass.service")
	if err := WriteUnit(path, daemon, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "WantedBy=multi-user.target") {
		t.Fatalf("staged unit content:\n%s", b)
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
