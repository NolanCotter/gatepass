// Package install generates systemd service units for the GatePass
// daemon (and, in managed mode, for Caddy) so operators do not have
// to hand-write them. Generation is pure string rendering plus an
// explicit, refuse-to-overwrite write.
package install

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SystemUnitDir is the system-wide unit directory written by
// `gatepass install systemd --system`.
const SystemUnitDir = "/etc/systemd/system"

// RequireRoot rejects system-level installation when the process is not
// root. euid is a parameter so callers can test the refusal without
// touching /etc; pass os.Geteuid() at runtime.
func RequireRoot(euid int) error {
	if euid != 0 {
		return fmt.Errorf("system-level installation writes to %s and requires root; re-run with sudo", SystemUnitDir)
	}
	return nil
}

// DaemonUnit renders the gatepass.service user unit.
func DaemonUnit(binaryPath, configPath string) (string, error) {
	return daemonUnit(binaryPath, configPath, "default.target")
}

// DaemonUnitSystem renders the gatepass.service system unit enabled at
// boot for all users.
func DaemonUnitSystem(binaryPath, configPath string) (string, error) {
	return daemonUnit(binaryPath, configPath, "multi-user.target")
}

func daemonUnit(binaryPath, configPath, wantedBy string) (string, error) {
	if !filepath.IsAbs(binaryPath) {
		return "", fmt.Errorf("gatepass binary path must be absolute: %q", binaryPath)
	}
	if !filepath.IsAbs(configPath) {
		return "", fmt.Errorf("config path must be absolute: %q", configPath)
	}
	return strings.Join([]string{
		"[Unit]",
		"Description=GatePass authorization daemon",
		"After=network.target",
		"",
		"[Service]",
		"Type=simple",
		"ExecStart=" + binaryPath + " --config " + configPath + " daemon",
		"Restart=on-failure",
		"RestartSec=5s",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"",
		"[Install]",
		"WantedBy=" + wantedBy,
		"",
	}, "\n"), nil
}

// CaddyUnit renders a caddy.service unit running GatePass's managed
// Caddyfile. Only meaningful with proxy.mode=managed.
func CaddyUnit(binaryPath, caddyfilePath string) (string, error) {
	return caddyUnit(binaryPath, caddyfilePath, "default.target")
}

// CaddyUnitSystem renders the caddy.service system unit.
func CaddyUnitSystem(binaryPath, caddyfilePath string) (string, error) {
	return caddyUnit(binaryPath, caddyfilePath, "multi-user.target")
}

func caddyUnit(binaryPath, caddyfilePath, wantedBy string) (string, error) {
	if !filepath.IsAbs(binaryPath) {
		return "", fmt.Errorf("caddy binary path must be absolute: %q", binaryPath)
	}
	if !filepath.IsAbs(caddyfilePath) {
		return "", fmt.Errorf("caddyfile path must be absolute: %q", caddyfilePath)
	}
	return strings.Join([]string{
		"[Unit]",
		"Description=Caddy (GatePass managed mode)",
		"After=network.target",
		"",
		"[Service]",
		"Type=simple",
		"ExecStart=" + binaryPath + " run --config " + caddyfilePath + " --adapter caddyfile",
		"ExecReload=" + binaryPath + " reload --config " + caddyfilePath + " --adapter caddyfile",
		"Restart=on-failure",
		"RestartSec=5s",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"",
		"[Install]",
		"WantedBy=" + wantedBy,
		"",
	}, "\n"), nil
}

// WriteUnit writes content to path (creating parent directories),
// refusing to overwrite an existing file unless force is set.
func WriteUnit(path, content string, force bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("refusing to overwrite existing unit %s (use --force)", path)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
