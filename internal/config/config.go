// Package config owns typed, validated GatePass configuration.
package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Version      int          `yaml:"version"`
	Installation Installation `yaml:"installation"`
	Proxy        Proxy        `yaml:"proxy"`
	Security     Security     `yaml:"security"`
	Shares       Shares       `yaml:"shares"`
	Discovery    Discovery    `yaml:"discovery"`
}
type Installation struct {
	Timezone      string `yaml:"timezone"`
	DataDirectory string `yaml:"data_directory"`
	ListenAddress string `yaml:"listen_address"`
	ListenPort    int    `yaml:"listen_port"`
}
type Proxy struct {
	Provider              string `yaml:"provider"`
	Mode                  string `yaml:"mode"`
	Caddyfile             string `yaml:"caddyfile"`
	ManagedDirectory      string `yaml:"managed_directory"`
	AuthorizationUpstream string `yaml:"authorization_upstream"`
	AdminAPI              string `yaml:"admin_api"`
}
type Security struct {
	TrustedProxies         []string `yaml:"trusted_proxies"`
	DefaultSessionDuration string   `yaml:"default_session_duration"`
	DefaultIdleTimeout     string   `yaml:"default_idle_timeout"`
	AccessCodeAttemptLimit int      `yaml:"access_code_attempt_limit"`
	LockoutDuration        string   `yaml:"lockout_duration"`
}
type Shares struct {
	DefaultExpiration     string `yaml:"default_expiration"`
	DefaultMaximumDevices int    `yaml:"default_maximum_devices"`
	RequireHTTPS          bool   `yaml:"require_https"`
}
type Discovery struct {
	Docker              bool     `yaml:"docker"`
	DockerSocket        string   `yaml:"docker_socket"`
	AllowManualServices bool     `yaml:"allow_manual_services"`
	BlockedServiceTypes []string `yaml:"blocked_service_types"`
}

func Default() Config {
	return Config{Version: 1, Installation: Installation{Timezone: "America/Vancouver", DataDirectory: defaultDataDir(), ListenAddress: "127.0.0.1", ListenPort: 8787}, Proxy: Proxy{Provider: "caddy", Mode: "existing", Caddyfile: "/etc/caddy/Caddyfile", ManagedDirectory: "/etc/caddy/gatepass", AuthorizationUpstream: "http://127.0.0.1:8787", AdminAPI: "http://127.0.0.1:2019"}, Security: Security{TrustedProxies: []string{"127.0.0.1/32"}, DefaultSessionDuration: "2h", DefaultIdleTimeout: "30m", AccessCodeAttemptLimit: 8, LockoutDuration: "15m"}, Shares: Shares{DefaultExpiration: "4h", DefaultMaximumDevices: 2, RequireHTTPS: true}, Discovery: Discovery{Docker: true, DockerSocket: "/var/run/docker.sock", AllowManualServices: true, BlockedServiceTypes: []string{"database", "docker-socket", "router-admin"}}}
}
func defaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "gatepass")
	}
	return ".gatepass"
}
func DefaultPath() string { return filepath.Join(defaultDataDir(), "config.yaml") }
func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	c := Default()
	if err = yaml.Unmarshal(b, &c); err != nil {
		return Config{}, err
	}
	return c, c.Validate()
}
func Save(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return atomicWrite(path, b, 0600)
}
func (c Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("version: unsupported %d", c.Version)
	}
	if _, err := time.LoadLocation(c.Installation.Timezone); err != nil {
		return fmt.Errorf("installation.timezone: %w", err)
	}
	if strings.TrimSpace(c.Installation.DataDirectory) == "" {
		return fmt.Errorf("installation.data_directory: required")
	}
	if c.Installation.ListenPort < 1 || c.Installation.ListenPort > 65535 {
		return fmt.Errorf("installation.listen_port: must be 1-65535")
	}
	if c.Proxy.Provider != "caddy" {
		return fmt.Errorf("proxy.provider: only caddy is supported in version 1")
	}
	if c.Proxy.Mode != "existing" && c.Proxy.Mode != "managed" {
		return fmt.Errorf("proxy.mode: must be \"existing\" (operator-managed Caddyfile) or \"managed\" (GatePass-written Caddyfile that imports the managed snippets)")
	}
	if c.Proxy.AdminAPI != "" {
		u, err := url.Parse(c.Proxy.AdminAPI)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("proxy.admin_api: must be an http(s) URL or empty")
		}
	}
	if c.Discovery.Docker && strings.TrimSpace(c.Discovery.DockerSocket) == "" {
		return fmt.Errorf("discovery.docker_socket: required when docker discovery is enabled")
	}
	for i, v := range c.Security.TrustedProxies {
		if _, err := netip.ParsePrefix(v); err != nil {
			return fmt.Errorf("security.trusted_proxies[%d]: invalid CIDR", i)
		}
	}
	for name, value := range map[string]string{"security.default_session_duration": c.Security.DefaultSessionDuration, "security.default_idle_timeout": c.Security.DefaultIdleTimeout, "security.lockout_duration": c.Security.LockoutDuration, "shares.default_expiration": c.Shares.DefaultExpiration} {
		d, err := time.ParseDuration(value)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: duration must be positive", name)
		}
	}
	if c.Security.AccessCodeAttemptLimit < 1 {
		return fmt.Errorf("security.access_code_attempt_limit: must be positive")
	}
	if c.Shares.DefaultMaximumDevices < 1 {
		return fmt.Errorf("shares.default_maximum_devices: must be positive")
	}
	return nil
}
func atomicWrite(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
