// Package discovery obtains candidate HTTP services from Docker without exposing any of them.
package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NolanCotter/gatepass/internal/networking"
)

// DefaultSocket is the conventional Docker Engine API endpoint.
const DefaultSocket = "/var/run/docker.sock"

// Candidate is a read-only description of a running container that GatePass could share.
// Nothing is registered or exposed until an operator runs "gatepass services add".
type Candidate struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	URL       string            `json:"url,omitempty"`
	Image     string            `json:"image,omitempty"`
	Source    string            `json:"source"`
	Sensitive bool              `json:"sensitive"`
	Health    string            `json:"health"`
	Type      string            `json:"type,omitempty"`
	Networks  []Network         `json:"networks,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// Network records where a container can be reached from the Docker host.
type Network struct {
	Name string `json:"name"`
	IP   string `json:"ip,omitempty"`
}

type containerSummary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Ports  []containerPort   `json:"Ports"`
	Labels map[string]string `json:"Labels"`
}

type containerPort struct {
	PrivatePort uint16 `json:"PrivatePort"`
	PublicPort  uint16 `json:"PublicPort"`
	Type        string `json:"Type"`
	IP          string `json:"IP"`
}

type containerInspect struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	Image string `json:"Image"`
	State struct {
		Status string `json:"Status"`
		Health *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Image        string              `json:"Image"`
		Labels       map[string]string   `json:"Labels"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
	} `json:"Config"`
	NetworkSettings struct {
		Networks map[string]struct {
			IPAddress      string `json:"IPAddress"`
			GlobalIPv6Addr string `json:"GlobalIPv6Address"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// DockerClient talks to the Docker Engine API over a unix socket.
type DockerClient struct {
	HTTP    *http.Client
	BaseURL string
}

// NewDockerClient returns a client bound to a Docker unix socket.
func NewDockerClient(socket string) *DockerClient {
	if strings.TrimSpace(socket) == "" {
		socket = DefaultSocket
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: 5 * time.Second}
			return dialer.DialContext(ctx, "unix", socket)
		},
	}
	return &DockerClient{HTTP: &http.Client{Transport: transport, Timeout: 20 * time.Second}, BaseURL: "http://docker"}
}

// Docker discovers running containers through the Docker Engine API.
func Docker(ctx context.Context, socket string) ([]Candidate, error) {
	return NewDockerClient(socket).List(ctx)
}

// List reads running containers and inspects each one for labels, networks, and health.
func (c *DockerClient) List(ctx context.Context) ([]Candidate, error) {
	var summaries []containerSummary
	if err := c.get(ctx, "/containers/json", &summaries); err != nil {
		return nil, err
	}
	out := make([]Candidate, 0, len(summaries))
	for _, summary := range summaries {
		if summary.State != "" && summary.State != "running" {
			continue
		}
		var inspect containerInspect
		if err := c.get(ctx, "/containers/"+url.PathEscape(summary.ID)+"/json", &inspect); err != nil {
			return nil, fmt.Errorf("inspect container %s: %w", shortID(summary.ID), err)
		}
		candidate, ok := candidateFrom(summary, inspect)
		if ok {
			out = append(out, candidate)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (c *DockerClient) get(ctx context.Context, path string, dst any) error {
	if c.HTTP == nil {
		return errors.New("docker client has no HTTP transport")
	}
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = "http://docker"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("docker API %s: %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(dst); err != nil {
		return fmt.Errorf("decode docker API %s: %w", path, err)
	}
	return nil
}

func candidateFrom(summary containerSummary, inspect containerInspect) (Candidate, bool) {
	labels := make(map[string]string, len(summary.Labels)+len(inspect.Config.Labels))
	for k, v := range summary.Labels {
		labels[k] = v
	}
	for k, v := range inspect.Config.Labels {
		labels[k] = v
	}
	if value, ok := label(labels, "gatepass.enabled", "gatepass.enable"); ok && !truthy(value) {
		return Candidate{}, false
	}
	name := strings.TrimPrefix(inspect.Name, "/")
	if name == "" && len(summary.Names) > 0 {
		name = strings.TrimPrefix(summary.Names[0], "/")
	}
	if value := labelValue(labels, "gatepass.name"); value != "" {
		name = value
	}
	if name == "" {
		return Candidate{}, false
	}
	image := inspect.Config.Image
	if image == "" {
		image = summary.Image
	}
	c := Candidate{
		ID:       "docker-" + shortID(firstNonEmpty(inspect.ID, summary.ID)),
		Name:     name,
		Image:    image,
		Source:   "docker",
		Health:   health(inspect),
		Type:     labelValue(labels, "gatepass.type"),
		Networks: networks(inspect),
		Labels:   labels,
	}
	c.URL = serviceURL(labels, inspect, summary.Ports, c.Networks)
	c.Sensitive = truthy(labelValue(labels, "gatepass.sensitive")) || sensitive(name+" "+image+" "+c.Type)
	return c, true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func health(inspect containerInspect) string {
	if inspect.State.Health == nil || inspect.State.Health.Status == "" {
		return "none"
	}
	return inspect.State.Health.Status
}

func networks(inspect containerInspect) []Network {
	out := make([]Network, 0, len(inspect.NetworkSettings.Networks))
	for name, network := range inspect.NetworkSettings.Networks {
		ip := network.IPAddress
		if ip == "" {
			ip = network.GlobalIPv6Addr
		}
		out = append(out, Network{Name: name, IP: ip})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func serviceURL(labels map[string]string, inspect containerInspect, ports []containerPort, networks []Network) string {
	if raw := labelValue(labels, "gatepass.url"); raw != "" {
		if u, err := networking.ValidateUpstream(raw, true, true); err == nil {
			return u.String()
		}
		return ""
	}
	port := containerPortNumber(labels, inspect, ports)
	if port == 0 {
		return ""
	}
	host := ""
	if wanted := labelValue(labels, "gatepass.network"); wanted != "" {
		for _, network := range networks {
			if network.Name == wanted && network.IP != "" {
				host = network.IP
				break
			}
		}
	}
	if host == "" {
		host = preferredHost(networks)
	}
	if host == "" {
		return ""
	}
	scheme := labelValue(labels, "gatepass.scheme")
	if scheme != "https" {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
}

func preferredHost(networks []Network) string {
	// Prefer user-defined networks over Docker's default bridge because container
	// names are resolvable there and host access is less surprising.
	var fallback string
	for _, network := range networks {
		if network.IP == "" {
			continue
		}
		if fallback == "" {
			fallback = network.IP
		}
		if network.Name != "bridge" && network.Name != "host" && network.Name != "none" {
			return network.IP
		}
	}
	return fallback
}

func containerPortNumber(labels map[string]string, inspect containerInspect, ports []containerPort) int {
	if raw := labelValue(labels, "gatepass.port"); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	if p := preferredExposedPort(inspect.Config.ExposedPorts); p != 0 {
		return p
	}
	var candidates []int
	for _, port := range ports {
		if port.Type == "" || port.Type == "tcp" {
			if port.PrivatePort != 0 {
				candidates = append(candidates, int(port.PrivatePort))
			}
		}
	}
	return preferredPort(candidates)
}

func preferredExposedPort(exposed map[string]struct{}) int {
	var candidates []int
	for key := range exposed {
		value, proto, found := strings.Cut(key, "/")
		if found && proto != "tcp" {
			continue
		}
		port, err := strconv.Atoi(value)
		if err == nil && port > 0 && port <= 65535 {
			candidates = append(candidates, port)
		}
	}
	return preferredPort(candidates)
}

func preferredPort(candidates []int) int {
	if len(candidates) == 0 {
		return 0
	}
	preference := []int{80, 8080, 3000, 8000, 5000, 8888, 443, 8443}
	for _, want := range preference {
		for _, got := range candidates {
			if got == want {
				return want
			}
		}
	}
	sort.Ints(candidates)
	return candidates[0]
}

func labelValue(labels map[string]string, key string) string {
	return strings.TrimSpace(labels[key])
}

func label(labels map[string]string, keys ...string) (string, bool) {
	for _, key := range keys {
		if value, ok := labels[key]; ok {
			return value, true
		}
	}
	return "", false
}

func truthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func sensitive(v string) bool {
	v = strings.ToLower(v)
	for _, x := range []string{"postgres", "mariadb", "mysql", "redis", "docker.sock", "keycloak", "authentik", "router", "proxmox", "vaultwarden", "database"} {
		if strings.Contains(v, x) {
			return true
		}
	}
	return false
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// SocketExists reports whether the configured Docker socket is available. Doctor uses it.
func SocketExists(socket string) error {
	info, err := os.Stat(socket)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a unix socket", socket)
	}
	return nil
}
