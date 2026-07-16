// Package discovery obtains candidate HTTP services from Docker without exposing any of them.
package discovery

import (
	"context"
	"encoding/json"
	"github.com/gatepass/gatepass/internal/state"
	"os/exec"
	"strings"
)

type dockerLine struct {
	ID    string `json:"ID"`
	Names string `json:"Names"`
	Image string `json:"Image"`
	Ports string `json:"Ports"`
}

// Docker uses the installed Docker CLI as an Engine API client. Discovery is read-only and candidates must still be explicitly shared.
func Docker(ctx context.Context) ([]state.Service, error) {
	out, e := exec.CommandContext(ctx, "docker", "ps", "--format", "{{json .}}").Output()
	if e != nil {
		return nil, e
	}
	var result []state.Service
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		var v dockerLine
		if json.Unmarshal([]byte(line), &v) != nil {
			continue
		}
		name := strings.TrimPrefix(strings.Split(v.Names, ",")[0], "/")
		if name == "" {
			continue
		}
		result = append(result, state.Service{ID: "docker-" + v.ID, Name: name, Source: "docker", URL: "http://" + name, Sensitive: sensitive(name + " " + v.Image)})
	}
	return result, nil
}
func sensitive(v string) bool {
	v = strings.ToLower(v)
	for _, x := range []string{"postgres", "mariadb", "mysql", "redis", "docker.sock", "keycloak", "authentik", "router", "proxmox", "vaultwarden"} {
		if strings.Contains(v, x) {
			return true
		}
	}
	return false
}
