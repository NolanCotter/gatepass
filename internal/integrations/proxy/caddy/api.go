package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// API is a small client for Caddy's local admin JSON API.
type API struct {
	BaseURL string
	Client  *http.Client
}

// NewAPI returns nil when the admin API is disabled.
func NewAPI(baseURL string) *API {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil
	}
	return &API{BaseURL: strings.TrimRight(baseURL, "/"), Client: &http.Client{Timeout: 10 * time.Second}}
}

// Ping verifies that the admin endpoint is reachable and serving a JSON config.
func (a *API) Ping(ctx context.Context) error {
	_, err := a.Config(ctx)
	return err
}

// Config returns Caddy's active JSON configuration.
func (a *API) Config(ctx context.Context) (json.RawMessage, error) {
	resp, err := a.do(ctx, http.MethodGet, "/config/", nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return json.RawMessage("{}"), nil
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("Caddy admin API returned invalid JSON")
	}
	return json.RawMessage(body), nil
}

// Load atomically replaces Caddy's configuration with the supplied JSON.
func (a *API) Load(ctx context.Context, config []byte) error {
	if !json.Valid(config) {
		return fmt.Errorf("Caddy config is not valid JSON")
	}
	resp, err := a.do(ctx, http.MethodPost, "/load", bytes.NewReader(config), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<20))
	return nil
}

func (a *API) do(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Response, error) {
	if a == nil || a.BaseURL == "" {
		return nil, fmt.Errorf("Caddy admin API is disabled")
	}
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("Caddy admin API %s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(detail)))
	}
	return resp, nil
}
