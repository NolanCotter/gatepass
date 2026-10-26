package discovery

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeDocker(t *testing.T, summary, inspect string) *DockerClient {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(summary))
	})
	mux.HandleFunc("/containers/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(inspect))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return &DockerClient{HTTP: server.Client(), BaseURL: server.URL}
}

func TestListUsesLabelsNetworksAndHealth(t *testing.T) {
	summary := `[{"Id":"abcdef0123456789","Names":["/web"],"Image":"nginx:alpine","State":"running","Ports":[{"PrivatePort":8080,"Type":"tcp"}]}]`
	inspect := `{
		"Id":"abcdef0123456789",
		"Name":"/web",
		"Config":{"Image":"nginx:alpine","Labels":{"gatepass.enabled":"true","gatepass.port":"8080","gatepass.name":"Web UI","gatepass.type":"app"}},
		"State":{"Status":"running","Health":{"Status":"healthy"}},
		"NetworkSettings":{"Networks":{
			"bridge":{"IPAddress":"172.17.0.2"},
			"appnet":{"IPAddress":"172.20.0.5"}
		}}
	}`
	got, err := fakeDocker(t, summary, inspect).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected one candidate, got %#v", got)
	}
	c := got[0]
	if c.ID != "docker-abcdef012345" || c.Name != "Web UI" || c.URL != "http://172.20.0.5:8080" {
		t.Fatalf("unexpected candidate: %#v", c)
	}
	if c.Health != "healthy" || c.Type != "app" || c.Sensitive {
		t.Fatalf("unexpected metadata: %#v", c)
	}
	if len(c.Networks) != 2 || c.Networks[0].Name != "appnet" {
		t.Fatalf("unexpected networks: %#v", c.Networks)
	}
}

func TestExplicitURLAndDisabledContainer(t *testing.T) {
	summary := `[
		{"Id":"aaaaaaaaaaaaaaaa","Names":["/one"],"Image":"nginx","State":"running"},
		{"Id":"bbbbbbbbbbbbbbbb","Names":["/two"],"Image":"nginx","State":"running"}
	]`
	inspectOne := `{"Id":"aaaaaaaaaaaaaaaa","Name":"/one","Config":{"Labels":{"gatepass.url":"http://10.0.0.9:9000","gatepass.sensitive":"true"}},"State":{"Status":"running"}}`
	inspectTwo := `{"Id":"bbbbbbbbbbbbbbbb","Name":"/two","Config":{"Labels":{"gatepass.enable":"false"}},"State":{"Status":"running"}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/containers/json":
			_, _ = w.Write([]byte(summary))
		case strings.HasSuffix(r.URL.Path, "aaaaaaaaaaaaaaaa/json"):
			_, _ = w.Write([]byte(inspectOne))
		default:
			_, _ = w.Write([]byte(inspectTwo))
		}
	}))
	t.Cleanup(server.Close)
	client := &DockerClient{HTTP: server.Client(), BaseURL: server.URL}

	got, err := client.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("disabled container should be skipped: %#v", got)
	}
	if got[0].URL != "http://10.0.0.9:9000" || !got[0].Sensitive {
		t.Fatalf("unexpected candidate: %#v", got[0])
	}
}

func TestListErrorsAreReturned(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	client := &DockerClient{HTTP: server.Client(), BaseURL: server.URL}
	if _, err := client.List(context.Background()); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected status error, got %v", err)
	}
}

func TestListMalformedJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{"))
	}))
	t.Cleanup(server.Close)
	client := &DockerClient{HTTP: server.Client(), BaseURL: server.URL}
	if _, err := client.List(context.Background()); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestDockerClientUnixSocket(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/json" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode([]containerSummary{})
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := Docker(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no candidates, got %#v", got)
	}
}

func TestPortAndHealthFallbacks(t *testing.T) {
	if got := preferredPort([]int{9000, 3000, 8080}); got != 8080 {
		t.Fatalf("preferred port = %d", got)
	}
	if got := preferredPort([]int{9100, 9000}); got != 9000 {
		t.Fatalf("fallback port = %d", got)
	}
	if got := health(containerInspect{}); got != "none" {
		t.Fatalf("health = %q", got)
	}
	if got := preferredHost([]Network{{Name: "bridge", IP: "172.17.0.2"}}); got != "172.17.0.2" {
		t.Fatalf("host = %q", got)
	}
}
