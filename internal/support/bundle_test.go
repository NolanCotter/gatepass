package support

import (
	"archive/zip"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/gatepass/internal/config"
	"github.com/NolanCotter/gatepass/internal/doctor"
	"github.com/NolanCotter/gatepass/internal/state"
)

func TestCreateBundleRedactsAndExcludesSecrets(t *testing.T) {
	cfg := config.Default()
	report := doctor.Report{OK: false, Checks: []doctor.Check{{Name: "config", Status: doctor.StatusOK, Detail: "valid"}}}
	shares := []state.Share{{
		ID: "share1", ServiceID: "svc1", Hostname: "share.example.test", Status: "active",
		CredentialHash: "supersecrethash", CreatedAt: time.Unix(1, 0), ExpiresAt: time.Unix(2, 0), MaximumDevices: 2,
	}}
	services := []state.Service{{ID: "svc1", Name: "Example", URL: "http://10.0.0.5", Source: "manual", CreatedAt: time.Unix(1, 0)}}
	dest := filepath.Join(t.TempDir(), "bundle.zip")
	contents, err := Create(dest, cfg, report, shares, services)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents.Files) != 5 {
		t.Fatalf("files=%#v", contents.Files)
	}
	// Second create must refuse to overwrite.
	if _, err := Create(dest, cfg, report, shares, services); err == nil {
		t.Fatal("expected overwrite refusal")
	}

	zr, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	seen := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		seen[f.Name] = string(b)
		if strings.Contains(string(b), "supersecrethash") {
			t.Fatalf("credential hash leaked into %s", f.Name)
		}
	}
	for _, want := range []string{"gatepass.redacted.yaml", "doctor.json", "shares.json", "services.json", "manifest.txt"} {
		if _, ok := seen[want]; !ok {
			t.Fatalf("missing %s in %#v", want, seen)
		}
	}
	if !strings.Contains(seen["manifest.txt"], "secrets=excluded") {
		t.Fatalf("manifest=%q", seen["manifest.txt"])
	}
	if !strings.Contains(seen["shares.json"], "[REDACTED]") {
		t.Fatalf("shares.json missing redaction marker:\n%s", seen["shares.json"])
	}
}

func TestRedactConfigYAML(t *testing.T) {
	in := "proxy:\n    admin_api: http://127.0.0.1:2019\nfuture_token: abc123\nnested:\n    api_key: hunter2\n"
	out := string(RedactConfigYAML([]byte(in)))
	if strings.Contains(out, "abc123") || strings.Contains(out, "hunter2") {
		t.Fatalf("secrets not redacted:\n%s", out)
	}
	if !strings.Contains(out, "http://127.0.0.1:2019") {
		t.Fatalf("non-secret value altered:\n%s", out)
	}
}
