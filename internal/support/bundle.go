// Package support creates redacted support bundles: a doctor report,
// redacted configuration, and credential-free share/service listings.
// It never reads secret files and never includes credential hashes.
package support

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/NolanCotter/gatepass/internal/config"
	"github.com/NolanCotter/gatepass/internal/doctor"
	"github.com/NolanCotter/gatepass/internal/state"
	"github.com/NolanCotter/gatepass/internal/version"
	"gopkg.in/yaml.v3"
)

type Contents struct {
	Archive string   `json:"archive"`
	Files   []string `json:"files"`
}

var secretLine = regexp.MustCompile(`(?im)^(\s*[^:\n]*(?:secret|token|password|passwd|credential|api[_-]?key)[^:\n]*:\s*)\S+`)

// RedactConfigYAML blanks values on lines whose keys look secret-bearing.
// GatePass configuration currently contains no secret fields; this is
// defense in depth for future fields.
func RedactConfigYAML(b []byte) []byte {
	return []byte(secretLine.ReplaceAllString(string(b), "${1}[REDACTED]"))
}

// Create writes a support bundle zip to destination (which must not
// already exist). The archive is created 0600 inside a 0700 directory.
func Create(destination string, cfg config.Config, report doctor.Report, shares []state.Share, services []state.Service) (Contents, error) {
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return Contents{}, err
	}
	f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return Contents{}, err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	out := Contents{Archive: destination}
	add := func(name string, content []byte) error {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err := w.Write(content); err != nil {
			return err
		}
		out.Files = append(out.Files, name)
		return nil
	}

	rawCfg, err := yaml.Marshal(cfg)
	if err != nil {
		return Contents{}, err
	}
	if err := add("gatepass.redacted.yaml", RedactConfigYAML(rawCfg)); err != nil {
		return Contents{}, err
	}
	reportJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return Contents{}, err
	}
	if err := add("doctor.json", append(reportJSON, '\n')); err != nil {
		return Contents{}, err
	}
	// Credential hashes are never exported.
	redactedShares := make([]state.Share, len(shares))
	for i, s := range shares {
		s.CredentialHash = "[REDACTED]"
		redactedShares[i] = s
	}
	sharesJSON, err := json.MarshalIndent(redactedShares, "", "  ")
	if err != nil {
		return Contents{}, err
	}
	if err := add("shares.json", append(sharesJSON, '\n')); err != nil {
		return Contents{}, err
	}
	servicesJSON, err := json.MarshalIndent(services, "", "  ")
	if err != nil {
		return Contents{}, err
	}
	if err := add("services.json", append(servicesJSON, '\n')); err != nil {
		return Contents{}, err
	}
	manifest := fmt.Sprintf("created_at=%s\nversion=%s\nsecrets=excluded\ncredential_hashes=redacted\n", time.Now().UTC().Format(time.RFC3339), version.Version)
	if err := add("manifest.txt", []byte(manifest)); err != nil {
		return Contents{}, err
	}
	if err := zw.Close(); err != nil {
		return Contents{}, err
	}
	if err := f.Close(); err != nil {
		return Contents{}, err
	}
	return out, nil
}
