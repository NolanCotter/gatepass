package state

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupAndRestore(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.db")
	source, err := Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = source.AddService(ctx, Service{ID: "svc", Name: "Source", URL: "http://10.0.0.2", Source: "manual", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(dir, "backup.db")
	if err = source.Backup(ctx, backupPath); err != nil {
		t.Fatal(err)
	}
	if err = source.Backup(ctx, backupPath); err == nil {
		t.Fatal("expected existing backup to be rejected")
	}
	if err = source.Close(); err != nil {
		t.Fatal(err)
	}
	if err = VerifyFile(backupPath); err != nil {
		t.Fatal(err)
	}
	backup, err := Open(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := backup.Service(ctx, "svc")
	if err != nil || svc.Name != "Source" {
		t.Fatalf("backup contents: %#v %v", svc, err)
	}
	_ = backup.Close()

	targetPath := filepath.Join(dir, "target.db")
	target, err := Open(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = target.AddService(ctx, Service{ID: "other", Name: "Other", URL: "http://10.0.0.3", Source: "manual", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	_ = target.Close()
	if err = RestoreDatabase(targetPath, backupPath); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err = restored.Service(ctx, "svc"); err != nil {
		t.Fatalf("restored service missing: %v", err)
	}
	if _, err = restored.Service(ctx, "other"); err == nil {
		t.Fatal("restore should replace existing state")
	}
}

func TestBackupAndRestoreRejectBadInput(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.Backup(ctx, s.Path()); err == nil {
		t.Fatal("expected live database backup to be rejected")
	}
	if err := s.Backup(ctx, ""); err == nil {
		t.Fatal("expected empty path to be rejected")
	}
	source := filepath.Join(dir, "not-a-db")
	if err := os.WriteFile(source, []byte("nope"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreDatabase(s.Path(), source); err == nil {
		t.Fatal("expected invalid restore source to be rejected")
	}
	if err := RestoreDatabase(s.Path(), s.Path()); err == nil {
		t.Fatal("expected same-path restore to be rejected")
	}
}

func TestAuditSessionsAndCounts(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err = s.Audit(ctx, AuditEvent{Type: "one", Result: "success", Actor: "test", Metadata: "{}"}); err != nil {
		t.Fatal(err)
	}
	if err = s.Audit(ctx, AuditEvent{Type: "two", Result: "denied", Actor: "test", Metadata: "{}"}); err != nil {
		t.Fatal(err)
	}
	events, err := s.AuditEvents(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Type != "two" {
		t.Fatalf("audit events: %#v %v", events, err)
	}
	if err = s.AddService(ctx, Service{ID: "svc", Name: "Test", URL: "http://10.0.0.2", Source: "manual", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateShare(ctx, Share{ID: "share", ServiceID: "svc", Hostname: "test.example", Status: "active", CredentialHash: "hash", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), MaximumDevices: 1}, "route"); err != nil {
		t.Fatal(err)
	}
	if err = s.AddSession(ctx, Session{ID: "sess", ShareID: "share", TokenHash: "hash", Device: "test", IP: "127.0.0.1", CreatedAt: time.Now(), LastActive: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err = s.TouchSession(ctx, "sess", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	counts, err := s.Counts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts["audit_events"] != 2 || counts["sessions"] != 1 {
		t.Fatalf("counts = %#v", counts)
	}
}
