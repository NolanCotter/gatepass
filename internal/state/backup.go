package state

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Backup writes a consistent SQLite snapshot using VACUUM INTO. The destination
// must not already exist so an operator cannot silently overwrite a backup.
func (s *Store) Backup(ctx context.Context, path string) error {
	path = filepath.Clean(path)
	if path == "" || path == "." {
		return fmt.Errorf("backup path is required")
	}
	if samePath(path, s.path) {
		return fmt.Errorf("backup path must differ from the live database")
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("backup already exists: %s", path)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return fmt.Errorf("backup database: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	return VerifyFile(path)
}

// RestoreDatabase atomically replaces path with a previously verified GatePass
// database. The caller must close any open store first.
func RestoreDatabase(path, source string) error {
	path = filepath.Clean(path)
	source = filepath.Clean(source)
	if samePath(path, source) {
		return fmt.Errorf("restore source is the live database")
	}
	if err := VerifyFile(source); err != nil {
		return fmt.Errorf("restore source: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".gatepass-restore-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err = copyFile(tmp, source); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmpName, 0600); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace database: %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// VerifyFile checks that path is a readable SQLite database with GatePass tables.
func VerifyFile(path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err = db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("sqlite integrity check: %s", result)
	}
	var tables int
	if err = db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('services','shares','sessions')").Scan(&tables); err != nil {
		return err
	}
	if tables != 3 {
		return fmt.Errorf("not a GatePass database: required tables are missing")
	}
	return nil
}

func copyFile(dst *os.File, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	_, err = io.Copy(dst, in)
	return err
}

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	aa, errA := filepath.Abs(a)
	bb, errB := filepath.Abs(b)
	if errA == nil && errB == nil {
		return aa == bb
	}
	return a == b
}
