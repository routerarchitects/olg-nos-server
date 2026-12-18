package pki2

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const BootVerificationRecordVersion = 1

// BootVerificationRecord stores temporary same-boot proof that live WAN hardware
// verification succeeded before the WAN NIC was bound to vfio-pci.
type BootVerificationRecord struct {
	Version        int    `json:"version"`
	BootID         string `json:"boot_id"`
	WANPCI         string `json:"wan_pci"`
	WANMAC         string `json:"wan_mac"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Serial         string `json:"serial"`
}

// LoadBootVerificationRecord reads and strictly parses a same-boot verification record,
// rejecting symlinks, insecure permissions, non-root ownership (when checkOwnership is true),
// and malformed JSON.
func LoadBootVerificationRecord(path string, checkOwnership bool) (*BootVerificationRecord, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pki2: boot verification record path is required")
	}

	dir := filepath.Dir(path)
	if err := validateSecureBootRecordPath(dir, true, checkOwnership); err != nil {
		return nil, err
	}
	if err := validateSecureBootRecordPath(path, false, checkOwnership); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: read boot verification record %q: %w", path, err)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rec BootVerificationRecord
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("pki2: parse boot verification record: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("pki2: boot verification record contains trailing JSON data")
	}
	return &rec, nil
}

func validateSecureBootRecordPath(path string, isDir, checkOwnership bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("pki2: stat boot verification path %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("pki2: boot verification path %q cannot be a symlink", path)
	}
	if isDir {
		if !info.IsDir() {
			return fmt.Errorf("pki2: boot verification directory %q must be a directory", path)
		}
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("pki2: boot verification record %q must be a regular file", path)
	}

	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("pki2: boot verification path %q has insecure permissions %04o (group/other access prohibited)", path, perm)
	}

	if checkOwnership {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("pki2: unable to inspect ownership of %q", path)
		}
		if st.Uid != 0 || st.Gid != 0 {
			return fmt.Errorf("pki2: boot verification path %q must be owned by root:root (got %d:%d)", path, st.Uid, st.Gid)
		}
	}
	return nil
}

// SaveBootVerificationRecord atomically writes rec into a 0700 directory using an
// exclusive randomized temporary file with 0600 permissions.
func SaveBootVerificationRecord(path string, rec BootVerificationRecord) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("pki2: boot verification record path is required")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("pki2: create boot record directory %q: %w", dir, err)
	}
	if dirInfo, err := os.Lstat(dir); err != nil {
		return fmt.Errorf("pki2: stat boot record directory %q: %w", dir, err)
	} else if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fmt.Errorf("pki2: boot record directory %q must be a real directory", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("pki2: protect boot record directory %q: %w", dir, err)
	}

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("pki2: marshal boot verification record: %w", err)
	}
	data = append(data, '\n')

	tmpFile, err := os.CreateTemp(dir, ".factory-verification-*.tmp")
	if err != nil {
		return fmt.Errorf("pki2: create temporary boot verification record in %q: %w", dir, err)
	}
	tmpName := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
	}

	if _, err := tmpFile.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("pki2: write temporary boot verification record %q: %w", tmpName, err)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("pki2: chmod temporary boot verification record %q: %w", tmpName, err)
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("pki2: sync temporary boot verification record %q: %w", tmpName, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("pki2: close temporary boot verification record %q: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("pki2: rename boot verification record %q: %w", path, err)
	}
	return nil
}

// VerifyBootRecord validates a loaded same-boot record against the current host boot ID,
// WAN PCI address, manifest SHA-256 digest, and authoritative appliance serial.
func VerifyBootRecord(rec *BootVerificationRecord, hw HardwareIdentity, manifestSHA256, serial string) error {
	if rec == nil {
		return errors.New("pki2: boot verification record is nil")
	}
	if rec.Version != BootVerificationRecordVersion {
		return fmt.Errorf("pki2: unsupported boot record version %d", rec.Version)
	}
	if strings.TrimSpace(hw.BootID) == "" || strings.TrimSpace(rec.BootID) != strings.TrimSpace(hw.BootID) {
		return fmt.Errorf("pki2: boot record boot_id %q does not match current boot_id %q", rec.BootID, hw.BootID)
	}
	if strings.TrimSpace(hw.WANPCI) == "" || strings.TrimSpace(rec.WANPCI) != strings.TrimSpace(hw.WANPCI) {
		return fmt.Errorf("pki2: boot record wan_pci %q does not match current wan_pci %q", rec.WANPCI, hw.WANPCI)
	}
	if strings.TrimSpace(rec.ManifestSHA256) != strings.TrimSpace(manifestSHA256) {
		return errors.New("pki2: boot record manifest_sha256 does not match current manifest")
	}
	gotSerial, err := SerialFromMAC(rec.Serial)
	if err != nil || gotSerial != serial {
		return fmt.Errorf("pki2: boot record serial %q does not match manifest serial %q", rec.Serial, serial)
	}
	macSerial, err := SerialFromMAC(rec.WANMAC)
	if err != nil {
		return fmt.Errorf("pki2: invalid boot record wan_mac: %w", err)
	}
	if macSerial != serial {
		return fmt.Errorf("pki2: boot record wan_mac %q does not match serial %q", rec.WANMAC, serial)
	}
	return nil
}
