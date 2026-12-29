package pki2

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootVerificationRecordLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run/olg")
	path := filepath.Join(dir, "factory-verification.json")
	sha := strings.Repeat("c", 64)
	rec := BootVerificationRecord{
		Version:        BootVerificationRecordVersion,
		BootID:         "boot-1",
		WANPCI:         "0000:02:00.0",
		WANMAC:         "08:97:98:ee:b4:50",
		ManifestSHA256: sha,
		Serial:         "089798eeb450",
	}
	if err := SaveBootVerificationRecord(path, rec); err != nil {
		t.Fatalf("SaveBootVerificationRecord: %v", err)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 directory permissions, got %v (err=%v)", dirInfo.Mode().Perm(), err)
	}

	loaded, err := LoadBootVerificationRecord(path, false)
	if err != nil {
		t.Fatalf("LoadBootVerificationRecord: %v", err)
	}

	hw := HardwareIdentity{
		BootID:    "boot-1",
		WANPCI:    "0000:02:00.0",
		WANDriver: "vfio-pci",
	}
	if err := VerifyBootRecord(loaded, hw, sha, "089798eeb450"); err != nil {
		t.Fatalf("VerifyBootRecord valid: %v", err)
	}

	staleHW := hw
	staleHW.BootID = "boot-2"
	if err := VerifyBootRecord(loaded, staleHW, sha, "089798eeb450"); err == nil {
		t.Fatal("expected stale boot_id to fail")
	}

	movedPCI := hw
	movedPCI.WANPCI = "0000:03:00.0"
	if err := VerifyBootRecord(loaded, movedPCI, sha, "089798eeb450"); err == nil {
		t.Fatal("expected changed PCI address to fail")
	}

	if err := VerifyBootRecord(loaded, hw, strings.Repeat("d", 64), "089798eeb450"); err == nil {
		t.Fatal("expected changed manifest SHA-256 to fail")
	}

	mismatchMAC := *loaded
	mismatchMAC.WANMAC = "08:97:98:ee:b4:51"
	if err := VerifyBootRecord(&mismatchMAC, hw, sha, "089798eeb450"); err == nil {
		t.Fatal("expected boot record wan_mac != serial to fail")
	}
}

func TestBootVerificationRecordSecurityChecks(t *testing.T) {
	sha := strings.Repeat("c", 64)
	rec := BootVerificationRecord{
		Version:        BootVerificationRecordVersion,
		BootID:         "boot-1",
		WANPCI:         "0000:02:00.0",
		WANMAC:         "08:97:98:ee:b4:50",
		ManifestSHA256: sha,
		Serial:         "089798eeb450",
	}

	t.Run("insecure file permissions rejected", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "run/olg/factory-verification.json")
		if err := SaveBootVerificationRecord(path, rec); err != nil {
			t.Fatalf("SaveBootVerificationRecord: %v", err)
		}
		_ = os.Chmod(path, 0o644)
		if _, err := LoadBootVerificationRecord(path, false); err == nil {
			t.Fatal("expected 0644 boot record to be rejected")
		}
	})

	t.Run("insecure directory permissions rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "run/olg")
		path := filepath.Join(dir, "factory-verification.json")
		if err := SaveBootVerificationRecord(path, rec); err != nil {
			t.Fatalf("SaveBootVerificationRecord: %v", err)
		}
		_ = os.Chmod(dir, 0o755)
		if _, err := LoadBootVerificationRecord(path, false); err == nil {
			t.Fatal("expected 0755 boot record directory to be rejected")
		}
	})

	t.Run("symlink record rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "run/olg")
		realPath := filepath.Join(dir, "real.json")
		linkPath := filepath.Join(dir, "factory-verification.json")
		if err := SaveBootVerificationRecord(realPath, rec); err != nil {
			t.Fatalf("SaveBootVerificationRecord: %v", err)
		}
		_ = os.Symlink(realPath, linkPath)
		if _, err := LoadBootVerificationRecord(linkPath, false); err == nil {
			t.Fatal("expected symlink boot record to be rejected")
		}
	})

	t.Run("non-root ownership rejected when checkOwnership=true", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root; non-root ownership check covered in non-root CI")
		}
		path := filepath.Join(t.TempDir(), "run/olg/factory-verification.json")
		if err := SaveBootVerificationRecord(path, rec); err != nil {
			t.Fatalf("SaveBootVerificationRecord: %v", err)
		}
		if _, err := LoadBootVerificationRecord(path, true); err == nil {
			t.Fatal("expected non-root owned boot record to be rejected when checkOwnership=true")
		}
	})
}
