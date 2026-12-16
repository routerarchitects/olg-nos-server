package pki2

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBootVerificationRecordLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run/olg/factory-verification.json")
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

	loaded, err := LoadBootVerificationRecord(path)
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
