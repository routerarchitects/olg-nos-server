package pki2

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsPlaceholderDMI(t *testing.T) {
	placeholders := []string{
		"",
		"   ",
		"Default string",
		"To be filled by O.E.M.",
		"System Serial Number",
		"0123456789",
		"None",
		"00000000-0000-0000-0000-000000000000",
	}
	for _, p := range placeholders {
		if !IsPlaceholderDMI(p) {
			t.Fatalf("expected %q to be treated as placeholder", p)
		}
	}
	if IsPlaceholderDMI("11111111-2222-3333-4444-555555555555") {
		t.Fatal("real UUID should not be treated as placeholder")
	}
}

func TestVerifyHardwareIdentity(t *testing.T) {
	m := &FactoryManifest{
		Version:     1,
		Serial:      "089798eeb450",
		Environment: "production",
		Hardware: ManifestHardware{
			WANMAC:      "08:97:98:ee:b4:50",
			ChassisUUID: "11111111-2222-3333-4444-555555555555",
		},
	}

	validHW := HardwareIdentity{
		WANMAC:      "08:97:98:EE:B4:50",
		ChassisUUID: "11111111-2222-3333-4444-555555555555",
	}
	if err := VerifyHardwareIdentity(m, validHW); err != nil {
		t.Fatalf("VerifyHardwareIdentity valid: %v", err)
	}

	wrongMAC := validHW
	wrongMAC.WANMAC = "08:97:98:ee:b4:99"
	if err := VerifyHardwareIdentity(m, wrongMAC); err == nil {
		t.Fatal("expected mismatched WAN MAC to fail")
	}

	wrongUUID := validHW
	wrongUUID.ChassisUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := VerifyHardwareIdentity(m, wrongUUID); err == nil {
		t.Fatal("expected mismatched chassis UUID to fail")
	}

	placeholderUUID := validHW
	placeholderUUID.ChassisUUID = "Default string"
	if err := VerifyHardwareIdentity(m, placeholderUUID); err == nil {
		t.Fatal("expected placeholder chassis UUID to fail")
	}
}

func TestSysfsHardwareInspector(t *testing.T) {
	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	procRoot := filepath.Join(root, "proc")

	_ = os.MkdirAll(filepath.Join(procRoot, "sys/kernel/random"), 0o755)
	_ = os.WriteFile(filepath.Join(procRoot, "sys/kernel/random/boot_id"), []byte("boot-uuid-1234\n"), 0o644)

	_ = os.MkdirAll(filepath.Join(sysRoot, "class/dmi/id"), 0o755)
	_ = os.WriteFile(filepath.Join(sysRoot, "class/dmi/id/product_uuid"), []byte("11111111-2222-3333-4444-555555555555\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysRoot, "class/dmi/id/product_serial"), []byte("To be filled by O.E.M.\n"), 0o644)

	devNet := filepath.Join(sysRoot, "bus/pci/devices/0000:02:00.0/net/eth0")
	_ = os.MkdirAll(devNet, 0o755)
	// Simulate an administratively spoofed runtime MAC in sysfs address; inspector must ignore it
	// and use the permanent burned-in MAC returned by ethtool -P.
	_ = os.WriteFile(filepath.Join(devNet, "address"), []byte("aa:bb:cc:dd:ee:ff\n"), 0o644)

	hw, err := (SysfsHardwareInspector{
		SysRoot:  sysRoot,
		ProcRoot: procRoot,
		PermMACLookup: func(ifname string) (string, error) {
			if ifname != "eth0" {
				t.Fatalf("unexpected ifname %q", ifname)
			}
			return "08:97:98:ee:b4:50", nil
		},
	}).Inspect("0000:02:00.0")
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if hw.BootID != "boot-uuid-1234" || hw.WANMAC != "08:97:98:ee:b4:50" || hw.ChassisUUID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("unexpected inspected hardware: %+v", hw)
	}
}

func TestParseEthtoolPermMAC(t *testing.T) {
	mac, err := parseEthtoolPermMAC("Permanent address: 08:97:98:EE:B4:50\n")
	if err != nil || mac != "08:97:98:ee:b4:50" {
		t.Fatalf("parseEthtoolPermMAC valid: mac=%q err=%v", mac, err)
	}
	if _, err := parseEthtoolPermMAC("Permanent address: not set\n"); err == nil {
		t.Fatal("expected 'not set' to fail")
	}
	if _, err := parseEthtoolPermMAC("Permanent address: 00:00:00:00:00:00\n"); err == nil {
		t.Fatal("expected all-zero permanent MAC to fail")
	}
	if _, err := parseEthtoolPermMAC("garbage"); err == nil {
		t.Fatal("expected unexpected output to fail")
	}
}

func TestSerialFromMAC(t *testing.T) {
	valid := []string{
		"08:97:98:EE:B4:50",
		"08-97-98-ee-b4-50",
		" 089798EEB450 ",
		"089798eeb450",
	}
	for _, in := range valid {
		got, err := SerialFromMAC(in)
		if err != nil {
			t.Fatalf("SerialFromMAC(%q) failed: %v", in, err)
		}
		if got != "089798eeb450" {
			t.Fatalf("SerialFromMAC(%q) = %q, want 089798eeb450", in, got)
		}
	}

	invalid := []string{
		"",
		"00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff",
		"FF:FF:FF:FF:FF:FF",
		"9602497672",
		"OLG-AP-00123",
		"08:97:98:gg:b4:50",
		"08:97-98:ee:b4:50",
	}
	for _, in := range invalid {
		if got, err := SerialFromMAC(in); err == nil {
			t.Fatalf("SerialFromMAC(%q) unexpectedly succeeded with %q", in, got)
		}
	}
}
