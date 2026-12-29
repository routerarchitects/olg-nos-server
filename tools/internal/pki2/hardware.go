package pki2

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// HardwareIdentity holds inspected host hardware and boot identifiers.
type HardwareIdentity struct {
	WANMAC      string
	WANPCI      string
	WANDriver   string
	ChassisUUID string
	DMISerial   string
	BootID      string
}

// HardwareInspector abstracts host sysfs/procfs reads for unit testability.
type HardwareInspector interface {
	Inspect(wanPCI string) (HardwareIdentity, error)
}

// SysfsHardwareInspector reads real hardware identity from Linux /sys, /proc,
// and ethtool -P (permanent burned-in MAC).
type SysfsHardwareInspector struct {
	SysRoot       string                               // defaults to "/sys"
	ProcRoot      string                               // defaults to "/proc"
	PermMACLookup func(ifname string) (string, error) // defaults to ethtool -P
}

// Inspect reads the WAN PCI driver, permanent burned-in WAN MAC (when not on vfio-pci),
// DMI chassis UUID/serial, and Linux boot_id.
func (s SysfsHardwareInspector) Inspect(wanPCI string) (HardwareIdentity, error) {
	sysRoot := s.SysRoot
	if sysRoot == "" {
		sysRoot = "/sys"
	}
	procRoot := s.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	permLookup := s.PermMACLookup
	if permLookup == nil {
		permLookup = ethtoolPermMAC
	}

	var hw HardwareIdentity
	hw.WANPCI = strings.TrimSpace(wanPCI)

	if bootBytes, err := os.ReadFile(filepath.Join(procRoot, "sys/kernel/random/boot_id")); err == nil {
		hw.BootID = strings.TrimSpace(string(bootBytes))
	}
	if uuidBytes, err := os.ReadFile(filepath.Join(sysRoot, "class/dmi/id/product_uuid")); err == nil {
		hw.ChassisUUID = strings.TrimSpace(string(uuidBytes))
	}
	if dmiBytes, err := os.ReadFile(filepath.Join(sysRoot, "class/dmi/id/product_serial")); err == nil {
		hw.DMISerial = strings.TrimSpace(string(dmiBytes))
	}

	if hw.WANPCI != "" {
		devDir := filepath.Join(sysRoot, "bus/pci/devices", hw.WANPCI)
		if driverLink, err := os.Readlink(filepath.Join(devDir, "driver")); err == nil {
			hw.WANDriver = filepath.Base(driverLink)
		}
		if hw.WANDriver != "vfio-pci" {
			netDir := filepath.Join(devDir, "net")
			if entries, err := os.ReadDir(netDir); err == nil && len(entries) > 0 {
				ifname := entries[0].Name()
				permMAC, err := permLookup(ifname)
				if err != nil {
					return hw, fmt.Errorf("pki2: read permanent WAN MAC for %q: %w", ifname, err)
				}
				hw.WANMAC = permMAC
			}
		}
	}

	return hw, nil
}

func ethtoolPermMAC(ifname string) (string, error) {
	out, err := exec.Command("ethtool", "-P", ifname).Output()
	if err != nil {
		return "", fmt.Errorf("ethtool -P %s: %w", ifname, err)
	}
	return parseEthtoolPermMAC(string(out))
}

func parseEthtoolPermMAC(output string) (string, error) {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		const prefix = "Permanent address:"
		if strings.HasPrefix(trimmed, prefix) {
			raw := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
			if raw == "" || strings.EqualFold(raw, "not set") {
				return "", errors.New("permanent MAC address is not set")
			}
			return NormalizeMAC(raw)
		}
	}
	return "", fmt.Errorf("unexpected ethtool -P output %q", strings.TrimSpace(output))
}

// NormalizeMAC validates a MAC address (12 hex digits or 6 two-hex octets with ':' or '-')
// and returns it in canonical colon-separated lowercase format ("08:97:98:ee:b4:50").
func NormalizeMAC(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("pki2: MAC address is empty")
	}

	var hex12 string
	switch {
	case strings.Contains(trimmed, ":"):
		h, ok := parseSeparatedMAC(trimmed, ":")
		if !ok {
			return "", fmt.Errorf("pki2: invalid MAC address %q", raw)
		}
		hex12 = h
	case strings.Contains(trimmed, "-"):
		h, ok := parseSeparatedMAC(trimmed, "-")
		if !ok {
			return "", fmt.Errorf("pki2: invalid MAC address %q", raw)
		}
		hex12 = h
	default:
		lower := strings.ToLower(trimmed)
		if !isHex12(lower) {
			return "", fmt.Errorf("pki2: invalid MAC address %q", raw)
		}
		hex12 = lower
	}

	if hex12 == "000000000000" || hex12 == "ffffffffffff" {
		return "", fmt.Errorf("pki2: invalid placeholder MAC address %q", raw)
	}

	return fmt.Sprintf("%s:%s:%s:%s:%s:%s",
		hex12[0:2], hex12[2:4], hex12[4:6], hex12[6:8], hex12[8:10], hex12[10:12]), nil
}

// SerialFromMAC converts a MAC address into the canonical OLG appliance serial:
// 12 lowercase hexadecimal characters without separators (e.g. "08:97:98:EE:B4:50" -> "089798eeb450").
// Rejects invalid, all-zero, broadcast, and non-MAC serial strings.
func SerialFromMAC(mac string) (string, error) {
	norm, err := NormalizeMAC(mac)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(norm, ":", ""), nil
}

// IsPlaceholderDMI returns true when a DMI serial or UUID is empty or a generic OEM placeholder.
func IsPlaceholderDMI(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "default string",
		"to be filled by o.e.m.",
		"system serial number",
		"0123456789",
		"none",
		"n/a",
		"na",
		"unknown",
		"not specified",
		"chassis serial number",
		"00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff":
		return true
	}
	allZero := true
	for i := 0; i < len(lower); i++ {
		if lower[i] != '0' && lower[i] != '-' {
			allZero = false
			break
		}
	}
	return allZero
}

// VerifyHardwareIdentity correlates live/verified hardware attributes against the signed manifest.
func VerifyHardwareIdentity(manifest *FactoryManifest, hw HardwareIdentity) error {
	if manifest == nil {
		return errors.New("pki2: factory manifest is nil")
	}

	gotMAC, err := NormalizeMAC(hw.WANMAC)
	if err != nil {
		return fmt.Errorf("pki2: invalid hardware WAN MAC: %w", err)
	}
	wantMAC, err := NormalizeMAC(manifest.Hardware.WANMAC)
	if err != nil {
		return fmt.Errorf("pki2: invalid manifest WAN MAC: %w", err)
	}
	if gotMAC != wantMAC {
		return fmt.Errorf("pki2: WAN MAC mismatch: hardware %q, manifest %q", gotMAC, wantMAC)
	}

	// Unconditionally require the authenticated manifest serial to match the verified permanent WAN MAC.
	macSerial, err := SerialFromMAC(gotMAC)
	if err != nil {
		return fmt.Errorf("pki2: invalid hardware WAN MAC serial: %w", err)
	}
	wantSerial, err := SerialFromMAC(manifest.Serial)
	if err != nil {
		return fmt.Errorf("pki2: invalid manifest serial: %w", err)
	}
	if wantSerial != macSerial {
		return fmt.Errorf("pki2: manifest serial %q does not match WAN MAC %q", manifest.Serial, macSerial)
	}

	if IsPlaceholderDMI(hw.ChassisUUID) {
		return fmt.Errorf("pki2: hardware chassis UUID %q is missing or a generic placeholder", hw.ChassisUUID)
	}
	if !strings.EqualFold(strings.TrimSpace(hw.ChassisUUID), strings.TrimSpace(manifest.Hardware.ChassisUUID)) {
		return fmt.Errorf("pki2: chassis UUID mismatch: hardware %q, manifest %q", strings.TrimSpace(hw.ChassisUUID), manifest.Hardware.ChassisUUID)
	}

	return nil
}
