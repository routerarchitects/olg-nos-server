package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/routerarchitects/olg-ubuntu-orchestrator/tools/internal/pki2"
)

const defaultHostConfigPath = "/etc/olg/pki2.json"

type hostPKI2Config struct {
	Enabled     bool   `json:"enabled"`
	Environment string `json:"environment"`
	ESTURL      string `json:"est_url,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, pki2.SysfsHardwareInspector{}))
}

func run(args []string, stdout, stderr io.Writer, inspector pki2.HardwareInspector) int {
	fs := flag.NewFlagSet("pki2_client", flag.ContinueOnError)
	fs.SetOutput(stderr)

	mode := fs.String("mode", "", "Operation mode (supported: verify-factory)")
	factoryDir := fs.String("factory-dir", pki2.DefaultFactoryDir, "Factory credentials directory")
	mfgPubKey := fs.String("manufacturing-pubkey", pki2.DefaultManufacturingPubKey, "Trusted manufacturing public key PEM path")
	bootRecord := fs.String("boot-record", pki2.DefaultBootVerificationRecord, "Same-boot VFIO verification record path")
	ifaceMap := fs.String("interface-map", pki2.DefaultInterfaceMapPath, "Runtime interface_map.json path")
	hostCfgPath := fs.String("host-config", defaultHostConfigPath, "Trusted host PKI 2.0 configuration path")
	envFlag := fs.String("env", "", "Effective PKI environment (production, qa, development)")
	wanPCI := fs.String("wan-pci", "", "WAN PCI controller BDF (e.g. 0000:02:00.0)")
	output := fs.String("output", "text", "Output format: text or json")
	skipOwnership := fs.Bool("skip-ownership-check", false, "Skip root:root ownership check (for non-root testing)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	switch strings.TrimSpace(*mode) {
	case "verify-factory":
	case "":
		fmt.Fprintln(stderr, "pki2_client: --mode is required (supported: verify-factory)")
		return 2
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported mode %q (Phase 2 supports verify-factory)\n", *mode)
		return 2
	}

	effectiveEnv, err := resolveEffectiveEnvironment(*hostCfgPath, *envFlag)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", pki2.ErrCodeEnvironmentMismatch, err)
		return 1
	}

	checkOwnership := os.Geteuid() == 0 && !*skipOwnership

	res, err := pki2.VerifyFactory(pki2.FactoryVerificationOptions{
		FactoryDir:              *factoryDir,
		ManufacturingPubKeyPath: *mfgPubKey,
		BootRecordPath:          *bootRecord,
		InterfaceMapPath:        *ifaceMap,
		HostEnvironment:         effectiveEnv,
		WANPCI:                  *wanPCI,
		Inspector:               inspector,
		CheckOwnership:          checkOwnership,
	})
	if err != nil {
		var fe *pki2.FactoryError
		if errors.As(err, &fe) {
			fmt.Fprintln(stderr, fe.Error())
		} else {
			fmt.Fprintf(stderr, "FACTORY_VERIFICATION_FAILED: %v\n", err)
		}
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(*output)) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(stderr, "pki2_client: encode JSON output: %v\n", err)
			return 1
		}
	case "text", "":
		fmt.Fprintln(stdout, "Factory manifest signature verified")
		fmt.Fprintln(stdout, "Factory environment verified")
		fmt.Fprintln(stdout, "Authorized CA fingerprints verified")
		fmt.Fprintln(stdout, "Birth Certificate chain verified")
		fmt.Fprintln(stdout, "Birth Certificate profile verified")
		fmt.Fprintln(stdout, "Birth Certificate keypair verified")
		fmt.Fprintln(stdout, "Appliance serial verified")
		fmt.Fprintln(stdout, "Hardware identity verified")
		fmt.Fprintln(stdout, "Factory verification successful")
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported --output format %q\n", *output)
		return 2
	}

	return 0
}

// resolveEffectiveEnvironment loads the host PKI 2.0 configuration if present and ensures
// a CLI --env flag cannot downgrade or bypass a configured host environment.
func resolveEffectiveEnvironment(hostCfgPath, cliEnv string) (pki2.Environment, error) {
	var hostEnv pki2.Environment
	if strings.TrimSpace(hostCfgPath) != "" {
		data, err := os.ReadFile(hostCfgPath)
		if err == nil {
			var cfg hostPKI2Config
			if err := json.Unmarshal(data, &cfg); err != nil {
				return "", fmt.Errorf("invalid host PKI2 config %q: %w", hostCfgPath, err)
			}
			if strings.TrimSpace(cfg.Environment) != "" {
				parsed, err := pki2.ParseEnvironment(cfg.Environment)
				if err != nil {
					return "", err
				}
				hostEnv = parsed
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("read host PKI2 config %q: %w", hostCfgPath, err)
		}
	}

	if strings.TrimSpace(cliEnv) != "" {
		parsedCLI, err := pki2.ParseEnvironment(cliEnv)
		if err != nil {
			return "", err
		}
		if hostEnv != "" && parsedCLI != hostEnv {
			return "", fmt.Errorf("CLI --env %q conflicts with host-configured environment %q", parsedCLI, hostEnv)
		}
		return parsedCLI, nil
	}

	if hostEnv != "" {
		return hostEnv, nil
	}
	return pki2.EnvProduction, nil
}
