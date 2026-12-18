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

const defaultHostConfigPath = pki2.DefaultRuntimeConfigPath

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, pki2.SysfsHardwareInspector{}))
}

func run(args []string, stdout, stderr io.Writer, inspector pki2.HardwareInspector) int {
	fs := flag.NewFlagSet("pki2_client", flag.ContinueOnError)
	fs.SetOutput(stderr)

	mode := fs.String("mode", "", "Operation mode (supported: verify-factory, validate-config)")
	factoryDir := fs.String("factory-dir", pki2.DefaultFactoryDir, "Factory credentials directory")
	mfgPubKey := fs.String("manufacturing-pubkey", pki2.DefaultManufacturingPubKey, "Trusted manufacturing public key PEM path")
	bootRecord := fs.String("boot-record", pki2.DefaultBootVerificationRecord, "Same-boot VFIO verification record path")
	ifaceMap := fs.String("interface-map", pki2.DefaultInterfaceMapPath, "Runtime interface_map.json path")
	hostCfgPath := fs.String("host-config", defaultHostConfigPath, "Trusted host PKI 2.0 configuration path")
	envFlag := fs.String("env", "", "Effective PKI environment (production, qa, development)")
	wanPCI := fs.String("wan-pci", "", "WAN PCI controller BDF (e.g. 0000:02:00.0)")
	output := fs.String("output", "text", "Output format: text or json")
	skipOwnership := fs.Bool("skip-ownership-check", false, "Skip root:root ownership check (for non-root testing)")
	validateMfgPub := fs.Bool("validate-manufacturing-pubkey", false, "Also validate --manufacturing-pubkey ECDSA P-256 profile in validate-config mode")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	switch strings.TrimSpace(*mode) {
	case "validate-config":
		return runValidateConfig(*hostCfgPath, *mfgPubKey, *validateMfgPub, *output, stdout, stderr)
	case "verify-factory":
	case "":
		fmt.Fprintln(stderr, "pki2_client: --mode is required (supported: verify-factory, validate-config)")
		return 2
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported mode %q (Phase 2 supports verify-factory, validate-config)\n", *mode)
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

func runValidateConfig(hostCfgPath, mfgPubKeyPath string, validateMfgPub bool, output string, stdout, stderr io.Writer) int {
	cfg, err := pki2.LoadPKI2Config(hostCfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "PKI2_CONFIG_INVALID: %v\n", err)
		return 1
	}

	if validateMfgPub {
		if _, err := pki2.LoadManufacturingPublicKey(mfgPubKeyPath); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", pki2.ErrCodeTrustMismatch, err)
			return 1
		}
	}

	switch strings.ToLower(strings.TrimSpace(output)) {
	case "json":
		enc := json.NewEncoder(stdout)
		if err := enc.Encode(cfg); err != nil {
			fmt.Fprintf(stderr, "pki2_client: encode config JSON: %v\n", err)
			return 1
		}
	case "text", "":
		fmt.Fprintf(stdout, "est_url=%s environment=%s\n", cfg.ESTURL, cfg.Environment)
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported --output format %q\n", output)
		return 2
	}
	return 0
}

// resolveEffectiveEnvironment loads the host PKI 2.0 configuration via LoadPKI2Config
// and ensures a CLI --env flag cannot downgrade or bypass a configured host environment.
func resolveEffectiveEnvironment(hostCfgPath, cliEnv string) (pki2.Environment, error) {
	cfg, err := pki2.LoadPKI2Config(hostCfgPath)
	if err != nil {
		return "", err
	}

	if strings.TrimSpace(cliEnv) != "" {
		parsedCLI, err := pki2.ParseEnvironment(cliEnv)
		if err != nil {
			return "", err
		}
		if cfg.Environment != "" && parsedCLI != cfg.Environment {
			return "", fmt.Errorf("CLI --env %q conflicts with host-configured environment %q", parsedCLI, cfg.Environment)
		}
		return parsedCLI, nil
	}

	if cfg.Environment != "" {
		return cfg.Environment, nil
	}
	return pki2.EnvProduction, nil
}
