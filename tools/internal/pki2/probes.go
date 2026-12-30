package pki2

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultUCentralProbeTimeout = 30 * time.Second
	DefaultVyOSDomainName       = "vyos-router"
	DefaultGuestCertPath        = "/etc/rtty/cert.pem"
	DefaultGuestKeyPath         = "/etc/rtty/key.pem"
)

// UCentralProbeDeps allows deterministic unit testing of ProbeUCentralActivation.
type UCentralProbeDeps struct {
	Timeout                time.Duration
	PollInterval           time.Duration
	DeviceCertsDir         string
	UCentralAuthPath       string
	ResumeFromExistingAuth bool
	Now                    func() time.Time
	Sleep                  func(context.Context, time.Duration) error
	RequestLifecycle       func(ctx context.Context)
	ReadAuthRecord         func(path string) (*UCentralAuthRecord, error)
	ReadLogs               func(ctx context.Context, containerID, sinceRFC3339 string) (string, error)
}

func (d UCentralProbeDeps) withDefaults() UCentralProbeDeps {
	if d.Timeout <= 0 {
		d.Timeout = DefaultUCentralProbeTimeout
	}
	if d.PollInterval <= 0 {
		d.PollInterval = 500 * time.Millisecond
	}
	if strings.TrimSpace(d.DeviceCertsDir) == "" {
		d.DeviceCertsDir = DefaultDeviceCertsDir
	}
	if strings.TrimSpace(d.UCentralAuthPath) == "" {
		d.UCentralAuthPath = DefaultUCentralAuthPath
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Sleep == nil {
		d.Sleep = sleepWithContext
	}
	if d.RequestLifecycle == nil {
		d.RequestLifecycle = requestLifecycleReconcile
	}
	if d.ReadAuthRecord == nil {
		d.ReadAuthRecord = loadUCentralAuthRecord
	}
	if d.ReadLogs == nil {
		d.ReadLogs = defaultReadDockerContainerLogs
	}
	return d
}

// DefaultProbeUCentral is the production Phase 7 Probe 1 implementation.
// It delegates starting/restarting ucentral-client strictly to olg-pki2.service so
// lifecycle remains the sole owner of container activation and authorization issuance.
func DefaultProbeUCentral(ctx context.Context, deviceCertsDir, generation string) error {
	return ProbeUCentralActivation(ctx, generation, UCentralProbeDeps{
		DeviceCertsDir: deviceCertsDir,
	})
}

// DefaultResumeProbeUCentral resumes Probe 1 for an existing same-boot FILES_INSTALLED
// generation. When ucentral-auth.json already matches the active generation, it reads logs
// since authRec.UpdatedAt (catching a reconnection that occurred after an earlier outage)
// without needlessly re-triggering lifecycle.
func DefaultResumeProbeUCentral(ctx context.Context, deviceCertsDir, generation string) error {
	return ProbeUCentralActivation(ctx, generation, UCentralProbeDeps{
		DeviceCertsDir:         deviceCertsDir,
		ResumeFromExistingAuth: true,
	})
}

// ProbeUCentralActivation requests lifecycle reconciliation (never restarting Docker directly)
// and polls until ucentral-auth.json reflects the newly installed credential generation AND
// ucentral-client confirms WebSocket connection.
// Returns ErrTransientProbeOutage when authorization/connection times out without a handshake
// rejection so validly enrolled credentials are NOT rolled back during network outages.
func ProbeUCentralActivation(ctx context.Context, generation string, deps UCentralProbeDeps) error {
	deps = deps.withDefaults()
	expectedFP, expectedGen := computeOperationalFingerprint(deps.DeviceCertsDir)
	if expectedFP == "" {
		return fmt.Errorf("%w: unable to compute active operational fingerprint in %q for generation %q", ErrTransientProbeOutage, deps.DeviceCertsDir, generation)
	}
	probeStartAt := deps.Now().UTC().Format(time.RFC3339Nano)
	needLifecycle := true
	if deps.ResumeFromExistingAuth {
		if authRec, authErr := deps.ReadAuthRecord(deps.UCentralAuthPath); authErr == nil && authRec != nil &&
			authRec.CredentialFingerprint == expectedFP &&
			authRec.CredentialGeneration == expectedGen &&
			strings.TrimSpace(authRec.ContainerID) != "" {
			needLifecycle = false
		}
	}
	if needLifecycle {
		// Strictly delegate container stop/start/authorization to olg-pki2.service.
		deps.RequestLifecycle(ctx)
	}

	deadline := deps.Now().Add(deps.Timeout)
	for {
		authRec, authErr := deps.ReadAuthRecord(deps.UCentralAuthPath)
		if authErr == nil && authRec != nil &&
			authRec.CredentialFingerprint == expectedFP &&
			authRec.CredentialGeneration == expectedGen &&
			strings.TrimSpace(authRec.ContainerID) != "" {
			since := probeStartAt
			if deps.ResumeFromExistingAuth && strings.TrimSpace(authRec.UpdatedAt) != "" {
				since = strings.TrimSpace(authRec.UpdatedAt)
			}
			logs, lErr := deps.ReadLogs(ctx, strings.TrimSpace(authRec.ContainerID), since)
			if lErr == nil {
				_, lastState := scanUCentralWSStatus(strings.NewReader(logs))
				if deps.ResumeFromExistingAuth {
					if strings.EqualFold(lastState, "connected") {
						return nil
					}
					if rej := detectMTLSHandshakeRejection(logs); rej != "" {
						return fmt.Errorf("uCentral mTLS handshake/auth rejected for generation %q: %s", generation, rej)
					}
				} else {
					if rej := detectMTLSHandshakeRejection(logs); rej != "" {
						return fmt.Errorf("uCentral mTLS handshake/auth rejected for generation %q: %s", generation, rej)
					}
					if strings.EqualFold(lastState, "connected") {
						return nil
					}
				}
			}
		}
		if !deps.Now().Before(deadline) {
			return fmt.Errorf("%w: lifecycle did not authorize and connect ucentral-client for generation %q within %s", ErrTransientProbeOutage, generation, deps.Timeout)
		}
		if err := deps.Sleep(ctx, deps.PollInterval); err != nil {
			return fmt.Errorf("%w: probe interrupted for generation %q: %v", ErrTransientProbeOutage, generation, err)
		}
	}
}

func defaultReadDockerContainerLogs(ctx context.Context, containerID, sinceRFC3339 string) (string, error) {
	lCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := []string{"logs"}
	if strings.TrimSpace(sinceRFC3339) != "" {
		args = append(args, "--since", sinceRFC3339)
	}
	args = append(args, containerID)
	out, err := exec.CommandContext(lCtx, "docker", args...).CombinedOutput()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func detectMTLSHandshakeRejection(logs string) string {
	lower := strings.ToLower(logs)
	for _, marker := range []string{
		"bad certificate",
		"certificate revoked",
		"unknown ca",
		"certificate expired",
		"handshake failure",
		"remote error: tls:",
		"unauthorized",
		"status 401",
		"status 403",
	} {
		if strings.Contains(lower, marker) {
			return marker
		}
	}
	return ""
}

// GuestProbeDeps allows deterministic unit testing of ProbeGuestCredentialReadiness.
type GuestProbeDeps struct {
	Timeout   time.Duration
	ExecGuest func(ctx context.Context, domain, script string) (string, error)
}

func (d GuestProbeDeps) withDefaults() GuestProbeDeps {
	if d.Timeout <= 0 {
		d.Timeout = 10 * time.Second
	}
	if d.ExecGuest == nil {
		d.ExecGuest = defaultExecGuestScriptViaQGA
	}
	return d
}

// DefaultProbeGuestReadiness is the production Phase 7 Probe 2 implementation.
// Because VyOS mounts the host's /etc/olg/device-certs directly via virtiofs (and /etc/rtty
// points to it) without qemu-guest-agent installed in VyOS, Probe 2 validates credential
// readiness on the host side: active generation symlink, readable regular files
// (operational.pem, operational.ca, key.pem), host keypair match, and cert.pem/ca.pem
// symlink consistency when present.
func DefaultProbeGuestReadiness(_ context.Context, _, deviceCertsDir, generation, certPath string) error {
	return ProbeHostCredentialReadiness(deviceCertsDir, generation, certPath)
}

// ProbeHostCredentialReadiness verifies that the active host credential directory shared into
// VyOS via virtiofs points to the expected generation, contains readable operational.pem,
// operational.ca, and key.pem files, passes public/private keypair correspondence, and keeps
// RTTY compatibility symlinks (cert.pem, ca.pem) aligned when present.
func ProbeHostCredentialReadiness(deviceCertsDir, generation, certPath string) error {
	if strings.TrimSpace(deviceCertsDir) == "" {
		deviceCertsDir = DefaultDeviceCertsDir
	}
	if strings.TrimSpace(generation) != "" {
		if cur := currentGenerationName(deviceCertsDir); cur != generation {
			return fmt.Errorf("active credential generation %q does not match expected %q", cur, generation)
		}
	}
	if strings.TrimSpace(certPath) == "" {
		certPath = filepath.Join(deviceCertsDir, "operational.pem")
	}
	caPath := filepath.Join(deviceCertsDir, "operational.ca")
	keyPath := filepath.Join(deviceCertsDir, "key.pem")
	for _, p := range []string{certPath, caPath, keyPath} {
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("credential file %q unreadable or missing: %w", p, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("credential file %q is not a regular file", p)
		}
	}
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read host operational cert %q: %w", certPath, err)
	}
	if _, err := os.ReadFile(caPath); err != nil {
		return fmt.Errorf("read host operational CA %q: %w", caPath, err)
	}
	leaf, _, err := LoadCertificateFile(certPath)
	if err != nil {
		return fmt.Errorf("parse host operational cert %q: %w", certPath, err)
	}
	privKey, err := LoadPrivateKeyFile(keyPath)
	if err != nil {
		return fmt.Errorf("load host operational key %q: %w", keyPath, err)
	}
	if err := VerifyKeyPairMatch(leaf, privKey); err != nil {
		return fmt.Errorf("host operational keypair mismatch for generation %q: %w", generation, err)
	}
	expectedSum := sha256.Sum256(certBytes)
	expectedSHA := hex.EncodeToString(expectedSum[:])

	rttyCertPath := filepath.Join(deviceCertsDir, "cert.pem")
	if rttyCertBytes, rErr := os.ReadFile(rttyCertPath); rErr == nil {
		rttySum := sha256.Sum256(rttyCertBytes)
		if rttySHA := hex.EncodeToString(rttySum[:]); rttySHA != expectedSHA {
			return fmt.Errorf("rtty cert.pem SHA-256 mismatch for generation %q (cert.pem=%q operational.pem=%q)", generation, rttySHA, expectedSHA)
		}
	} else if !os.IsNotExist(rErr) {
		return fmt.Errorf("read rtty cert symlink %q: %w", rttyCertPath, rErr)
	}

	rttyCAPath := filepath.Join(deviceCertsDir, "ca.pem")
	if _, rErr := os.ReadFile(rttyCAPath); rErr != nil && !os.IsNotExist(rErr) {
		return fmt.Errorf("read rtty ca symlink %q: %w", rttyCAPath, rErr)
	}
	return nil
}

// ProbeGuestCredentialReadiness verifies host keypair correspondence and confirms via QEMU
// Guest Agent that VyOS can read /etc/rtty/cert.pem (matching host SHA-256) and /etc/rtty/key.pem.
// It checks credential readiness only and never requires an active RTTY session.
func ProbeGuestCredentialReadiness(ctx context.Context, domain, deviceCertsDir, generation, certPath string, deps GuestProbeDeps) error {
	deps = deps.withDefaults()
	if strings.TrimSpace(domain) == "" {
		domain = DefaultVyOSDomainName
	}
	if strings.TrimSpace(certPath) == "" {
		certPath = filepath.Join(deviceCertsDir, "operational.pem")
	}
	keyPath := filepath.Join(deviceCertsDir, "key.pem")
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read host operational cert %q: %w", certPath, err)
	}
	leaf, _, err := LoadCertificateFile(certPath)
	if err != nil {
		return fmt.Errorf("parse host operational cert %q: %w", certPath, err)
	}
	privKey, err := LoadPrivateKeyFile(keyPath)
	if err != nil {
		return fmt.Errorf("load host operational key %q: %w", keyPath, err)
	}
	if err := VerifyKeyPairMatch(leaf, privKey); err != nil {
		return fmt.Errorf("host operational keypair mismatch for generation %q: %w", generation, err)
	}
	sum := sha256.Sum256(certBytes)
	expectedSHA := hex.EncodeToString(sum[:])

	script := fmt.Sprintf(
		"set -e; test -r %s; test -r %s; sha256sum %s | awk '{print $1}'",
		DefaultGuestCertPath, DefaultGuestKeyPath, DefaultGuestCertPath,
	)
	pCtx, cancel := context.WithTimeout(ctx, deps.Timeout)
	defer cancel()
	out, err := deps.ExecGuest(pCtx, domain, script)
	if err != nil {
		return fmt.Errorf("guest credential readiness probe failed for generation %q: %w", generation, err)
	}
	guestSHA := strings.TrimSpace(strings.ToLower(out))
	if guestSHA != expectedSHA {
		return fmt.Errorf("guest cert SHA-256 mismatch for generation %q (guest=%q host=%q)", generation, guestSHA, expectedSHA)
	}
	return nil
}

func defaultExecGuestScriptViaQGA(ctx context.Context, domain, script string) (string, error) {
	execReq, err := json.Marshal(map[string]any{
		"execute": "guest-exec",
		"arguments": map[string]any{
			"path":           "/bin/sh",
			"arg":            []string{"-c", script},
			"capture-output": true,
		},
	})
	if err != nil {
		return "", err
	}
	raw, err := exec.CommandContext(ctx, "virsh", "qemu-agent-command", domain, string(execReq)).Output()
	if err != nil {
		return "", fmt.Errorf("virsh guest-exec on %q: %w", domain, err)
	}
	var execResp struct {
		Return struct {
			PID int `json:"pid"`
		} `json:"return"`
	}
	if err := json.Unmarshal(raw, &execResp); err != nil || execResp.Return.PID == 0 {
		return "", errors.New("invalid guest-exec response from QEMU guest agent")
	}
	statusReq, _ := json.Marshal(map[string]any{
		"execute": "guest-exec-status",
		"arguments": map[string]any{
			"pid": execResp.Return.PID,
		},
	})
	for {
		sRaw, sErr := exec.CommandContext(ctx, "virsh", "qemu-agent-command", domain, string(statusReq)).Output()
		if sErr != nil {
			return "", fmt.Errorf("virsh guest-exec-status on %q: %w", domain, sErr)
		}
		var stResp struct {
			Return struct {
				Exited   bool   `json:"exited"`
				ExitCode int    `json:"exitcode"`
				OutData  string `json:"out-data"`
				ErrData  string `json:"err-data"`
			} `json:"return"`
		}
		if err := json.Unmarshal(sRaw, &stResp); err != nil {
			return "", fmt.Errorf("parse guest-exec-status: %w", err)
		}
		if !stResp.Return.Exited {
			if err := sleepWithContext(ctx, 100*time.Millisecond); err != nil {
				return "", err
			}
			continue
		}
		if stResp.Return.ExitCode != 0 {
			errBytes, _ := base64.StdEncoding.DecodeString(stResp.Return.ErrData)
			return "", fmt.Errorf("guest probe exited %d: %s", stResp.Return.ExitCode, strings.TrimSpace(string(errBytes)))
		}
		outBytes, err := base64.StdEncoding.DecodeString(stResp.Return.OutData)
		if err != nil {
			return "", fmt.Errorf("decode guest probe stdout: %w", err)
		}
		return string(outBytes), nil
	}
}
