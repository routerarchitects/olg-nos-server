package pki2

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RotationJournalState represents the transactional state in /etc/olg/operational-rotation.json.
type RotationJournalState string

const (
	JournalStatePrepared          RotationJournalState = "PREPARED"
	JournalStateFilesInstalled    RotationJournalState = "FILES_INSTALLED"
	JournalStateCommitted         RotationJournalState = "COMMITTED"
	JournalStateRollbackCompleted RotationJournalState = "ROLLBACK_COMPLETED"
)

const (
	DefaultJournalPath       = "/etc/olg/operational-rotation.json"
	DefaultProdRenewWindow   = 365 * 24 * time.Hour
	DefaultDemoQARenewWindow = 3 * 24 * time.Hour
)

// RotationJournal captures the transactional 4-phase certificate rotation state (REQ-OLG-REN-07.2).
type RotationJournal struct {
	State              RotationJournalState `json:"state"`
	Generation         string               `json:"generation"`
	PreviousGeneration string               `json:"previous_generation,omitempty"`
	Participants       []string             `json:"participants"`
	Serial             string               `json:"serial,omitempty"`
	ProbeBootID        string               `json:"probe_boot_id,omitempty"`
	LastError          string               `json:"last_error,omitempty"`
	UpdatedAt          string               `json:"updated_at"`
}

// UnmarshalJSON accepts both string generation names ("001") and numeric generation IDs
// written by startup_node.sh (1, 0 -> "" for "no previous generation").
func (j *RotationJournal) UnmarshalJSON(data []byte) error {
	var raw struct {
		State              RotationJournalState `json:"state"`
		Generation         json.RawMessage      `json:"generation"`
		PreviousGeneration json.RawMessage      `json:"previous_generation"`
		Participants       []string             `json:"participants"`
		Serial             string               `json:"serial"`
		ProbeBootID        string               `json:"probe_boot_id"`
		LastError          string               `json:"last_error"`
		UpdatedAt          string               `json:"updated_at"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	gen, err := parseFlexGeneration(raw.Generation)
	if err != nil {
		return fmt.Errorf("invalid generation: %w", err)
	}
	prevGen, err := parseFlexGeneration(raw.PreviousGeneration)
	if err != nil {
		return fmt.Errorf("invalid previous_generation: %w", err)
	}
	j.State = raw.State
	j.Generation = gen
	j.PreviousGeneration = prevGen
	j.Participants = raw.Participants
	j.Serial = raw.Serial
	j.ProbeBootID = raw.ProbeBootID
	j.LastError = raw.LastError
	j.UpdatedAt = raw.UpdatedAt
	return nil
}

func parseFlexGeneration(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		if n <= 0 {
			return "", nil
		}
		return fmt.Sprintf("%03d", n), nil
	}
	return "", fmt.Errorf("expected string or integer, got %s", trimmed)
}

// ExpiryCheckResult summarizes operational certificate expiry status.
type ExpiryCheckResult struct {
	NeedsRenewal bool          `json:"needs_renewal"`
	Remaining    time.Duration `json:"remaining"`
	Threshold    time.Duration `json:"threshold"`
	NotAfter     string        `json:"not_after"`
	Serial       string        `json:"serial"`
}

// ErrTransientProbeOutage indicates Probe 1 failed due to transient WAN/controller unreachability
// rather than an operational mTLS handshake rejection; validly installed credentials must NOT be rolled back.
var ErrTransientProbeOutage = errors.New("transient controller/WAN outage during activation probe")

// ErrPendingRotationExpiredToLifecycle indicates a pending FILES_INSTALLED rotation's active
// certificate expired before commit; the stale journal was reconciled and Birth enrollment requested.
var ErrPendingRotationExpiredToLifecycle = errors.New("pending rotation certificate expired; handed off to lifecycle Birth enrollment")

// ErrPendingRotationSuperseded indicates a pending FILES_INSTALLED journal referenced an obsolete
// generation after another valid generation became active; the stale journal was reconciled.
var ErrPendingRotationSuperseded = errors.New("pending rotation superseded by active generation")

// RenewalOptions configures Phase 7 expiry checking, 4-phase rotation, and crash recovery.
type RenewalOptions struct {
	ESTURL             string
	HostConfigPath     string
	FactoryDir         string
	DeviceCertsDir     string
	OperationalCAPath  string
	JournalPath            string
	PendingReenrollPath    string
	BootContextPath        string
	LocalStatePath         string
	LifecycleLockPath      string
	RebootRequiredPath string
	HostEnvironment    Environment
	SkipEgressCheck    bool
	ExtraRootCAs       *x509.CertPool
	Now                func() time.Time
	Sleep              func(context.Context, time.Duration) error
	ReenrollFn         func(ctx context.Context, opts ESTClientOptions) (*ESTEnrollmentResult, error)
	ProbeUCentral          func(ctx context.Context, generation string) error
	ProbeGuestReadiness    func(ctx context.Context, generation, certPath string) error
	RequestLifecycle       func(ctx context.Context) error
	LiveBootID             string // optional override for tests; defaults to /proc/sys/kernel/random/boot_id
}

func (o RenewalOptions) withDefaults() RenewalOptions {
	if strings.TrimSpace(o.DeviceCertsDir) == "" {
		o.DeviceCertsDir = DefaultDeviceCertsDir
	}
	if strings.TrimSpace(o.FactoryDir) == "" {
		o.FactoryDir = DefaultFactoryDir
	}
	if strings.TrimSpace(o.JournalPath) == "" {
		o.JournalPath = DefaultJournalPath
	}
	if strings.TrimSpace(o.PendingReenrollPath) == "" {
		o.PendingReenrollPath = filepath.Join(o.DeviceCertsDir, PendingReenrollFileName)
	}
	if strings.TrimSpace(o.BootContextPath) == "" {
		o.BootContextPath = DefaultBootContextPath
	}
	if strings.TrimSpace(o.LocalStatePath) == "" {
		o.LocalStatePath = DefaultLocalStatePath
	}
	if strings.TrimSpace(o.LifecycleLockPath) == "" {
		o.LifecycleLockPath = DefaultLifecycleLockPath
	}
	if strings.TrimSpace(o.RebootRequiredPath) == "" {
		o.RebootRequiredPath = DefaultRebootRequiredPath
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.ReenrollFn == nil {
		o.ReenrollFn = func(ctx context.Context, estOpts ESTClientOptions) (*ESTEnrollmentResult, error) {
			return reenrollOperationalDurable(ctx, estOpts, o.PendingReenrollPath, o.LifecycleLockPath, o.RebootRequiredPath)
		}
	}
	if o.RequestLifecycle == nil {
		o.RequestLifecycle = requestLifecycleReconcileErr
	}
	return o
}

// CheckOperationalExpiry evaluates whether /etc/olg/device-certs/operational.pem is within
// the renewal window (absolute 1 year remaining in production; 3 days in QA/demo).
func CheckOperationalExpiry(deviceCertsDir string, env Environment, now time.Time) (*ExpiryCheckResult, error) {
	if strings.TrimSpace(deviceCertsDir) == "" {
		deviceCertsDir = DefaultDeviceCertsDir
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	opPEMPath := filepath.Join(deviceCertsDir, "operational.pem")
	leaf, _, err := LoadCertificateFile(opPEMPath)
	if err != nil {
		return nil, fmt.Errorf("load operational.pem: %w", err)
	}
	threshold := DefaultProdRenewWindow
	if env == EnvQA || env == EnvDevelopment {
		threshold = DefaultDemoQARenewWindow
	}
	remaining := leaf.NotAfter.Sub(now)
	return &ExpiryCheckResult{
		NeedsRenewal: remaining <= threshold,
		Remaining:    remaining,
		Threshold:    threshold,
		NotAfter:     leaf.NotAfter.UTC().Format(time.RFC3339),
		Serial:       leaf.Subject.CommonName,
	}, nil
}

// RotateOperationalCredentials executes the 4-phase transactional rotation with dual-consumer probes
// and automatic rollback on handshake/guest failure (preserving FILES_INSTALLED on transient WAN outage).
func RotateOperationalCredentials(ctx context.Context, opts RenewalOptions) (*RotationJournal, error) {
	opts = opts.withDefaults()
	now := opts.Now().UTC()

	// Fail closed BEFORE invoking ReenrollFn, staging, or switching `current` if mandatory probes are absent.
	var missingProbes []string
	if opts.ProbeUCentral == nil {
		missingProbes = append(missingProbes, "ProbeUCentral")
	}
	if opts.ProbeGuestReadiness == nil {
		missingProbes = append(missingProbes, "ProbeGuestReadiness")
	}
	if len(missingProbes) > 0 {
		mErr := fmt.Errorf("missing mandatory consumer probes (%s); refusing to start rotation before activation", strings.Join(missingProbes, ", "))
		fmt.Fprintf(os.Stderr, "pki2 renewal: %v\n", mErr)
		return nil, mErr
	}

	// Fail closed BEFORE invoking EST if current boot authorization (local READY, boot_id,
	// reset marker, factory_verified=true, valid serial) is not satisfied.
	bootCtx, authErr := authorizeRenewalBoot(ctx, opts, "")
	if authErr != nil {
		return nil, fmt.Errorf("rotation authorization rejected before EST: %w", authErr)
	}
	authorizedExecID := bootCtx.ExecutionID

	prevGen := currentGenerationName(opts.DeviceCertsDir)

	// Phase 1: Re-enroll & validate candidate credentials before modifying active state or journal.
	estOpts := ESTClientOptions{
		ESTURL:            opts.ESTURL,
		HostConfigPath:    opts.HostConfigPath,
		FactoryDir:        opts.FactoryDir,
		DeviceCertsDir:    opts.DeviceCertsDir,
		OperationalCAPath: opts.OperationalCAPath,
		HostEnvironment:   opts.HostEnvironment,
		SkipEgressCheck:   opts.SkipEgressCheck,
		ExtraRootCAs:      opts.ExtraRootCAs,
		Now:               opts.Now,
		Sleep:             opts.Sleep,
	}

	// Phase 2/3: Stage new generation outside the lock, then hold ONE short LifecycleLockPath
	// critical section across reset/previous-generation checks, PREPARED write, symlink switch,
	// directory fsync, candidate verification, and FILES_INSTALLED (+ probe_boot_id) write.
	// EST calls and consumer probes stay completely outside the lock.
	var preparedSaved, filesInstalledSaved bool
	var journal RotationJournal
	estOpts.BeforeActivate = func(serial, candidateGen string) error {
		return withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
			if _, authErr := authorizeRenewalBoot(ctx, opts, authorizedExecID); authErr != nil {
				return fmt.Errorf("rotation aborted before activation: %w", authErr)
			}
			if cur := currentGenerationName(opts.DeviceCertsDir); cur != prevGen {
				return fmt.Errorf("rotation aborted: active generation changed from %q to %q", prevGen, cur)
			}
			journal = RotationJournal{
				State:              JournalStatePrepared,
				Generation:         candidateGen,
				PreviousGeneration: prevGen,
				Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
				Serial:             serial,
				UpdatedAt:          opts.Now().UTC().Format(time.RFC3339),
			}
			if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
				return err
			}
			preparedSaved = true
			return nil
		})
	}
	estOpts.ActivateFn = func(serial, candidateGen string, installFn func() error) error {
		return withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
			if _, authErr := authorizeRenewalBoot(ctx, opts, authorizedExecID); authErr != nil {
				return fmt.Errorf("rotation aborted before activation: %w", authErr)
			}
			if cur := currentGenerationName(opts.DeviceCertsDir); cur != prevGen {
				return fmt.Errorf("rotation aborted: active generation changed from %q to %q", prevGen, cur)
			}
			journal = RotationJournal{
				State:              JournalStatePrepared,
				Generation:         candidateGen,
				PreviousGeneration: prevGen,
				Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
				Serial:             serial,
				UpdatedAt:          opts.Now().UTC().Format(time.RFC3339),
			}
			if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
				return err
			}
			preparedSaved = true
			if err := installFn(); err != nil {
				return err
			}
			if cur := currentGenerationName(opts.DeviceCertsDir); cur != candidateGen {
				return fmt.Errorf("rotation aborted: installed generation %q does not match candidate %q", cur, candidateGen)
			}
			journal.State = JournalStateFilesInstalled
			if bid := firstNonEmpty(opts.LiveBootID, ReadLiveBootID()); bid != "" {
				journal.ProbeBootID = bid
			}
			journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
			if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
				return err
			}
			filesInstalledSaved = true
			return nil
		})
	}

	res, err := opts.ReenrollFn(ctx, estOpts)
	if err != nil {
		return nil, fmt.Errorf("phase 1/3 reenroll: %w", err)
	}
	newGen := currentGenerationName(opts.DeviceCertsDir)
	if !preparedSaved || !filesInstalledSaved {
		if err := withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
			if _, authErr := authorizeRenewalBoot(ctx, opts, authorizedExecID); authErr != nil {
				return fmt.Errorf("rotation aborted before activation: %w", authErr)
			}
			if cur := currentGenerationName(opts.DeviceCertsDir); cur != newGen {
				return fmt.Errorf("rotation aborted: active generation changed from %q to %q", newGen, cur)
			}
			if !preparedSaved {
				journal = RotationJournal{
					State:              JournalStatePrepared,
					Generation:         newGen,
					PreviousGeneration: prevGen,
					Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
					Serial:             res.Serial,
					UpdatedAt:          now.Format(time.RFC3339),
				}
				if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
					return err
				}
				preparedSaved = true
			}
			journal.State = JournalStateFilesInstalled
			if bid := firstNonEmpty(opts.LiveBootID, ReadLiveBootID()); bid != "" {
				journal.ProbeBootID = bid
			}
			journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
			return saveRotationJournal(opts.JournalPath, journal)
		}); err != nil {
			return nil, err
		}
	}

	return finalizeRotationProbes(ctx, opts, journal, prevGen, newGen)
}

// RecoverAbandonedPreparedRotation recovers a PREPARED transaction abandoned by a crash or
// termination before FILES_INSTALLED was written. Because RotateOperationalCredentials holds
// LifecycleLockPath continuously across PREPARED -> symlink switch -> fsync -> FILES_INSTALLED,
// acquiring LifecycleLockPath proves no writer is inside that critical section.
// Returns (journal, recovered, err):
//   - recovered == true, err == nil: journal is now ROLLBACK_COMPLETED and `current` is consistent
//     (caller may proceed to expiry check / renewal / Birth handoff).
//   - recovered == false, err == nil: journal was absent or already moved past PREPARED concurrently.
//   - err != nil: reset marker, lock contention, or recovery failure (remains retryable).
func RecoverAbandonedPreparedRotation(opts RenewalOptions) (*RotationJournal, bool, error) {
	opts = opts.withDefaults()
	var out *RotationJournal
	recovered := false
	lockErr := withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
		if err := ensureNotResetting(opts.RebootRequiredPath, "prepared recovery aborted"); err != nil {
			return err
		}
		raw, err := os.ReadFile(opts.JournalPath)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("read rotation journal %q: %w", opts.JournalPath, err)
		}
		var journal RotationJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			return fmt.Errorf("parse rotation journal %q: %w", opts.JournalPath, err)
		}
		if journal.State != JournalStatePrepared {
			out = &journal
			return nil
		}
		cur := currentGenerationName(opts.DeviceCertsDir)
		// Preserve any superseding generation installed outside this abandoned transaction.
		if cur != "" && cur != journal.Generation && cur != journal.PreviousGeneration {
			journal.State = JournalStateRollbackCompleted
			journal.ProbeBootID = ""
			journal.LastError = fmt.Sprintf("superseded abandoned PREPARED rotation %q; preserving active generation %q", journal.Generation, cur)
			journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
			if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
				return err
			}
			out = &journal
			recovered = true
			return nil
		}
		if strings.TrimSpace(journal.PreviousGeneration) == "" {
			out = &journal
			return fmt.Errorf("cannot recover abandoned PREPARED rotation %q: previous_generation is empty", journal.Generation)
		}
		if err := rollbackToGeneration(opts.DeviceCertsDir, journal.PreviousGeneration); err != nil {
			out = &journal
			return fmt.Errorf("recover abandoned PREPARED rotation %q to %q: %w", journal.Generation, journal.PreviousGeneration, err)
		}
		journal.State = JournalStateRollbackCompleted
		journal.ProbeBootID = ""
		journal.LastError = fmt.Sprintf("recovered abandoned PREPARED rotation %q back to %q", journal.Generation, journal.PreviousGeneration)
		journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
		if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
			out = &journal
			return err
		}
		out = &journal
		recovered = true
		return nil
	})
	return out, recovered, lockErr
}

func authorizeRenewalBoot(ctx context.Context, opts RenewalOptions, expectedExecID string) (*BootPKI2Context, error) {
	readBootID := func() (string, error) {
		bid := firstNonEmpty(opts.LiveBootID, ReadLiveBootID())
		if bid == "" {
			return "", errors.New("unable to read live kernel boot_id")
		}
		return bid, nil
	}
	bootCtx, _, err := validateCurrentAuthorization(ctx, LifecycleOptions{
		BootContextPath:    opts.BootContextPath,
		LocalStatePath:     opts.LocalStatePath,
		RebootRequiredPath: opts.RebootRequiredPath,
		ReadBootID:         readBootID,
	}, expectedExecID)
	return bootCtx, err
}

func ensureNotResetting(rebootRequiredPath, prefix string) error {
	if strings.TrimSpace(rebootRequiredPath) == "" {
		return nil
	}
	if _, statErr := os.Stat(rebootRequiredPath); statErr == nil {
		return fmt.Errorf("%s: reset/reboot marker %q is present", prefix, rebootRequiredPath)
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("%s: stat reboot marker %q: %w", prefix, rebootRequiredPath, statErr)
	}
	return nil
}

// ReadLiveBootID returns the trimmed Linux kernel boot_id, or empty string if unavailable.
func ReadLiveBootID() string {
	bid, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(bid))
}

// ResumePendingRotationProbes re-runs Probe 1 and Probe 2 for an unresolved same-boot
// FILES_INSTALLED rotation (e.g. after a transient controller outage) without re-enrolling.
// It refuses to resume if the boot_id changed (leaving cold-boot rollback to lifecycle) or if
// the active symlink no longer points at journal.Generation.
func ResumePendingRotationProbes(ctx context.Context, opts RenewalOptions) (*RotationJournal, error) {
	opts = opts.withDefaults()
	var missingProbes []string
	if opts.ProbeUCentral == nil {
		missingProbes = append(missingProbes, "ProbeUCentral")
	}
	if opts.ProbeGuestReadiness == nil {
		missingProbes = append(missingProbes, "ProbeGuestReadiness")
	}
	if len(missingProbes) > 0 {
		return nil, fmt.Errorf("missing mandatory consumer probes (%s); refusing to resume rotation", strings.Join(missingProbes, ", "))
	}
	if err := ensureNotResetting(opts.RebootRequiredPath, "rotation resume aborted"); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(opts.JournalPath)
	if err != nil {
		return nil, fmt.Errorf("read rotation journal %q: %w", opts.JournalPath, err)
	}
	var journal RotationJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return nil, fmt.Errorf("parse rotation journal %q: %w", opts.JournalPath, err)
	}
	if journal.State != JournalStateFilesInstalled {
		return &journal, fmt.Errorf("cannot resume rotation in state %q (expected %s)", journal.State, JournalStateFilesInstalled)
	}
	liveBootID := firstNonEmpty(opts.LiveBootID, ReadLiveBootID())
	if liveBootID == "" || journal.ProbeBootID == "" || journal.ProbeBootID != liveBootID {
		return &journal, fmt.Errorf("cannot resume rotation for generation %q: journal probe_boot_id %q does not match live boot_id %q", journal.Generation, journal.ProbeBootID, liveBootID)
	}

	// Check for obsolete pending generation (e.g. lifecycle already installed a newer generation)
	// or an expired active certificate BEFORE resuming probes.
	cur := currentGenerationName(opts.DeviceCertsDir)
	if cur != "" && journal.Generation != "" && cur != journal.Generation {
		var expExpired bool
		if exp, expErr := CheckOperationalExpiry(opts.DeviceCertsDir, opts.HostEnvironment, opts.Now().UTC()); expErr == nil && exp.Remaining <= 0 {
			expExpired = true
		}
		if recErr := withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
			if rErr := ensureNotResetting(opts.RebootRequiredPath, "obsolete journal reconcile aborted"); rErr != nil {
				return rErr
			}
			nowCur := currentGenerationName(opts.DeviceCertsDir)
			if nowCur == journal.Generation {
				return nil
			}
			journal.State = JournalStateRollbackCompleted
			journal.ProbeBootID = ""
			journal.LastError = fmt.Sprintf("superseded: active generation is %q, pending journal referenced %q", nowCur, journal.Generation)
			journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
			return saveRotationJournal(opts.JournalPath, journal)
		}); recErr != nil {
			return &journal, recErr
		}
		if journal.State == JournalStateRollbackCompleted {
			if expExpired {
				if hErr := RequestBirthReenrollmentOnExpiry(ctx, opts); hErr != nil {
					return &journal, hErr
				}
				return &journal, ErrPendingRotationExpiredToLifecycle
			}
			return &journal, ErrPendingRotationSuperseded
		}
		cur = currentGenerationName(opts.DeviceCertsDir)
	}
	if journal.Generation == "" || cur != journal.Generation {
		return &journal, fmt.Errorf("cannot resume rotation for generation %q: active generation is %q", journal.Generation, cur)
	}

	if exp, expErr := CheckOperationalExpiry(opts.DeviceCertsDir, opts.HostEnvironment, opts.Now().UTC()); expErr == nil && exp.Remaining <= 0 {
		if recErr := withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
			if rErr := ensureNotResetting(opts.RebootRequiredPath, "expired pending rotation reconcile aborted"); rErr != nil {
				return rErr
			}
			journal.State = JournalStateRollbackCompleted
			journal.ProbeBootID = ""
			journal.LastError = fmt.Sprintf("pending rotation certificate %q expired at %s; handed off to lifecycle Birth enrollment", journal.Generation, exp.NotAfter)
			journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
			return saveRotationJournal(opts.JournalPath, journal)
		}); recErr != nil {
			return &journal, recErr
		}
		if hErr := RequestBirthReenrollmentOnExpiry(ctx, opts); hErr != nil {
			return &journal, hErr
		}
		return &journal, ErrPendingRotationExpiredToLifecycle
	}
	return finalizeRotationProbes(ctx, opts, journal, journal.PreviousGeneration, journal.Generation)
}

func finalizeRotationProbes(ctx context.Context, opts RenewalOptions, journal RotationJournal, prevGen, targetGen string) (*RotationJournal, error) {
	// Phase 4: Dual-consumer probes (Probe 1: uCentral activation, Probe 2: host/VirtIO-FS readiness).
	if pErr := opts.ProbeUCentral(ctx, targetGen); pErr != nil {
		if errors.Is(pErr, ErrTransientProbeOutage) {
			// Transient outage invariant: keep FILES_INSTALLED and do NOT roll back valid certs.
			// Recheck reset marker and generation ownership under the lifecycle lock before writing
			// so a concurrent factory reset cannot have FILES_INSTALLED recreated after cleanup.
			jErr := withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
				if rErr := ensureNotResetting(opts.RebootRequiredPath, "rotation finalization aborted"); rErr != nil {
					return rErr
				}
				if cur := currentGenerationName(opts.DeviceCertsDir); targetGen != "" && cur != targetGen {
					return fmt.Errorf("rotation finalization aborted: active generation changed from %q to %q", targetGen, cur)
				}
				journal.LastError = pErr.Error()
				journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
				return saveRotationJournal(opts.JournalPath, journal)
			})
			if jErr != nil {
				fmt.Fprintf(os.Stderr, "pki2 renewal: failed to persist transient probe journal %q: %v\n", opts.JournalPath, jErr)
				return &journal, errors.Join(pErr, jErr)
			}
			return &journal, pErr
		}
		// Handshake rejection / revocation: immediate rollback to previous generation.
		return &journal, rollbackAndPersist(ctx, opts, &journal, prevGen, "probe 1", pErr)
	}

	certPath := filepath.Join(opts.DeviceCertsDir, "operational.pem")
	if gErr := opts.ProbeGuestReadiness(ctx, targetGen, certPath); gErr != nil {
		return &journal, rollbackAndPersist(ctx, opts, &journal, prevGen, "probe 2 guest readiness", gErr)
	}

	// Commit transition under lifecycle lock after rechecking reset marker and generation ownership.
	if err := withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
		if rErr := ensureNotResetting(opts.RebootRequiredPath, "rotation commit aborted"); rErr != nil {
			return rErr
		}
		if cur := currentGenerationName(opts.DeviceCertsDir); targetGen != "" && cur != targetGen {
			return fmt.Errorf("rotation commit aborted: active generation changed from %q to %q", targetGen, cur)
		}
		journal.State = JournalStateCommitted
		journal.ProbeBootID = ""
		journal.LastError = ""
		journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
		return saveRotationJournal(opts.JournalPath, journal)
	}); err != nil {
		fmt.Fprintf(os.Stderr, "pki2 renewal: failed to persist COMMITTED journal %q: %v\n", opts.JournalPath, err)
		return &journal, err
	}
	// Best-effort cleanup of superseded generations (including old key.pem) once COMMITTED.
	pruneOldGenerations(opts.LifecycleLockPath, opts.RebootRequiredPath, opts.DeviceCertsDir, targetGen)
	return &journal, nil
}

// pruneOldGenerations removes every generation directory under <deviceCertsDir>/generations
// except the active keepGen while holding LifecycleLockPath. Failures are logged and never
// fail an already-COMMITTED rotation.
func pruneOldGenerations(lockPath, rebootRequiredPath, deviceCertsDir, keepGen string) {
	if strings.TrimSpace(keepGen) == "" {
		return
	}
	lockErr := withAuthLock(lockPath, 10*time.Second, func() error {
		if rErr := ensureNotResetting(rebootRequiredPath, "skipping generation prune"); rErr != nil {
			return rErr
		}
		if cur := currentGenerationName(deviceCertsDir); cur != keepGen {
			return fmt.Errorf("skipping generation prune: active generation is %q, expected %q", cur, keepGen)
		}
		gensDir := filepath.Join(deviceCertsDir, "generations")
		entries, err := os.ReadDir(gensDir)
		if err != nil {
			return fmt.Errorf("read generations dir %q: %w", gensDir, err)
		}
		removedAny := false
		for _, entry := range entries {
			if !entry.IsDir() || entry.Name() == keepGen {
				continue
			}
			oldDir := filepath.Join(gensDir, entry.Name())
			if rmErr := os.RemoveAll(oldDir); rmErr != nil {
				fmt.Fprintf(os.Stderr, "pki2 renewal: WARNING failed to remove old generation %q: %v\n", oldDir, rmErr)
				continue
			}
			removedAny = true
		}
		if removedAny {
			if syncErr := syncDir(gensDir); syncErr != nil {
				fmt.Fprintf(os.Stderr, "pki2 renewal: WARNING failed to sync generations dir %q: %v\n", gensDir, syncErr)
			}
		}
		return nil
	})
	if lockErr != nil {
		fmt.Fprintf(os.Stderr, "pki2 renewal: WARNING generation prune skipped: %v\n", lockErr)
	}
}

func rollbackAndPersist(ctx context.Context, opts RenewalOptions, journal *RotationJournal, prevGen, label string, probeErr error) error {
	var rbErr, jErr error
	rolledBack := false
	lockErr := withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
		if rErr := ensureNotResetting(opts.RebootRequiredPath, "rollback aborted"); rErr != nil {
			rbErr = rErr
			return rErr
		}
		if cur := currentGenerationName(opts.DeviceCertsDir); journal.Generation != "" && cur != journal.Generation {
			rbErr = fmt.Errorf("refusing rollback of %q: active generation is now %q", journal.Generation, cur)
			fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR %s %v\n", label, rbErr)
			return rbErr
		}
		rbErr = rollbackToGeneration(opts.DeviceCertsDir, prevGen)
		if rbErr != nil {
			// Keep FILES_INSTALLED (recoverable state); never report ROLLBACK_COMPLETED if rollback failed.
			journal.State = JournalStateFilesInstalled
			journal.LastError = fmt.Sprintf("%s rollback failed (%v): %v", label, rbErr, probeErr)
			fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR %s rollback to %q failed: %v (probe error: %v)\n", label, prevGen, rbErr, probeErr)
		} else {
			rolledBack = true
			journal.State = JournalStateRollbackCompleted
			journal.ProbeBootID = ""
			journal.LastError = fmt.Sprintf("%s rollback: %v", label, probeErr)
			fmt.Fprintf(os.Stderr, "pki2 renewal: %s failed (%v); rolled back to %q\n", label, probeErr, prevGen)
		}
		journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
		if err := saveRotationJournal(opts.JournalPath, *journal); err != nil {
			jErr = fmt.Errorf("persist rotation journal %q: %w", opts.JournalPath, err)
			fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR %v\n", jErr)
		}
		return nil
	})
	var reqErr error
	if rolledBack && opts.RequestLifecycle != nil {
		if rErr := ensureNotResetting(opts.RebootRequiredPath, "skipping post-rollback lifecycle request"); rErr == nil {
			reconcileCtx := context.Background()
			if ctx != nil {
				reconcileCtx = context.WithoutCancel(ctx)
			}
			if reqErr = opts.RequestLifecycle(reconcileCtx); reqErr != nil {
				fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR post-rollback lifecycle reconciliation request failed: %v\n", reqErr)
			}
		}
	}
	return errors.Join(probeErr, lockErr, rbErr, jErr, reqErr)
}

// RecoverPendingRotation implements REQ-OLG-REN-07.3 cold-boot crash recovery:
// if a previous rotation was interrupted in PREPARED or FILES_INSTALLED, roll back to previous_generation.
func RecoverPendingRotation(journalPath, deviceCertsDir string, now time.Time) (*RotationJournal, error) {
	return recoverPendingRotationForBoot(journalPath, deviceCertsDir, "", now)
}

func recoverPendingRotationForBoot(journalPath, deviceCertsDir, liveBootID string, now time.Time) (*RotationJournal, error) {
	if strings.TrimSpace(journalPath) == "" {
		journalPath = DefaultJournalPath
	}
	if strings.TrimSpace(deviceCertsDir) == "" {
		deviceCertsDir = DefaultDeviceCertsDir
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var journal RotationJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return nil, fmt.Errorf("parse rotation journal %q: %w", journalPath, err)
	}
	if journal.State == JournalStatePrepared || journal.State == JournalStateFilesInstalled {
		// When called from lifecycle on the same boot as an active Probe 1/2 rotation,
		// do NOT roll back FILES_INSTALLED so lifecycle can authorize and start the new
		// generation for ProbeUCentral. A reboot (different boot_id) still rolls back.
		if liveBootID != "" && journal.State == JournalStateFilesInstalled &&
			journal.ProbeBootID != "" && journal.ProbeBootID == liveBootID {
			return &journal, nil
		}
		if strings.TrimSpace(journal.PreviousGeneration) == "" {
			return &journal, fmt.Errorf("cannot recover interrupted rotation in state %q: previous_generation is empty", journal.State)
		}
		if rbErr := rollbackToGeneration(deviceCertsDir, journal.PreviousGeneration); rbErr != nil {
			return &journal, rbErr
		}
		journal.State = JournalStateRollbackCompleted
		journal.LastError = "recovered interrupted rotation on startup"
		journal.UpdatedAt = now.UTC().Format(time.RFC3339)
		if err := saveRotationJournal(journalPath, journal); err != nil {
			return &journal, err
		}
	}
	return &journal, nil
}

func currentGenerationName(deviceCertsDir string) string {
	target, err := os.Readlink(filepath.Join(deviceCertsDir, "current"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

func rollbackToGeneration(deviceCertsDir, prevGen string) error {
	if strings.TrimSpace(prevGen) == "" {
		return errors.New("no previous generation recorded for rollback")
	}
	genDir := filepath.Join(deviceCertsDir, "generations", prevGen)
	if _, err := os.Stat(genDir); err != nil {
		return fmt.Errorf("previous generation %q missing: %w", genDir, err)
	}
	for _, name := range []string{"operational.pem", "operational.ca", "key.pem"} {
		if info, err := os.Stat(filepath.Join(genDir, name)); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("previous generation %q missing required file %q", genDir, name)
		}
	}
	currentLink := filepath.Join(deviceCertsDir, "current")
	tmpCurrent := currentLink + ".rollback.tmp"
	_ = os.Remove(tmpCurrent)
	if err := os.Symlink(filepath.Join("generations", prevGen), tmpCurrent); err != nil {
		return err
	}
	if err := os.Rename(tmpCurrent, currentLink); err != nil {
		_ = os.Remove(tmpCurrent)
		return err
	}
	return syncDir(deviceCertsDir)
}

func saveRotationJournal(path string, j RotationJournal) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(raw, '\n'), 0o644)
}

// PendingReenrollPersistError indicates EST returned HTTP 202 Accepted, but persisting
// the updated Retry-After deadline failed. Unwrap exposes only Cause so errors.As(err,
// &ESTPendingError) does NOT treat an unpersisted deadline as durably scheduled.
type PendingReenrollPersistError struct {
	Path       string
	NextPollAt time.Time
	RetryAfter time.Duration
	Cause      error
}

func (e *PendingReenrollPersistError) Error() string {
	return fmt.Sprintf("est: persist pending reenroll retry deadline %q (next_poll_at=%s): %v", e.Path, e.NextPollAt.UTC().Format(time.RFC3339), e.Cause)
}

func (e *PendingReenrollPersistError) Unwrap() error {
	return e.Cause
}

// reenrollOperationalDurable performs a single non-sleeping /simplereenroll attempt with
// durable HTTP 202 state persisted at pendingPath so delayed approvals (Retry-After exceeding
// the execution timeout) resume the exact same private key and CSR on subsequent runs.
func reenrollOperationalDurable(ctx context.Context, opts ESTClientOptions, pendingPath, lockPath, rebootRequiredPath string) (*ESTEnrollmentResult, error) {
	opts = opts.withDefaults()
	if strings.TrimSpace(pendingPath) == "" {
		pendingPath = filepath.Join(opts.DeviceCertsDir, PendingReenrollFileName)
	}

	pending, loadErr := loadPendingEnrollState(pendingPath)
	if loadErr != nil && !os.IsNotExist(loadErr) {
		return nil, fmt.Errorf("est: load pending reenroll state %q: %w", pendingPath, loadErr)
	}
	now := opts.Now().UTC()
	if pending != nil && strings.TrimSpace(pending.NextPollAt) != "" {
		if nextPoll, pErr := time.Parse(time.RFC3339, strings.TrimSpace(pending.NextPollAt)); pErr == nil && now.Before(nextPoll) {
			return nil, &ESTPendingError{
				RetryAfter: nextPoll.Sub(now),
				ReceivedAt: now,
				NextPollAt: nextPoll,
			}
		}
	}

	baseURL, err := ResolveESTBaseURL(opts.ESTURL, opts.HostConfigPath)
	if err != nil {
		return nil, err
	}
	birthCA, err := LoadCABundle(filepath.Join(opts.FactoryDir, "birth.ca"), opts.HostEnvironment)
	if err != nil {
		return nil, fmt.Errorf("est: load factory birth.ca: %w", err)
	}
	pinnedOpTrust, err := loadPinnedOperationalTrust(opts.OperationalCAPath, opts.HostEnvironment)
	if err != nil {
		return nil, fmt.Errorf("est: %w", err)
	}
	serialBytes, err := os.ReadFile(filepath.Join(opts.FactoryDir, "serial.txt"))
	if err != nil {
		return nil, fmt.Errorf("est: read factory serial.txt: %w", err)
	}
	serial, err := NormalizeSerial(string(serialBytes))
	if err != nil {
		return nil, fmt.Errorf("est: invalid factory serial: %w", err)
	}
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:        opts.FactoryDir,
		DeviceCertsDir:    opts.DeviceCertsDir,
		OperationalCAPath: opts.OperationalCAPath,
		HostEnvironment:   opts.HostEnvironment,
		Now:               now,
	}); err != nil {
		return nil, fmt.Errorf("est: active operational credentials failed validation: %w", err)
	}

	tlsCert, err := loadClientTLSCert(opts, true)
	if err != nil {
		return nil, err
	}
	serverRoots := buildESTServerTrustPool(birthCA)
	if opts.ExtraRootCAs != nil {
		serverRoots = opts.ExtraRootCAs
	}
	httpClient := &http.Client{
		Timeout:       opts.HTTPTimeout,
		CheckRedirect: rejectHTTPRedirect,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      serverRoots,
				Certificates: []tls.Certificate{tlsCert},
			},
		},
	}
	if !opts.SkipEgressCheck {
		if err := VerifyWANEgress(ctx, baseURL, httpClient, opts); err != nil {
			return nil, err
		}
	}

	deferCACerts := false
	caIntermediates, caErr := fetchCACerts(ctx, baseURL, httpClient)
	if caErr != nil {
		if !isESTAuthDenied(caErr) {
			return nil, caErr
		}
		deferCACerts = true
	}

	var opKey crypto.Signer
	var opKeyPEM []byte
	var csrB64 []byte
	var nextPending *PendingEnrollState
	if pending != nil && len(pending.PrivateKeyPEM) > 0 && len(pending.CSRB64) > 0 &&
		pending.ESTBaseURL == baseURL && (pending.Serial == "" || pending.Serial == serial) {
		if parsedKey, keyErr := ParsePrivateKeyPEM(pending.PrivateKeyPEM); keyErr == nil {
			opKey = parsedKey
			opKeyPEM = pending.PrivateKeyPEM
			csrB64 = pending.CSRB64
			nextPending = &PendingEnrollState{
				Serial:        serial,
				ESTBaseURL:    baseURL,
				PrivateKeyPEM: opKeyPEM,
				CSRB64:        csrB64,
				Attempt:       pending.Attempt + 1,
				CreatedAt:     pending.CreatedAt,
			}
		}
	}
	if opKey == nil {
		opKey, opKeyPEM, err = generateOperationalKey()
		if err != nil {
			return nil, err
		}
		csrB64, err = createPKCS10Base64(serial, opKey)
		if err != nil {
			return nil, err
		}
		nextPending = &PendingEnrollState{
			Serial:        serial,
			ESTBaseURL:    baseURL,
			PrivateKeyPEM: opKeyPEM,
			CSRB64:        csrB64,
			Attempt:       1,
			CreatedAt:     now.Format(time.RFC3339),
		}
	}

	// Persist candidate key and CSR BEFORE submitting /simplereenroll so a timeout, crash,
	// or delayed HTTP 202 approval resumes the exact same transaction.
	if saveErr := withAuthLock(lockPath, 10*time.Second, func() error {
		if rErr := ensureNotResetting(rebootRequiredPath, "reenroll aborted"); rErr != nil {
			return rErr
		}
		return savePendingEnrollState(pendingPath, nextPending)
	}); saveErr != nil {
		return nil, fmt.Errorf("est: persist pending reenroll key/CSR %q: %w", pendingPath, saveErr)
	}

	issuedCerts, err := postESTEnrollOnce(ctx, baseURL+"/simplereenroll", csrB64, httpClient, opts)
	if err != nil {
		var pendingErr *ESTPendingError
		if errors.As(err, &pendingErr) {
			nextPending.NextPollAt = pendingErr.NextPollAt.UTC().Format(time.RFC3339)
			if saveErr := withAuthLock(lockPath, 10*time.Second, func() error {
				if rErr := ensureNotResetting(rebootRequiredPath, "reenroll pending save aborted"); rErr != nil {
					return rErr
				}
				return savePendingEnrollState(pendingPath, nextPending)
			}); saveErr != nil {
				return nil, &PendingReenrollPersistError{
					Path:       pendingPath,
					NextPollAt: pendingErr.NextPollAt,
					RetryAfter: pendingErr.RetryAfter,
					Cause:      saveErr,
				}
			}
			return nil, pendingErr
		}
		var httpErr *ESTHTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode >= 400 && httpErr.StatusCode < 500 &&
			httpErr.StatusCode != http.StatusTooManyRequests && httpErr.StatusCode != http.StatusRequestTimeout {
			_ = os.Remove(pendingPath)
		}
		return nil, err
	}

	leaf, intermediates := splitLeafAndIntermediates(issuedCerts, serial, caIntermediates)
	if leaf == nil {
		_ = os.Remove(pendingPath)
		return nil, errors.New("est: reenrollment response did not contain a leaf end-entity certificate")
	}
	if deferCACerts {
		caIntermediates, err = fetchCACertsWithOperationalTLS(ctx, baseURL, serverRoots, opts.HTTPTimeout, leaf, intermediates, opKey)
		if err != nil {
			return nil, err
		}
		leaf, intermediates = splitLeafAndIntermediates(issuedCerts, serial, caIntermediates)
	}
	opTrust := pinnedOpTrust
	if opTrust == nil {
		opTrust, err = buildTrustBundleFromCerts(opts.HostEnvironment, caIntermediates, birthCA.Certificates)
		if err != nil {
			_ = os.Remove(pendingPath)
			return nil, fmt.Errorf("est: build operational trust from /cacerts: %w", err)
		}
	}
	if err := ValidateCredentials(CredentialValidationOptions{
		ValidationOptions: ValidationOptions{
			Profile:        ProfileOperational,
			Leaf:           leaf,
			Intermediates:  intermediates,
			Trust:          opTrust,
			ExpectedSerial: serial,
			Now:            opts.Now(),
		},
		PrivateKey: opKey,
	}); err != nil {
		_ = os.Remove(pendingPath)
		return nil, fmt.Errorf("est: issued operational certificate failed validation: %w", err)
	}

	var beforeActivate func(newGen string) error
	if opts.BeforeActivate != nil {
		beforeActivate = func(newGen string) error {
			return opts.BeforeActivate(serial, newGen)
		}
	}
	var activateFn func(newGen string, installFn func() error) error
	if opts.ActivateFn != nil {
		activateFn = func(newGen string, installFn func() error) error {
			return opts.ActivateFn(serial, newGen, installFn)
		}
	}
	opPEMPath, opCAPath, keyPEMPath, err := installOperationalCredentialsWithActivate(opts.DeviceCertsDir, leaf, intermediates, opKeyPEM, beforeActivate, activateFn)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(pendingPath)

	return &ESTEnrollmentResult{
		Serial:         serial,
		ESTBaseURL:     baseURL,
		Mode:           "reenroll",
		OperationalPEM: opPEMPath,
		OperationalCA:  opCAPath,
		PrivateKeyPath: keyPEMPath,
		NotBefore:      leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:       leaf.NotAfter.UTC().Format(time.RFC3339),
	}, nil
}

// RequestBirthReenrollmentOnExpiry routes an already-expired active operational certificate
// (remaining <= 0) back to lifecycle-controlled Birth-cert /simpleenroll instead of retrying
// /simplereenroll with an expired mTLS certificate. It checks the reset/reboot marker, removes
// any stale pending-reenroll.json so duplicate/obsolete HTTP 202 state cannot linger, and
// requests olg-pki2.service reconciliation (preserving factory verification, authorization,
// reset, and retry checks).
func RequestBirthReenrollmentOnExpiry(ctx context.Context, opts RenewalOptions) error {
	opts = opts.withDefaults()
	if strings.TrimSpace(opts.RebootRequiredPath) != "" {
		if _, statErr := os.Stat(opts.RebootRequiredPath); statErr == nil {
			return fmt.Errorf("expired-cert recovery aborted: reset/reboot marker %q is present", opts.RebootRequiredPath)
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("expired-cert recovery aborted: stat reboot marker %q: %w", opts.RebootRequiredPath, statErr)
		}
	}
	if err := os.Remove(opts.PendingReenrollPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale pending reenroll state %q: %w", opts.PendingReenrollPath, err)
	}
	if opts.RequestLifecycle != nil {
		if err := opts.RequestLifecycle(ctx); err != nil {
			return fmt.Errorf("request olg-pki2.service reconciliation: %w", err)
		}
	}
	return nil
}
