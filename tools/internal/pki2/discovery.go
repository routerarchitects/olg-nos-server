package pki2

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

var errDiscoveryDeferredByLifecycle = errors.New("discovery deferred: lifecycle authorization not ready")
var errDiscoveryDeferredForStart = fmt.Errorf("%w: ucentral-client is not running; requested lifecycle reconciliation", errDiscoveryDeferredByLifecycle)

func isDHCPDiscoveryCandidate(c *DiscoveryCandidate) bool {
	return c != nil && (c.Source == "dhcp_option_138" || c.Source == "dhcp_option_224")
}

// DiscoveryState represents the 5-state Cloud Discovery FSM (REQ-DISC-01).
type DiscoveryState string

const (
	DiscoveryStateDiscover   DiscoveryState = "DISCOVER"
	DiscoveryStateValidating DiscoveryState = "VALIDATING"
	DiscoveryStateOnline     DiscoveryState = "ONLINE"
	DiscoveryStateOffline    DiscoveryState = "OFFLINE"
	DiscoveryStateOrphan     DiscoveryState = "ORPHAN"
)

const (
	DefaultDiscoveryStatePath  = "/run/olg/discovery.state.json"
	DefaultDiscoveryCredsPath  = "/etc/olg/client/discovery.creds"
	DefaultNATSServerURL       = "tls://127.0.0.1:4222"
	DefaultNATSCAPath          = "/opt/olg/config/certs/ca.crt"
	DefaultFlashGatewayPath    = "/etc/olg/gateway.flash"
	DefaultImageDetailsPath    = "/etc/olg/image_details.json"
	DefaultLocalControllerFQDN = "openwifi.wlan.local:15002"
	DefaultUCentralPort        = "15002"
	DefaultClientConfigPath    = "/etc/olg/client/config.json"
	DefaultDiscoveryBucket     = "discovery_state"
	DefaultDiscoveryLeaseKey   = "wan_dhcp"
	DefaultValidateTimeout     = 120 * time.Second
	DefaultOfflineTimeout      = 4 * time.Hour
	DefaultCDSBackoffBase      = 30 * time.Second
	DefaultCDSBackoffMax       = 120 * time.Second
)

// WANDHCPLease mirrors the JSON payload published by vyos-nats-agent to NATS KV `discovery_state.wan_dhcp`.
type WANDHCPLease struct {
	EventType   string `json:"event_type"`
	LeaseIP     string `json:"lease_ip"`
	LeaseExpiry int64  `json:"lease_expiry"`
	Option138   string `json:"option_138,omitempty"`
	Option224   string `json:"option_224,omitempty"`
	Timestamp   int64  `json:"timestamp"`
}

// PendingDiscoveryEndpoint retains a newly selected controller endpoint separately from
// active client config.json while ucentral-client is stopped or awaiting lifecycle authorization.
type PendingDiscoveryEndpoint struct {
	Source      string `json:"source"`
	Endpoint    string `json:"endpoint"`
	URL         string `json:"url"`
	ServerName  string `json:"server_name"`
	BootID      string `json:"boot_id,omitempty"`
	ExecutionID string `json:"execution_id,omitempty"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
	UpdatedAt   string `json:"updated_at"`
}

func savePendingDiscoveryEndpoint(path string, rec PendingDiscoveryEndpoint) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(data, '\n'), 0o600)
}

func clearPendingDiscoveryEndpoint(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	_ = os.Remove(path)
}

func applyValidPendingDiscoveryEndpoint(pendingPath, clientConfigPath, bootID, executionID string, now time.Time) (bool, error) {
	if strings.TrimSpace(pendingPath) == "" || strings.TrimSpace(clientConfigPath) == "" {
		return false, nil
	}
	raw, err := readSafeRegularJSONFile(pendingPath)
	if err != nil {
		if !os.IsNotExist(err) {
			_ = os.Remove(pendingPath)
		}
		return false, nil
	}
	var rec PendingDiscoveryEndpoint
	if err := json.Unmarshal(raw, &rec); err != nil {
		_ = os.Remove(pendingPath)
		return false, err
	}
	if rec.BootID != "" && bootID != "" && rec.BootID != bootID {
		_ = os.Remove(pendingPath)
		return false, nil
	}
	if rec.ExecutionID != "" && executionID != "" && rec.ExecutionID != executionID {
		_ = os.Remove(pendingPath)
		return false, nil
	}
	if rec.ExpiresAt > 0 && now.Unix() >= rec.ExpiresAt {
		_ = os.Remove(pendingPath)
		return false, nil
	}
	targetURL, hostName, err := normalizeCandidateURL(rec.URL)
	if err != nil {
		_ = os.Remove(pendingPath)
		return false, err
	}
	cfgRaw, err := os.ReadFile(clientConfigPath)
	if err != nil {
		return false, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		return false, err
	}
	cloudMap, ok := cfg["cloud"].(map[string]any)
	if !ok {
		cloudMap = map[string]any{}
		cfg["cloud"] = cloudMap
	}
	tlsMap, ok := cloudMap["tls"].(map[string]any)
	if !ok {
		tlsMap = map[string]any{}
		cloudMap["tls"] = tlsMap
	}
	cloudMap["url"] = targetURL
	tlsMap["server_name"] = hostName
	updated, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return false, err
	}
	if err := writeAtomicFile(clientConfigPath, append(updated, '\n'), 0o600); err != nil {
		return false, err
	}
	return true, nil
}

// DiscoveryCandidate describes a resolved controller candidate.
type DiscoveryCandidate struct {
	Source      string `json:"source"`
	Endpoint    string `json:"endpoint"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
	ExecutionID string `json:"execution_id,omitempty"`
	HandoffAt   string `json:"handoff_at,omitempty"`
}

type discoveryWithdrawal struct {
	Targets    []DiscoveryCandidate `json:"targets"`
	ObservedAt time.Time            `json:"observed_at"`
}

// DiscoveryStateRecord persists the Phase 5 FSM state to discovery.state.json.
type DiscoveryStateRecord struct {
	State               DiscoveryState       `json:"state"`
	Candidate           *DiscoveryCandidate  `json:"candidate,omitempty"`
	AppliedCandidate    *DiscoveryCandidate  `json:"applied_candidate,omitempty"`
	DeferredCandidate   *DiscoveryCandidate  `json:"deferred_candidate,omitempty"`
	LastError           string               `json:"last_error,omitempty"`
	ESTBootstrapPending bool                 `json:"est_bootstrap_pending,omitempty"`
	ValidatingSince     string               `json:"validating_since,omitempty"`
	OfflineSince        string               `json:"offline_since,omitempty"`
	LastLeaseOption138  string               `json:"last_lease_option_138,omitempty"`
	LastLeaseOption224  string               `json:"last_lease_option_224,omitempty"`
	LastLeaseIP         string               `json:"last_lease_ip,omitempty"`
	LastLeaseExpiry     int64                `json:"last_lease_expiry,omitempty"`
	Withdrawal          *discoveryWithdrawal `json:"withdrawal,omitempty"`
	PendingClear        bool                 `json:"pending_clear,omitempty"`
	CDSFailures         int                  `json:"cds_failures,omitempty"`
	CDSNextRetryAt      string               `json:"cds_next_retry_at,omitempty"`
	AttemptedCandidates []string             `json:"attempted_candidates,omitempty"`
	UpdatedAt           string               `json:"updated_at"`
}

// DiscoveryOptions configures Phase 5 cloud discovery and FSM execution.
type DiscoveryOptions struct {
	Serial                     string
	HostEnvironment            string
	DiscoveryStatePath         string
	NATSServerURL              string
	DiscoveryCredsPath         string
	NATSCAPath                 string
	FlashGatewayPath           string
	ImageDetailsPath           string
	LocalFQDN                  string
	CDSBaseURL                 string
	DeviceCertsDir             string
	FactoryDir                 string
	OperationalCAPath          string
	ClientConfigPath           string
	PendingEndpointPath        string
	LifecycleLockPath          string
	ComposeFile                string
	ValidateTimeout            time.Duration
	OfflineTimeout             time.Duration
	ExtraRootCAs               *x509.CertPool
	Now                        func() time.Time
	CDSJitter                  func(base time.Duration) time.Duration
	DNSResolver                func(ctx context.Context, host string) ([]string, error)
	ReadDHCPLease              func(ctx context.Context) (*WANDHCPLease, error)
	VerifyOperationalCreds     func(now time.Time) error
	QueryCDS                   func(ctx context.Context, serial string) (string, error)
	ApplyCandidate             func(ctx context.Context, candidate DiscoveryCandidate) error
	ClearCandidate             func(ctx context.Context) error
	ClearCandidateForEndpoint  func(ctx context.Context, expectedURL string) error
	ClearCandidateForEndpoints func(ctx context.Context, expectedURLs []string) error
	CheckControllerOnline      func(ctx context.Context, candidate DiscoveryCandidate) (bool, error)
	withdrawalLockTimeout      time.Duration
	removePendingEndpoint      func(string) error
	stopWithdrawnController    func(context.Context, string) error
}

func (o DiscoveryOptions) withDefaults() DiscoveryOptions {
	if strings.TrimSpace(o.DiscoveryStatePath) == "" {
		o.DiscoveryStatePath = DefaultDiscoveryStatePath
	}
	if strings.TrimSpace(o.NATSServerURL) == "" {
		o.NATSServerURL = DefaultNATSServerURL
	}
	if strings.TrimSpace(o.DiscoveryCredsPath) == "" {
		o.DiscoveryCredsPath = DefaultDiscoveryCredsPath
	}
	if strings.TrimSpace(o.NATSCAPath) == "" {
		o.NATSCAPath = DefaultNATSCAPath
	}
	if strings.TrimSpace(o.FlashGatewayPath) == "" {
		o.FlashGatewayPath = DefaultFlashGatewayPath
	}
	if strings.TrimSpace(o.ImageDetailsPath) == "" {
		o.ImageDetailsPath = DefaultImageDetailsPath
	}
	if strings.TrimSpace(o.LocalFQDN) == "" {
		o.LocalFQDN = DefaultLocalControllerFQDN
	}
	if strings.TrimSpace(o.DeviceCertsDir) == "" {
		o.DeviceCertsDir = DefaultDeviceCertsDir
	}
	if strings.TrimSpace(o.FactoryDir) == "" {
		o.FactoryDir = DefaultFactoryDir
	}
	if strings.TrimSpace(o.ClientConfigPath) == "" {
		o.ClientConfigPath = DefaultClientConfigPath
	}
	if strings.TrimSpace(o.PendingEndpointPath) == "" {
		o.PendingEndpointPath = DefaultPendingEndpointPath
	}
	if strings.TrimSpace(o.LifecycleLockPath) == "" {
		o.LifecycleLockPath = DefaultLifecycleLockPath
	}
	if strings.TrimSpace(o.ComposeFile) == "" {
		o.ComposeFile = DefaultComposeFilePath
	}
	if o.withdrawalLockTimeout <= 0 {
		o.withdrawalLockTimeout = 10 * time.Second
	}
	if o.removePendingEndpoint == nil {
		o.removePendingEndpoint = os.Remove
	}
	if o.stopWithdrawnController == nil {
		o.stopWithdrawnController = stopWithdrawnUCentral
	}
	if o.ValidateTimeout <= 0 {
		o.ValidateTimeout = DefaultValidateTimeout
	}
	if o.OfflineTimeout <= 0 {
		o.OfflineTimeout = DefaultOfflineTimeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.DNSResolver == nil {
		o.DNSResolver = func(ctx context.Context, host string) ([]string, error) {
			return net.DefaultResolver.LookupHost(ctx, host)
		}
	}
	if o.ReadDHCPLease == nil {
		o.ReadDHCPLease = func(ctx context.Context) (*WANDHCPLease, error) {
			return FetchNATSBufferedDHCPLease(ctx, o.NATSServerURL, o.DiscoveryCredsPath, o.NATSCAPath)
		}
	}
	if o.VerifyOperationalCreds == nil {
		o.VerifyOperationalCreds = func(now time.Time) error {
			res, err := VerifyOperationalCredentials(OperationalVerificationOptions{
				FactoryDir:        o.FactoryDir,
				DeviceCertsDir:    o.DeviceCertsDir,
				OperationalCAPath: o.OperationalCAPath,
				HostEnvironment:   Environment(o.HostEnvironment),
				Now:               now,
			})
			if err != nil {
				return err
			}
			if strings.TrimSpace(o.Serial) != "" && res != nil && !strings.EqualFold(strings.TrimSpace(res.Serial), strings.TrimSpace(o.Serial)) {
				return fmt.Errorf("operational cert serial %q does not match %q", res.Serial, o.Serial)
			}
			return nil
		}
	}
	if o.QueryCDS == nil {
		o.QueryCDS = func(ctx context.Context, serial string) (string, error) {
			return queryCDSWithOperationalMTLS(ctx, o, serial)
		}
	}
	return o
}

// ValidateWANDHCPLease enforces REQ-OLG-DISC-05.1 lease lifecycle and freshness checks.
func ValidateWANDHCPLease(lease *WANDHCPLease, now time.Time) error {
	if lease == nil {
		return errors.New("discovery: dhcp lease is nil")
	}
	switch strings.ToUpper(strings.TrimSpace(lease.EventType)) {
	case "BOUND", "RENEW", "REBIND":
	case "EXPIRE", "RELEASE":
		return fmt.Errorf("discovery: dhcp lease released/expired (%s)", lease.EventType)
	default:
		return fmt.Errorf("discovery: unsupported dhcp event_type %q", lease.EventType)
	}
	if lease.Timestamp <= 0 || lease.LeaseExpiry <= 0 {
		return errors.New("discovery: dhcp lease missing timestamp or lease_expiry")
	}
	nowUnix := now.UTC().Unix()
	if nowUnix < lease.Timestamp || nowUnix >= lease.LeaseExpiry {
		return fmt.Errorf("discovery: dhcp lease stale or expired (now=%d, ts=%d, expiry=%d)", nowUnix, lease.Timestamp, lease.LeaseExpiry)
	}
	return nil
}

// FetchNATSBufferedDHCPLease reads `wan_dhcp` from the `discovery_state` NATS JetStream KV bucket.
func FetchNATSBufferedDHCPLease(ctx context.Context, serverURL, credsPath, caPath string) (*WANDHCPLease, error) {
	opts := []nats.Option{
		nats.UserCredentials(credsPath),
		nats.Timeout(5 * time.Second),
	}
	if strings.TrimSpace(caPath) != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read NATS CA %q: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse NATS CA %q", caPath)
		}
		opts = append(opts, nats.Secure(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	}
	nc, err := nats.Connect(serverURL, opts...)
	if err != nil {
		return nil, fmt.Errorf("connect NATS %s: %w", serverURL, err)
	}
	defer nc.Close()

	js, err := jetstream.New(nc)
	if err != nil {
		return nil, fmt.Errorf("init jetstream: %w", err)
	}
	kv, err := js.KeyValue(ctx, DefaultDiscoveryBucket)
	if err != nil {
		return nil, fmt.Errorf("open KV bucket %s: %w", DefaultDiscoveryBucket, err)
	}
	entry, err := kv.Get(ctx, DefaultDiscoveryLeaseKey)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("get %s.%s: %w", DefaultDiscoveryBucket, DefaultDiscoveryLeaseKey, err)
	}
	var lease WANDHCPLease
	if err := json.Unmarshal(entry.Value(), &lease); err != nil {
		return nil, fmt.Errorf("decode %s.%s: %w", DefaultDiscoveryBucket, DefaultDiscoveryLeaseKey, err)
	}
	return &lease, nil
}

// ValidateEndpointTLSConfig enforces strict TLS 1.2+ certificate and hostname/IP SAN verification.
func ValidateEndpointTLSConfig(candidate DiscoveryCandidate, serverCAs *x509.CertPool) (*tls.Config, error) {
	_, host, err := normalizeCandidateURL(candidate.Endpoint)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		RootCAs:    serverCAs,
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}, nil
}

// ResolveDiscoveryCandidates evaluates discovery sources in strict REQ-DISC-02 / REQ-OLG-DISC-05.2 priority.
func ResolveDiscoveryCandidates(ctx context.Context, opts DiscoveryOptions) ([]DiscoveryCandidate, bool, *WANDHCPLease, error) {
	cands, estPending, lease, _, err := resolveDiscoveryCandidatesWithLeaseStatus(ctx, opts, true)
	return cands, estPending, lease, err
}

func resolveDiscoveryCandidatesWithLeaseStatus(ctx context.Context, opts DiscoveryOptions, includeCDS bool) ([]DiscoveryCandidate, bool, *WANDHCPLease, error, error) {
	opts = opts.withDefaults()
	now := opts.Now().UTC()
	var candidates []DiscoveryCandidate
	var validLease *WANDHCPLease
	var leaseReadErr error

	appendIfValid := func(c DiscoveryCandidate) {
		normalized, _, err := normalizeCandidateURL(c.Endpoint)
		if err != nil {
			return
		}
		c.Endpoint = normalized
		candidates = append(candidates, c)
	}

	// 1. DHCP Options 224 / 138 via NATS KV discovery_state.
	// Distinguish valid active lease, confirmed absence/withdrawal/expiry (leaseReadErr==nil, validLease==nil),
	// and transient KV read failure (leaseReadErr!=nil).
	lease, rErr := opts.ReadDHCPLease(ctx)
	if rErr != nil {
		leaseReadErr = rErr
	} else if lease != nil && ValidateWANDHCPLease(lease, now) == nil {
		validLease = lease
		if ep := strings.TrimSpace(lease.Option224); ep != "" {
			appendIfValid(DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: ep, ExpiresAt: lease.LeaseExpiry})
		}
		if raw138 := strings.TrimSpace(lease.Option138); raw138 != "" {
			for _, ep := range parseOption138Endpoints(raw138) {
				appendIfValid(DiscoveryCandidate{Source: "dhcp_option_138", Endpoint: ep, ExpiresAt: lease.LeaseExpiry})
			}
		}
	}

	// 2. Static Flash Gateway (/etc/olg/gateway.flash or cloud_gateway_url in image_details.json).
	if ep := readStaticFlashGateway(opts.FlashGatewayPath, opts.ImageDetailsPath); ep != "" {
		appendIfValid(DiscoveryCandidate{Source: "flash_gateway", Endpoint: ep})
	}

	// 3. Standard Local FQDN (openwifi.wlan.local:15002).
	if fqdn := strings.TrimSpace(opts.LocalFQDN); fqdn != "" {
		if _, host, err := normalizeCandidateURL(fqdn); err == nil {
			if addrs, err := opts.DNSResolver(ctx, host); err == nil && len(addrs) > 0 {
				appendIfValid(DiscoveryCandidate{Source: "local_fqdn", Endpoint: fqdn})
			}
		}
	}

	// 4. Cloud Discovery Service (CDS) Redirector — strictly gated on valid operational credentials.
	if !includeCDS {
		return candidates, false, validLease, leaseReadErr, nil
	}
	if err := opts.VerifyOperationalCreds(now); err != nil {
		// EST_BOOTSTRAP_PENDING: operational credentials absent/invalid; block CDS queries completely.
		return candidates, true, validLease, leaseReadErr, nil
	}

	if cdsEP, err := opts.QueryCDS(ctx, opts.Serial); err != nil {
		return candidates, false, validLease, leaseReadErr, fmt.Errorf("CDS query failed: %w", err)
	} else if strings.TrimSpace(cdsEP) != "" {
		appendIfValid(DiscoveryCandidate{Source: "cds", Endpoint: strings.TrimSpace(cdsEP)})
	}
	return candidates, false, validLease, leaseReadErr, nil
}

// StepDiscoveryFSM advances the 5-state discovery FSM by one step and persists discovery.state.json.
func StepDiscoveryFSM(ctx context.Context, opts DiscoveryOptions, rec *DiscoveryStateRecord) (*DiscoveryStateRecord, error) {
	opts = opts.withDefaults()
	now := opts.Now().UTC()
	if rec == nil {
		rec = &DiscoveryStateRecord{State: DiscoveryStateDiscover}
	}
	next := *rec
	next.UpdatedAt = now.Format(time.RFC3339)

	// Resolve local candidates only first so healthy ONLINE/VALIDATING/local-selected states
	// never hammer CDS every poll tick. CDS is queried lazily only in DISCOVER/ORPHAN after all
	// higher-priority local candidates are absent or exhausted.
	candidates, estPending, lease, leaseReadErr, err := resolveDiscoveryCandidatesWithLeaseStatus(ctx, opts, false)
	next.ESTBootstrapPending = estPending
	if err != nil {
		next.LastError = err.Error()
	}

	isDHCPCandidate := isDHCPDiscoveryCandidate

	recordWithdrawal := func() {
		if next.Withdrawal == nil {
			withdrawal := &discoveryWithdrawal{ObservedAt: now}
			for _, c := range []*DiscoveryCandidate{rec.DeferredCandidate, rec.AppliedCandidate, rec.Candidate} {
				if !isDHCPCandidate(c) {
					continue
				}
				target := *c
				if target.ExpiresAt == 0 && target.HandoffAt == "" {
					target.ExpiresAt = rec.LastLeaseExpiry
				}
				if !slices.Contains(withdrawal.Targets, target) {
					withdrawal.Targets = append(withdrawal.Targets, target)
				}
			}
			if len(withdrawal.Targets) == 0 && rec.LastLeaseExpiry > 0 {
				// Older discovery state may have lease history without a tracked handoff.
				for _, endpoint := range parseOption138Endpoints(rec.LastLeaseOption138) {
					withdrawal.Targets = append(withdrawal.Targets, DiscoveryCandidate{
						Source: "dhcp_option_138", Endpoint: endpoint, ExpiresAt: rec.LastLeaseExpiry,
					})
				}
				if endpoint := strings.TrimSpace(rec.LastLeaseOption224); endpoint != "" {
					withdrawal.Targets = append(withdrawal.Targets, DiscoveryCandidate{
						Source: "dhcp_option_224", Endpoint: endpoint, ExpiresAt: rec.LastLeaseExpiry,
					})
				}
			}
			if len(withdrawal.Targets) == 0 {
				return
			}
			next.Withdrawal = withdrawal
		}
		next.PendingClear = true
		next.State = DiscoveryStateDiscover
		next.Candidate = nil
		next.OfflineSince = ""
		next.ValidatingSince = ""
		next.AttemptedCandidates = nil
	}

	leaseWithdrawn := false
	clearLeaseHistory := func() {
		next.LastLeaseOption138 = ""
		next.LastLeaseOption224 = ""
		next.LastLeaseIP = ""
		next.LastLeaseExpiry = 0
	}
	purgeActiveDHCP := func() {
		leaseWithdrawn = true
		recordWithdrawal()
		if next.Withdrawal == nil {
			clearLeaseHistory()
		}
	}

	// Detect changed DHCP Option 138/224 endpoint, same-IP renewal omission, IP change,
	// transient KV read errors, or confirmed withdrawal/expiry.
	if lease != nil {
		opt138 := strings.TrimSpace(lease.Option138)
		opt224 := strings.TrimSpace(lease.Option224)
		leaseIP := strings.TrimSpace(lease.LeaseIP)
		isRenewal := lease.EventType == "RENEW" || lease.EventType == "REBIND"
		sameIP := rec.LastLeaseIP != "" && leaseIP != "" && leaseIP == rec.LastLeaseIP
		ipChanged := rec.LastLeaseIP != "" && leaseIP != rec.LastLeaseIP
		activeIsDHCP := isDHCPCandidate(next.Candidate) || isDHCPCandidate(next.AppliedCandidate)

		next.LastLeaseExpiry = lease.LeaseExpiry
		next.LastLeaseIP = leaseIP

		if isRenewal && sameIP && opt138 == "" && opt224 == "" && activeIsDHCP {
			// Same-IP RENEW/REBIND omitting both Options 224 and 138 (e.g. unicast renewal
			// bypassing the DHCP relay): retain the active DHCP candidate, health monitoring,
			// and OFFLINE timer without config rewrite, restart, or CDS lookup.
		} else if ipChanged || opt138 != rec.LastLeaseOption138 || opt224 != rec.LastLeaseOption224 {
			if activeIsDHCP && ipChanged {
				recordWithdrawal()
			}
			next.LastLeaseOption138 = opt138
			next.LastLeaseOption224 = opt224
			next.AttemptedCandidates = nil
			if next.State == DiscoveryStateValidating || next.State == DiscoveryStateOnline || next.State == DiscoveryStateOffline {
				next.State = DiscoveryStateDiscover
				next.Candidate = nil
				next.OfflineSince = ""
				next.ValidatingSince = ""
			}
		}
	} else if leaseReadErr != nil {
		// Transient NATS KV read error: retain the active DHCP lease until its original expiry
		// without extending LastLeaseExpiry. Account for DeferredCandidate.ExpiresAt when the
		// daemon restarted between the handoff write and the FSM state write.
		effectiveExpiry := rec.LastLeaseExpiry
		if effectiveExpiry == 0 && isDHCPCandidate(rec.DeferredCandidate) {
			effectiveExpiry = rec.DeferredCandidate.ExpiresAt
		}
		if effectiveExpiry > 0 && now.Unix() >= effectiveExpiry {
			purgeActiveDHCP()
		} else if next.LastError == "" {
			next.LastError = fmt.Sprintf("transient DHCP KV read error (retaining active lease): %v", leaseReadErr)
		}
	} else if rec.LastLeaseOption138 != "" || rec.LastLeaseOption224 != "" || rec.LastLeaseExpiry != 0 || isDHCPCandidate(rec.DeferredCandidate) {
		// Confirmed withdrawal (EXPIRE/RELEASE), missing key, or expired lease: purge DHCP candidate.
		purgeActiveDHCP()
	}

	if rec.PendingClear && next.Withdrawal == nil {
		recordWithdrawal()
	}
	if next.Withdrawal != nil {
		next.State = DiscoveryStateDiscover
		// Save the withdrawn identities before cancellation or replacement can change the live state.
		if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
			return &next, fmt.Errorf("save DHCP withdrawal: %w", saveErr)
		}
	}

	cleanup := func(clearActive bool) error {
		if next.Withdrawal == nil {
			return nil
		}
		if cleanupErr := reconcileDiscoveryWithdrawal(ctx, opts, next.Withdrawal, clearActive); cleanupErr != nil {
			next.LastError = fmt.Sprintf("clean up withdrawn DHCP controller: %v", cleanupErr)
			if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
				return errors.Join(cleanupErr, fmt.Errorf("save discovery state: %w", saveErr))
			}
			return fmt.Errorf("clean up withdrawn DHCP controller: %w", cleanupErr)
		}
		if leaseWithdrawn {
			clearLeaseHistory()
		}
		if clearActive {
			next.PendingClear = false
			if withdrawnCandidate(next.Withdrawal, next.AppliedCandidate) {
				next.AppliedCandidate = nil
			}
			if withdrawnCandidate(next.Withdrawal, next.DeferredCandidate) {
				next.DeferredCandidate = nil
			}
			next.Withdrawal = nil
		}
		return nil
	}

	switch next.State {
	case DiscoveryStateDiscover, DiscoveryStateOrphan:
		// Check whether any local candidate has not yet been attempted in this cycle.
		hasUnattemptedLocal := false
		if len(candidates) > 0 {
			seen := make(map[string]struct{}, len(next.AttemptedCandidates))
			for _, k := range next.AttemptedCandidates {
				seen[k] = struct{}{}
			}
			for _, c := range candidates {
				if _, ok := seen[candidateKey(c)]; !ok {
					hasUnattemptedLocal = true
					break
				}
			}
		}
		if !hasUnattemptedLocal {
			if vErr := opts.VerifyOperationalCreds(now); vErr != nil {
				estPending = true
				next.ESTBootstrapPending = true
			} else if cdsBackoffActive(next.CDSNextRetryAt, now) {
				err = fmt.Errorf("CDS backoff active until %s", next.CDSNextRetryAt)
				next.LastError = err.Error()
			} else if cdsEP, qErr := opts.QueryCDS(ctx, opts.Serial); qErr != nil {
				next.CDSFailures++
				delay := computeCDSBackoff(next.CDSFailures, opts.CDSJitter)
				next.CDSNextRetryAt = now.Add(delay).Format(time.RFC3339)
				err = fmt.Errorf("CDS query failed (retry in %s): %w", delay.Round(time.Second), qErr)
				next.LastError = err.Error()
			} else if normalized, _, nErr := normalizeCandidateURL(strings.TrimSpace(cdsEP)); nErr != nil {
				next.CDSFailures++
				delay := computeCDSBackoff(next.CDSFailures, opts.CDSJitter)
				next.CDSNextRetryAt = now.Add(delay).Format(time.RFC3339)
				err = fmt.Errorf("CDS returned unusable endpoint (retry in %s): %w", delay.Round(time.Second), nErr)
				next.LastError = err.Error()
			} else {
				next.CDSFailures = 0
				next.CDSNextRetryAt = ""
				candidates = append(candidates, DiscoveryCandidate{Source: "cds", Endpoint: normalized})
			}
		}
		if len(candidates) == 0 {
			next.State = DiscoveryStateDiscover
			next.AttemptedCandidates = nil
			if cleanupErr := cleanup(true); cleanupErr != nil {
				return &next, cleanupErr
			}
			if estPending {
				next.LastError = "EST_BOOTSTRAP_PENDING: operational credentials unavailable; CDS blocked"
			} else if err != nil {
				next.LastError = err.Error()
			} else {
				next.LastError = "no discovery candidates available"
			}
			if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
				return &next, fmt.Errorf("save discovery state: %w", saveErr)
			}
			return &next, nil
		}
		if cleanupErr := cleanup(false); cleanupErr != nil {
			return &next, cleanupErr
		}
		cand, resetAttempted := selectNextCandidate(candidates, next.AttemptedCandidates)
		if resetAttempted {
			next.AttemptedCandidates = nil
		}
		if opts.ApplyCandidate != nil {
			if applyErr := opts.ApplyCandidate(ctx, cand); applyErr != nil {
				if !errors.Is(applyErr, errDiscoveryDeferredByLifecycle) {
					next.AttemptedCandidates = markCandidateAttempted(next.AttemptedCandidates, cand)
				}
				if errors.Is(applyErr, errDiscoveryDeferredForStart) && isDHCPCandidate(&cand) {
					deferredCopy := cand
					if normURL, _, nErr := normalizeCandidateURL(cand.Endpoint); nErr == nil {
						deferredCopy.Endpoint = normURL
					}
					// The apply path persists the exact handoff identity before publishing it.
					persisted, loadErr := loadDiscoveryState(opts.DiscoveryStatePath)
					if loadErr == nil && persisted != nil && persisted.DeferredCandidate != nil {
						saved := persisted.DeferredCandidate
						if saved.Source == deferredCopy.Source && saved.Endpoint == deferredCopy.Endpoint && saved.ExpiresAt == deferredCopy.ExpiresAt {
							deferredCopy = *saved
						}
					}
					next.DeferredCandidate = &deferredCopy
				}
				next.State = DiscoveryStateDiscover
				retErr := applyErr
				next.LastError = fmt.Sprintf("apply discovery candidate %q: %v", cand.Endpoint, applyErr)
				// A deferred replacement will be applied by lifecycle. Keep the obligation
				// until a later poll can verify the active endpoint.
				if !errors.Is(applyErr, errDiscoveryDeferredForStart) {
					retErr = errors.Join(applyErr, cleanup(true))
					next.LastError = retErr.Error()
				}
				if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
					return &next, errors.Join(retErr, fmt.Errorf("save discovery state: %w", saveErr))
				}
				return &next, retErr
			}
		}
		next.Candidate = &cand
		appliedCopy := cand
		next.AppliedCandidate = &appliedCopy
		next.DeferredCandidate = nil
		next.PendingClear = false
		next.Withdrawal = nil
		next.State = DiscoveryStateValidating
		next.ValidatingSince = now.Format(time.RFC3339)
		next.OfflineSince = ""
		next.LastError = ""
		if opts.CheckControllerOnline != nil {
			if ok, cErr := opts.CheckControllerOnline(ctx, cand); ok && cErr == nil {
				next.State = DiscoveryStateOnline
				next.ValidatingSince = ""
				next.AttemptedCandidates = nil
			} else if cErr != nil {
				next.LastError = cErr.Error()
			}
		}

	case DiscoveryStateValidating:
		if next.Candidate == nil {
			next.State = DiscoveryStateDiscover
			break
		}
		if opts.CheckControllerOnline != nil {
			if ok, cErr := opts.CheckControllerOnline(ctx, *next.Candidate); ok && cErr == nil {
				next.State = DiscoveryStateOnline
				next.ValidatingSince = ""
				next.LastError = ""
				next.AttemptedCandidates = nil
				break
			} else if cErr != nil {
				next.LastError = cErr.Error()
			}
		}
		if vs, parseErr := time.Parse(time.RFC3339, next.ValidatingSince); parseErr == nil {
			if now.Sub(vs) > opts.ValidateTimeout {
				next.AttemptedCandidates = markCandidateAttempted(next.AttemptedCandidates, *next.Candidate)
				next.State = DiscoveryStateDiscover
				next.Candidate = nil
				next.ValidatingSince = ""
				next.LastError = "controller validation timeout exceeded"
			}
		}

	case DiscoveryStateOnline:
		if next.Candidate == nil {
			next.State = DiscoveryStateDiscover
			break
		}
		if opts.CheckControllerOnline != nil {
			if ok, cErr := opts.CheckControllerOnline(ctx, *next.Candidate); !ok || cErr != nil {
				next.State = DiscoveryStateOffline
				next.OfflineSince = now.Format(time.RFC3339)
				if cErr != nil {
					next.LastError = cErr.Error()
				}
			}
		}

	case DiscoveryStateOffline:
		if next.Candidate != nil && opts.CheckControllerOnline != nil {
			if ok, cErr := opts.CheckControllerOnline(ctx, *next.Candidate); ok && cErr == nil {
				next.State = DiscoveryStateOnline
				next.OfflineSince = ""
				next.LastError = ""
				break
			}
		}
		if osince, parseErr := time.Parse(time.RFC3339, next.OfflineSince); parseErr == nil {
			if now.Sub(osince) > opts.OfflineTimeout {
				next.State = DiscoveryStateOrphan
				next.Candidate = nil
				next.OfflineSince = ""
			}
		}
	}

	if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
		return &next, saveErr
	}
	return &next, nil
}

func readStaticFlashGateway(flashPath, imageDetailsPath string) string {
	if data, err := os.ReadFile(flashPath); err == nil {
		if ep := strings.TrimSpace(string(data)); ep != "" {
			return ep
		}
	}
	if data, err := os.ReadFile(imageDetailsPath); err == nil {
		var details struct {
			CloudGatewayURL string `json:"cloud_gateway_url"`
		}
		if json.Unmarshal(data, &details) == nil && strings.TrimSpace(details.CloudGatewayURL) != "" {
			return strings.TrimSpace(details.CloudGatewayURL)
		}
	}
	return ""
}

func queryCDSWithOperationalMTLS(ctx context.Context, opts DiscoveryOptions, serial string) (string, error) {
	if strings.TrimSpace(opts.CDSBaseURL) == "" {
		return "", errors.New("discovery: cds_url is not configured")
	}
	if strings.TrimSpace(serial) == "" {
		return "", errors.New("discovery: serial is required for CDS query")
	}
	certPath := filepath.Join(opts.DeviceCertsDir, "operational.pem")
	keyPath := filepath.Join(opts.DeviceCertsDir, "key.pem")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return "", fmt.Errorf("load operational keypair for CDS: %w", err)
	}
	roots := opts.ExtraRootCAs
	if roots == nil {
		caPath, err := resolveCDSServerTrustPath(opts.OperationalCAPath, opts.DeviceCertsDir)
		if err != nil {
			return "", err
		}
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return "", fmt.Errorf("read CDS CA %q: %w", caPath, err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return "", fmt.Errorf("parse CDS CA %q", caPath)
		}
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				RootCAs:      roots,
				MinVersion:   tls.VersionTLS12,
			},
		},
	}
	cdsSerial := formatSerialForCDS(serial)
	endpoint := strings.TrimRight(opts.CDSBaseURL, "/") + "/" + url.PathEscape(cdsSerial)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("CDS returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		ControllerEndpoint string `json:"controller_endpoint"`
		Redirector         string `json:"redirector"`
		Controller         string `json:"controller"`
		Gateway            string `json:"gateway"`
		Address            string `json:"address"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("decode CDS response: %w", err)
	}
	return firstNonEmpty(payload.ControllerEndpoint, payload.Controller, payload.Gateway, payload.Redirector, payload.Address), nil
}

// formatSerialForCDS formats a 12-hex-character MAC-derived serial (e.g. "089798eeb450")
// into colon-separated lowercase form ("08:97:98:ee:b4:50") as expected by the CDS API.
func cdsBackoffActive(nextRetryAt string, now time.Time) bool {
	if strings.TrimSpace(nextRetryAt) == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, nextRetryAt)
	if err != nil {
		return false
	}
	return now.Before(t)
}

func computeCDSBackoff(failures int, jitterFn func(time.Duration) time.Duration) time.Duration {
	if failures < 1 {
		failures = 1
	}
	base := DefaultCDSBackoffBase
	for i := 1; i < failures && base < DefaultCDSBackoffMax; i++ {
		base *= 2
	}
	if base > DefaultCDSBackoffMax {
		base = DefaultCDSBackoffMax
	}
	if jitterFn != nil {
		d := jitterFn(base)
		if d > 0 {
			return d
		}
	}
	// Default: ±20% jitter around base to avoid synchronized fleet retries.
	factor := 0.8 + 0.4*rand.Float64()
	return time.Duration(float64(base) * factor)
}

// resolveCDSServerTrustPath selects the authorized CDS server root CA bundle:
//  1. Explicit OperationalCAPath (when configured),
//  2. Default pinned /usr/share/olg/pki2/operational_roots.ca (when present),
//  3. Fallback to <deviceCertsDir>/operational.ca only when no pinned bundle exists.
func resolveCDSServerTrustPath(operationalCAPath, deviceCertsDir string) (string, error) {
	if p := strings.TrimSpace(operationalCAPath); p != "" {
		return p, nil
	}
	if _, err := os.Stat(DefaultOperationalRootsPath); err == nil {
		return DefaultOperationalRootsPath, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("stat pinned operational roots %q: %w", DefaultOperationalRootsPath, err)
	}
	return filepath.Join(deviceCertsDir, "operational.ca"), nil
}

func formatSerialForCDS(serial string) string {
	s := strings.ToLower(strings.TrimSpace(serial))
	if len(s) != 12 {
		return strings.TrimSpace(serial)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return strings.TrimSpace(serial)
		}
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%s", s[0:2], s[2:4], s[4:6], s[6:8], s[8:10], s[10:12])
}

func candidateKey(c DiscoveryCandidate) string {
	return c.Source + "|" + c.Endpoint
}

func markCandidateAttempted(attempted []string, c DiscoveryCandidate) []string {
	key := candidateKey(c)
	for _, existing := range attempted {
		if existing == key {
			return attempted
		}
	}
	return append(append([]string(nil), attempted...), key)
}

func selectNextCandidate(candidates []DiscoveryCandidate, attempted []string) (DiscoveryCandidate, bool) {
	seen := make(map[string]struct{}, len(attempted))
	for _, k := range attempted {
		seen[k] = struct{}{}
	}
	for _, c := range candidates {
		if _, skip := seen[candidateKey(c)]; !skip {
			return c, false
		}
	}
	// All candidates attempted in this cycle: reset tracking and start a new retry cycle.
	return candidates[0], true
}

func loadDiscoveryState(path string) (*DiscoveryStateRecord, error) {
	if strings.TrimSpace(path) == "" {
		return nil, os.ErrNotExist
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec DiscoveryStateRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func saveDiscoveryState(path string, rec DiscoveryStateRecord) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(raw, '\n'), 0o644)
}

// parseOption138Endpoints splits a DHCP Option 138 (CAPWAP AC, RFC 5417) string
// into individual validated IPv4 endpoints, preserving advertised order and
// dropping malformed, non-IPv4, or duplicate entries.
func parseOption138Endpoints(raw string) []string {
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]struct{}, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		norm, host, err := normalizeCandidateURL(tok)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, tok)
	}
	return out
}

func normalizeCandidateURL(endpoint string) (string, string, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", "", errors.New("empty candidate endpoint")
	}
	if !strings.Contains(ep, "://") {
		ep = "wss://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return "", "", fmt.Errorf("invalid candidate endpoint %q: %w", endpoint, err)
	}
	if !strings.EqualFold(u.Scheme, "wss") {
		return "", "", fmt.Errorf("unsupported candidate scheme %q (only wss:// is allowed)", u.Scheme)
	}
	if u.User != nil {
		return "", "", fmt.Errorf("candidate endpoint %q must not contain embedded credentials", endpoint)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", "", fmt.Errorf("invalid candidate endpoint %q: missing hostname", endpoint)
	}
	if portStr := u.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid candidate port %q in %q", portStr, endpoint)
		}
	} else {
		u.Host = net.JoinHostPort(host, DefaultUCentralPort)
	}
	return u.String(), host, nil
}

type discoveryApplyDeps struct {
	LifecycleLockPath   string
	AuthLockPath        string
	LocalStatePath      string
	BootContextPath     string
	CloudStatePath      string
	RebootRequiredPath  string
	UCentralAuthPath    string
	PendingEndpointPath string
	DiscoveryStatePath  string
	ReadBootID          func() (string, error)
	Now                 func() time.Time
	VerifyOperational   func(OperationalVerificationOptions) (*OperationalVerificationResult, error)
	InspectUCentral     func(ctx context.Context, composeFile string) (*UCentralContainerState, error)
	ExpectedImageID     func(ctx context.Context, image string) (string, error)
	RestartContainer    func(ctx context.Context, containerID string) error
	RequestReconcile    func(ctx context.Context)
	CheckWSURL          func(ctx context.Context, containerID string) (string, error)
}

func defaultDiscoveryApplyDeps() discoveryApplyDeps {
	return discoveryApplyDeps{
		LifecycleLockPath:   DefaultLifecycleLockPath,
		AuthLockPath:        DefaultAuthLockPath,
		LocalStatePath:      DefaultLocalStatePath,
		BootContextPath:     DefaultBootContextPath,
		CloudStatePath:      DefaultCloudStatePath,
		RebootRequiredPath:  DefaultRebootRequiredPath,
		UCentralAuthPath:    DefaultUCentralAuthPath,
		PendingEndpointPath: DefaultPendingEndpointPath,
		DiscoveryStatePath:  DefaultDiscoveryStatePath,
		Now:                 time.Now,
		VerifyOperational:   VerifyOperationalCredentials,
		InspectUCentral: func(ctx context.Context, composeFile string) (*UCentralContainerState, error) {
			return inspectDockerUCentral(ctx, composeFile, 5*time.Second)
		},
		ExpectedImageID: func(ctx context.Context, image string) (string, error) {
			return inspectDockerImageID(ctx, image, 5*time.Second)
		},
		RestartContainer: restartDockerContainerByID,
		RequestReconcile: requestLifecycleReconcile,
		CheckWSURL: func(ctx context.Context, containerID string) (string, error) {
			initURL, _, err := readUCentralWSStatusFromDocker(ctx, containerID)
			return initURL, err
		},
	}
}

func (d discoveryApplyDeps) withDefaults() discoveryApplyDeps {
	def := defaultDiscoveryApplyDeps()
	if strings.TrimSpace(d.LifecycleLockPath) == "" {
		d.LifecycleLockPath = def.LifecycleLockPath
	}
	if strings.TrimSpace(d.AuthLockPath) == "" {
		d.AuthLockPath = def.AuthLockPath
	}
	if strings.TrimSpace(d.LocalStatePath) == "" {
		d.LocalStatePath = def.LocalStatePath
	}
	if strings.TrimSpace(d.BootContextPath) == "" {
		d.BootContextPath = def.BootContextPath
	}
	if strings.TrimSpace(d.CloudStatePath) == "" {
		d.CloudStatePath = def.CloudStatePath
	}
	if strings.TrimSpace(d.RebootRequiredPath) == "" {
		d.RebootRequiredPath = def.RebootRequiredPath
	}
	if strings.TrimSpace(d.UCentralAuthPath) == "" {
		d.UCentralAuthPath = def.UCentralAuthPath
	}
	if strings.TrimSpace(d.PendingEndpointPath) == "" {
		d.PendingEndpointPath = def.PendingEndpointPath
	}
	if strings.TrimSpace(d.DiscoveryStatePath) == "" {
		d.DiscoveryStatePath = def.DiscoveryStatePath
	}
	if d.Now == nil {
		d.Now = def.Now
	}
	if d.VerifyOperational == nil {
		d.VerifyOperational = def.VerifyOperational
	}
	if d.InspectUCentral == nil {
		d.InspectUCentral = def.InspectUCentral
	}
	if d.ExpectedImageID == nil {
		d.ExpectedImageID = def.ExpectedImageID
	}
	if d.RestartContainer == nil {
		d.RestartContainer = def.RestartContainer
	}
	if d.RequestReconcile == nil {
		d.RequestReconcile = def.RequestReconcile
	}
	if d.CheckWSURL == nil {
		d.CheckWSURL = def.CheckWSURL
	}
	return d
}

func restartDockerContainerByID(ctx context.Context, containerID string) error {
	cid := strings.TrimSpace(containerID)
	if cid == "" {
		return errors.New("restart ucentral-client: empty verified container ID")
	}
	rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(rCtx, "docker", "restart", cid).CombinedOutput(); err != nil {
		return fmt.Errorf("restart ucentral-client container %q after discovery update: %w (%s)", cid, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func requestLifecycleReconcile(ctx context.Context) {
	if err := requestLifecycleReconcileErr(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "pki2: WARNING failed to schedule olg-pki2.service: %v\n", err)
	}
}

func requestLifecycleReconcileErr(ctx context.Context) error {
	systemctlPath, lookErr := exec.LookPath("systemctl")
	if lookErr != nil {
		return fmt.Errorf("systemctl not found in PATH: %w", lookErr)
	}
	tCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tCtx, systemctlPath, "start", "--no-block", "olg-pki2.service").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("systemctl start --no-block olg-pki2.service failed: %w (%s)", err, msg)
		}
		return fmt.Errorf("systemctl start --no-block olg-pki2.service failed: %w", err)
	}
	return nil
}

// DefaultApplyDiscoveryCandidate updates ucentral-client's config.json (`cloud.url` and `cloud.tls.server_name`)
// and restarts the verified running ucentral-client container under the shared PKI lifecycle and auth locks.
// If PKI lifecycle has blocked cloud onboarding, authorization is stale/unverifiable, or the container is
// not running, config.json is left untouched and reconciliation is requested.
func DefaultApplyDiscoveryCandidate(ctx context.Context, configPath, composeFile, statePath string, candidate DiscoveryCandidate) error {
	deps := defaultDiscoveryApplyDeps()
	deps.DiscoveryStatePath = statePath
	return applyDiscoveryCandidateWithDeps(ctx, configPath, composeFile, deps, candidate)
}

func applyDiscoveryCandidateWithDeps(ctx context.Context, configPath, composeFile string, deps discoveryApplyDeps, candidate DiscoveryCandidate) error {
	targetURL, hostName, err := normalizeCandidateURL(candidate.Endpoint)
	if err != nil {
		return err
	}
	deps = deps.withDefaults()
	lifeOpts := (LifecycleOptions{
		LocalStatePath:     deps.LocalStatePath,
		BootContextPath:    deps.BootContextPath,
		CloudStatePath:     deps.CloudStatePath,
		RebootRequiredPath: deps.RebootRequiredPath,
		UCentralAuthPath:   deps.UCentralAuthPath,
		ReadBootID:         deps.ReadBootID,
		Now:                deps.Now,
		VerifyOperational:  deps.VerifyOperational,
	}).withDefaults()

	shouldReconcile := false
	applyErr := withAuthLock(deps.LifecycleLockPath, 10*time.Second, func() error {
		return withAuthLock(deps.AuthLockPath, 5*time.Second, func() error {
			// 1. Pre-apply authorization checks — must all pass BEFORE touching config.json.
			if err := checkCloudStateAllowsDiscoveryApply(deps.CloudStatePath, deps.RebootRequiredPath); err != nil {
				return err
			}
			bootCtx, _, err := validateCurrentAuthorization(ctx, lifeOpts, "")
			if err != nil {
				shouldReconcile = !isResetActive(deps.RebootRequiredPath)
				return fmt.Errorf("%w: %v", errDiscoveryDeferredByLifecycle, err)
			}
			verifiedExecID := bootCtx.ExecutionID
			factoryDir := firstNonEmpty(bootCtx.FactoryDir, DefaultFactoryDir)
			deviceDir := firstNonEmpty(bootCtx.DeviceCertsDir, DefaultDeviceCertsDir)
			opCAPath := firstNonEmpty(bootCtx.OperationalCAPath)
			ucentralImage := firstNonEmpty(bootCtx.UCentralImage, DefaultUCentralImage)
			if lifeOpts.HostEnvironment == "" {
				hostCfgPath := firstNonEmpty(bootCtx.HostConfigPath, DefaultRuntimeConfigPath)
				if cfg, cfgErr := LoadPKI2Config(hostCfgPath); cfgErr == nil && cfg != nil {
					lifeOpts.HostEnvironment = cfg.Environment
				}
			}

			if credsErr := verifyInstalledOperationalAndConsumerPaths(lifeOpts, factoryDir, deviceDir, opCAPath, bootCtx.Serial, deps.Now()); credsErr != nil {
				shouldReconcile = true
				return fmt.Errorf("%w: installed operational credentials invalid or unreadable: %v", errDiscoveryDeferredByLifecycle, credsErr)
			}
			credsValid := true

			var verifiedContainerID string
			var expectedImageID string
			if strings.TrimSpace(composeFile) != "" {
				st, iErr := deps.InspectUCentral(ctx, composeFile)
				if iErr != nil {
					shouldReconcile = true
					return fmt.Errorf("%w: inspect ucentral-client before apply: %v", errDiscoveryDeferredByLifecycle, iErr)
				}
				if st == nil || !st.Running {
					// Discovery must never start a stopped/missing ucentral-client container directly.
					// Retain the valid desired endpoint separately so lifecycle can consume it once
					// authorization checks pass, avoiding a circular wait after DHCP withdrawal.
					if !isResetActive(deps.RebootRequiredPath) {
						handoffAt := deps.Now().UTC().Format(time.RFC3339Nano)
						var prevDeferred *DiscoveryCandidate
						var persistedState bool
						if isDHCPDiscoveryCandidate(&candidate) && strings.TrimSpace(deps.DiscoveryStatePath) != "" {
							curState, _ := loadDiscoveryState(deps.DiscoveryStatePath)
							if curState == nil {
								curState = &DiscoveryStateRecord{State: DiscoveryStateDiscover}
							}
							prevDeferred = curState.DeferredCandidate
							deferredCopy := DiscoveryCandidate{
								Source:      candidate.Source,
								Endpoint:    targetURL,
								ExpiresAt:   candidate.ExpiresAt,
								ExecutionID: verifiedExecID,
								HandoffAt:   handoffAt,
							}
							curState.DeferredCandidate = &deferredCopy
							curState.UpdatedAt = deps.Now().UTC().Format(time.RFC3339)
							// Persist DeferredCandidate BEFORE publishing discovery-pending.json so
							// lifecycle can never activate an untracked endpoint.
							if sErr := saveDiscoveryState(deps.DiscoveryStatePath, *curState); sErr != nil {
								return fmt.Errorf("%w: persist deferred DHCP candidate %q: %v", errDiscoveryDeferredByLifecycle, deps.DiscoveryStatePath, sErr)
							}
							persistedState = true
						}
						if pErr := savePendingDiscoveryEndpoint(deps.PendingEndpointPath, PendingDiscoveryEndpoint{
							Source:      candidate.Source,
							Endpoint:    candidate.Endpoint,
							URL:         targetURL,
							ServerName:  hostName,
							BootID:      bootCtx.BootID,
							ExecutionID: verifiedExecID,
							ExpiresAt:   candidate.ExpiresAt,
							UpdatedAt:   handoffAt,
						}); pErr != nil {
							clearPendingDiscoveryEndpoint(deps.PendingEndpointPath)
							if persistedState {
								if curState, _ := loadDiscoveryState(deps.DiscoveryStatePath); curState != nil {
									curState.DeferredCandidate = prevDeferred
									curState.UpdatedAt = deps.Now().UTC().Format(time.RFC3339)
									_ = saveDiscoveryState(deps.DiscoveryStatePath, *curState)
								}
							}
							return fmt.Errorf("%w: save pending discovery endpoint %q: %v", errDiscoveryDeferredByLifecycle, deps.PendingEndpointPath, pErr)
						}
					}
					shouldReconcile = true
					return errDiscoveryDeferredForStart
				}
				var idErr error
				expectedImageID, idErr = deps.ExpectedImageID(ctx, ucentralImage)
				if idErr != nil {
					shouldReconcile = true
					return fmt.Errorf("%w: inspect expected image %q before apply: %v", errDiscoveryDeferredByLifecycle, ucentralImage, idErr)
				}
				if _, authErr := verifyAuthorizedRunningContainer(
					deps.UCentralAuthPath,
					bootCtx,
					verifiedExecID,
					deviceDir,
					ucentralImage,
					expectedImageID,
					st,
					credsValid,
				); authErr != nil {
					shouldReconcile = true
					return fmt.Errorf("%w: %v", errDiscoveryDeferredByLifecycle, authErr)
				}
				verifiedContainerID = strings.TrimSpace(st.ContainerID)
			}

			// 2. Write active config.json only after all authorization gates pass.
			raw, err := os.ReadFile(configPath)
			if err != nil {
				return fmt.Errorf("read ucentral config %q: %w", configPath, err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return fmt.Errorf("parse ucentral config %q: %w", configPath, err)
			}
			cloudMap, ok := cfg["cloud"].(map[string]any)
			if !ok {
				cloudMap = map[string]any{}
				cfg["cloud"] = cloudMap
			}
			tlsMap, ok := cloudMap["tls"].(map[string]any)
			if !ok {
				tlsMap = map[string]any{}
				cloudMap["tls"] = tlsMap
			}
			curURL, _ := cloudMap["url"].(string)
			curSN, _ := tlsMap["server_name"].(string)
			configChanged := curURL != targetURL || curSN != hostName
			if configChanged {
				cloudMap["url"] = targetURL
				tlsMap["server_name"] = hostName

				updated, err := json.MarshalIndent(cfg, "", "  ")
				if err != nil {
					return err
				}
				if err := writeAtomicFile(configPath, append(updated, '\n'), 0o600); err != nil {
					return fmt.Errorf("write ucentral config %q: %w", configPath, err)
				}
			}

			// 3. Restart the verified container ID (never by Compose service name) and re-verify identity.
			if verifiedContainerID != "" {
				needsRestart := configChanged
				if !needsRestart {
					initURL, scanErr := deps.CheckWSURL(ctx, verifiedContainerID)
					if scanErr != nil || initURL != targetURL {
						needsRestart = true
					}
				}
				if needsRestart {
					// Recheck reset, execution ID, and container identity right before restarting.
					if reBootCtx, _, reErr := validateCurrentAuthorization(ctx, lifeOpts, verifiedExecID); reErr != nil {
						shouldReconcile = !isResetActive(deps.RebootRequiredPath)
						return fmt.Errorf("%w: authorization changed before restart: %v", errDiscoveryDeferredByLifecycle, reErr)
					} else {
						stPre, pErr := deps.InspectUCentral(ctx, composeFile)
						if pErr != nil {
							shouldReconcile = true
							return fmt.Errorf("%w: re-inspect ucentral-client before restart: %v", errDiscoveryDeferredByLifecycle, pErr)
						}
						if stPre == nil || !stPre.Running || strings.TrimSpace(stPre.ContainerID) != verifiedContainerID {
							shouldReconcile = true
							return fmt.Errorf("%w: ucentral-client container changed before restart", errDiscoveryDeferredByLifecycle)
						}
						preCredsValid := verifyInstalledOperationalAndConsumerPaths(lifeOpts, factoryDir, deviceDir, opCAPath, reBootCtx.Serial, deps.Now()) == nil
						if _, aErr := verifyAuthorizedRunningContainer(
							deps.UCentralAuthPath,
							reBootCtx,
							verifiedExecID,
							deviceDir,
							ucentralImage,
							expectedImageID,
							stPre,
							preCredsValid,
						); aErr != nil {
							shouldReconcile = true
							return fmt.Errorf("%w: authorization stale before restart: %v", errDiscoveryDeferredByLifecycle, aErr)
						}
					}
					if err := deps.RestartContainer(ctx, verifiedContainerID); err != nil {
						return err
					}
					// Verify container identity after restart before reporting success.
					stPost, postErr := deps.InspectUCentral(ctx, composeFile)
					if postErr != nil {
						shouldReconcile = true
						return fmt.Errorf("%w: verify ucentral-client after restart: %v", errDiscoveryDeferredByLifecycle, postErr)
					}
					if stPost == nil || !stPost.Running || strings.TrimSpace(stPost.ContainerID) != verifiedContainerID {
						shouldReconcile = true
						return fmt.Errorf("%w: ucentral-client container changed or stopped after restart", errDiscoveryDeferredByLifecycle)
					}
					if _, aErr := verifyAuthorizedRunningContainer(
						deps.UCentralAuthPath,
						bootCtx,
						verifiedExecID,
						deviceDir,
						ucentralImage,
						expectedImageID,
						stPost,
						true,
					); aErr != nil {
						shouldReconcile = true
						return fmt.Errorf("%w: authorization invalid after restart: %v", errDiscoveryDeferredByLifecycle, aErr)
					}
				}
			}
			clearPendingDiscoveryEndpoint(deps.PendingEndpointPath)
			return nil
		})
	})

	// Request lifecycle reconciliation strictly outside locks so lifecycle is never blocked waiting on us.
	if shouldReconcile && !isResetActive(deps.RebootRequiredPath) && deps.RequestReconcile != nil {
		deps.RequestReconcile(ctx)
	}
	return applyErr
}

// DefaultClearDiscoveryCandidate clears `cloud.url` and `cloud.tls.server_name` in config.json
// and stops ucentral-client under the shared PKI lifecycle lock when a DHCP lease is withdrawn
// and no fallback candidate is available. Local VyOS routing is untouched.
func DefaultClearDiscoveryCandidate(ctx context.Context, configPath, composeFile string) error {
	return clearDiscoveryCandidateSerialized(ctx, configPath, composeFile, DefaultLifecycleLockPath, nil)
}

// DefaultClearDiscoveryCandidateForEndpoint clears `cloud.url` / `cloud.tls.server_name` and stops
// ucentral-client ONLY if config.json still points at expectedURL. This prevents a
// stale cleanup for a withdrawn DHCP controller B from clobbering a replacement controller C.
func DefaultClearDiscoveryCandidateForEndpoint(ctx context.Context, configPath, composeFile, expectedURL string) error {
	var urls []string
	if strings.TrimSpace(expectedURL) != "" {
		urls = []string{expectedURL}
	}
	return clearDiscoveryCandidateSerialized(ctx, configPath, composeFile, DefaultLifecycleLockPath, urls)
}

// DefaultClearDiscoveryCandidateForEndpoints clears `cloud.url` / `cloud.tls.server_name` and stops
// ucentral-client ONLY if config.json matches one of expectedURLs, preserving any
// unrelated replacement controller C while still clearing a deferred B when A was previously applied.
func DefaultClearDiscoveryCandidateForEndpoints(ctx context.Context, configPath, composeFile string, expectedURLs []string) error {
	return clearDiscoveryCandidateSerialized(ctx, configPath, composeFile, DefaultLifecycleLockPath, expectedURLs)
}

func withdrawnCandidate(withdrawal *discoveryWithdrawal, candidate *DiscoveryCandidate) bool {
	if candidate == nil {
		return false
	}
	return slices.ContainsFunc(withdrawal.Targets, func(target DiscoveryCandidate) bool {
		return target.Source == candidate.Source && target.Endpoint == candidate.Endpoint &&
			target.HandoffAt == candidate.HandoffAt && target.ExecutionID == candidate.ExecutionID &&
			(candidate.ExpiresAt == 0 || target.ExpiresAt == candidate.ExpiresAt)
	})
}

func reconcileDiscoveryWithdrawal(ctx context.Context, opts DiscoveryOptions, withdrawal *discoveryWithdrawal, clearActive bool) error {
	var urls []string
	for _, target := range withdrawal.Targets {
		if !slices.Contains(urls, target.Endpoint) {
			urls = append(urls, target.Endpoint)
		}
	}
	if len(urls) == 0 {
		return errors.New("withdrawal has no controller targets")
	}
	customClear := opts.ClearCandidateForEndpoints != nil || opts.ClearCandidateForEndpoint != nil || opts.ClearCandidate != nil
	err := withAuthLock(opts.LifecycleLockPath, opts.withdrawalLockTimeout, func() error {
		if err := cancelWithdrawnHandoff(opts.PendingEndpointPath, withdrawal, opts.removePendingEndpoint); err != nil {
			return err
		}
		if clearActive && !customClear {
			return clearMatchingDiscoveryConfig(ctx, opts.ClientConfigPath, opts.ComposeFile, urls, opts.stopWithdrawnController)
		}
		return nil
	})
	if err != nil || !clearActive || !customClear {
		return err
	}
	// Existing callbacks may acquire the lifecycle lock themselves.
	if opts.ClearCandidateForEndpoints != nil {
		return opts.ClearCandidateForEndpoints(ctx, urls)
	}
	if opts.ClearCandidateForEndpoint != nil {
		return opts.ClearCandidateForEndpoint(ctx, urls[0])
	}
	return opts.ClearCandidate(ctx)
}

func cancelWithdrawnHandoff(path string, withdrawal *discoveryWithdrawal, remove func(string) error) error {
	raw, err := readSafeRegularJSONFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read pending discovery handoff: %w", err)
	}
	var pending PendingDiscoveryEndpoint
	if err := json.Unmarshal(raw, &pending); err != nil {
		return errors.New("parse pending discovery handoff: invalid JSON")
	}
	pendingURL, _, err := normalizeCandidateURL(pending.URL)
	if err != nil || pending.Source == "" {
		return errors.New("parse pending discovery handoff: missing source or invalid endpoint")
	}
	publishedAt, err := time.Parse(time.RFC3339Nano, pending.UpdatedAt)
	if err != nil {
		return errors.New("parse pending discovery handoff: invalid publication time")
	}
	// Prefer the exact deferred identity over older state that only knows the URL
	// and lease expiry for the same target.
	var matching []DiscoveryCandidate
	for _, target := range withdrawal.Targets {
		targetURL, _, err := normalizeCandidateURL(target.Endpoint)
		if err == nil && pendingURL == targetURL && pending.Source == target.Source {
			matching = append(matching, target)
		}
	}
	hasExactIdentity := slices.ContainsFunc(matching, func(c DiscoveryCandidate) bool { return c.HandoffAt != "" })
	for _, target := range matching {
		if hasExactIdentity {
			if target.HandoffAt != pending.UpdatedAt || target.ExecutionID != pending.ExecutionID || target.ExpiresAt != pending.ExpiresAt {
				continue
			}
		} else if publishedAt.After(withdrawal.ObservedAt) || target.ExpiresAt == 0 || target.ExpiresAt != pending.ExpiresAt {
			continue
		}
		if err := remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove withdrawn discovery handoff: %w", err)
		}
		return nil
	}
	return nil
}

func clearDiscoveryCandidateSerialized(ctx context.Context, configPath, composeFile, lockPath string, expectedURLs []string) error {
	if strings.TrimSpace(lockPath) == "" {
		lockPath = DefaultLifecycleLockPath
	}
	return withAuthLock(lockPath, 10*time.Second, func() error {
		return clearMatchingDiscoveryConfig(ctx, configPath, composeFile, expectedURLs, stopWithdrawnUCentral)
	})
}

// clearMatchingDiscoveryConfig runs with the lifecycle lock already held.
func clearMatchingDiscoveryConfig(ctx context.Context, configPath, composeFile string, expectedURLs []string, stop func(context.Context, string) error) error {
	var updated []byte
	if strings.TrimSpace(configPath) != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read ucentral config %q: %w", configPath, err)
		}
		if err == nil {
			var cfg map[string]any
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return errors.New("parse ucentral config: invalid JSON")
			}
			cloud, _ := cfg["cloud"].(map[string]any)
			tlsConfig, _ := cloud["tls"].(map[string]any)
			activeURL, _ := cloud["url"].(string)
			if len(expectedURLs) > 0 {
				if strings.TrimSpace(activeURL) == "" {
					return nil
				}
				active, _, activeErr := normalizeCandidateURL(activeURL)
				if activeErr != nil {
					return errors.New("parse ucentral config: invalid active controller URL")
				}
				if !slices.ContainsFunc(expectedURLs, func(raw string) bool {
					expected, _, err := normalizeCandidateURL(raw)
					return err == nil && active == expected
				}) {
					return nil
				}
			}
			_, hasURL := cloud["url"]
			_, hasServerName := tlsConfig["server_name"]
			if hasURL || hasServerName {
				delete(cloud, "url")
				delete(tlsConfig, "server_name")
				updated, err = json.MarshalIndent(cfg, "", "  ")
				if err != nil {
					return err
				}
			}
		} else if len(expectedURLs) > 0 {
			return nil
		}
	}

	// Keep the matching URL available for a retry if stopping the container fails.
	if strings.TrimSpace(composeFile) != "" {
		if err := stop(ctx, composeFile); err != nil {
			return err
		}
	}
	if updated != nil {
		if err := writeAtomicFile(configPath, append(updated, '\n'), 0o600); err != nil {
			return fmt.Errorf("write cleared ucentral config %q: %w", configPath, err)
		}
	}
	return nil
}

func stopWithdrawnUCentral(ctx context.Context, composeFile string) error {
	st, err := inspectDockerUCentral(ctx, composeFile, 5*time.Second)
	if err != nil {
		return fmt.Errorf("inspect ucentral-client before stop: %w", err)
	}
	if st == nil || !st.Running {
		return nil
	}
	sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := exec.CommandContext(sCtx, "docker", "compose", "-f", composeFile, "stop", "ucentral-client").Run(); err != nil {
		return fmt.Errorf("stop ucentral-client after DHCP withdrawal: %w", err)
	}
	return nil
}

func checkCloudStateAllowsDiscoveryApply(cloudStatePath, rebootMarkerPath string) error {
	if strings.TrimSpace(rebootMarkerPath) != "" {
		if _, err := os.Stat(rebootMarkerPath); err == nil {
			return fmt.Errorf("%w: blocked by reboot-required/reset marker %q", errDiscoveryDeferredByLifecycle, rebootMarkerPath)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("%w: stat reboot-required marker %q: %v", errDiscoveryDeferredByLifecycle, rebootMarkerPath, err)
		}
	}
	if strings.TrimSpace(cloudStatePath) == "" {
		return fmt.Errorf("%w: cloud-state path is empty", errDiscoveryDeferredByLifecycle)
	}
	raw, err := os.ReadFile(cloudStatePath)
	if err != nil {
		return fmt.Errorf("%w: read lifecycle cloud state %q: %v", errDiscoveryDeferredByLifecycle, cloudStatePath, err)
	}
	var cs CloudStateRecord
	if err := json.Unmarshal(raw, &cs); err != nil {
		return fmt.Errorf("%w: parse lifecycle cloud state %q: %v", errDiscoveryDeferredByLifecycle, cloudStatePath, err)
	}
	if cs.State == CloudStateEnrollmentBlocked || cs.State == CloudStateIsolationFailure || cs.State == CloudStateClientConfigInvalid {
		return fmt.Errorf("%w: blocked by PKI lifecycle state %q", errDiscoveryDeferredByLifecycle, cs.State)
	}
	if cs.CredentialsState != CloudStateCredentialsReady {
		return fmt.Errorf("%w: operational credentials not ready (credentials_state=%q)", errDiscoveryDeferredByLifecycle, cs.CredentialsState)
	}
	if cs.ContainerState != CloudStateUCentralStarted {
		return fmt.Errorf("%w: ucentral container not authorized/started (container_state=%q)", errDiscoveryDeferredByLifecycle, cs.ContainerState)
	}
	return nil
}

// DefaultCheckUCentralControllerOnline verifies that ucentral-client is running, initialized with
// the active candidate URL, and most recently transitioned to `[WS STATE] Changed to: connected`
// since container start (scanning the full stream since StartedAt rather than a fixed tail window).
func DefaultCheckUCentralControllerOnline(ctx context.Context, composeFile, configPath string, candidate DiscoveryCandidate) (bool, error) {
	targetURL, _, err := normalizeCandidateURL(candidate.Endpoint)
	if err != nil {
		return false, err
	}
	psCtx, cancelPS := context.WithTimeout(ctx, 5*time.Second)
	cidOut, psErr := exec.CommandContext(psCtx, "docker", "compose", "-f", composeFile, "ps", "-q", "--status", "running", "ucentral-client").Output()
	cancelPS()
	if psErr != nil {
		return false, fmt.Errorf("docker compose ps ucentral-client: %w", psErr)
	}
	cid := strings.TrimSpace(string(cidOut))
	if cid == "" {
		return false, nil
	}
	if idx := strings.IndexByte(cid, '\n'); idx >= 0 {
		cid = strings.TrimSpace(cid[:idx])
	}

	initURL, wsState, scanErr := readUCentralWSStatusFromDocker(ctx, cid)
	if scanErr != nil {
		return false, scanErr
	}
	return initURL == targetURL && strings.EqualFold(wsState, "connected"), nil
}

var ucentralLogCursor struct {
	mu        sync.Mutex
	cid       string
	startedAt string
	initURL   string
	wsState   string
	since     string
}

func resetUCentralLogCursor() {
	ucentralLogCursor.mu.Lock()
	defer ucentralLogCursor.mu.Unlock()
	ucentralLogCursor.cid = ""
	ucentralLogCursor.startedAt = ""
	ucentralLogCursor.initURL = ""
	ucentralLogCursor.wsState = ""
	ucentralLogCursor.since = ""
}

func readUCentralWSStatusFromDocker(ctx context.Context, cid string) (string, string, error) {
	inspCtx, cancelInsp := context.WithTimeout(ctx, 5*time.Second)
	startedOut, inspErr := exec.CommandContext(inspCtx, "docker", "inspect", "--format", "{{.State.StartedAt}}", cid).Output()
	cancelInsp()
	if inspErr != nil {
		return "", "", fmt.Errorf("docker inspect ucentral-client StartedAt: %w", inspErr)
	}
	startedAt := strings.TrimSpace(string(startedOut))

	ucentralLogCursor.mu.Lock()
	sameInstance := ucentralLogCursor.cid == cid && ucentralLogCursor.startedAt == startedAt && ucentralLogCursor.since != ""
	since := startedAt
	prevURL := ""
	prevState := ""
	if sameInstance {
		since = ucentralLogCursor.since
		prevURL = ucentralLogCursor.initURL
		prevState = ucentralLogCursor.wsState
	}
	ucentralLogCursor.mu.Unlock()

	scanStart := time.Now().UTC().Format(time.RFC3339Nano)
	logArgs := []string{"logs"}
	if since != "" {
		logArgs = append(logArgs, "--since", since)
	}
	logArgs = append(logArgs, cid)
	logCtx, cancelLog := context.WithTimeout(ctx, 10*time.Second)
	defer cancelLog()
	cmd := exec.CommandContext(logCtx, "docker", logArgs...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", "", err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return "", "", fmt.Errorf("start docker logs ucentral-client: %w", err)
	}
	newURL, newState := scanUCentralWSStatus(stdout)
	if waitErr := cmd.Wait(); waitErr != nil {
		return "", "", fmt.Errorf("docker logs ucentral-client: %w", waitErr)
	}

	initURL := prevURL
	if newURL != "" {
		initURL = newURL
	}
	wsState := prevState
	if newState != "" {
		wsState = newState
	}

	ucentralLogCursor.mu.Lock()
	ucentralLogCursor.cid = cid
	ucentralLogCursor.startedAt = startedAt
	ucentralLogCursor.initURL = initURL
	ucentralLogCursor.wsState = wsState
	ucentralLogCursor.since = scanStart
	ucentralLogCursor.mu.Unlock()

	return initURL, wsState, nil
}

func scanUCentralWSStatus(r io.Reader) (string, string) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	initURL := ""
	wsState := ""
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, "Initializing WSClient for "); idx >= 0 {
			rawURL := strings.TrimSpace(line[idx+len("Initializing WSClient for "):])
			rawURL = strings.TrimSuffix(rawURL, "...")
			initURL = strings.TrimSpace(rawURL)
		}
		if idx := strings.Index(line, "[WS STATE] Changed to:"); idx >= 0 {
			wsState = strings.TrimSpace(line[idx+len("[WS STATE] Changed to:"):])
		}
	}
	return initURL, wsState
}

func parseUCentralWSConnectedFromLogs(logs, expectedURL string) bool {
	initURL, wsState := scanUCentralWSStatus(strings.NewReader(logs))
	urlMatched := expectedURL == "" || initURL == expectedURL
	return urlMatched && strings.EqualFold(wsState, "connected")
}
