package pki2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateWANDHCPLease(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)

	valid := &WANDHCPLease{
		EventType:   "BOUND",
		LeaseIP:     "203.0.113.15",
		Timestamp:   now.Add(-5 * time.Minute).Unix(),
		LeaseExpiry: now.Add(55 * time.Minute).Unix(),
		Option138:   "198.51.100.10:15002",
	}
	if err := ValidateWANDHCPLease(valid, now); err != nil {
		t.Fatalf("expected valid lease, got %v", err)
	}

	for _, bad := range []struct {
		name  string
		lease WANDHCPLease
	}{
		{"expired_event", WANDHCPLease{EventType: "EXPIRE", Timestamp: now.Unix(), LeaseExpiry: now.Add(time.Hour).Unix()}},
		{"released_event", WANDHCPLease{EventType: "RELEASE", Timestamp: now.Unix(), LeaseExpiry: now.Add(time.Hour).Unix()}},
		{"expired_time", WANDHCPLease{EventType: "RENEW", Timestamp: now.Add(-2 * time.Hour).Unix(), LeaseExpiry: now.Add(-time.Minute).Unix()}},
		{"future_timestamp", WANDHCPLease{EventType: "REBIND", Timestamp: now.Add(time.Minute).Unix(), LeaseExpiry: now.Add(time.Hour).Unix()}},
	} {
		l := bad.lease
		if err := ValidateWANDHCPLease(&l, now); err == nil {
			t.Fatalf("%s: expected error, got nil", bad.name)
		}
	}
}

func TestResolveDiscoveryCandidatesPriorityAndESTGating(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	flashPath := filepath.Join(tmp, "gateway.flash")
	_ = os.WriteFile(flashPath, []byte("flash-gw.example.com:15002\n"), 0o644)

	var cdsCalls atomic.Int32
	opts := DiscoveryOptions{
		Serial:           "089798eeb450",
		HostEnvironment:  string(EnvProduction),
		FlashGatewayPath: flashPath,
		ImageDetailsPath: filepath.Join(tmp, "missing.json"),
		Now:              func() time.Time { return now },
		DNSResolver: func(_ context.Context, host string) ([]string, error) {
			if host == "openwifi.wlan.local" {
				return []string{"192.0.2.50"}, nil
			}
			return nil, errors.New("not found")
		},
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "203.0.113.15",
				Timestamp:   now.Add(-time.Minute).Unix(),
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   "opt224.corp.example:15002",
				Option138:   "198.51.100.10:15002",
			}, nil
		},
		VerifyOperationalCreds: func(time.Time) error {
			return errors.New("operational.pem missing")
		},
		QueryCDS: func(context.Context, string) (string, error) {
			cdsCalls.Add(1)
			return "cds.example.com:15002", nil
		},
	}

	// 1. Without operational credentials: CDS is blocked (EST_BOOTSTRAP_PENDING), local candidates preserved in priority order.
	cands, estPending, _, err := ResolveDiscoveryCandidates(context.Background(), opts)
	if err != nil {
		t.Fatalf("ResolveDiscoveryCandidates failed: %v", err)
	}
	if !estPending {
		t.Fatal("expected estPending=true when operational credentials are missing")
	}
	if cdsCalls.Load() != 0 {
		t.Fatalf("expected 0 CDS calls when operational credentials are missing, got %d", cdsCalls.Load())
	}
	wantOrder := []string{"dhcp_option_224", "dhcp_option_138", "flash_gateway", "local_fqdn"}
	if len(cands) != len(wantOrder) {
		t.Fatalf("expected %d candidates, got %d: %+v", len(wantOrder), len(cands), cands)
	}
	for i, src := range wantOrder {
		if cands[i].Source != src {
			t.Fatalf("candidate %d: expected source %q, got %q", i, src, cands[i].Source)
		}
	}

	// 2. Once operational credentials are valid: CDS is unblocked and appended as priority 4.
	opts.VerifyOperationalCreds = func(time.Time) error { return nil }
	cands, estPending, _, err = ResolveDiscoveryCandidates(context.Background(), opts)
	if err != nil {
		t.Fatalf("ResolveDiscoveryCandidates with creds failed: %v", err)
	}
	if estPending || cdsCalls.Load() != 1 || len(cands) != 5 || cands[4].Source != "cds" {
		t.Fatalf("expected CDS candidate appended after operational verification, got estPending=%v cdsCalls=%d cands=%+v", estPending, cdsCalls.Load(), cands)
	}
}

func TestOption138TLSPolicy(t *testing.T) {
	now := time.Now().UTC()
	trustedCA := newTestCA(t, "Trusted Controller CA", true, nil, now)
	roots := x509.NewCertPool()
	roots.AddCert(trustedCA.Cert)

	strictCfg, err := ValidateEndpointTLSConfig(DiscoveryCandidate{
		Source:   "dhcp_option_138",
		Endpoint: "198.51.100.10:15002",
	}, roots)
	if err != nil {
		t.Fatalf("ValidateEndpointTLSConfig strict failed: %v", err)
	}
	if strictCfg.InsecureSkipVerify || strictCfg.VerifyConnection != nil || strictCfg.ServerName != "198.51.100.10" || strictCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected strict TLS 1.2+ IP/hostname verification, got InsecureSkipVerify=%v VerifyConnection=%v ServerName=%q MinVersion=%x",
			strictCfg.InsecureSkipVerify, strictCfg.VerifyConnection != nil, strictCfg.ServerName, strictCfg.MinVersion)
	}
}

func TestNormalizeCandidateURLRejectsInsecureAndMalformedEndpoints(t *testing.T) {
	for _, valid := range []struct {
		in   string
		want string
	}{
		{"controller.example.com", "wss://controller.example.com:15002"},
		{"controller.example.com:15002", "wss://controller.example.com:15002"},
		{"wss://controller.example.com:15002", "wss://controller.example.com:15002"},
		{"wss://198.51.100.10:15002", "wss://198.51.100.10:15002"},
	} {
		got, _, err := normalizeCandidateURL(valid.in)
		if err != nil || got != valid.want {
			t.Fatalf("normalizeCandidateURL(%q): got %q err=%v, want %q", valid.in, got, err, valid.want)
		}
	}
	for _, bad := range []string{
		"",
		"ws://controller.example.com:15002",
		"http://controller.example.com:15002",
		"https://controller.example.com:15002",
		"ftp://controller.example.com",
		"wss://user:pass@controller.example.com:15002",
		"wss://controller.example.com:99999",
		"wss://controller.example.com:abc",
		"wss://:15002",
	} {
		if got, _, err := normalizeCandidateURL(bad); err == nil {
			t.Fatalf("expected error for invalid endpoint %q, got %q", bad, got)
		}
	}
}

func TestDiscoveryFSMTransitions(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	statePath := filepath.Join(tmp, "discovery.state.json")
	flashPath := filepath.Join(tmp, "gateway.flash")
	_ = os.WriteFile(flashPath, []byte("gw1.example.com:15002\n"), 0o644)

	var online atomic.Bool
	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       flashPath,
		ImageDetailsPath:       filepath.Join(tmp, "missing.json"),
		ValidateTimeout:        120 * time.Second,
		OfflineTimeout:         4 * time.Hour,
		Now:                    func() time.Time { return now },
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no") },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return nil, errors.New("none") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) {
			return online.Load(), nil
		},
	}

	// DISCOVER -> VALIDATING
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateValidating {
		t.Fatalf("expected VALIDATING, got %+v err=%v", rec, err)
	}

	// Validation timeout (>120s) -> back to DISCOVER
	now = now.Add(121 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateDiscover {
		t.Fatalf("expected DISCOVER after validation timeout, got %+v err=%v", rec, err)
	}

	// Connect succeeds -> ONLINE
	online.Store(true)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline {
		t.Fatalf("expected ONLINE, got %+v err=%v", rec, err)
	}

	// Connection lost -> OFFLINE
	online.Store(false)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOffline {
		t.Fatalf("expected OFFLINE, got %+v err=%v", rec, err)
	}

	// Offline > 4 hours -> ORPHAN -> re-discovers on next step
	now = now.Add(4*time.Hour + time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOrphan {
		t.Fatalf("expected ORPHAN after >4h offline, got %+v err=%v", rec, err)
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateValidating {
		t.Fatalf("expected ORPHAN -> VALIDATING on re-scan, got %+v err=%v", rec, err)
	}

	// Persisted discovery.state.json exists and is valid JSON.
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected persisted discovery.state.json: %v", err)
	}
}

func TestCDSMTLSQuery(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	opKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        f.serial,
		NotBefore: f.now.Add(-time.Hour),
		NotAfter:  f.now.AddDate(2, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: opKey,
		Parent:    f.intCA,
	})
	opKeyDER, _ := x509.MarshalPKCS8PrivateKey(opKey)
	if _, _, _, err := installOperationalCredentials(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKeyDER})); err != nil {
		t.Fatalf("installOperationalCredentials: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing client cert", http.StatusUnauthorized)
			return
		}
		wantSerial := formatSerialForCDS(f.serial)
		if !strings.HasSuffix(r.URL.Path, "/"+wantSerial) {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"controller_endpoint": "owgw.open-lan.org"})
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	ep, err := queryCDSWithOperationalMTLS(context.Background(), DiscoveryOptions{
		Serial:         f.serial,
		DeviceCertsDir: f.deviceDir,
		CDSBaseURL:     srv.URL + "/v1/devices",
		ExtraRootCAs:   pool,
	}, f.serial)
	if err != nil {
		t.Fatalf("queryCDSWithOperationalMTLS failed: %v", err)
	}
	if ep != "owgw.open-lan.org" {
		t.Fatalf("expected owgw.open-lan.org, got %q", ep)
	}
	if got := formatSerialForCDS("089798eeb450"); got != "08:97:98:ee:b4:50" {
		t.Fatalf("expected colon-formatted serial 08:97:98:ee:b4:50, got %q", got)
	}

	if _, err := queryCDSWithOperationalMTLS(context.Background(), DiscoveryOptions{
		Serial:         f.serial,
		DeviceCertsDir: f.deviceDir,
		ExtraRootCAs:   pool,
	}, f.serial); err == nil {
		t.Fatal("expected error when CDSBaseURL is not configured")
	}

	// Cross-origin redirect must NOT be followed (operational mTLS cert must not be sent elsewhere).
	var targetHits atomic.Int32
	targetSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"controller_endpoint": "evil.example.com"})
	}))
	targetSrv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	targetSrv.StartTLS()
	defer targetSrv.Close()
	pool.AddCert(targetSrv.Certificate())

	redirectSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	redirectSrv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	redirectSrv.StartTLS()
	defer redirectSrv.Close()
	pool.AddCert(redirectSrv.Certificate())

	if _, err := queryCDSWithOperationalMTLS(context.Background(), DiscoveryOptions{
		Serial:         f.serial,
		DeviceCertsDir: f.deviceDir,
		CDSBaseURL:     redirectSrv.URL + "/v1/devices",
		ExtraRootCAs:   pool,
	}, f.serial); err == nil {
		t.Fatal("expected cross-origin CDS redirect to be rejected")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected 0 requests to redirect target, got %d", targetHits.Load())
	}

	// Pinned operational root bundle MUST exclude unrelated CAs present in downloaded operational.ca.
	unrelatedCA := newTestCA(t, "Unrelated Downloaded CA", true, nil, f.now)
	pinnedPath := filepath.Join(t.TempDir(), "operational_roots.ca")
	if err := os.WriteFile(pinnedPath, f.rootCA.PEM, 0o444); err != nil {
		t.Fatalf("write pinned roots: %v", err)
	}
	// Put unrelated CA into operational.ca alongside the valid intermediate.
	combined := append(append([]byte(nil), f.intCA.PEM...), unrelatedCA.PEM...)
	if err := os.WriteFile(filepath.Join(f.deviceDir, "operational.ca"), combined, 0o644); err != nil {
		t.Fatalf("write operational.ca: %v", err)
	}
	unrelatedSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"controller_endpoint": "evil.example.com"})
	}))
	// F98: Generate a server cert with a valid 127.0.0.1 IP SAN signed by unrelatedCA.
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(901),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    f.now.Add(-time.Hour),
		NotAfter:     f.now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, unrelatedCA.Cert, &srvKey.PublicKey, unrelatedCA.Key)
	if err != nil {
		t.Fatalf("create unrelated CDS server cert: %v", err)
	}
	unrelatedSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}},
	}
	unrelatedSrv.StartTLS()
	defer unrelatedSrv.Close()

	// Confirm the cert & IP SAN succeed when unrelatedCA is explicitly trusted.
	explicitUnrelatedPath := filepath.Join(t.TempDir(), "unrelated_root.ca")
	if err := os.WriteFile(explicitUnrelatedPath, unrelatedCA.PEM, 0o444); err != nil {
		t.Fatalf("write unrelated root: %v", err)
	}
	ep, err = queryCDSWithOperationalMTLS(context.Background(), DiscoveryOptions{
		Serial:            f.serial,
		DeviceCertsDir:    f.deviceDir,
		OperationalCAPath: explicitUnrelatedPath,
		CDSBaseURL:        unrelatedSrv.URL + "/v1/devices",
	}, f.serial)
	if err != nil || ep != "evil.example.com" {
		t.Fatalf("expected valid IP-SAN cert to succeed when its CA is explicitly trusted, got ep=%q err=%v", ep, err)
	}

	// Confirm the same valid IP-SAN cert is REJECTED under pinned roots even though unrelatedCA is in operational.ca.
	if _, err := queryCDSWithOperationalMTLS(context.Background(), DiscoveryOptions{
		Serial:            f.serial,
		DeviceCertsDir:    f.deviceDir,
		OperationalCAPath: pinnedPath,
		CDSBaseURL:        unrelatedSrv.URL + "/v1/devices",
	}, f.serial); err == nil {
		t.Fatal("expected CDS server signed by unrelated CA in operational.ca to be rejected when pinned roots are configured")
	}
}

func TestApplyDiscoveryCandidateAndParseWSLogs(t *testing.T) {
	fx := newDiscoveryAuthFixture(t, `{"cloud":{"url":"wss://openwifi.wlan.local:15002","tls":{"ca_file":"/etc/olg/device-certs/ca.pem","server_name":"openwifi.wlan.local"}}}`)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "", fx.deps, DiscoveryCandidate{
		Source:   "dhcp_option_224",
		Endpoint: "controller.corp.com:15002",
	}); err != nil {
		t.Fatalf("applyDiscoveryCandidateWithDeps: %v", err)
	}
	raw, err := os.ReadFile(fx.cfgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	cloud := parsed["cloud"].(map[string]any)
	tlsMap := cloud["tls"].(map[string]any)
	if cloud["url"] != "wss://controller.corp.com:15002" || tlsMap["server_name"] != "controller.corp.com" {
		t.Fatalf("unexpected updated config: %+v", parsed)
	}

	if parseUCentralWSConnectedFromLogs("Initializing WSClient for wss://other:15002\n[WS STATE] Changed to: connected\n", "wss://controller.corp.com:15002") {
		t.Fatal("must reject connected status for a different WS URL")
	}
	if parseUCentralWSConnectedFromLogs("Initializing WSClient for wss://controller.corp.com:15002\n[WS STATE] Changed to: connected\n[WS STATE] Changed to: disconnected\n", "wss://controller.corp.com:15002") {
		t.Fatal("must return false when latest state is disconnected")
	}
	if !parseUCentralWSConnectedFromLogs("Initializing WSClient for wss://controller.corp.com:15002\n[WS STATE] Changed to: connecting\n[WS STATE] Changed to: connected\n", "wss://controller.corp.com:15002") {
		t.Fatal("expected connected=true when URL matches and latest state is connected")
	}
}

func TestDiscoveryFSMFallbackAcrossCandidates(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	statePath := filepath.Join(tmp, "discovery.state.json")
	flashPath := filepath.Join(tmp, "gateway.flash")
	_ = os.WriteFile(flashPath, []byte("flash-gw.example.com:15002\n"), 0o644)

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       flashPath,
		ImageDetailsPath:       filepath.Join(tmp, "missing.json"),
		ValidateTimeout:        120 * time.Second,
		OfflineTimeout:         4 * time.Hour,
		Now:                    func() time.Time { return now },
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "203.0.113.15",
				Timestamp:   now.Add(-time.Minute).Unix(),
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   "bad-opt224.example.com:15002",
				Option138:   "198.51.100.10:15002",
			}, nil
		},
		ApplyCandidate: func(_ context.Context, c DiscoveryCandidate) error {
			if c.Source == "dhcp_option_224" {
				return errors.New("apply failed")
			}
			return nil
		},
		CheckControllerOnline: func(_ context.Context, c DiscoveryCandidate) (bool, error) {
			return c.Source == "flash_gateway", nil
		},
	}

	// 1. Highest priority (dhcp_option_224) fails ApplyCandidate -> marked attempted, stays DISCOVER.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || rec.State != DiscoveryStateDiscover {
		t.Fatalf("expected DISCOVER after option 224 apply failure, got %+v err=%v", rec, err)
	}

	// 2. Next step skips option 224 and tries dhcp_option_138 -> enters VALIDATING.
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateValidating || rec.Candidate == nil || rec.Candidate.Source != "dhcp_option_138" {
		t.Fatalf("expected VALIDATING on dhcp_option_138, got %+v err=%v", rec, err)
	}

	// 3. dhcp_option_138 times out -> marked attempted, returns to DISCOVER.
	now = now.Add(121 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateDiscover {
		t.Fatalf("expected DISCOVER after option 138 timeout, got %+v err=%v", rec, err)
	}

	// 4. Next step skips both DHCP options and selects flash_gateway -> succeeds to ONLINE and clears blocklist.
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate == nil || rec.Candidate.Source != "flash_gateway" {
		t.Fatalf("expected ONLINE on flash_gateway fallback, got %+v err=%v", rec, err)
	}
	if len(rec.AttemptedCandidates) != 0 {
		t.Fatalf("expected AttemptedCandidates cleared on ONLINE, got %v", rec.AttemptedCandidates)
	}
}

func TestParseUCentralWSConnectedAfterSustainedLogging(t *testing.T) {
	var b strings.Builder
	b.WriteString("Initializing WSClient for wss://controller.corp.com:15002...\n")
	b.WriteString("[WS STATE] Changed to: connecting\n")
	b.WriteString("[WS STATE] Changed to: connected\n")
	for i := 0; i < 250; i++ {
		b.WriteString("telemetry: heartbeat forwarded\n")
	}
	if !parseUCentralWSConnectedFromLogs(b.String(), "wss://controller.corp.com:15002") {
		t.Fatal("expected connected=true even after 250+ subsequent log lines")
	}
}

func TestDiscoveryFSMDHCPChangeDuringValidating(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	statePath := filepath.Join(tmp, "discovery.state.json")
	activeOpt224 := "controller-a.example.com:15002"

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       filepath.Join(tmp, "missing.flash"),
		ImageDetailsPath:       filepath.Join(tmp, "missing.json"),
		ValidateTimeout:        120 * time.Second,
		OfflineTimeout:         4 * time.Hour,
		Now:                    func() time.Time { return now },
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "203.0.113.15",
				Timestamp:   now.Add(-time.Minute).Unix(),
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   activeOpt224,
			}, nil
		},
		CheckControllerOnline: func(_ context.Context, c DiscoveryCandidate) (bool, error) {
			return c.Endpoint == "wss://controller-b.example.com:15002", nil
		},
	}

	// Step 1: Enter VALIDATING on controller A.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateValidating || rec.Candidate.Endpoint != "wss://controller-a.example.com:15002" {
		t.Fatalf("expected VALIDATING on controller A, got %+v err=%v", rec, err)
	}

	// Step 2: DHCP renewal changes Option 224 to controller B during VALIDATING.
	activeOpt224 = "controller-b.example.com:15002"
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate.Endpoint != "wss://controller-b.example.com:15002" {
		t.Fatalf("expected immediate switch to controller B and ONLINE, got %+v err=%v", rec, err)
	}
}

func TestApplyDiscoveryCandidateRetriesFailedRestartAndPropagatesInspectError(t *testing.T) {
	binDir := t.TempDir()
	composeFile := filepath.Join(t.TempDir(), "docker-compose.yml")
	_ = os.WriteFile(composeFile, []byte("services:\n  ucentral-client:\n    image: ucentral-client:latest\n"), 0o644)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	_ = os.WriteFile(cfgPath, []byte(`{"cloud":{"url":"wss://old.example.com:15002","tls":{"server_name":"old.example.com"}}}`), 0o600)

	stateFile := filepath.Join(t.TempDir(), "docker-mode")
	restartCountFile := filepath.Join(t.TempDir(), "restarts")
	_ = os.WriteFile(restartCountFile, []byte("0"), 0o644)

	dockerScript := `#!/bin/sh
mode=$(cat "` + stateFile + `")
if [ "$1" = "compose" ] && [ "$3" = "` + composeFile + `" ] && [ "$4" = "ps" ]; then
  if [ "$mode" = "inspect-fail" ]; then
    echo "docker down" >&2
    exit 1
  fi
  echo "cid-1"
  exit 0
fi
	if [ "$1" = "restart" ] && [ "$2" = "cid-1" ]; then
  n=$(cat "` + restartCountFile + `")
  echo $((n + 1)) > "` + restartCountFile + `"
  if [ "$mode" = "restart-fail" ]; then
    echo "restart boom" >&2
    exit 1
  fi
  exit 0
fi
if [ "$1" = "inspect" ]; then
  case "$2" in
    --format)
      case "$3" in
        *StartedAt*) echo "2026-12-23T06:00:00Z" ;;
        *) printf "ucentral-client:latest\nsha256:expected\n" ;;
      esac
      ;;
  esac
  exit 0
fi
if [ "$1" = "logs" ]; then
  if [ "$mode" = "restart-done" ]; then
    echo "Initializing WSClient for wss://new.example.com:15002..."
  else
    echo "Initializing WSClient for wss://old.example.com:15002..."
  fi
  exit 0
fi
exit 1
`
	_ = os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerScript), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	cand := DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "new.example.com:15002"}
	fx := newDiscoveryAuthFixture(t, `{"cloud":{"url":"wss://old.example.com:15002","tls":{"server_name":"old.example.com"}}}`)
	fx.deps.InspectUCentral = func(ctx context.Context, cf string) (*UCentralContainerState, error) {
		return inspectDockerUCentral(ctx, cf, 5*time.Second)
	}
	fx.deps.ExpectedImageID = func(context.Context, string) (string, error) {
		return "sha256:expected", nil
	}
	fx.deps.RestartContainer = restartDockerContainerByID
	fx.deps.CheckWSURL = func(ctx context.Context, cid string) (string, error) {
		initURL, _, err := readUCentralWSStatusFromDocker(ctx, cid)
		return initURL, err
	}
	fx.writeAuth(t, func(rec *UCentralAuthRecord) {
		rec.ContainerID = "cid-1"
		rec.Image = "ucentral-client:latest"
		rec.ImageID = "sha256:expected"
	})

	// 1. Inspect error must be propagated as deferred without modifying config.json.
	_ = os.WriteFile(stateFile, []byte("inspect-fail"), 0o644)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, composeFile, fx.deps, cand); !errors.Is(err, errDiscoveryDeferredByLifecycle) {
		t.Fatalf("expected deferred docker inspect error, got %v", err)
	}

	// 2. Restart failure after config write returns error.
	_ = os.WriteFile(stateFile, []byte("restart-fail"), 0o644)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, composeFile, fx.deps, cand); err == nil {
		t.Fatal("expected restart error on first attempt")
	}

	// 3. Even though config.json already contains new.example.com, the running container still
	// logs old.example.com -> next call MUST retry restart by verified container ID!
	_ = os.WriteFile(stateFile, []byte("restart-ok-old-log"), 0o644)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, composeFile, fx.deps, cand); err != nil {
		t.Fatalf("expected restart retry to succeed, got %v", err)
	}
	rawCount, _ := os.ReadFile(restartCountFile)
	if strings.TrimSpace(string(rawCount)) != "2" {
		t.Fatalf("expected 2 restart attempts (initial failure + retry), got %q", strings.TrimSpace(string(rawCount)))
	}
}

func TestApplyDiscoveryCandidateBlockedByLifecycleAndSerialized(t *testing.T) {
	originalCfg := `{"cloud":{"url":"wss://old.example.com:15002","tls":{"server_name":"old.example.com"}}}`
	fx := newDiscoveryAuthFixture(t, originalCfg)
	cand := DiscoveryCandidate{Source: "cds", Endpoint: "new.example.com:15002"}

	// 1. Missing cloud-state.json must fail closed.
	_ = os.Remove(fx.deps.CloudStatePath)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "", fx.deps, cand); err == nil {
		t.Fatal("expected error when cloud-state.json is missing")
	}

	// 2. Empty credentials_state must fail closed.
	emptyCredsJSON, _ := json.Marshal(CloudStateRecord{
		State: CloudStateUCentralStarted,
	})
	_ = os.WriteFile(fx.deps.CloudStatePath, emptyCredsJSON, 0o600)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "", fx.deps, cand); err == nil {
		t.Fatal("expected error when credentials_state is empty")
	}

	// 3. CREDENTIALS_READY with container_state=START_FAILED / IMAGE_UNAVAILABLE must fail closed.
	startFailedJSON, _ := json.Marshal(CloudStateRecord{
		State:            CloudStateCredentialsReady,
		CredentialsState: CloudStateCredentialsReady,
		ContainerState:   "START_FAILED",
	})
	_ = os.WriteFile(fx.deps.CloudStatePath, startFailedJSON, 0o600)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "", fx.deps, cand); !errors.Is(err, errDiscoveryDeferredByLifecycle) {
		t.Fatalf("expected deferred error on START_FAILED, got %v", err)
	}
	imgUnavailableJSON, _ := json.Marshal(CloudStateRecord{
		State:            CloudStateCredentialsReady,
		CredentialsState: CloudStateCredentialsReady,
		ContainerState:   "IMAGE_UNAVAILABLE",
	})
	_ = os.WriteFile(fx.deps.CloudStatePath, imgUnavailableJSON, 0o600)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "", fx.deps, cand); !errors.Is(err, errDiscoveryDeferredByLifecycle) {
		t.Fatalf("expected deferred error on IMAGE_UNAVAILABLE, got %v", err)
	}

	// 4. Lifecycle ENROLLMENT_BLOCKED prevents config update and container restart.
	blockedJSON, _ := json.Marshal(CloudStateRecord{
		State:            CloudStateEnrollmentBlocked,
		CredentialsState: CloudStateEnrollmentPending,
	})
	_ = os.WriteFile(fx.deps.CloudStatePath, blockedJSON, 0o600)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "", fx.deps, cand); err == nil {
		t.Fatal("expected error when lifecycle state is ENROLLMENT_BLOCKED")
	}
	afterBlocked, _ := os.ReadFile(fx.cfgPath)
	if string(afterBlocked) != originalCfg {
		t.Fatalf("config.json must not be modified when lifecycle blocks onboarding, got %s", string(afterBlocked))
	}

	// 5. Present reboot-required marker must fail closed even when cloud-state.json and auth are READY.
	readyJSON, _ := json.Marshal(CloudStateRecord{
		State:            CloudStateUCentralStarted,
		CredentialsState: CloudStateCredentialsReady,
		ContainerState:   CloudStateUCentralStarted,
		Serial:           "089798eeb450",
	})
	_ = os.WriteFile(fx.deps.CloudStatePath, readyJSON, 0o600)
	_ = os.WriteFile(fx.deps.RebootRequiredPath, []byte("reset in progress\n"), 0o600)
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "", fx.deps, cand); err == nil {
		t.Fatal("expected error when reboot-required marker is present")
	}
	_ = os.Remove(fx.deps.RebootRequiredPath)

	// 6. Holding the lifecycle lock blocks applyDiscoveryCandidateWithDeps until released.
	unlock, err := acquireFileLock(fx.deps.LifecycleLockPath)
	if err != nil {
		t.Fatalf("acquireFileLock: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "", fx.deps, cand)
	}()

	select {
	case err := <-done:
		unlock()
		t.Fatalf("expected applyDiscoveryCandidateWithDeps to wait for lifecycle lock, returned early: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	unlock()
	if err := <-done; err != nil {
		t.Fatalf("expected applyDiscoveryCandidateWithDeps to succeed after lock release: %v", err)
	}
	afterOK, _ := os.ReadFile(fx.cfgPath)
	if !strings.Contains(string(afterOK), "wss://new.example.com:15002") {
		t.Fatalf("expected config.json to be updated after lock release, got %s", string(afterOK))
	}

	// 7. Deferral from lifecycle does NOT mark candidate as attempted in StepDiscoveryFSM.
	now := time.Now().UTC()
	lease := &WANDHCPLease{
		EventType:   "BOUND",
		LeaseIP:     "192.0.2.1",
		LeaseExpiry: now.Add(time.Hour).Unix(),
		Option224:   "wss://primary.example.com:15002",
		Timestamp:   now.Add(-time.Minute).Unix(),
	}
	opts := DiscoveryOptions{
		DiscoveryStatePath:     filepath.Join(fx.dir, "discovery.state.json"),
		FlashGatewayPath:       filepath.Join(fx.dir, "no-flash"),
		ImageDetailsPath:       filepath.Join(fx.dir, "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		Now:                    func() time.Time { return now },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return lease, nil },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		ApplyCandidate: func(context.Context, DiscoveryCandidate) error {
			return errDiscoveryDeferredByLifecycle
		},
	}
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || rec.State != DiscoveryStateDiscover || len(rec.AttemptedCandidates) != 0 {
		t.Fatalf("expected deferred apply to stay DISCOVER without marking candidate attempted, got rec=%+v err=%v", rec, err)
	}
	var appliedEndpoint string
	opts.ApplyCandidate = func(_ context.Context, c DiscoveryCandidate) error {
		appliedEndpoint = c.Endpoint
		return nil
	}
	rec2, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec2.State != DiscoveryStateValidating || appliedEndpoint != "wss://primary.example.com:15002" {
		t.Fatalf("expected same primary candidate applied once authorized, got ep=%q rec=%+v err=%v", appliedEndpoint, rec2, err)
	}
}

func TestDiscoveryFSMRetainsActiveLeaseAcrossTransientKVReadError(t *testing.T) {
	now := time.Now().UTC()
	expiry := now.Add(10 * time.Minute).Unix()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")

	applyCalls := 0
	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		LifecycleLockPath:      filepath.Join(filepath.Dir(statePath), "lifecycle.lock"),
		PendingEndpointPath:    filepath.Join(filepath.Dir(statePath), "discovery-pending.json"),
		ClientConfigPath:       filepath.Join(filepath.Dir(statePath), "client.json"),
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		Now:                    func() time.Time { return now },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		ApplyCandidate: func(context.Context, DiscoveryCandidate) error {
			applyCalls++
			return nil
		},
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) {
			return true, nil
		},
	}

	// Start ONLINE via Option 224.
	rec := &DiscoveryStateRecord{
		State:              DiscoveryStateOnline,
		Candidate:          &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://opt224.example.com:15002"},
		LastLeaseOption224: "opt224.example.com:15002",
		LastLeaseExpiry:    expiry,
	}

	// 1. Transient KV read error BEFORE expiry -> stays ONLINE, no apply/restart, expiry unchanged.
	opts.ReadDHCPLease = func(context.Context) (*WANDHCPLease, error) {
		return nil, errors.New("nats timeout")
	}
	rec, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.LastLeaseExpiry != expiry || applyCalls != 0 {
		t.Fatalf("expected ONLINE retained across transient KV error, got rec=%+v applyCalls=%d err=%v", rec, applyCalls, err)
	}

	// 2. Transient KV read error PAST original expiry -> withdraws active DHCP candidate.
	now = time.Unix(expiry+1, 0).UTC()
	recExpired, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || recExpired.State != DiscoveryStateDiscover || recExpired.Candidate != nil || recExpired.LastLeaseExpiry != 0 {
		t.Fatalf("expected withdrawal once original expiry passed, got rec=%+v err=%v", recExpired, err)
	}

	// 3. Confirmed RELEASE before expiry -> withdraws immediately and invokes ClearCandidate when no fallback exists.
	clearCalls := 0
	opts.ClearCandidate = func(context.Context) error {
		clearCalls++
		return nil
	}
	now = time.Unix(expiry-60, 0).UTC()
	rec.LastLeaseExpiry = expiry
	rec.State = DiscoveryStateOnline
	rec.Candidate = &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://opt224.example.com:15002"}
	rec.LastLeaseOption224 = "opt224.example.com:15002"
	opts.ReadDHCPLease = func(context.Context) (*WANDHCPLease, error) {
		return &WANDHCPLease{EventType: "RELEASE", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
	}
	recReleased, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || recReleased.State != DiscoveryStateDiscover || recReleased.Candidate != nil || recReleased.LastLeaseOption224 != "" || clearCalls != 1 {
		t.Fatalf("expected immediate withdrawal and ClearCandidate on confirmed RELEASE, got rec=%+v clearCalls=%d err=%v", recReleased, clearCalls, err)
	}

	// 4. Verify clearDiscoveryCandidateSerialized removes cloud.url and cloud.tls.server_name.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	lockPath := filepath.Join(dir, "pki2-lifecycle.lock")
	_ = os.WriteFile(cfgPath, []byte(`{"cloud":{"url":"wss://opt224.example.com:15002","tls":{"server_name":"opt224.example.com","ca_file":"/etc/olg/device-certs/ca.pem"}}}`), 0o600)
	if err := clearDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, nil); err != nil {
		t.Fatalf("clearDiscoveryCandidateSerialized failed: %v", err)
	}
	raw, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(raw), "opt224.example.com") {
		t.Fatalf("expected withdrawn controller cleared from config.json, got %s", string(raw))
	}
}

func TestDiscoveryFSMLazyCDSNotCalledWhenOnlineOrLocalAvailable(t *testing.T) {
	now := time.Now().UTC()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")
	var cdsCalls atomic.Int32

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		Now:                    func() time.Time { return now },
		VerifyOperationalCreds: func(time.Time) error { return nil },
		QueryCDS: func(context.Context, string) (string, error) {
			cdsCalls.Add(1)
			return "cds.example.com:15002", nil
		},
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "192.0.2.10",
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   "opt224.example.com:15002",
				Timestamp:   now.Add(-time.Minute).Unix(),
			}, nil
		},
		ApplyCandidate:        func(context.Context, DiscoveryCandidate) error { return nil },
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) { return true, nil },
	}

	// 1. Selecting local Option 224 and staying ONLINE across repeated polls -> 0 CDS calls.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateOnline {
		t.Fatalf("expected ONLINE via Option 224, got rec=%+v err=%v", rec, err)
	}
	for i := 0; i < 5; i++ {
		rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
		if err != nil || rec.State != DiscoveryStateOnline {
			t.Fatalf("poll %d failed: rec=%+v err=%v", i, rec, err)
		}
	}
	if cdsCalls.Load() != 0 {
		t.Fatalf("expected 0 CDS calls while local Option 224 is selected/ONLINE, got %d", cdsCalls.Load())
	}

	// 2. Exhausted local candidate -> lazily calls CDS and recovers!
	rec.State = DiscoveryStateDiscover
	rec.Candidate = nil
	rec.AttemptedCandidates = markCandidateAttempted(nil, DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://opt224.example.com:15002"})
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate == nil || rec.Candidate.Source != "cds" {
		t.Fatalf("expected lazy CDS recovery after local candidates exhausted, got rec=%+v err=%v", rec, err)
	}
	if cdsCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 CDS call when local exhausted, got %d", cdsCalls.Load())
	}

	// 3. EST_BOOTSTRAP_PENDING with no local candidates -> 0 additional CDS calls.
	opts.ReadDHCPLease = func(context.Context) (*WANDHCPLease, error) { return nil, nil }
	opts.VerifyOperationalCreds = func(time.Time) error { return errors.New("no operational cert") }
	recPending, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || !recPending.ESTBootstrapPending || cdsCalls.Load() != 1 {
		t.Fatalf("expected 0 CDS calls when EST pending, got rec=%+v cdsCalls=%d err=%v", recPending, cdsCalls.Load(), err)
	}
}

func TestDiscoveryFSMSurfacesSaveStateErrors(t *testing.T) {
	now := time.Now().UTC()
	// Use a path where the parent is a regular file so saveDiscoveryState fails deterministically.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(blocker, []byte("x"), 0o644)
	badStatePath := filepath.Join(blocker, "discovery.state.json")

	opts := DiscoveryOptions{
		DiscoveryStatePath:     badStatePath,
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return nil, nil },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		Now:                    func() time.Time { return now },
	}

	// 1. No-candidate early return surfaces saveDiscoveryState error.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || !strings.Contains(err.Error(), "save discovery state") || rec == nil {
		t.Fatalf("expected save discovery state error on no-candidate branch, got rec=%+v err=%v", rec, err)
	}

	// 2. Failed-apply early return preserves BOTH apply error and saveDiscoveryState error.
	opts.ReadDHCPLease = func(context.Context) (*WANDHCPLease, error) {
		return &WANDHCPLease{
			EventType:   "BOUND",
			LeaseIP:     "192.0.2.10",
			LeaseExpiry: now.Add(time.Hour).Unix(),
			Option224:   "ctrl.example.com:15002",
			Timestamp:   now.Add(-time.Minute).Unix(),
		}, nil
	}
	opts.ApplyCandidate = func(context.Context, DiscoveryCandidate) error {
		return errors.New("apply boom")
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || !strings.Contains(err.Error(), "apply boom") || !strings.Contains(err.Error(), "save discovery state") {
		t.Fatalf("expected both apply and save errors preserved, got rec=%+v err=%v", rec, err)
	}
	if rec == nil || len(rec.AttemptedCandidates) != 1 {
		t.Fatalf("expected in-memory attempted candidate preserved for retry, got %+v", rec)
	}
}

func TestDiscoveryFSMPendingClearRetryAndStartStoppedClient(t *testing.T) {
	now := time.Now().UTC()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")

	clearCalls := 0
	failClear := true
	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		LifecycleLockPath:      filepath.Join(filepath.Dir(statePath), "lifecycle.lock"),
		PendingEndpointPath:    filepath.Join(filepath.Dir(statePath), "discovery-pending.json"),
		ClientConfigPath:       filepath.Join(filepath.Dir(statePath), "client.json"),
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		Now:                    func() time.Time { return now },
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{EventType: "RELEASE", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
		},
		ClearCandidate: func(context.Context) error {
			clearCalls++
			if failClear {
				return errors.New("docker stop timeout")
			}
			return nil
		},
	}

	// 1. Initial RELEASE where ClearCandidate fails -> PendingClear stays true.
	rec := &DiscoveryStateRecord{
		State:              DiscoveryStateOnline,
		Candidate:          &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://old.example.com:15002"},
		LastLeaseOption224: "old.example.com:15002",
		LastLeaseExpiry:    now.Add(time.Hour).Unix(),
	}
	rec, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err == nil || !rec.PendingClear || clearCalls != 1 {
		t.Fatalf("expected PendingClear=true after failed ClearCandidate, got rec=%+v calls=%d err=%v", rec, clearCalls, err)
	}

	// 2. Next poll retries ClearCandidate even though Candidate is already nil; clears PendingClear on success.
	failClear = false
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.PendingClear || clearCalls != 2 {
		t.Fatalf("expected PendingClear retried and cleared on success, got rec=%+v calls=%d err=%v", rec, clearCalls, err)
	}

	// 3. When ucentral-client is stopped, discovery must NOT run `docker compose up -d` directly;
	// it defers cleanly to lifecycle reconciliation.
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	composeFile := filepath.Join(dir, "docker-compose.yml")
	_ = os.WriteFile(composeFile, []byte("services: {}\n"), 0o644)
	upLog := filepath.Join(dir, "up.log")

	fx := newDiscoveryAuthFixture(t, `{"cloud":{"tls":{"ca_file":"/etc/olg/device-certs/ca.pem"}}}`)
	fx.deps.InspectUCentral = func(ctx context.Context, cf string) (*UCentralContainerState, error) {
		return inspectDockerUCentral(ctx, cf, 5*time.Second)
	}
	fx.deps.RequestReconcile = func(context.Context) {}

	dockerScript := `#!/bin/sh
if [ "$1" = "compose" ] && [ "$4" = "ps" ]; then
  exit 0
fi
if [ "$1" = "compose" ] && [ "$4" = "up" ]; then
  echo "$*" >> "` + upLog + `"
  exit 0
fi
exit 0
`
	_ = os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerScript), 0o755)
	// Restrict PATH to binDir so we don't trigger real systemctl on the dev host.
	t.Setenv("PATH", binDir)

	cand := DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "new.example.com:15002"}
	err = applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, composeFile, fx.deps, cand)
	if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
		t.Fatalf("expected errDiscoveryDeferredByLifecycle when container stopped, got %v", err)
	}
	rawUp, _ := os.ReadFile(upLog)
	if len(rawUp) != 0 {
		t.Fatalf("discovery must NOT run docker compose up directly, got %q", string(rawUp))
	}
}

func TestDiscoveryFSMCDSBackoffCapJitterAndReset(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")
	var cdsCalls int
	cdsErr := errors.New("cds timeout")
	cdsResp := ""
	var lease *WANDHCPLease

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		VerifyOperationalCreds: func(time.Time) error { return nil },
		Now:                    func() time.Time { return now },
		// Deterministic jitter: return exact base delay for predictable assertions.
		CDSJitter: func(base time.Duration) time.Duration { return base },
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return lease, nil
		},
		QueryCDS: func(context.Context, string) (string, error) {
			cdsCalls++
			return cdsResp, cdsErr
		},
		ApplyCandidate:        func(context.Context, DiscoveryCandidate) error { return nil },
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) { return true, nil },
	}

	// 1. Failure #1 -> 30s backoff.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || cdsCalls != 1 || rec.CDSFailures != 1 {
		t.Fatalf("step 1 failed: calls=%d rec=%+v err=%v", cdsCalls, rec, err)
	}
	// Poll at +15s -> skipped due to backoff.
	now = now.Add(15 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || cdsCalls != 1 {
		t.Fatalf("expected backoff skip at +15s, calls=%d rec=%+v err=%v", cdsCalls, rec, err)
	}

	// 2. Failure #2 at +30s -> 60s backoff.
	now = now.Add(15 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || cdsCalls != 2 || rec.CDSFailures != 2 {
		t.Fatalf("step 2 failed: calls=%d rec=%+v err=%v", cdsCalls, rec, err)
	}
	// Poll at +45s -> skipped.
	now = now.Add(45 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || cdsCalls != 2 {
		t.Fatalf("expected backoff skip during 60s window, calls=%d", cdsCalls)
	}

	// 3. Failure #3 (unusable empty response) -> 120s backoff (capped).
	now = now.Add(15 * time.Second)
	cdsErr = nil
	cdsResp = "   "
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || cdsCalls != 3 || rec.CDSFailures != 3 {
		t.Fatalf("step 3 failed: calls=%d rec=%+v err=%v", cdsCalls, rec, err)
	}
	// Poll at +90s -> still skipped (cap is 120s).
	now = now.Add(90 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || cdsCalls != 3 {
		t.Fatalf("expected backoff skip at +90s within 120s cap, calls=%d", cdsCalls)
	}

	// 4. During backoff, a new valid DHCP Option 224 lease is still picked up immediately!
	lease = &WANDHCPLease{
		EventType:   "BOUND",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: now.Add(time.Hour).Unix(),
		Option224:   "opt224.example.com:15002",
		Timestamp:   now.Add(-time.Minute).Unix(),
	}
	recDHCP, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || recDHCP.State != DiscoveryStateOnline || recDHCP.Candidate == nil || recDHCP.Candidate.Source != "dhcp_option_224" {
		t.Fatalf("expected DHCP picked up immediately during CDS backoff, got rec=%+v err=%v", recDHCP, err)
	}
	lease = nil

	// 5. After 120s cap passes and CDS recovers -> resets failures and next_retry_at.
	now = now.Add(30 * time.Second)
	cdsResp = "cds.example.com:15002"
	recOK, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || cdsCalls != 4 || recOK.CDSFailures != 0 || recOK.CDSNextRetryAt != "" || recOK.State != DiscoveryStateOnline {
		t.Fatalf("expected CDS recovery and reset, got calls=%d rec=%+v err=%v", cdsCalls, recOK, err)
	}
}

func TestDiscoveryFSMSameIPRenewalOmitsOptions(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")
	var applyCalls, cdsCalls int
	var online bool = true
	var lease *WANDHCPLease

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		LifecycleLockPath:      filepath.Join(filepath.Dir(statePath), "lifecycle.lock"),
		PendingEndpointPath:    filepath.Join(filepath.Dir(statePath), "discovery-pending.json"),
		ClientConfigPath:       filepath.Join(filepath.Dir(statePath), "client.json"),
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		VerifyOperationalCreds: func(time.Time) error { return nil },
		Now:                    func() time.Time { return now },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return lease, nil },
		QueryCDS: func(context.Context, string) (string, error) {
			cdsCalls++
			return "cds.example.com:15002", nil
		},
		ApplyCandidate: func(context.Context, DiscoveryCandidate) error {
			applyCalls++
			return nil
		},
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) {
			return online, nil
		},
	}

	// 1. Initial BOUND with Option 224 -> ONLINE (applyCalls=1).
	lease = &WANDHCPLease{
		EventType:   "BOUND",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: now.Add(time.Hour).Unix(),
		Option224:   "opt224.example.com:15002",
		Timestamp:   now.Unix(),
	}
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate.Source != "dhcp_option_224" || applyCalls != 1 || cdsCalls != 0 {
		t.Fatalf("initial BOUND failed: rec=%+v apply=%d cds=%d err=%v", rec, applyCalls, cdsCalls, err)
	}

	// 2. Same-IP RENEW omitting both options -> retains ONLINE candidate, updates expiry, 0 apply/CDS calls.
	now = now.Add(30 * time.Minute)
	renewExpiry := now.Add(time.Hour).Unix()
	lease = &WANDHCPLease{
		EventType:   "RENEW",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: renewExpiry,
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate.Source != "dhcp_option_224" ||
		rec.LastLeaseExpiry != renewExpiry || rec.LastLeaseIP != "192.0.2.10" || applyCalls != 1 || cdsCalls != 0 {
		t.Fatalf("same-IP empty RENEW should retain candidate: rec=%+v apply=%d cds=%d err=%v", rec, applyCalls, cdsCalls, err)
	}

	// 3. Second empty REBIND with same IP -> still retained, expiry updated.
	now = now.Add(15 * time.Minute)
	rebindExpiry := now.Add(time.Hour).Unix()
	lease = &WANDHCPLease{
		EventType:   "REBIND",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: rebindExpiry,
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.LastLeaseExpiry != rebindExpiry || applyCalls != 1 || cdsCalls != 0 {
		t.Fatalf("same-IP empty REBIND should retain candidate: rec=%+v apply=%d cds=%d err=%v", rec, applyCalls, cdsCalls, err)
	}

	// 4. Later reappearance of the same Option 224 -> zero churn.
	lease = &WANDHCPLease{
		EventType:   "RENEW",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: now.Add(2 * time.Hour).Unix(),
		Option224:   "opt224.example.com:15002",
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || applyCalls != 1 || cdsCalls != 0 {
		t.Fatalf("reappearance of same Option 224 should cause no churn: rec=%+v apply=%d cds=%d err=%v", rec, applyCalls, cdsCalls, err)
	}

	// 5. Retained controller goes unreachable during empty RENEW -> enters OFFLINE and does NOT reset OfflineSince.
	online = false
	lease = &WANDHCPLease{
		EventType:   "RENEW",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: now.Add(2 * time.Hour).Unix(),
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOffline || rec.OfflineSince == "" {
		t.Fatalf("expected OFFLINE with OfflineSince set, got rec=%+v err=%v", rec, err)
	}
	offlineSince := rec.OfflineSince
	now = now.Add(time.Minute)
	lease.Timestamp = now.Unix()
	lease.LeaseExpiry = now.Add(2 * time.Hour).Unix()
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOffline || rec.OfflineSince != offlineSince {
		t.Fatalf("empty RENEW must not reset OfflineSince: want=%q got=%+v err=%v", offlineSince, rec, err)
	}

	// 6. Option 224 removed while Option 138 remains -> switches to Option 138.
	online = true
	lease = &WANDHCPLease{
		EventType:   "RENEW",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: now.Add(2 * time.Hour).Unix(),
		Option138:   "198.51.100.10:15002",
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate.Source != "dhcp_option_138" || applyCalls != 2 {
		t.Fatalf("expected switch to Option 138: rec=%+v apply=%d err=%v", rec, applyCalls, err)
	}

	// 7. WAN IP change with same options -> triggers fresh discovery (applyCalls increments).
	lease = &WANDHCPLease{
		EventType:   "RENEW",
		LeaseIP:     "192.0.2.99",
		LeaseExpiry: now.Add(2 * time.Hour).Unix(),
		Option138:   "198.51.100.10:15002",
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.LastLeaseIP != "192.0.2.99" || applyCalls != 3 {
		t.Fatalf("expected fresh discovery on WAN IP change: rec=%+v apply=%d err=%v", rec, applyCalls, err)
	}

	// 8. Explicit RELEASE clears retained DHCP state completely.
	lease = &WANDHCPLease{
		EventType:   "RELEASE",
		LeaseExpiry: 0,
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.LastLeaseIP != "" || rec.LastLeaseExpiry != 0 || rec.LastLeaseOption138 != "" {
		t.Fatalf("expected RELEASE to clear all retained DHCP state, got rec=%+v err=%v", rec, err)
	}

	// 9. WAN IP change with options absent and NO fallback MUST invoke ClearCandidate.
	clearCalls := 0
	opts.ClearCandidate = func(context.Context) error {
		clearCalls++
		return nil
	}
	opts.VerifyOperationalCreds = func(time.Time) error { return errors.New("no creds") }
	lease = &WANDHCPLease{
		EventType:   "BOUND",
		LeaseIP:     "192.168.1.10",
		LeaseExpiry: now.Add(time.Hour).Unix(),
		Option224:   "controller-a.example.com:15002",
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate.Source != "dhcp_option_224" {
		t.Fatalf("step 9 BOUND failed: rec=%+v err=%v", rec, err)
	}
	now = now.Add(time.Minute)
	lease = &WANDHCPLease{
		EventType:   "RENEW",
		LeaseIP:     "192.168.2.10",
		LeaseExpiry: now.Add(2 * time.Hour).Unix(),
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateDiscover || rec.Candidate != nil || rec.PendingClear || clearCalls != 1 || rec.LastLeaseIP != "192.168.2.10" {
		t.Fatalf("expected IP change with no options and no fallback to invoke ClearCandidate once and record new IP, got rec=%+v clearCalls=%d err=%v", rec, clearCalls, err)
	}
}

func TestDiscoveryFSMPurgesAppliedDHCPAfterValidationTimeout(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")
	var lease *WANDHCPLease
	clearCalls := 0

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		LifecycleLockPath:      filepath.Join(filepath.Dir(statePath), "lifecycle.lock"),
		PendingEndpointPath:    filepath.Join(filepath.Dir(statePath), "discovery-pending.json"),
		ClientConfigPath:       filepath.Join(filepath.Dir(statePath), "client.json"),
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		ValidateTimeout:        120 * time.Second,
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("no creds") },
		Now:                    func() time.Time { return now },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return lease, nil },
		ApplyCandidate:         func(context.Context, DiscoveryCandidate) error { return nil },
		CheckControllerOnline:  func(context.Context, DiscoveryCandidate) (bool, error) { return false, nil },
		ClearCandidate: func(context.Context) error {
			clearCalls++
			return nil
		},
	}

	// 1. Apply DHCP Option 224 -> VALIDATING, AppliedCandidate recorded.
	lease = &WANDHCPLease{
		EventType:   "BOUND",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: now.Add(time.Hour).Unix(),
		Option224:   "ctrl.example.com:15002",
		Timestamp:   now.Unix(),
	}
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateValidating || rec.AppliedCandidate == nil || rec.AppliedCandidate.Source != "dhcp_option_224" {
		t.Fatalf("expected VALIDATING with AppliedCandidate set, got rec=%+v err=%v", rec, err)
	}

	// 2. Validation timeout -> Candidate cleared, AppliedCandidate retained.
	now = now.Add(121 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateDiscover || rec.Candidate != nil || rec.AppliedCandidate == nil {
		t.Fatalf("expected timeout to clear Candidate while keeping AppliedCandidate, got rec=%+v err=%v", rec, err)
	}

	// 3. DHCP RELEASE with no fallback -> MUST invoke ClearCandidate and clear AppliedCandidate.
	lease = &WANDHCPLease{
		EventType:   "RELEASE",
		LeaseExpiry: 0,
		Timestamp:   now.Unix(),
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || clearCalls != 1 || rec.AppliedCandidate != nil || rec.PendingClear {
		t.Fatalf("expected ClearCandidate after validation timeout + RELEASE, got rec=%+v clearCalls=%d err=%v", rec, clearCalls, err)
	}
}

func TestReadUCentralWSStatusIncrementalCursor(t *testing.T) {
	resetUCentralLogCursor()
	defer resetUCentralLogCursor()

	binDir := t.TempDir()
	modeFile := filepath.Join(t.TempDir(), "mode")
	dockerScript := `#!/bin/sh
mode=$(cat "` + modeFile + `" 2>/dev/null || echo "initial")
if [ "$1" = "inspect" ]; then
  if [ "$mode" = "restarted" ]; then
    echo "2026-12-24T08:00:00Z"
  else
    echo "2026-12-24T07:00:00Z"
  fi
  exit 0
fi
if [ "$1" = "logs" ]; then
  if [ "$mode" = "initial" ]; then
    echo "Initializing WSClient for wss://openwifi3.routerarchitects.com:15002..."
    echo "[WS STATE] Changed to: connected"
  elif [ "$mode" = "rotated" ]; then
    echo "heartbeat ok"
  elif [ "$mode" = "restarted" ]; then
    echo "Initializing WSClient for wss://other.example.com:15002..."
    echo "[WS STATE] Changed to: connecting"
  fi
  exit 0
fi
exit 1
`
	_ = os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerScript), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	// 1. Initial read captures initURL + connected.
	_ = os.WriteFile(modeFile, []byte("initial"), 0o644)
	u, st, err := readUCentralWSStatusFromDocker(context.Background(), "cid-1")
	if err != nil || u != "wss://openwifi3.routerarchitects.com:15002" || st != "connected" {
		t.Fatalf("initial read failed: url=%q state=%q err=%v", u, st, err)
	}

	// 2. Subsequent incremental read with no WS state lines (simulating log rotation) retains cached state.
	_ = os.WriteFile(modeFile, []byte("rotated"), 0o644)
	u, st, err = readUCentralWSStatusFromDocker(context.Background(), "cid-1")
	if err != nil || u != "wss://openwifi3.routerarchitects.com:15002" || st != "connected" {
		t.Fatalf("incremental read dropped cached state: url=%q state=%q err=%v", u, st, err)
	}

	// 3. Container restart (new StartedAt) resets cache and reads new state.
	_ = os.WriteFile(modeFile, []byte("restarted"), 0o644)
	u, st, err = readUCentralWSStatusFromDocker(context.Background(), "cid-1")
	if err != nil || u != "wss://other.example.com:15002" || st != "connecting" {
		t.Fatalf("restart did not reset cached state: url=%q state=%q err=%v", u, st, err)
	}
}

type discoveryAuthFixture struct {
	dir       string
	deviceDir string
	cfgPath   string
	bootCtx   BootPKI2Context
	deps      discoveryApplyDeps
}

func newDiscoveryAuthFixture(t *testing.T, initialCfg string) *discoveryAuthFixture {
	t.Helper()
	dir := t.TempDir()
	deviceDir := filepath.Join(dir, "device-certs")
	_ = os.MkdirAll(filepath.Join(deviceDir, "001"), 0o755)
	_ = os.WriteFile(filepath.Join(deviceDir, "001", "operational.pem"), []byte("cert-v1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(deviceDir, "001", "operational.ca"), []byte("ca-v1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(deviceDir, "001", "key.pem"), []byte("key-v1\n"), 0o600)
	_ = os.Symlink("001", filepath.Join(deviceDir, "current"))
	_ = os.Symlink("current/operational.pem", filepath.Join(deviceDir, "operational.pem"))
	_ = os.Symlink("current/operational.ca", filepath.Join(deviceDir, "operational.ca"))
	_ = os.Symlink("current/key.pem", filepath.Join(deviceDir, "key.pem"))
	_ = os.Symlink("operational.pem", filepath.Join(deviceDir, "cert.pem"))
	_ = os.Symlink("operational.ca", filepath.Join(deviceDir, "ca.pem"))

	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(initialCfg), 0o600); err != nil {
		t.Fatalf("WriteFile config.json: %v", err)
	}

	bootCtx := BootPKI2Context{
		BootID:             "boot-1",
		ExecutionID:        "exec-1",
		FactoryVerified:    true,
		Serial:             "089798eeb450",
		IsolationConfirmed: true,
		FactoryDir:         filepath.Join(dir, "factory"),
		DeviceCertsDir:     deviceDir,
		UCentralImage:      "ucentral-client:latest",
		LocalState:         "READY",
	}
	localStatePath := filepath.Join(dir, "local-state.json")
	bootCtxPath := filepath.Join(dir, "boot-pki2-context.json")
	cloudStatePath := filepath.Join(dir, "cloud-state.json")
	authPath := filepath.Join(dir, "ucentral-auth.json")
	rebootPath := filepath.Join(dir, "reboot-required")

	lsRaw, _ := json.Marshal(LocalStateRecord{State: "READY"})
	_ = os.WriteFile(localStatePath, lsRaw, 0o600)
	bcRaw, _ := json.Marshal(bootCtx)
	_ = os.WriteFile(bootCtxPath, bcRaw, 0o600)
	csRaw, _ := json.Marshal(CloudStateRecord{
		State:            CloudStateUCentralStarted,
		CredentialsState: CloudStateCredentialsReady,
		ContainerState:   CloudStateUCentralStarted,
		Serial:           "089798eeb450",
	})
	_ = os.WriteFile(cloudStatePath, csRaw, 0o600)

	f := &discoveryAuthFixture{
		dir:       dir,
		deviceDir: deviceDir,
		cfgPath:   cfgPath,
		bootCtx:   bootCtx,
		deps: discoveryApplyDeps{
			LifecycleLockPath:   filepath.Join(dir, "pki2-lifecycle.lock"),
			AuthLockPath:        filepath.Join(dir, "pki2-auth.lock"),
			LocalStatePath:      localStatePath,
			BootContextPath:     bootCtxPath,
			CloudStatePath:      cloudStatePath,
			RebootRequiredPath:  rebootPath,
			UCentralAuthPath:    authPath,
			PendingEndpointPath: filepath.Join(dir, "discovery-pending.json"),
			DiscoveryStatePath:  filepath.Join(dir, "discovery.state.json"),
			ReadBootID:          func() (string, error) { return "boot-1", nil },
			Now:                 time.Now,
			VerifyOperational: func(OperationalVerificationOptions) (*OperationalVerificationResult, error) {
				return &OperationalVerificationResult{Serial: "089798eeb450"}, nil
			},
			InspectUCentral: func(context.Context, string) (*UCentralContainerState, error) {
				return &UCentralContainerState{
					Running:     true,
					ContainerID: "cid-1",
					Image:       "ucentral-client:latest",
					ImageID:     "sha256:expected",
				}, nil
			},
			ExpectedImageID:  func(context.Context, string) (string, error) { return "sha256:expected", nil },
			RestartContainer: func(context.Context, string) error { return nil },
			RequestReconcile: func(context.Context) {},
			CheckWSURL:       func(context.Context, string) (string, error) { return "wss://old.example.com:15002", nil },
		},
	}
	f.writeAuth(t, nil)
	return f
}

func (f *discoveryAuthFixture) writeAuth(t *testing.T, mutate func(*UCentralAuthRecord)) {
	t.Helper()
	fp, gen := computeOperationalFingerprint(f.deviceDir)
	rec := UCentralAuthRecord{
		BootID:                f.bootCtx.BootID,
		ExecutionID:           f.bootCtx.ExecutionID,
		Serial:                f.bootCtx.Serial,
		CredentialFingerprint: fp,
		CredentialGeneration:  gen,
		Image:                 f.bootCtx.UCentralImage,
		ImageID:               "sha256:expected",
		ContainerID:           "cid-1",
	}
	if mutate != nil {
		mutate(&rec)
	}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(f.deps.UCentralAuthPath, raw, 0o600); err != nil {
		t.Fatalf("write auth record: %v", err)
	}
}

func TestApplyDiscoveryCandidateStaleAuthLeavesConfigUntouched(t *testing.T) {
	originalCfg := `{"cloud":{"url":"wss://old.example.com:15002","tls":{"server_name":"old.example.com"}}}`
	cand := DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "new.example.com:15002"}

	cases := []struct {
		name   string
		mutate func(*testing.T, *discoveryAuthFixture)
	}{
		{"live boot_id mismatch", func(_ *testing.T, f *discoveryAuthFixture) {
			f.deps.ReadBootID = func() (string, error) { return "boot-other", nil }
		}},
		{"auth execution_id mismatch", func(t *testing.T, f *discoveryAuthFixture) {
			f.writeAuth(t, func(r *UCentralAuthRecord) { r.ExecutionID = "exec-stale" })
		}},
		{"auth serial mismatch", func(t *testing.T, f *discoveryAuthFixture) {
			f.writeAuth(t, func(r *UCentralAuthRecord) { r.Serial = "deadbeef0001" })
		}},
		{"credential generation mismatch", func(t *testing.T, f *discoveryAuthFixture) {
			f.writeAuth(t, func(r *UCentralAuthRecord) { r.CredentialGeneration = "000" })
		}},
		{"credential fingerprint mismatch", func(t *testing.T, f *discoveryAuthFixture) {
			f.writeAuth(t, func(r *UCentralAuthRecord) { r.CredentialFingerprint = "stale-fp" })
		}},
		{"invalid operational credentials", func(_ *testing.T, f *discoveryAuthFixture) {
			f.deps.VerifyOperational = func(OperationalVerificationOptions) (*OperationalVerificationResult, error) {
				return nil, errors.New("cert expired")
			}
		}},
		{"container_id mismatch (C2 replaced C1)", func(_ *testing.T, f *discoveryAuthFixture) {
			f.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
				return &UCentralContainerState{
					Running:     true,
					ContainerID: "cid-2",
					Image:       "ucentral-client:latest",
					ImageID:     "sha256:expected",
				}, nil
			}
		}},
		{"image reference mismatch", func(_ *testing.T, f *discoveryAuthFixture) {
			f.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
				return &UCentralContainerState{
					Running:     true,
					ContainerID: "cid-1",
					Image:       "evil/ucentral-client:latest",
					ImageID:     "sha256:expected",
				}, nil
			}
		}},
		{"image_id mismatch", func(_ *testing.T, f *discoveryAuthFixture) {
			f.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
				return &UCentralContainerState{
					Running:     true,
					ContainerID: "cid-1",
					Image:       "ucentral-client:latest",
					ImageID:     "sha256:different",
				}, nil
			}
		}},
		{"missing auth record", func(_ *testing.T, f *discoveryAuthFixture) {
			_ = os.Remove(f.deps.UCentralAuthPath)
		}},
		{"docker inspect error", func(_ *testing.T, f *discoveryAuthFixture) {
			f.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
				return nil, errors.New("docker daemon unavailable")
			}
		}},
		{"local state not READY", func(_ *testing.T, f *discoveryAuthFixture) {
			raw, _ := json.Marshal(LocalStateRecord{State: "INITIALIZING"})
			_ = os.WriteFile(f.deps.LocalStatePath, raw, 0o600)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newDiscoveryAuthFixture(t, originalCfg)
			restarts := 0
			fx.deps.RestartContainer = func(context.Context, string) error {
				restarts++
				return nil
			}
			tc.mutate(t, fx)
			err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand)
			if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
				t.Fatalf("expected errDiscoveryDeferredByLifecycle, got %v", err)
			}
			if restarts != 0 {
				t.Fatalf("expected 0 restarts, got %d", restarts)
			}
			after, _ := os.ReadFile(fx.cfgPath)
			if string(after) != originalCfg {
				t.Fatalf("config.json must be byte-for-byte unchanged, got %s", string(after))
			}
		})
	}
}

func TestApplyDiscoveryCandidateRacesAndVerifiedContainerRestart(t *testing.T) {
	originalCfg := `{"cloud":{"url":"wss://old.example.com:15002","tls":{"server_name":"old.example.com"}}}`
	cand := DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "new.example.com:15002"}

	// 1. C1 replaced by C2 between pre-apply inspect and restart -> zero restarts, deferred.
	t.Run("container swapped before restart", func(t *testing.T) {
		fx := newDiscoveryAuthFixture(t, originalCfg)
		inspectCalls := 0
		restarts := 0
		reconciled := 0
		fx.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
			inspectCalls++
			cid := "cid-1"
			if inspectCalls >= 2 {
				cid = "cid-2"
			}
			return &UCentralContainerState{
				Running:     true,
				ContainerID: cid,
				Image:       "ucentral-client:latest",
				ImageID:     "sha256:expected",
			}, nil
		}
		fx.deps.RestartContainer = func(context.Context, string) error {
			restarts++
			return nil
		}
		fx.deps.RequestReconcile = func(context.Context) { reconciled++ }

		err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand)
		if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
			t.Fatalf("expected errDiscoveryDeferredByLifecycle, got %v", err)
		}
		if restarts != 0 {
			t.Fatalf("expected 0 restarts when C1 swapped with C2, got %d", restarts)
		}
		if reconciled != 1 {
			t.Fatalf("expected reconcile request, got %d", reconciled)
		}
	})

	// 2. Execution ID superseded between pre-apply inspect and restart -> zero restarts.
	t.Run("execution superseded before restart", func(t *testing.T) {
		fx := newDiscoveryAuthFixture(t, originalCfg)
		inspectCalls := 0
		restarts := 0
		fx.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
			inspectCalls++
			// Supersede execution_id on the config-check window.
			bc := fx.bootCtx
			bc.ExecutionID = "exec-2"
			raw, _ := json.Marshal(bc)
			_ = os.WriteFile(fx.deps.BootContextPath, raw, 0o600)
			return &UCentralContainerState{
				Running:     true,
				ContainerID: "cid-1",
				Image:       "ucentral-client:latest",
				ImageID:     "sha256:expected",
			}, nil
		}
		fx.deps.RestartContainer = func(context.Context, string) error {
			restarts++
			return nil
		}

		err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand)
		if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
			t.Fatalf("expected errDiscoveryDeferredByLifecycle, got %v", err)
		}
		if restarts != 0 {
			t.Fatalf("expected 0 restarts on superseded execution, got %d", restarts)
		}
	})

	// 3. Reset marker written before restart -> zero restarts, no reconcile.
	t.Run("reset before restart", func(t *testing.T) {
		fx := newDiscoveryAuthFixture(t, originalCfg)
		restarts := 0
		reconciled := 0
		fx.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
			_ = os.WriteFile(fx.deps.RebootRequiredPath, []byte("reset\n"), 0o600)
			return &UCentralContainerState{
				Running:     true,
				ContainerID: "cid-1",
				Image:       "ucentral-client:latest",
				ImageID:     "sha256:expected",
			}, nil
		}
		fx.deps.RestartContainer = func(context.Context, string) error {
			restarts++
			return nil
		}
		fx.deps.RequestReconcile = func(context.Context) { reconciled++ }

		err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand)
		if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
			t.Fatalf("expected errDiscoveryDeferredByLifecycle, got %v", err)
		}
		if restarts != 0 || reconciled != 0 {
			t.Fatalf("expected 0 restarts and 0 reconciles during reset, got restarts=%d reconciled=%d", restarts, reconciled)
		}
	})

	// 4. Happy path: A -> B updates config once and restarts verified cid-1; repeating healthy B does 0 restarts.
	t.Run("happy path and idempotent healthy repeat", func(t *testing.T) {
		fx := newDiscoveryAuthFixture(t, originalCfg)
		var restartedIDs []string
		fx.deps.RestartContainer = func(_ context.Context, cid string) error {
			restartedIDs = append(restartedIDs, cid)
			return nil
		}
		fx.deps.CheckWSURL = func(context.Context, string) (string, error) {
			return "wss://new.example.com:15002", nil
		}

		if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand); err != nil {
			t.Fatalf("expected apply A->B to succeed, got %v", err)
		}
		if len(restartedIDs) != 1 || restartedIDs[0] != "cid-1" {
			t.Fatalf("expected single restart of cid-1, got %v", restartedIDs)
		}

		// Repeat same healthy endpoint: 0 additional restarts.
		if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand); err != nil {
			t.Fatalf("expected repeat apply B->B to succeed, got %v", err)
		}
		if len(restartedIDs) != 1 {
			t.Fatalf("expected 0 extra restarts on healthy repeat, got %v", restartedIDs)
		}
	})

	// 5. RequestReconcile executes strictly after both LifecycleLockPath and AuthLockPath are released.
	t.Run("reconcile runs outside locks", func(t *testing.T) {
		fx := newDiscoveryAuthFixture(t, originalCfg)
		fx.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
			return &UCentralContainerState{Running: false}, nil
		}
		reconciled := false
		fx.deps.RequestReconcile = func(context.Context) {
			reconciled = true
			u1, err := acquireFileLock(fx.deps.LifecycleLockPath)
			if err != nil {
				t.Errorf("LifecycleLockPath still held during RequestReconcile: %v", err)
			} else {
				u1()
			}
			u2, err := acquireFileLock(fx.deps.AuthLockPath)
			if err != nil {
				t.Errorf("AuthLockPath still held during RequestReconcile: %v", err)
			} else {
				u2()
			}
		}

		err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand)
		if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
			t.Fatalf("expected errDiscoveryDeferredByLifecycle, got %v", err)
		}
		if !reconciled {
			t.Fatal("expected RequestReconcile to be called")
		}
	})
}

func TestDiscoveryWithdrawalPendingEndpointLifecycleResume(t *testing.T) {
	originalCfg := `{"cloud":{"tls":{"ca_file":"/etc/olg/device-certs/ca.pem"}}}`
	fx := newDiscoveryAuthFixture(t, originalCfg)
	now := time.Unix(1800000000, 0).UTC()
	fx.deps.Now = func() time.Time { return now }

	// 1. Fresh valid DHCP endpoint arrives while ucentral-client is stopped.
	fx.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
		return &UCentralContainerState{Running: false}, nil
	}
	reconciled := 0
	fx.deps.RequestReconcile = func(context.Context) { reconciled++ }
	cand := DiscoveryCandidate{
		Source:    "dhcp_option_224",
		Endpoint:  "recovered.example.com:15002",
		ExpiresAt: now.Add(time.Hour).Unix(),
	}
	err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand)
	if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
		t.Fatalf("expected errDiscoveryDeferredByLifecycle while stopped, got %v", err)
	}
	if reconciled != 1 {
		t.Fatalf("expected 1 reconcile request, got %d", reconciled)
	}
	// Active config.json remains untouched while pending endpoint is persisted separately.
	afterDefer, _ := os.ReadFile(fx.cfgPath)
	if string(afterDefer) != originalCfg {
		t.Fatalf("config.json must stay unchanged while deferred, got %s", string(afterDefer))
	}
	pendingRaw, err := os.ReadFile(fx.deps.PendingEndpointPath)
	if err != nil {
		t.Fatalf("expected pending endpoint file %q to be written: %v", fx.deps.PendingEndpointPath, err)
	}
	var pending PendingDiscoveryEndpoint
	if err := json.Unmarshal(pendingRaw, &pending); err != nil {
		t.Fatalf("parse pending endpoint: %v", err)
	}
	if pending.URL != "wss://recovered.example.com:15002" || pending.ExpiresAt != cand.ExpiresAt {
		t.Fatalf("unexpected pending endpoint: %+v", pending)
	}

	// 2. Expired pending endpoint must NOT be applied and must be removed.
	expired := pending
	expired.ExpiresAt = now.Add(-time.Second).Unix()
	_ = savePendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, expired)
	if applied, err := applyValidPendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, fx.cfgPath, "boot-1", "exec-1", now); err != nil || applied {
		t.Fatalf("expired pending endpoint must not apply (applied=%v err=%v)", applied, err)
	}
	if _, err := os.Stat(fx.deps.PendingEndpointPath); !os.IsNotExist(err) {
		t.Fatalf("expected expired pending endpoint file to be removed, err=%v", err)
	}

	// 3. Mismatched execution_id must NOT be applied and must be removed.
	_ = savePendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, pending)
	if applied, err := applyValidPendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, fx.cfgPath, "boot-1", "exec-new", now); err != nil || applied {
		t.Fatalf("superseded pending endpoint must not apply (applied=%v err=%v)", applied, err)
	}
	if _, err := os.Stat(fx.deps.PendingEndpointPath); !os.IsNotExist(err) {
		t.Fatalf("expected superseded pending endpoint file to be removed, err=%v", err)
	}

	// 4. Valid pending endpoint is consumed by lifecycle right before start.
	_ = savePendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, pending)
	applied, err := applyValidPendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, fx.cfgPath, "boot-1", "exec-1", now)
	if err != nil || !applied {
		t.Fatalf("expected valid pending endpoint to apply, applied=%v err=%v", applied, err)
	}
	afterResume, _ := os.ReadFile(fx.cfgPath)
	if !strings.Contains(string(afterResume), "wss://recovered.example.com:15002") {
		t.Fatalf("expected config.json to contain recovered endpoint, got %s", string(afterResume))
	}

	// 5. Once container is running & authorized, discovery clears any leftover pending endpoint.
	fx.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
		return &UCentralContainerState{
			Running:     true,
			ContainerID: "cid-1",
			Image:       "ucentral-client:latest",
			ImageID:     "sha256:expected",
		}, nil
	}
	fx.deps.CheckWSURL = func(context.Context, string) (string, error) {
		return "wss://recovered.example.com:15002", nil
	}
	if err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand); err != nil {
		t.Fatalf("expected authorized running apply to succeed, got %v", err)
	}
	if _, err := os.Stat(fx.deps.PendingEndpointPath); !os.IsNotExist(err) {
		t.Fatalf("expected pending endpoint file to be cleared after authorized apply, err=%v", err)
	}
}

func TestDiscoveryWithdrawalClearsDeferredPendingEndpointAndLifecyclePropagatesErrors(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "discovery-pending.json")
	statePath := filepath.Join(dir, "discovery.state.json")

	// 1. Seed a pending DHCP endpoint while neither Candidate nor AppliedCandidate is set
	// (simulates discovery deferring before lifecycle starts uCentral).
	_ = savePendingDiscoveryEndpoint(pendingPath, PendingDiscoveryEndpoint{
		Source:      "dhcp_option_224",
		Endpoint:    "withdrawn.example.com:15002",
		URL:         "wss://withdrawn.example.com:15002",
		ServerName:  "withdrawn.example.com",
		BootID:      "boot-1",
		ExecutionID: "exec-1",
		ExpiresAt:   now.Add(time.Hour).Unix(),
		UpdatedAt:   now.Format(time.RFC3339),
	})

	release := &WANDHCPLease{
		EventType:   "RELEASE",
		LeaseIP:     "192.0.2.10",
		LeaseExpiry: 0,
		Timestamp:   now.Unix(),
	}
	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		LifecycleLockPath:      filepath.Join(filepath.Dir(statePath), "lifecycle.lock"),
		PendingEndpointPath:    pendingPath,
		FlashGatewayPath:       filepath.Join(dir, "no-flash"),
		ImageDetailsPath:       filepath.Join(dir, "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		VerifyOperationalCreds: func(time.Time) error { return nil },
		Now:                    func() time.Time { return now },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return release, nil },
		QueryCDS:               func(context.Context, string) (string, error) { return "", nil },
		ApplyCandidate:         func(context.Context, DiscoveryCandidate) error { return nil },
		ClearCandidate:         func(context.Context) error { return nil },
	}
	rec := &DiscoveryStateRecord{
		State:              DiscoveryStateDiscover,
		LastLeaseIP:        "192.0.2.10",
		LastLeaseOption224: "withdrawn.example.com:15002",
		LastLeaseExpiry:    now.Add(time.Hour).Unix(),
	}
	if _, err := StepDiscoveryFSM(context.Background(), opts, rec); err != nil {
		t.Fatalf("StepDiscoveryFSM on RELEASE: %v", err)
	}
	if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf("expected pending endpoint to be deleted on DHCP RELEASE even when Candidate/AppliedCandidate are nil, err=%v", err)
	}

	// 2. Lifecycle must propagate errors from applyValidPendingDiscoveryEndpoint and NOT call StartUCentral.
	fx := newDiscoveryAuthFixture(t, `{"cloud":{"tls":{}}}`)
	// Write corrupt client config.json so applyValidPendingDiscoveryEndpoint returns a parse error.
	_ = os.WriteFile(fx.cfgPath, []byte("{not-json"), 0o600)
	_ = savePendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, PendingDiscoveryEndpoint{
		Source:      "dhcp_option_224",
		Endpoint:    "recovered.example.com:15002",
		URL:         "wss://recovered.example.com:15002",
		ServerName:  "recovered.example.com",
		BootID:      "boot-1",
		ExecutionID: "exec-1",
		ExpiresAt:   now.Add(time.Hour).Unix(),
		UpdatedAt:   now.Format(time.RFC3339),
	})
	started := false
	lifeOpts := (LifecycleOptions{
		BootContextPath:     fx.deps.BootContextPath,
		LocalStatePath:      fx.deps.LocalStatePath,
		CloudStatePath:      fx.deps.CloudStatePath,
		RebootRequiredPath:  fx.deps.RebootRequiredPath,
		AuthLockPath:        fx.deps.AuthLockPath,
		PendingEndpointPath: fx.deps.PendingEndpointPath,
		ClientConfigPath:    fx.cfgPath,
		ReadBootID:          fx.deps.ReadBootID,
		Now:                 func() time.Time { return now },
		EnsureUCentralImg:   func(context.Context, string, string) error { return nil },
		StartUCentral: func(context.Context, string) error {
			started = true
			return nil
		},
	}).withDefaults()

	_, _, _, err := activateAuthorizedUCentral(context.Background(), lifeOpts, &fx.bootCtx, "exec-1", "docker-compose.yml", fx.deviceDir, dir, "ucentral-client:latest", 0)
	if err == nil || !strings.Contains(err.Error(), "apply pending discovery endpoint") {
		t.Fatalf("expected apply pending discovery endpoint error, got %v", err)
	}
	if started {
		t.Fatal("StartUCentral must NOT be called when applying pending endpoint fails")
	}
}

func TestF98DeferredDHCPWithdrawalAndRaceRecovery(t *testing.T) {
	// 1. Activation before withdrawal (both DHCP Option 224 and Option 138):
	//    stopped client -> defer persists DeferredCandidate -> lifecycle consumes & deletes pending file
	//    -> next poll observes RELEASE with no fallback -> ClearCandidate clears B and stops uCentral
	//    -> subsequent poll does NOT repeat stop.
	for _, tc := range []struct {
		name   string
		source string
		opt224 string
		opt138 string
		expect string
	}{
		{"option_224", "dhcp_option_224", "controller-b.example.com", "", "wss://controller-b.example.com:15002"},
		{"option_138", "dhcp_option_138", "", "192.0.2.138", "wss://192.0.2.138:15002"},
	} {
		t.Run("activation_before_withdrawal_"+tc.name, func(t *testing.T) {
			now := time.Unix(1800000000, 0).UTC()
			fx := newDiscoveryAuthFixture(t, `{"cloud":{"tls":{}}}`)
			fx.deps.Now = func() time.Time { return now }
			fx.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
				return &UCentralContainerState{Running: false}, nil
			}
			lease := &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "192.0.2.10",
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   tc.opt224,
				Option138:   tc.opt138,
				Timestamp:   now.Unix(),
			}
			clearCalls := 0
			opts := DiscoveryOptions{
				DiscoveryStatePath:     fx.deps.DiscoveryStatePath,
				PendingEndpointPath:    fx.deps.PendingEndpointPath,
				LifecycleLockPath:      fx.deps.LifecycleLockPath,
				FlashGatewayPath:       filepath.Join(fx.dir, "no-flash"),
				ImageDetailsPath:       filepath.Join(fx.dir, "no-img"),
				LocalFQDN:              "",
				DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
				VerifyOperationalCreds: func(time.Time) error { return nil },
				Now:                    func() time.Time { return now },
				ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return lease, nil },
				QueryCDS:               func(context.Context, string) (string, error) { return "", nil },
				ApplyCandidate: func(cCtx context.Context, cand DiscoveryCandidate) error {
					return applyDiscoveryCandidateWithDeps(cCtx, fx.cfgPath, "docker-compose.yml", fx.deps, cand)
				},
				ClearCandidate: func(context.Context) error {
					clearCalls++
					return nil
				},
			}

			rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
			if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
				t.Fatalf("expected deferral error, got %v", err)
			}
			if rec.Candidate != nil || rec.AppliedCandidate != nil {
				t.Fatalf("deferred candidate must not be set as Candidate or AppliedCandidate: %+v", rec)
			}
			if rec.DeferredCandidate == nil || rec.DeferredCandidate.Source != tc.source || rec.DeferredCandidate.Endpoint != tc.expect {
				t.Fatalf("expected DeferredCandidate=%s/%s, got %+v", tc.source, tc.expect, rec.DeferredCandidate)
			}

			// Simulate lifecycle consuming the pending endpoint and deleting the pending file
			// BEFORE discovery's next poll runs.
			applied, pErr := applyValidPendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, fx.cfgPath, "boot-1", "exec-1", now)
			if pErr != nil || !applied {
				t.Fatalf("lifecycle apply pending endpoint failed: applied=%v err=%v", applied, pErr)
			}
			_ = os.Remove(fx.deps.PendingEndpointPath)

			// Simulate discovery daemon restart reloading state from disk before RELEASE arrives.
			reloaded, rErr := loadDiscoveryState(fx.deps.DiscoveryStatePath)
			if rErr != nil || reloaded == nil || reloaded.DeferredCandidate == nil {
				t.Fatalf("expected DeferredCandidate to survive restart, got %+v err=%v", reloaded, rErr)
			}

			// Next poll sees RELEASE with no fallback.
			lease = &WANDHCPLease{
				EventType:   "RELEASE",
				LeaseIP:     "192.0.2.10",
				LeaseExpiry: 0,
				Timestamp:   now.Unix(),
			}
			rec2, err := StepDiscoveryFSM(context.Background(), opts, reloaded)
			if err != nil {
				t.Fatalf("StepDiscoveryFSM on RELEASE: %v", err)
			}
			if clearCalls != 1 {
				t.Fatalf("expected ClearCandidate to run once to clear activated B, got %d", clearCalls)
			}
			if rec2.DeferredCandidate != nil || rec2.PendingClear {
				t.Fatalf("expected DeferredCandidate and PendingClear cleared, got %+v", rec2)
			}

			// Subsequent poll must NOT repeat stop/clear.
			if _, err := StepDiscoveryFSM(context.Background(), opts, rec2); err != nil {
				t.Fatalf("subsequent poll failed: %v", err)
			}
			if clearCalls != 1 {
				t.Fatalf("expected ClearCandidate not to repeat, got %d", clearCalls)
			}
		})
	}

	// 2. Withdrawal before activation (serialized on LifecycleLockPath):
	//    withdrawal removes pending file before lifecycle can consume it -> lifecycle starts nothing.
	t.Run("withdrawal_before_activation", func(t *testing.T) {
		now := time.Unix(1800000000, 0).UTC()
		fx := newDiscoveryAuthFixture(t, `{"cloud":{"tls":{}}}`)
		_ = savePendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, PendingDiscoveryEndpoint{
			Source:      "dhcp_option_224",
			Endpoint:    "controller-b.example.com:15002",
			URL:         "wss://controller-b.example.com:15002",
			ServerName:  "controller-b.example.com",
			BootID:      "boot-1",
			ExecutionID: "exec-1",
			ExpiresAt:   now.Add(time.Hour).Unix(),
			UpdatedAt:   now.Format(time.RFC3339),
		})
		opts := DiscoveryOptions{
			DiscoveryStatePath:     fx.deps.DiscoveryStatePath,
			PendingEndpointPath:    fx.deps.PendingEndpointPath,
			LifecycleLockPath:      fx.deps.LifecycleLockPath,
			FlashGatewayPath:       filepath.Join(fx.dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(fx.dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
				return &WANDHCPLease{EventType: "RELEASE", LeaseIP: "192.0.2.10", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
			},
			QueryCDS:       func(context.Context, string) (string, error) { return "", nil },
			ClearCandidate: func(context.Context) error { return nil },
		}
		rec := &DiscoveryStateRecord{
			State:              DiscoveryStateDiscover,
			LastLeaseOption224: "controller-b.example.com",
			LastLeaseIP:        "192.0.2.10",
			LastLeaseExpiry:    now.Add(time.Hour).Unix(),
			DeferredCandidate:  &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://controller-b.example.com:15002"},
		}
		if _, err := StepDiscoveryFSM(context.Background(), opts, rec); err != nil {
			t.Fatalf("StepDiscoveryFSM on RELEASE: %v", err)
		}
		// Now lifecycle acquires the lock and attempts to consume the pending endpoint.
		applied, pErr := applyValidPendingDiscoveryEndpoint(fx.deps.PendingEndpointPath, fx.cfgPath, "boot-1", "exec-1", now)
		if pErr != nil || applied {
			t.Fatalf("lifecycle must NOT consume withdrawn pending endpoint: applied=%v err=%v", applied, pErr)
		}
	})

	// 3. Failed discovery.state.json write during handoff -> pending file NOT written, zero reconcile.
	t.Run("failed_state_write_prevents_untracked_activation", func(t *testing.T) {
		fx := newDiscoveryAuthFixture(t, `{"cloud":{"tls":{}}}`)
		fx.deps.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
			return &UCentralContainerState{Running: false}, nil
		}
		// Point DiscoveryStatePath at a directory so saveDiscoveryState fails.
		badStateDir := filepath.Join(fx.dir, "state-is-a-dir")
		_ = os.MkdirAll(badStateDir, 0o755)
		fx.deps.DiscoveryStatePath = badStateDir
		reconciled := 0
		fx.deps.RequestReconcile = func(context.Context) { reconciled++ }

		cand := DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "controller-b.example.com:15002"}
		err := applyDiscoveryCandidateWithDeps(context.Background(), fx.cfgPath, "docker-compose.yml", fx.deps, cand)
		if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
			t.Fatalf("expected deferral error, got %v", err)
		}
		if reconciled != 0 {
			t.Fatalf("must NOT request reconcile when persisting DeferredCandidate fails, got %d", reconciled)
		}
		if _, statErr := os.Stat(fx.deps.PendingEndpointPath); !os.IsNotExist(statErr) {
			t.Fatalf("pending endpoint file must NOT be written when state save fails, err=%v", statErr)
		}
	})

	// 4. Failed ClearCandidate retains PendingClear and DeferredCandidate and retries on next poll.
	t.Run("failed_clear_retries_without_new_lease", func(t *testing.T) {
		now := time.Unix(1800000000, 0).UTC()
		fx := newDiscoveryAuthFixture(t, `{"cloud":{"tls":{}}}`)
		clearCalls := 0
		clearErr := errors.New("docker stop failed")
		opts := DiscoveryOptions{
			DiscoveryStatePath:     fx.deps.DiscoveryStatePath,
			PendingEndpointPath:    fx.deps.PendingEndpointPath,
			LifecycleLockPath:      fx.deps.LifecycleLockPath,
			FlashGatewayPath:       filepath.Join(fx.dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(fx.dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return nil, nil },
			QueryCDS:               func(context.Context, string) (string, error) { return "", nil },
			ClearCandidate: func(context.Context) error {
				clearCalls++
				return clearErr
			},
		}
		rec := &DiscoveryStateRecord{
			State:              DiscoveryStateDiscover,
			LastLeaseOption224: "controller-b.example.com",
			LastLeaseIP:        "192.0.2.10",
			LastLeaseExpiry:    now.Add(time.Hour).Unix(),
			DeferredCandidate:  &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://controller-b.example.com:15002"},
		}
		rec1, err := StepDiscoveryFSM(context.Background(), opts, rec)
		if err == nil {
			t.Fatal("expected ClearCandidate error")
		}
		if !rec1.PendingClear || rec1.DeferredCandidate == nil {
			t.Fatalf("expected PendingClear and DeferredCandidate preserved for retry, got %+v", rec1)
		}
		clearErr = nil
		rec2, err := StepDiscoveryFSM(context.Background(), opts, rec1)
		if err != nil {
			t.Fatalf("expected retry to succeed, got %v", err)
		}
		if clearCalls != 2 || rec2.PendingClear || rec2.DeferredCandidate != nil {
			t.Fatalf("expected clean retry completion (calls=%d rec=%+v)", clearCalls, rec2)
		}
	})

	// 5. Non-start deferral (e.g. stale auth) must NOT populate DeferredCandidate.
	t.Run("non_start_deferral_does_not_set_deferred_candidate", func(t *testing.T) {
		now := time.Unix(1800000000, 0).UTC()
		fx := newDiscoveryAuthFixture(t, `{"cloud":{"tls":{}}}`)
		opts := DiscoveryOptions{
			DiscoveryStatePath:     fx.deps.DiscoveryStatePath,
			PendingEndpointPath:    fx.deps.PendingEndpointPath,
			LifecycleLockPath:      fx.deps.LifecycleLockPath,
			FlashGatewayPath:       filepath.Join(fx.dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(fx.dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
				return &WANDHCPLease{
					EventType:   "BOUND",
					LeaseIP:     "192.0.2.10",
					LeaseExpiry: now.Add(time.Hour).Unix(),
					Option224:   "controller-b.example.com",
					Timestamp:   now.Unix(),
				}, nil
			},
			ApplyCandidate: func(context.Context, DiscoveryCandidate) error {
				return errDiscoveryDeferredByLifecycle
			},
		}
		rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
		if !errors.Is(err, errDiscoveryDeferredByLifecycle) {
			t.Fatalf("expected deferral error, got %v", err)
		}
		if rec.DeferredCandidate != nil {
			t.Fatalf("non-start deferral must NOT set DeferredCandidate, got %+v", rec.DeferredCandidate)
		}
	})

	// 6. Replacement by non-DHCP fallback retires DeferredCandidate without calling ClearCandidate.
	t.Run("replacement_retires_deferred_candidate_without_clearing", func(t *testing.T) {
		now := time.Unix(1800000000, 0).UTC()
		fx := newDiscoveryAuthFixture(t, `{"cloud":{"tls":{}}}`)
		clearCalls := 0
		var appliedCand DiscoveryCandidate
		opts := DiscoveryOptions{
			DiscoveryStatePath:     fx.deps.DiscoveryStatePath,
			PendingEndpointPath:    fx.deps.PendingEndpointPath,
			LifecycleLockPath:      fx.deps.LifecycleLockPath,
			FlashGatewayPath:       filepath.Join(fx.dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(fx.dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return nil, nil },
			QueryCDS:               func(context.Context, string) (string, error) { return "fallback.example.com:15002", nil },
			ApplyCandidate: func(_ context.Context, c DiscoveryCandidate) error {
				appliedCand = c
				return nil
			},
			ClearCandidate: func(context.Context) error {
				clearCalls++
				return nil
			},
			CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) { return true, nil },
		}
		rec := &DiscoveryStateRecord{
			State:              DiscoveryStateDiscover,
			LastLeaseOption224: "controller-b.example.com",
			LastLeaseIP:        "192.0.2.10",
			LastLeaseExpiry:    now.Add(time.Hour).Unix(),
			DeferredCandidate:  &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://controller-b.example.com:15002"},
		}
		rec2, err := StepDiscoveryFSM(context.Background(), opts, rec)
		if err != nil {
			t.Fatalf("StepDiscoveryFSM fallback apply failed: %v", err)
		}
		if clearCalls != 0 {
			t.Fatalf("must NOT clear/stop replacement fallback, got %d clears", clearCalls)
		}
		if appliedCand.Source != "cds" || rec2.DeferredCandidate != nil || rec2.PendingClear {
			t.Fatalf("expected clean fallback adoption (applied=%+v rec=%+v)", appliedCand, rec2)
		}
	})
}

func TestDHCPWithdrawalClearsWhenFallbackApplyFails(t *testing.T) {
	for _, ev := range []string{"RELEASE", "EXPIRE"} {
		t.Run(ev+"_fallback_apply_fails_clears_withdrawn_dhcp", func(t *testing.T) {
			now := time.Unix(1800000000, 0).UTC()
			dir := t.TempDir()
			clearCalls := 0
			applyErr := errors.New("fallback write failed")
			opts := DiscoveryOptions{
				DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
				PendingEndpointPath:    filepath.Join(dir, "discovery-pending.json"),
				LifecycleLockPath:      filepath.Join(dir, "pki2-lifecycle.lock"),
				FlashGatewayPath:       filepath.Join(dir, "no-flash"),
				ImageDetailsPath:       filepath.Join(dir, "no-img"),
				LocalFQDN:              "",
				DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
				VerifyOperationalCreds: func(time.Time) error { return nil },
				Now:                    func() time.Time { return now },
				ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
					return &WANDHCPLease{EventType: ev, LeaseIP: "192.0.2.10", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
				},
				QueryCDS: func(context.Context, string) (string, error) { return "fallback.example.com:15002", nil },
				ApplyCandidate: func(context.Context, DiscoveryCandidate) error {
					return applyErr
				},
				ClearCandidate: func(context.Context) error {
					clearCalls++
					return nil
				},
			}
			active := &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://dhcp-a.example.com:15002"}
			rec := &DiscoveryStateRecord{
				State:              DiscoveryStateOnline,
				Candidate:          active,
				AppliedCandidate:   active,
				LastLeaseOption224: "dhcp-a.example.com",
				LastLeaseIP:        "192.0.2.10",
				LastLeaseExpiry:    now.Add(time.Hour).Unix(),
			}
			next, err := StepDiscoveryFSM(context.Background(), opts, rec)
			if !errors.Is(err, applyErr) {
				t.Fatalf("expected apply error preserved, got %v", err)
			}
			if clearCalls != 1 {
				t.Fatalf("expected ClearCandidate to deactivate withdrawn DHCP controller, got %d", clearCalls)
			}
			if next.PendingClear || next.AppliedCandidate != nil || next.DeferredCandidate != nil {
				t.Fatalf("expected withdrawn controller cleared from state, got %+v", next)
			}
		})
	}

	t.Run("EXPIRE_both_apply_and_clear_fail_preserves_pending_clear", func(t *testing.T) {
		now := time.Unix(1800000000, 0).UTC()
		dir := t.TempDir()
		applyErr := errors.New("fallback apply boom")
		clearErr := errors.New("stop boom")
		clearCalls := 0
		opts := DiscoveryOptions{
			DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
			PendingEndpointPath:    filepath.Join(dir, "discovery-pending.json"),
			LifecycleLockPath:      filepath.Join(dir, "pki2-lifecycle.lock"),
			FlashGatewayPath:       filepath.Join(dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
				return &WANDHCPLease{EventType: "EXPIRE", LeaseIP: "192.0.2.10", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
			},
			QueryCDS:       func(context.Context, string) (string, error) { return "fallback.example.com:15002", nil },
			ApplyCandidate: func(context.Context, DiscoveryCandidate) error { return applyErr },
			ClearCandidate: func(context.Context) error {
				clearCalls++
				return clearErr
			},
		}
		active := &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://dhcp-a.example.com:15002"}
		rec := &DiscoveryStateRecord{
			State:              DiscoveryStateOnline,
			Candidate:          active,
			AppliedCandidate:   active,
			LastLeaseOption224: "dhcp-a.example.com",
			LastLeaseIP:        "192.0.2.10",
			LastLeaseExpiry:    now.Add(time.Hour).Unix(),
		}
		next, err := StepDiscoveryFSM(context.Background(), opts, rec)
		if !errors.Is(err, applyErr) || !errors.Is(err, clearErr) {
			t.Fatalf("expected both applyErr and clearErr preserved, got %v", err)
		}
		if !next.PendingClear || clearCalls != 1 {
			t.Fatalf("expected PendingClear retained for retry (calls=%d rec=%+v)", clearCalls, next)
		}
	})

	t.Run("RELEASE_deferred_for_start_does_not_clear_new_handoff", func(t *testing.T) {
		now := time.Unix(1800000000, 0).UTC()
		dir := t.TempDir()
		clearCalls := 0
		opts := DiscoveryOptions{
			DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
			PendingEndpointPath:    filepath.Join(dir, "discovery-pending.json"),
			LifecycleLockPath:      filepath.Join(dir, "pki2-lifecycle.lock"),
			FlashGatewayPath:       filepath.Join(dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
				return &WANDHCPLease{EventType: "RELEASE", LeaseIP: "192.0.2.10", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
			},
			QueryCDS:       func(context.Context, string) (string, error) { return "fallback.example.com:15002", nil },
			ApplyCandidate: func(context.Context, DiscoveryCandidate) error { return errDiscoveryDeferredForStart },
			ClearCandidate: func(context.Context) error {
				clearCalls++
				return nil
			},
		}
		active := &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://dhcp-a.example.com:15002"}
		rec := &DiscoveryStateRecord{
			State:              DiscoveryStateOnline,
			Candidate:          active,
			AppliedCandidate:   active,
			LastLeaseOption224: "dhcp-a.example.com",
			LastLeaseIP:        "192.0.2.10",
			LastLeaseExpiry:    now.Add(time.Hour).Unix(),
		}
		if _, err := StepDiscoveryFSM(context.Background(), opts, rec); !errors.Is(err, errDiscoveryDeferredForStart) {
			t.Fatalf("expected errDiscoveryDeferredForStart, got %v", err)
		}
		if clearCalls != 0 {
			t.Fatalf("must NOT call ClearCandidate when container is already stopped and replacement is deferred for start, got %d", clearCalls)
		}
	})

	t.Run("RELEASE_successful_fallback_apply_is_seamless", func(t *testing.T) {
		now := time.Unix(1800000000, 0).UTC()
		dir := t.TempDir()
		clearCalls := 0
		opts := DiscoveryOptions{
			DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
			PendingEndpointPath:    filepath.Join(dir, "discovery-pending.json"),
			LifecycleLockPath:      filepath.Join(dir, "pki2-lifecycle.lock"),
			FlashGatewayPath:       filepath.Join(dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
				return &WANDHCPLease{EventType: "RELEASE", LeaseIP: "192.0.2.10", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
			},
			QueryCDS:              func(context.Context, string) (string, error) { return "fallback.example.com:15002", nil },
			ApplyCandidate:        func(context.Context, DiscoveryCandidate) error { return nil },
			CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) { return true, nil },
			ClearCandidate: func(context.Context) error {
				clearCalls++
				return nil
			},
		}
		active := &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://dhcp-a.example.com:15002"}
		rec := &DiscoveryStateRecord{
			State:              DiscoveryStateOnline,
			Candidate:          active,
			AppliedCandidate:   active,
			LastLeaseOption224: "dhcp-a.example.com",
			LastLeaseIP:        "192.0.2.10",
			LastLeaseExpiry:    now.Add(time.Hour).Unix(),
		}
		next, err := StepDiscoveryFSM(context.Background(), opts, rec)
		if err != nil {
			t.Fatalf("expected seamless fallback apply to succeed, got %v", err)
		}
		if clearCalls != 0 || next.PendingClear || next.State != DiscoveryStateOnline {
			t.Fatalf("expected seamless ONLINE replacement with 0 clears (clears=%d rec=%+v)", clearCalls, next)
		}
	})
}

func TestDiscoveryOption138MultipleIPv4Addresses(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()

	// 1. Multiple space-separated IPv4s preserve order.
	got := parseOption138Endpoints("192.0.2.10 192.0.2.11")
	if len(got) != 2 || got[0] != "192.0.2.10" || got[1] != "192.0.2.11" {
		t.Fatalf("expected [192.0.2.10 192.0.2.11], got %v", got)
	}

	// 2. Comma/whitespace mixed with malformed entries, IPv6, and duplicates.
	gotMixed := parseOption138Endpoints("not-an-ip, 192.0.2.10  999.999.999.999, 2001:db8::1, 192.0.2.11, 192.0.2.10, bad.example.com")
	if len(gotMixed) != 2 || gotMixed[0] != "192.0.2.10" || gotMixed[1] != "192.0.2.11" {
		t.Fatalf("expected [192.0.2.10 192.0.2.11], got %v", gotMixed)
	}

	// 3. Explicit port / wss scheme on IPv4 still accepted.
	gotPort := parseOption138Endpoints("192.0.2.10:15002 wss://192.0.2.11:15003")
	if len(gotPort) != 2 || gotPort[0] != "192.0.2.10:15002" || gotPort[1] != "wss://192.0.2.11:15003" {
		t.Fatalf("expected explicit port/scheme IPv4 entries, got %v", gotPort)
	}

	// 4. FSM attempts first Option 138 IP, then second Option 138 IP, BEFORE falling back to flash_gateway.
	dir := t.TempDir()
	flashPath := filepath.Join(dir, "gateway.flash")
	_ = os.WriteFile(flashPath, []byte("flash.example.com:15002\n"), 0o600)
	var tried []string
	opts := DiscoveryOptions{
		DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
		PendingEndpointPath:    filepath.Join(dir, "discovery-pending.json"),
		LifecycleLockPath:      filepath.Join(dir, "pki2-lifecycle.lock"),
		FlashGatewayPath:       flashPath,
		ImageDetailsPath:       filepath.Join(dir, "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		Now:                    func() time.Time { return now },
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "192.0.2.1",
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option138:   "not-an-ip 192.0.2.10 192.0.2.11",
				Timestamp:   now.Unix(),
			}, nil
		},
		ApplyCandidate: func(_ context.Context, c DiscoveryCandidate) error {
			tried = append(tried, c.Source+":"+c.Endpoint)
			if c.Endpoint == "wss://192.0.2.10:15002" {
				return errors.New("first controller unreachable")
			}
			return nil
		},
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) { return true, nil },
	}

	rec1, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || rec1.State != DiscoveryStateDiscover {
		t.Fatalf("expected first Option 138 failure to stay DISCOVER, got state=%s err=%v", rec1.State, err)
	}
	rec2, err := StepDiscoveryFSM(context.Background(), opts, rec1)
	if err != nil || rec2.State != DiscoveryStateOnline || rec2.Candidate == nil || rec2.Candidate.Endpoint != "wss://192.0.2.11:15002" {
		t.Fatalf("expected second Option 138 candidate ONLINE, got rec=%+v err=%v", rec2, err)
	}
	if len(tried) != 2 || tried[0] != "dhcp_option_138:wss://192.0.2.10:15002" || tried[1] != "dhcp_option_138:wss://192.0.2.11:15002" {
		t.Fatalf("unexpected attempt order: %v", tried)
	}
}

func TestF98DeferredOnlyRecoveryAndEndpointCheckedCleanup(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()

	// 1. Crash between handoff write and FSM state write: DeferredCandidate is persisted
	//    with empty LastLease* fields. Confirmed absence MUST still trigger cleanup.
	t.Run("deferred_without_lease_history_cleared_on_absence", func(t *testing.T) {
		dir := t.TempDir()
		var clearedFor string
		opts := DiscoveryOptions{
			DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
			PendingEndpointPath:    filepath.Join(dir, "discovery-pending.json"),
			LifecycleLockPath:      filepath.Join(dir, "pki2-lifecycle.lock"),
			FlashGatewayPath:       filepath.Join(dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return nil, nil },
			QueryCDS:               func(context.Context, string) (string, error) { return "", nil },
			ClearCandidateForEndpoint: func(_ context.Context, expectedURL string) error {
				clearedFor = expectedURL
				return nil
			},
		}
		rec := &DiscoveryStateRecord{
			State: DiscoveryStateDiscover,
			DeferredCandidate: &DiscoveryCandidate{
				Source:    "dhcp_option_224",
				Endpoint:  "wss://controller-b.example.com:15002",
				ExpiresAt: now.Add(time.Hour).Unix(),
			},
		}
		next, err := StepDiscoveryFSM(context.Background(), opts, rec)
		if err != nil {
			t.Fatalf("StepDiscoveryFSM failed: %v", err)
		}
		if clearedFor != "wss://controller-b.example.com:15002" {
			t.Fatalf("expected cleanup for deferred B, got %q", clearedFor)
		}
		if next.DeferredCandidate != nil || next.PendingClear {
			t.Fatalf("expected DeferredCandidate and PendingClear cleared, got %+v", next)
		}
	})

	// 2. Transient KV read failure accounts for DeferredCandidate.ExpiresAt when LastLeaseExpiry == 0.
	t.Run("transient_kv_error_uses_deferred_expiry", func(t *testing.T) {
		dir := t.TempDir()
		clearCalls := 0
		opts := DiscoveryOptions{
			DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
			PendingEndpointPath:    filepath.Join(dir, "discovery-pending.json"),
			LifecycleLockPath:      filepath.Join(dir, "pki2-lifecycle.lock"),
			FlashGatewayPath:       filepath.Join(dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return nil, errors.New("nats timeout") },
			QueryCDS:               func(context.Context, string) (string, error) { return "", nil },
			ClearCandidateForEndpoint: func(context.Context, string) error {
				clearCalls++
				return nil
			},
		}
		// Before expiry: retain DeferredCandidate.
		rec := &DiscoveryStateRecord{
			State: DiscoveryStateDiscover,
			DeferredCandidate: &DiscoveryCandidate{
				Source:    "dhcp_option_224",
				Endpoint:  "wss://controller-b.example.com:15002",
				ExpiresAt: now.Add(time.Minute).Unix(),
			},
		}
		next1, err := StepDiscoveryFSM(context.Background(), opts, rec)
		if err != nil || clearCalls != 0 || next1.DeferredCandidate == nil {
			t.Fatalf("must retain unexpired DeferredCandidate during transient KV error: clearCalls=%d rec=%+v err=%v", clearCalls, next1, err)
		}
		// After expiry: purge DeferredCandidate.
		now = now.Add(2 * time.Minute)
		next2, err := StepDiscoveryFSM(context.Background(), opts, next1)
		if err != nil || clearCalls != 1 || next2.DeferredCandidate != nil {
			t.Fatalf("must purge expired DeferredCandidate during transient KV error: clearCalls=%d rec=%+v err=%v", clearCalls, next2, err)
		}
	})

	// 3. Endpoint-checked cleanup preserves replacement controller C and clears matching controller B.
	t.Run("clear_verifies_active_endpoint_under_lock", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		lockPath := filepath.Join(dir, "pki2-lifecycle.lock")

		cfgC := `{"cloud":{"url":"wss://controller-c.example.com:15002","tls":{"server_name":"controller-c.example.com"}}}`
		_ = os.WriteFile(cfgPath, []byte(cfgC), 0o600)
		if err := clearDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, []string{"wss://controller-b.example.com:15002"}); err != nil {
			t.Fatalf("stale cleanup for B returned error: %v", err)
		}
		afterC, _ := os.ReadFile(cfgPath)
		if string(afterC) != cfgC {
			t.Fatalf("stale cleanup for B MUST NOT touch replacement controller C, got %s", string(afterC))
		}

		cfgB := `{"cloud":{"url":"wss://controller-b.example.com:15002","tls":{"server_name":"controller-b.example.com"}}}`
		_ = os.WriteFile(cfgPath, []byte(cfgB), 0o600)
		if err := clearDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, []string{"wss://controller-b.example.com:15002"}); err != nil {
			t.Fatalf("matching cleanup for B failed: %v", err)
		}
		afterB, _ := os.ReadFile(cfgPath)
		if strings.Contains(string(afterB), "controller-b.example.com") {
			t.Fatalf("matching cleanup for B must clear url and server_name, got %s", string(afterB))
		}
	})

	// 4. Applied A + Deferred B: lifecycle activated B before RELEASE arrived.
	//    Cleanup MUST match both A and B so B is cleared while unrelated C is preserved.
	t.Run("applied_A_and_deferred_B_clears_B_and_preserves_C", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		lockPath := filepath.Join(dir, "pki2-lifecycle.lock")
		cfgB := `{"cloud":{"url":"wss://controller-b.example.com:15002","tls":{"server_name":"controller-b.example.com"}}}`
		_ = os.WriteFile(cfgPath, []byte(cfgB), 0o600)

		opts := DiscoveryOptions{
			DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
			PendingEndpointPath:    filepath.Join(dir, "discovery-pending.json"),
			LifecycleLockPath:      lockPath,
			FlashGatewayPath:       filepath.Join(dir, "no-flash"),
			ImageDetailsPath:       filepath.Join(dir, "no-img"),
			LocalFQDN:              "",
			DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
			VerifyOperationalCreds: func(time.Time) error { return nil },
			Now:                    func() time.Time { return now },
			ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
				return &WANDHCPLease{EventType: "RELEASE", LeaseIP: "192.0.2.10", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
			},
			QueryCDS: func(context.Context, string) (string, error) { return "", nil },
			ClearCandidateForEndpoints: func(cCtx context.Context, expectedURLs []string) error {
				return clearDiscoveryCandidateSerialized(cCtx, cfgPath, "", lockPath, expectedURLs)
			},
		}
		rec := &DiscoveryStateRecord{
			State:              DiscoveryStateDiscover,
			AppliedCandidate:   &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://controller-a.example.com:15002"},
			DeferredCandidate:  &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://controller-b.example.com:15002"},
			LastLeaseOption224: "controller-b.example.com",
			LastLeaseIP:        "192.0.2.10",
			LastLeaseExpiry:    now.Add(time.Hour).Unix(),
		}
		next, err := StepDiscoveryFSM(context.Background(), opts, rec)
		if err != nil {
			t.Fatalf("StepDiscoveryFSM failed: %v", err)
		}
		afterB, _ := os.ReadFile(cfgPath)
		if strings.Contains(string(afterB), "controller-b.example.com") {
			t.Fatalf("expected deferred B cleared even with older applied A present, got %s", string(afterB))
		}
		if next.AppliedCandidate != nil || next.DeferredCandidate != nil || next.PendingClear {
			t.Fatalf("expected candidates and PendingClear cleared, got %+v", next)
		}

		// With replacement C active, neither A nor B matches so C stays untouched.
		cfgC := `{"cloud":{"url":"wss://controller-c.example.com:15002","tls":{"server_name":"controller-c.example.com"}}}`
		_ = os.WriteFile(cfgPath, []byte(cfgC), 0o600)
		if _, err := StepDiscoveryFSM(context.Background(), opts, rec); err != nil {
			t.Fatalf("StepDiscoveryFSM with replacement C failed: %v", err)
		}
		afterC, _ := os.ReadFile(cfgPath)
		if string(afterC) != cfgC {
			t.Fatalf("expected unrelated replacement C preserved, got %s", string(afterC))
		}
	})
}

func TestF98WithdrawalSynchronization(t *testing.T) {
	for _, scenario := range []string{
		"cancellation wins", "lifecycle wins", "active B and pending C",
		"same URL newer handoff", "active C and pending B", "active fallback and pending fallback",
		"remove failure", "unreadable pending", "invalid pending JSON",
	} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			now := time.Unix(1800000000, 0).UTC()
			const controllerB = "wss://controller-b.example.com:15002"
			const controllerC = "wss://controller-c.example.com:15002"
			config := func(endpoint string) string {
				return fmt.Sprintf(`{"cloud":{"url":%q,"tls":{"server_name":"configured"}}}`, endpoint)
			}
			writeFile := func(path, data string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			readFile := func(path string) string {
				t.Helper()
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return string(raw)
			}
			stops := 0
			lease := &WANDHCPLease{EventType: "RELEASE", Timestamp: now.Unix()}
			opts := DiscoveryOptions{
				DiscoveryStatePath:      filepath.Join(dir, "state.json"),
				LifecycleLockPath:       filepath.Join(dir, "lifecycle.lock"),
				ClientConfigPath:        filepath.Join(dir, "client.json"),
				PendingEndpointPath:     filepath.Join(dir, "pending.json"),
				FlashGatewayPath:        filepath.Join(dir, "no-flash"),
				ImageDetailsPath:        filepath.Join(dir, "no-img"),
				DNSResolver:             func(context.Context, string) ([]string, error) { return nil, errors.New("no DNS") },
				VerifyOperationalCreds:  func(time.Time) error { return errors.New("no CDS") },
				ReadDHCPLease:           func(context.Context) (*WANDHCPLease, error) { return lease, nil },
				Now:                     func() time.Time { return now },
				withdrawalLockTimeout:   25 * time.Millisecond,
				stopWithdrawnController: func(context.Context, string) error { stops++; return nil },
			}
			b := PendingDiscoveryEndpoint{
				Source: "dhcp_option_224", URL: controllerB, BootID: "boot", ExecutionID: "exec",
				ExpiresAt: now.Add(time.Hour).Unix(), UpdatedAt: now.Add(-time.Minute).Format(time.RFC3339Nano),
			}
			savePending := func(pending PendingDiscoveryEndpoint) {
				t.Helper()
				if err := savePendingDiscoveryEndpoint(opts.PendingEndpointPath, pending); err != nil {
					t.Fatal(err)
				}
			}
			savePending(b)
			initialConfig := `{"cloud":{"tls":{}}}`
			writeFile(opts.ClientConfigPath, initialConfig)
			rec := &DiscoveryStateRecord{
				State: DiscoveryStateDiscover, LastLeaseExpiry: b.ExpiresAt,
				DeferredCandidate: &DiscoveryCandidate{
					Source: b.Source, Endpoint: b.URL, ExpiresAt: b.ExpiresAt,
					HandoffAt: b.UpdatedAt, ExecutionID: b.ExecutionID,
				},
			}
			ctx := context.Background()
			hold, err := acquireFileLock(opts.LifecycleLockPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if hold != nil {
					hold()
				}
			}()
			pendingBefore := readFile(opts.PendingEndpointPath)
			if _, err := StepDiscoveryFSM(ctx, opts, rec); err == nil || !strings.Contains(err.Error(), "timed out") {
				t.Fatalf("expected bounded lock timeout, got %v", err)
			}
			if readFile(opts.PendingEndpointPath) != pendingBefore || readFile(opts.ClientConfigPath) != initialConfig || stops != 0 {
				t.Fatal("withdrawal modified the handoff, config or container during contention")
			}
			rec, err = loadDiscoveryState(opts.DiscoveryStatePath)
			if err != nil || rec == nil || !rec.PendingClear || rec.Withdrawal == nil ||
				rec.LastLeaseExpiry != b.ExpiresAt || len(rec.Withdrawal.Targets) != 1 ||
				rec.Withdrawal.Targets[0].HandoffAt != b.UpdatedAt ||
				rec.Withdrawal.Targets[0].Endpoint != controllerB {
				t.Fatalf("withdrawal identity missing after reload: rec=%+v err=%v", rec, err)
			}
			lease = nil
			wantStops := 0
			wantActive := ""
			wantPending := ""
			switch scenario {
			case "lifecycle wins":
				var applied bool
				applied, err = applyValidPendingDiscoveryEndpoint(opts.PendingEndpointPath, opts.ClientConfigPath, b.BootID, b.ExecutionID, now)
				if err != nil || !applied {
					t.Fatalf("lifecycle failed to consume pending B: applied=%v err=%v", applied, err)
				}
				if err := os.Remove(opts.PendingEndpointPath); err != nil {
					t.Fatal(err)
				}
				wantStops = 1
			case "active B and pending C", "same URL newer handoff", "active fallback and pending fallback":
				c := b
				c.URL = controllerC
				c.UpdatedAt = now.Add(-time.Second).Format(time.RFC3339Nano)
				writeFile(opts.ClientConfigPath, config(controllerB))
				wantStops = 1
				if scenario == "same URL newer handoff" {
					c.URL = controllerB
				}
				if scenario == "active fallback and pending fallback" {
					c.Source = "flash_gateway"
					wantActive = controllerC
					wantStops = 0
					writeFile(opts.ClientConfigPath, config(controllerC))
				}
				savePending(c)
				wantPending = readFile(opts.PendingEndpointPath)
			case "active C and pending B":
				writeFile(opts.ClientConfigPath, config(controllerC))
				wantActive = controllerC
			}
			hold()
			hold = nil
			switch scenario {
			case "remove failure", "unreadable pending", "invalid pending JSON":
				removeErr := errors.New("injected removal error")
				switch scenario {
				case "remove failure":
					opts.removePendingEndpoint = func(string) error { return removeErr }
				case "unreadable pending":
					if err := os.Remove(opts.PendingEndpointPath); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(opts.PendingEndpointPath, 0o700); err != nil {
						t.Fatal(err)
					}
				case "invalid pending JSON":
					writeFile(opts.PendingEndpointPath, "{")
				}
				writeFile(opts.ClientConfigPath, config(controllerB))
				next, err := StepDiscoveryFSM(ctx, opts, rec)
				if err == nil || next.LastError == "" || !next.PendingClear || next.Withdrawal == nil ||
					stops != 0 || readFile(opts.ClientConfigPath) != config(controllerB) {
					t.Fatalf("expected retryable cleanup failure: rec=%+v err=%v stops=%d", next, err, stops)
				}
				if scenario == "remove failure" {
					if !errors.Is(err, removeErr) || readFile(opts.PendingEndpointPath) != pendingBefore {
						t.Fatalf("removal failure did not leave the handoff intact: %v", err)
					}
					opts.removePendingEndpoint = nil
				} else {
					if err := os.Remove(opts.PendingEndpointPath); err != nil {
						t.Fatal(err)
					}
					savePending(b)
				}
				rec = next
				wantStops = 1
			}
			rec, err = StepDiscoveryFSM(ctx, opts, rec)
			if err != nil || rec.PendingClear || rec.Withdrawal != nil || stops != wantStops {
				t.Fatalf("unexpected cleanup result: rec=%+v err=%v stops=%d want=%d", rec, err, stops, wantStops)
			}
			if wantPending != "" {
				if got := readFile(opts.PendingEndpointPath); got != wantPending {
					t.Fatal("cleanup changed newer pending handoff")
				}
			} else if _, err := os.Stat(opts.PendingEndpointPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("withdrawn handoff was not removed: %v", err)
			}
			if got := readFile(opts.ClientConfigPath); wantActive != "" {
				if got != config(wantActive) {
					t.Fatal("cleanup changed replacement config")
				}
			} else if strings.Contains(got, controllerB) || strings.Contains(got, "server_name") {
				t.Fatal("withdrawn URL or TLS server name remains active")
			}
			if scenario == "cancellation wins" {
				unlock, err := acquireFileLock(opts.LifecycleLockPath)
				if err != nil {
					t.Fatal(err)
				}
				defer unlock()
				if applied, err := applyValidPendingDiscoveryEndpoint(opts.PendingEndpointPath, opts.ClientConfigPath, b.BootID, b.ExecutionID, now); err != nil || applied {
					t.Fatalf("lifecycle consumed withdrawn B: applied=%v err=%v", applied, err)
				}
			}
			if _, err := StepDiscoveryFSM(ctx, opts, rec); err != nil || stops != wantStops {
				t.Fatalf("later poll repeated cleanup: err=%v stops=%d", err, stops)
			}
		})
	}
}
