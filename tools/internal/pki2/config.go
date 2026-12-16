package pki2

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

// PKI2Config represents the validated host PKI 2.0 configuration (e.g. /etc/olg/pki2.json).
type PKI2Config struct {
	Present     bool        `json:"present"`
	Enabled     bool        `json:"enabled"`
	Environment Environment `json:"environment,omitempty"`
	ESTURL      string      `json:"est_url,omitempty"`
}

type rawPKI2Config struct {
	Enabled     *bool   `json:"enabled"`
	Environment *string `json:"environment"`
	ESTURL      *string `json:"est_url"`
}

// LoadPKI2Config strictly loads and validates the host PKI 2.0 JSON configuration.
//
// If path does not exist, it returns (&PKI2Config{Present: false, Enabled: false}, nil)
// so callers can distinguish an absent config (legacy mode) from a present malformed
// or invalid config (which always returns a non-nil error so callers fail closed).
func LoadPKI2Config(path string) (*PKI2Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pki2: host config path is required")
	}

	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &PKI2Config{Present: false, Enabled: false}, nil
		}
		return nil, fmt.Errorf("pki2: stat host config %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("pki2: host config %q must be a regular file", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: read host config %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("pki2: host config %q is empty", path)
	}
	if err := checkJSONNoDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("pki2: host config %q JSON error: %w", path, err)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw rawPKI2Config
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("pki2: parse host config %q: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("pki2: host config %q contains trailing JSON data", path)
	}

	if raw.Enabled == nil {
		return nil, fmt.Errorf("pki2: host config %q missing required boolean \"enabled\" field", path)
	}

	cfg := &PKI2Config{
		Present: true,
		Enabled: *raw.Enabled,
	}

	if raw.Environment != nil {
		trimmedEnv := strings.TrimSpace(*raw.Environment)
		if trimmedEnv == "" && cfg.Enabled {
			return nil, fmt.Errorf("pki2: host config %q has empty \"environment\"", path)
		}
		if trimmedEnv != "" {
			parsedEnv, err := ParseEnvironment(trimmedEnv)
			if err != nil {
				return nil, fmt.Errorf("pki2: host config %q: %w", path, err)
			}
			cfg.Environment = parsedEnv
		}
	} else if cfg.Enabled {
		return nil, fmt.Errorf("pki2: host config %q missing required \"environment\" when enabled", path)
	}

	if raw.ESTURL != nil {
		trimmedURL := strings.TrimSpace(*raw.ESTURL)
		if trimmedURL == "" {
			return nil, fmt.Errorf("pki2: host config %q \"est_url\" cannot be empty when specified", path)
		}
		u, err := url.Parse(trimmedURL)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
			return nil, fmt.Errorf("pki2: host config %q invalid \"est_url\" %q (must be https://...)", path, trimmedURL)
		}
		cfg.ESTURL = trimmedURL
	}

	return cfg, nil
}
