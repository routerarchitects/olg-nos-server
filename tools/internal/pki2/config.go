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

// DefaultRuntimeConfigPath is the immutable PKI 2.0 runtime configuration installed in RootFS.
const DefaultRuntimeConfigPath = "/usr/share/olg/pki2/config.json"

// PKI2Config represents the immutable PKI 2.0 operational configuration.
// Legacy/disabled runtime modes are not supported; PKI 2.0 is always enforced.
type PKI2Config struct {
	ESTURL      string      `json:"est_url"`
	Environment Environment `json:"environment,omitempty"`
}

type rawPKI2Config struct {
	ESTURL      *string `json:"est_url"`
	Environment *string `json:"environment"`
}

// LoadPKI2Config strictly loads and validates the immutable PKI 2.0 JSON configuration.
// Missing, malformed, symlinked, or incomplete configs always return an error (fail closed).
func LoadPKI2Config(path string) (*PKI2Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pki2: runtime config path is required")
	}

	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: stat runtime config %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("pki2: runtime config %q must be a regular file", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: read runtime config %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("pki2: runtime config %q is empty", path)
	}
	if err := checkJSONNoDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("pki2: runtime config %q JSON error: %w", path, err)
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return nil, fmt.Errorf("pki2: parse runtime config %q: %w", path, err)
	}
	for k, v := range rawMap {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, fmt.Errorf("pki2: runtime config %q field %q cannot be null", path, k)
		}
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw rawPKI2Config
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("pki2: parse runtime config %q: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("pki2: runtime config %q contains trailing JSON data", path)
	}

	if raw.ESTURL == nil {
		return nil, fmt.Errorf("pki2: runtime config %q missing required \"est_url\" field", path)
	}
	trimmedURL := strings.TrimSpace(*raw.ESTURL)
	if trimmedURL == "" {
		return nil, fmt.Errorf("pki2: runtime config %q \"est_url\" cannot be empty", path)
	}
	u, err := url.Parse(trimmedURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("pki2: runtime config %q invalid \"est_url\" %q (must be https://...)", path, trimmedURL)
	}

	cfg := &PKI2Config{
		ESTURL: trimmedURL,
	}

	if raw.Environment != nil {
		trimmedEnv := strings.TrimSpace(*raw.Environment)
		if trimmedEnv == "" {
			return nil, fmt.Errorf("pki2: runtime config %q has empty \"environment\"", path)
		}
		parsedEnv, err := ParseEnvironment(trimmedEnv)
		if err != nil {
			return nil, fmt.Errorf("pki2: runtime config %q: %w", path, err)
		}
		cfg.Environment = parsedEnv
	}

	return cfg, nil
}
