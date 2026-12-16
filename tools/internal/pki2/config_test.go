package pki2

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPKI2Config(t *testing.T) {
	t.Run("missing file returns Present=false Enabled=false", func(t *testing.T) {
		cfg, err := LoadPKI2Config(filepath.Join(t.TempDir(), "missing.json"))
		if err != nil {
			t.Fatalf("unexpected error for missing file: %v", err)
		}
		if cfg.Present || cfg.Enabled {
			t.Fatalf("expected Present=false Enabled=false, got %+v", cfg)
		}
	})

	t.Run("valid enabled config", func(t *testing.T) {
		p := writeTempFile(t, "pki2.json", []byte(`{"enabled":true,"environment":"production","est_url":"https://est.example.com:443"}`))
		cfg, err := LoadPKI2Config(p)
		if err != nil {
			t.Fatalf("LoadPKI2Config valid: %v", err)
		}
		if !cfg.Present || !cfg.Enabled || cfg.Environment != EnvProduction || cfg.ESTURL != "https://est.example.com:443" {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("valid disabled config", func(t *testing.T) {
		p := writeTempFile(t, "pki2.json", []byte(`{"enabled":false}`))
		cfg, err := LoadPKI2Config(p)
		if err != nil {
			t.Fatalf("LoadPKI2Config disabled: %v", err)
		}
		if !cfg.Present || cfg.Enabled {
			t.Fatalf("expected Present=true Enabled=false, got %+v", cfg)
		}
	})

	invalidCases := []struct {
		name string
		body string
	}{
		{name: "empty file", body: "   "},
		{name: "malformed json", body: "{bad"},
		{name: "missing enabled", body: `{"environment":"production"}`},
		{name: "null enabled", body: `{"enabled":null,"environment":"production"}`},
		{name: "string enabled", body: `{"enabled":"true","environment":"production"}`},
		{name: "missing environment when enabled", body: `{"enabled":true}`},
		{name: "null environment when enabled", body: `{"enabled":true,"environment":null}`},
		{name: "invalid environment", body: `{"enabled":true,"environment":"bogus"}`},
		{name: "duplicate key", body: `{"enabled":true,"enabled":false,"environment":"production"}`},
		{name: "case-conflicting duplicate key", body: `{"enabled":true,"Enabled":false,"environment":"production"}`},
		{name: "unknown field", body: `{"enabled":true,"environment":"production","extra":1}`},
		{name: "trailing json", body: `{"enabled":false}{}`},
		{name: "non-https est_url", body: `{"enabled":true,"environment":"production","est_url":"http://est.example.com"}`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTempFile(t, "pki2.json", []byte(tc.body))
			if _, err := LoadPKI2Config(p); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	t.Run("symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.json")
		link := filepath.Join(dir, "pki2.json")
		_ = os.WriteFile(target, []byte(`{"enabled":false}`), 0o644)
		_ = os.Symlink(target, link)
		if _, err := LoadPKI2Config(link); err == nil {
			t.Fatal("expected symlink config to be rejected")
		}
	})
}
