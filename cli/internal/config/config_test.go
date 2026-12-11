package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeRaw(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}

// withTempConfigPath points the package-level configFilePath at a temp file for
// the duration of a test and restores it afterwards.
func withTempConfigPath(t *testing.T) string {
	t.Helper()
	orig := configFilePath
	p := filepath.Join(t.TempDir(), "config.json")
	configFilePath = p
	t.Cleanup(func() { configFilePath = orig })
	return p
}

func TestLoadConfigDefaultsWhenMissing(t *testing.T) {
	withTempConfigPath(t)
	t.Setenv("ARMUR_API_KEY", "")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.API.URL != "http://localhost:4500" {
		t.Errorf("default API URL = %q", cfg.API.URL)
	}
	if cfg.APIKey != "" {
		t.Errorf("expected empty API key, got %q", cfg.APIKey)
	}
}

func TestSaveAndLoadConfigRoundTrip(t *testing.T) {
	withTempConfigPath(t)
	t.Setenv("ARMUR_API_KEY", "")

	cfg := &Config{}
	cfg.API.URL = "https://api.example.com"
	cfg.APIKey = "stored-key"
	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	got, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got.API.URL != "https://api.example.com" {
		t.Errorf("API URL = %q", got.API.URL)
	}
	if got.APIKey != "stored-key" {
		t.Errorf("API key = %q, want stored-key", got.APIKey)
	}
}

func TestLoadConfigEnvKeyOverridesStored(t *testing.T) {
	withTempConfigPath(t)
	t.Setenv("ARMUR_API_KEY", "")

	cfg := &Config{APIKey: "stored-key"}
	cfg.API.URL = "https://api.example.com"
	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	t.Setenv("ARMUR_API_KEY", "env-key")
	got, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got.APIKey != "env-key" {
		t.Errorf("env var should take precedence: got %q, want env-key", got.APIKey)
	}
}

func TestLoadConfigEmptyURLGetsDefault(t *testing.T) {
	withTempConfigPath(t)
	t.Setenv("ARMUR_API_KEY", "")

	// Save a config whose API URL is empty.
	if err := SaveConfig(&Config{}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	got, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got.API.URL != "http://localhost:4500" {
		t.Errorf("empty stored URL should fall back to default, got %q", got.API.URL)
	}
}

func TestLoadConfigInvalidJSON(t *testing.T) {
	p := withTempConfigPath(t)
	if err := writeRaw(p, "{not json"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(); err == nil {
		t.Error("expected error for malformed config JSON")
	}
}
