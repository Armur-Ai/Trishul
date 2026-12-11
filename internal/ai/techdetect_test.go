package ai

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func TestHeuristicDetectGoGin(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"go.mod": "module x\n\nrequire github.com/gin-gonic/gin v1.9.0\n",
	})
	p := heuristicDetect(dir)
	if p.Language != "go" {
		t.Errorf("language = %q, want go", p.Language)
	}
	if p.Framework != "gin" {
		t.Errorf("framework = %q, want gin", p.Framework)
	}
	if p.BuildSystem != "go" {
		t.Errorf("build system = %q, want go", p.BuildSystem)
	}
}

func TestHeuristicDetectDjango(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"requirements.txt": "Django==5.0\n",
		"manage.py":        "# django entrypoint\n",
	})
	p := heuristicDetect(dir)
	if p.Language != "python" {
		t.Errorf("language = %q, want python", p.Language)
	}
	if p.Framework != "django" {
		t.Errorf("framework = %q, want django", p.Framework)
	}
	if p.Port != 8000 {
		t.Errorf("port = %d, want 8000", p.Port)
	}
}

func TestHeuristicDetectFastAPIAndFlask(t *testing.T) {
	fa := writeFiles(t, map[string]string{"requirements.txt": "fastapi\nuvicorn\n"})
	if got := heuristicDetect(fa).Framework; got != "fastapi" {
		t.Errorf("framework = %q, want fastapi", got)
	}
	fl := writeFiles(t, map[string]string{"requirements.txt": "flask\n"})
	p := heuristicDetect(fl)
	if p.Framework != "flask" {
		t.Errorf("framework = %q, want flask", p.Framework)
	}
	if p.Port != 5000 {
		t.Errorf("flask port = %d, want 5000", p.Port)
	}
}

func TestHeuristicDetectNextJS(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"package.json":   `{"dependencies":{"next":"14.0.0","react":"18"}}`,
		"next.config.js": "module.exports = {}\n",
	})
	p := heuristicDetect(dir)
	if p.Language != "javascript" {
		t.Errorf("language = %q, want javascript", p.Language)
	}
	if p.Framework != "nextjs" {
		t.Errorf("framework = %q, want nextjs", p.Framework)
	}
	if p.Port != 3000 {
		t.Errorf("port = %d, want 3000", p.Port)
	}
}

func TestHeuristicDetectMavenSpring(t *testing.T) {
	dir := writeFiles(t, map[string]string{"pom.xml": "<project></project>"})
	p := heuristicDetect(dir)
	if p.Language != "java" || p.BuildSystem != "maven" || p.Framework != "spring-boot" {
		t.Errorf("unexpected java profile: %+v", p)
	}
}

func TestHeuristicDetectRust(t *testing.T) {
	dir := writeFiles(t, map[string]string{"Cargo.toml": "[package]\nname=\"x\"\n"})
	p := heuristicDetect(dir)
	if p.Language != "rust" || p.BuildSystem != "cargo" {
		t.Errorf("unexpected rust profile: %+v", p)
	}
}

func TestHeuristicDetectDefaultPort(t *testing.T) {
	// Empty dir: no manifests, default port 8080, no language.
	p := heuristicDetect(t.TempDir())
	if p.Port != 8080 {
		t.Errorf("default port = %d, want 8080", p.Port)
	}
	if p.Language != "" {
		t.Errorf("language = %q, want empty", p.Language)
	}
}

func TestDetectTechStackNilProvider(t *testing.T) {
	dir := writeFiles(t, map[string]string{"go.mod": "module x\n"})
	profile, err := DetectTechStack(context.Background(), dir, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if profile.Language != "go" {
		t.Errorf("language = %q, want go", profile.Language)
	}
}

// fakeProvider returns a fixed completion to exercise the AI merge path.
type fakeProvider struct {
	resp      string
	available bool
}

func (f fakeProvider) Complete(_ context.Context, _ string, _ CompletionOpts) (string, error) {
	return f.resp, nil
}
func (f fakeProvider) Stream(_ context.Context, _ string, _ CompletionOpts) (<-chan string, error) {
	return nil, nil
}
func (f fakeProvider) Name() string    { return "fake" }
func (f fakeProvider) Available() bool { return f.available }

func TestDetectTechStackAIMerge(t *testing.T) {
	dir := writeFiles(t, map[string]string{"go.mod": "module x\n"})
	fp := fakeProvider{
		available: true,
		resp:      "Here you go:\n```json\n{\"framework\":\"gin\",\"run_command\":\"./svc\",\"port\":9090,\"databases\":[\"postgresql\"]}\n```",
	}
	profile, err := DetectTechStack(context.Background(), dir, fp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if profile.Framework != "gin" {
		t.Errorf("framework = %q, want gin (from AI)", profile.Framework)
	}
	if profile.Port != 9090 {
		t.Errorf("port = %d, want 9090 (from AI)", profile.Port)
	}
	if len(profile.Databases) != 1 || profile.Databases[0] != "postgresql" {
		t.Errorf("databases = %v, want [postgresql]", profile.Databases)
	}
}

func TestGetProviderNone(t *testing.T) {
	if _, err := GetProvider(ProviderConfig{Provider: "none"}); err == nil {
		t.Error("expected error for provider: none")
	}
}

func TestDefaultProviderConfig(t *testing.T) {
	cfg := DefaultProviderConfig()
	if cfg.Provider != "auto" {
		t.Errorf("provider = %q, want auto", cfg.Provider)
	}
	if cfg.OllamaURL == "" || cfg.ClaudeModel == "" {
		t.Error("default config missing model/url")
	}
}
