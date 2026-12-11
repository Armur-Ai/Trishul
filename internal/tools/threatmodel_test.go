package internal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnique(t *testing.T) {
	in := []string{"Postgres", "postgres", "  Postgres  ", "Redis", "", "   ", "redis"}
	got := unique(in)
	// Dedup is case-insensitive and trim-insensitive; empties dropped; first
	// occurrence's original casing is preserved.
	if len(got) != 2 {
		t.Fatalf("expected 2 unique items, got %d (%v)", len(got), got)
	}
	if got[0] != "Postgres" || got[1] != "Redis" {
		t.Errorf("unexpected unique result: %v", got)
	}
}

func TestGenerateDFD_Deterministic(t *testing.T) {
	model := &ThreatModel{
		DataStores:   []string{"postgres", "redis"},
		ExternalAPIs: []string{"stripe api"},
	}
	out := generateDFD(model)

	for _, want := range []string{
		"graph LR",
		"User[\"External User\"]",
		"App[\"Application\"]",
		"User -->|HTTP| App",
		"DB0[(\"postgres\")]",
		"DB1[(\"redis\")]",
		"API0[\"stripe api\"]",
		"App --> DB0",
		"App --> API0",
		"style User fill:#4488ff",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("DFD missing %q\n---\n%s", want, out)
		}
	}

	// Output must be stable across calls for the same model.
	if generateDFD(model) != out {
		t.Errorf("generateDFD is not deterministic")
	}
}

func TestGenerateDFD_NoStoresOrAPIs(t *testing.T) {
	out := generateDFD(&ThreatModel{})
	if strings.Contains(out, "DB0") || strings.Contains(out, "API0") {
		t.Errorf("did not expect DB/API nodes for empty model:\n%s", out)
	}
}

func TestDetectRoutes(t *testing.T) {
	dir := t.TempDir()
	src := `package main
func setup(r *gin.Engine) {
	r.GET("/users", listUsers)
	r.POST("/users", createUser)
}
`
	if err := os.WriteFile(filepath.Join(dir, "routes.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	routes := DetectRoutes(dir)
	if len(routes) != 2 {
		t.Fatalf("expected 2 routes, got %d (%+v)", len(routes), routes)
	}

	byPath := map[string]RouteInfo{}
	for _, r := range routes {
		byPath[r.Path] = r
	}
	if g, ok := byPath["/users"]; !ok || g.File != "routes.go" {
		t.Errorf("missing /users route or wrong file: %+v", g)
	}
	// Methods captured and uppercased by the Gin pattern.
	methods := map[string]bool{}
	for _, r := range routes {
		methods[r.Method] = true
	}
	if !methods["GET"] || !methods["POST"] {
		t.Errorf("expected GET and POST methods, got %v", methods)
	}
}
