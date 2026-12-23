package cmd

import (
	"errors"
	"strings"
	"testing"
)

func fakeLookPath(present ...string) func(string) (string, error) {
	set := map[string]bool{}
	for _, p := range present {
		set[p] = true
	}
	return func(name string) (string, error) {
		if set[name] {
			return "/bin/" + name, nil
		}
		return "", errors.New("not found")
	}
}

func TestPlanToolsPicksFirstAvailableManager(t *testing.T) {
	tools := []scannerTool{
		{"gosec", "Go", []installMethod{brew("gosec"), goi("github.com/securego/gosec/v2/cmd/gosec@latest")}},
		pyTool("bandit", "Python", "bandit"),
		{"trivy", "SCA", []installMethod{brew("trivy")}},
		{"semgrep", "SAST", nil},
	}
	plans := planTools(tools, fakeLookPath("go", "python3", "semgrep"))

	if got := strings.Join(plans[0].Argv, " "); got != "go install github.com/securego/gosec/v2/cmd/gosec@latest" {
		t.Errorf("gosec without brew should use go install, got %q", got)
	}
	if got := strings.Join(plans[1].Argv, " "); got != "python3 -m pip install --user bandit" {
		t.Errorf("bandit without pipx should fall back to pip --user, got %q", got)
	}
	if plans[2].Argv != nil || !strings.HasPrefix(plans[2].Hint, "brew install trivy") {
		t.Errorf("trivy without brew should be manual with a hint, got %+v", plans[2])
	}
	if !plans[3].Installed {
		t.Errorf("semgrep is on PATH and should be reported installed")
	}
}

func TestSelectToolsRejectsUnknown(t *testing.T) {
	if _, err := selectTools("semgrep,nope"); err == nil {
		t.Fatal("expected an error for an unknown tool")
	}
	got, err := selectTools("semgrep, trivy")
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestCatalogEntriesAreInstallable(t *testing.T) {
	seen := map[string]bool{}
	for _, tool := range scannerCatalog {
		if seen[tool.Bin] {
			t.Errorf("duplicate catalog entry %s", tool.Bin)
		}
		seen[tool.Bin] = true
		if len(tool.Methods) == 0 {
			t.Errorf("%s has no install method", tool.Bin)
		}
		for _, m := range tool.Methods {
			if need, argv := managerCommand(m); need == "" || len(argv) < 3 {
				t.Errorf("%s: bad method %+v", tool.Bin, m)
			}
		}
	}
}
