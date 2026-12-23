package prgate

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// fakeShellcheck puts a stub `shellcheck` on PATH that reports one finding and
// records that it ran.
func fakeShellcheck(t *testing.T) (ranMarker string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell stub")
	}
	bin := t.TempDir()
	ranMarker = filepath.Join(bin, "ran")
	script := "#!/bin/sh\ntouch " + ranMarker + "\n" +
		`echo '[{"file":"run.sh","line":2,"endLine":2,"column":1,"level":"warning","code":2115,"message":"Use var:? to ensure this never expands to /*."}]'` + "\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "shellcheck"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return ranMarker
}

func repoWithShellScript(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "run.sh"), []byte("#!/bin/sh\nrm -rf $1/*\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestInstalledToolsFindingsReachReport(t *testing.T) {
	fakeShellcheck(t)
	s, err := ScanDirWith(repoWithShellScript(t), ScanOptions{InstalledTools: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range s.Findings {
		if f.Path == "run.sh" && f.Line == 2 {
			return
		}
	}
	t.Fatalf("shellcheck finding missing or path not repo-relative: %+v", s.Findings)
}

func TestBuiltinScanNeverRunsInstalledTools(t *testing.T) {
	ran := fakeShellcheck(t)
	if _, err := ScanDir(repoWithShellScript(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("built-in scan executed an external tool")
	}
}
