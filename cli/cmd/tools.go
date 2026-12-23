package cmd

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

// installMethod is one way to install a tool with a package manager.
type installMethod struct {
	Manager string // brew | pipx | pip | go | npm | gem | cargo
	Package string // what to pass to the manager (space-separated for several)
}

// scannerTool is an optional third-party scanner Trishul can run.
type scannerTool struct {
	Bin     string
	For     string
	Methods []installMethod // in order of preference
}

func brew(p string) installMethod { return installMethod{"brew", p} }
func pipx(p string) installMethod { return installMethod{"pipx", p} }
func goi(p string) installMethod  { return installMethod{"go", p} }
func npm(p string) installMethod  { return installMethod{"npm", p} }
func gem(p string) installMethod  { return installMethod{"gem", p} }

// pyTool prefers pipx (isolated), falling back to pip --user.
func pyTool(bin, forWhat, pkg string, extra ...installMethod) scannerTool {
	m := append(extra, pipx(pkg), installMethod{"pip", pkg})
	return scannerTool{bin, forWhat, m}
}

// scannerCatalog lists the optional scanners `trishul-ci --all-tools` and the
// full `trishul scan` can use. Binary names match internal/tools.
var scannerCatalog = []scannerTool{
	// Multi-language SAST
	{"semgrep", "SAST, all languages", []installMethod{brew("semgrep"), pipx("semgrep"), {"pip", "semgrep"}}},
	{"bearer", "SAST and data-flow, all languages", []installMethod{brew("bearer/tap/bearer")}},
	// Secrets
	{"gitleaks", "secrets", []installMethod{brew("gitleaks"), goi("github.com/zricethezav/gitleaks/v8@latest")}},
	{"trufflehog", "secrets", []installMethod{brew("trufflehog")}},
	pyTool("detect-secrets", "secrets", "detect-secrets"),
	{"secretlint", "secrets", []installMethod{npm("secretlint @secretlint/secretlint-rule-preset-recommend")}},
	// Dependencies (SCA)
	{"osv-scanner", "vulnerable dependencies", []installMethod{brew("osv-scanner"), goi("github.com/google/osv-scanner/v2/cmd/osv-scanner@latest")}},
	{"trivy", "vulnerable dependencies, IaC, containers", []installMethod{brew("trivy")}},
	{"grype", "vulnerable dependencies", []installMethod{brew("grype")}},
	pyTool("pip-audit", "Python dependencies", "pip-audit"),
	{"retire", "JavaScript dependencies", []installMethod{npm("retire")}},
	{"govulncheck", "Go dependencies", []installMethod{goi("golang.org/x/vuln/cmd/govulncheck@latest")}},
	// Go
	{"gosec", "Go", []installMethod{brew("gosec"), goi("github.com/securego/gosec/v2/cmd/gosec@latest")}},
	{"staticcheck", "Go", []installMethod{brew("staticcheck"), goi("honnef.co/go/tools/cmd/staticcheck@latest")}},
	{"gocyclo", "Go", []installMethod{goi("github.com/fzipp/gocyclo/cmd/gocyclo@latest")}},
	{"golint", "Go", []installMethod{goi("golang.org/x/lint/golint@latest")}},
	{"deadcode", "Go", []installMethod{goi("golang.org/x/tools/cmd/deadcode@latest")}},
	// Python
	pyTool("bandit", "Python", "bandit"),
	pyTool("pylint", "Python", "pylint"),
	pyTool("radon", "Python", "radon"),
	pyTool("pydocstyle", "Python", "pydocstyle"),
	pyTool("vulture", "Python", "vulture"),
	// JavaScript / TypeScript
	{"eslint", "JavaScript", []installMethod{npm("eslint")}},
	pyTool("njsscan", "JavaScript", "njsscan"),
	{"jscpd", "duplicate code", []installMethod{npm("jscpd")}},
	// Ruby
	{"brakeman", "Ruby on Rails", []installMethod{brew("brakeman"), gem("brakeman")}},
	// Infrastructure as code
	{"checkov", "Terraform, Kubernetes, Docker, CI", []installMethod{brew("checkov"), pipx("checkov"), {"pip", "checkov"}}},
	{"tflint", "Terraform", []installMethod{brew("tflint"), goi("github.com/terraform-linters/tflint@latest")}},
	{"tfsec", "Terraform", []installMethod{brew("tfsec")}},
	{"kics", "IaC", []installMethod{brew("kics")}},
	{"hadolint", "Dockerfiles", []installMethod{brew("hadolint")}},
	{"kube-linter", "Kubernetes", []installMethod{brew("kube-linter"), goi("golang.stackrox.io/kube-linter/cmd/kube-linter@latest")}},
	{"shellcheck", "shell scripts", []installMethod{brew("shellcheck")}},
	pyTool("ansible-lint", "Ansible", "ansible-lint"),
	// C / C++
	{"cppcheck", "C and C++", []installMethod{brew("cppcheck")}},
	pyTool("flawfinder", "C and C++", "flawfinder"),
	// Rust
	{"cargo-audit", "Rust dependencies", []installMethod{{"cargo", "cargo-audit"}}},
}

// managerCommand returns the command that installs pkg with manager m, and the
// binary that must be on PATH for that manager to be usable.
func managerCommand(m installMethod) (need string, argv []string) {
	pkgs := strings.Fields(m.Package)
	switch m.Manager {
	case "brew":
		return "brew", append([]string{"brew", "install"}, pkgs...)
	case "pipx":
		return "pipx", append([]string{"pipx", "install"}, pkgs...)
	case "pip":
		return "python3", append([]string{"python3", "-m", "pip", "install", "--user"}, pkgs...)
	case "go":
		return "go", append([]string{"go", "install"}, pkgs...)
	case "npm":
		return "npm", append([]string{"npm", "install", "-g"}, pkgs...)
	case "gem":
		return "gem", append([]string{"gem", "install", "--user-install"}, pkgs...)
	case "cargo":
		return "cargo", append([]string{"cargo", "install"}, pkgs...)
	}
	return "", nil
}

// toolPlan is what `trishul tools install` will do for one tool.
type toolPlan struct {
	Tool      scannerTool
	Installed bool
	Argv      []string // nil when no usable package manager is present
	Hint      string   // manual install hint when Argv is nil
}

// planTools decides, for each tool, whether it's present and how to install it.
// lookPath is injectable for tests.
func planTools(tools []scannerTool, lookPath func(string) (string, error)) []toolPlan {
	var plans []toolPlan
	for _, t := range tools {
		p := toolPlan{Tool: t}
		if _, err := lookPath(t.Bin); err == nil {
			p.Installed = true
			plans = append(plans, p)
			continue
		}
		for _, m := range t.Methods {
			need, argv := managerCommand(m)
			if _, err := lookPath(need); err == nil {
				p.Argv = argv
				break
			}
		}
		if p.Argv == nil && len(t.Methods) > 0 {
			_, argv := managerCommand(t.Methods[0])
			p.Hint = strings.Join(argv, " ")
			if t.Methods[0].Manager == "brew" {
				p.Hint += "  (or your OS package manager)"
			}
		}
		plans = append(plans, p)
	}
	return plans
}

func selectTools(only string) ([]scannerTool, error) {
	if strings.TrimSpace(only) == "" {
		return scannerCatalog, nil
	}
	byBin := map[string]scannerTool{}
	for _, t := range scannerCatalog {
		byBin[t.Bin] = t
	}
	var out []scannerTool
	for _, name := range strings.Split(only, ",") {
		name = strings.TrimSpace(name)
		t, ok := byBin[name]
		if !ok {
			var names []string
			for b := range byBin {
				names = append(names, b)
			}
			sort.Strings(names)
			return nil, fmt.Errorf("unknown tool %q (known: %s)", name, strings.Join(names, ", "))
		}
		out = append(out, t)
	}
	return out, nil
}

var toolsCmd = &cobra.Command{
	Use:   "tools",
	Short: "List or install the optional third-party scanners (Semgrep, Trivy, gosec, …)",
	Long: `Trishul's agent guard and PR check use only Trishul's built-in analyzers and
need nothing else. The optional third-party scanners add more coverage to
"trishul-ci --all-tools" and the full "trishul scan".`,
}

var toolsListCmd = &cobra.Command{
	Use:   "list",
	Short: "Show which optional scanners are installed",
	RunE: func(cmd *cobra.Command, args []string) error {
		plans := planTools(scannerCatalog, exec.LookPath)
		missing := 0
		for _, p := range plans {
			if p.Installed {
				fmt.Printf("%s  %-15s %s\n", color.GreenString("✓"), p.Tool.Bin, p.Tool.For)
			} else {
				missing++
				fmt.Printf("%s  %-15s %s\n", color.RedString("✗"), p.Tool.Bin, p.Tool.For)
			}
		}
		fmt.Printf("\n%d of %d installed.", len(plans)-missing, len(plans))
		if missing > 0 {
			fmt.Print(" Run `trishul tools install` to add the rest.")
		}
		fmt.Println()
		return nil
	},
}

var (
	toolsDryRun bool
	toolsYes    bool
	toolsOnly   string
)

var toolsInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install the optional scanners with the package managers on this machine",
	Long: `Installs every missing optional scanner it can, using the package managers
already on this machine (brew, pipx or pip, go, npm, gem, cargo). Tools whose
package manager isn't available are listed with the command to install them.

Examples:
  trishul tools install                      # everything it can
  trishul tools install --only semgrep,trivy # just these
  trishul tools install --dry-run            # show the plan only`,
	RunE: func(cmd *cobra.Command, args []string) error {
		tools, err := selectTools(toolsOnly)
		if err != nil {
			return err
		}
		plans := planTools(tools, exec.LookPath)

		var todo, manual []toolPlan
		present := 0
		for _, p := range plans {
			switch {
			case p.Installed:
				present++
			case p.Argv != nil:
				todo = append(todo, p)
			default:
				manual = append(manual, p)
			}
		}

		fmt.Printf("%d already installed, %d to install, %d need a package manager you don't have.\n\n", present, len(todo), len(manual))
		for _, p := range todo {
			fmt.Printf("  %-15s %s\n", p.Tool.Bin, strings.Join(p.Argv, " "))
		}
		if len(todo) == 0 {
			printManual(manual)
			return nil
		}
		if toolsDryRun {
			fmt.Println()
			printManual(manual)
			return nil
		}
		if !toolsYes && isInteractive() {
			fmt.Print("\nInstall these now? [y/N] ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
				fmt.Println("Nothing installed.")
				return nil
			}
		}

		var failed []string
		for _, p := range todo {
			fmt.Printf("\n%s %s\n", color.CyanString("→"), strings.Join(p.Argv, " "))
			c := exec.Command(p.Argv[0], p.Argv[1:]...)
			c.Stdout, c.Stderr, c.Stdin = os.Stdout, os.Stderr, nil
			// Let `go install` fetch a newer Go toolchain when a tool needs one.
			c.Env = append(os.Environ(), "GOTOOLCHAIN=auto")
			if err := c.Run(); err != nil {
				failed = append(failed, p.Tool.Bin)
				color.Red("  %s failed: %v", p.Tool.Bin, err)
			}
		}

		fmt.Println()
		ok := len(todo) - len(failed)
		color.Green("Installed %d of %d.", ok, len(todo))
		if len(failed) > 0 {
			color.Yellow("Failed: %s", strings.Join(failed, ", "))
		}
		printManual(manual)
		// Freshly installed tools may live in a folder that isn't on PATH yet.
		var notOnPath []string
		for _, p := range todo {
			if _, err := exec.LookPath(p.Tool.Bin); err != nil && !contains(failed, p.Tool.Bin) {
				notOnPath = append(notOnPath, p.Tool.Bin)
			}
		}
		if len(notOnPath) > 0 {
			color.Yellow("Installed but not on your PATH yet: %s.", strings.Join(notOnPath, ", "))
			fmt.Println("Add the install folders to PATH (e.g. $(go env GOPATH)/bin, ~/.local/bin, $(npm prefix -g)/bin) and open a new terminal.")
		}
		fmt.Println("\nScan with them: trishul-ci --all-tools .")
		return nil
	},
}

func printManual(manual []toolPlan) {
	if len(manual) == 0 {
		return
	}
	fmt.Println("\nThese need a package manager that isn't installed:")
	for _, p := range manual {
		fmt.Printf("  %-15s %s\n", p.Tool.Bin, p.Hint)
	}
}

func isInteractive() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func init() {
	toolsInstallCmd.Flags().BoolVar(&toolsDryRun, "dry-run", false, "show what would be installed, install nothing")
	toolsInstallCmd.Flags().BoolVarP(&toolsYes, "yes", "y", false, "don't ask for confirmation")
	toolsInstallCmd.Flags().StringVar(&toolsOnly, "only", "", "comma-separated tools to install (default: all missing)")
	toolsCmd.AddCommand(toolsListCmd, toolsInstallCmd)
	rootCmd.AddCommand(toolsCmd)
}
