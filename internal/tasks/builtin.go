package tasks

import (
	"github.com/Armur-Ai/Trishul/internal/config"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// builtinTools is the allowlist of runners the built-in scan may run: Trishul's
// own in-process analyzers. Everything else in the simple-scan set shells out
// to a third-party binary (semgrep, shellcheck, tflint, ansible-lint, …) and is
// skipped, so the scan stays fast, hermetic and safe on untrusted pull-request
// content (some of those tools load plugins or config from the scanned repo).
// It is an allowlist so that a newly added external runner is excluded by
// default.
var builtinTools = map[string]bool{
	"supabase-rls":          true,
	"client-secrets":        true,
	"exploitability":        true,
	"agent-security":        true,
	"placeholder-security":  true,
	"abuse-controls":        true,
	"webhook-verification":  true,
	"llm-integration":       true,
	"route-authorization":   true,
	"dependency-provenance": true,
	"firebase-rules":        true,
}

// RunBuiltinScan runs only Trishul's built-in, dependency-free analyzers
// (AI agent supply-chain, Vibe Top 10, client secrets, Supabase/Firebase
// rules, exploitability) in-process. It needs no Redis, no server and no
// external tools, and it never executes repository content.
//
// A project config (.trishul.yml) may disable individual analyzers, but its
// plugins are deliberately NOT run: this entry point is used on untrusted PR
// heads (GitHub App, fork PRs), where a config-declared plugin would be
// arbitrary code execution.
func RunBuiltinScan(dirPath string) (map[string]interface{}, []ScanError, error) {
	return runLocalScan(dirPath, false)
}

// RunScanWithInstalledTools runs the built-in analyzers plus every third-party
// scanner (Semgrep, gosec, Bandit, Trivy, …) that is installed on this machine,
// for the repository's detected language. Missing tools are reported as
// ScanErrors wrapping "tool not installed". It runs external programs over the
// directory, some of which read config or plugins from it, so use it only on
// code you trust; never on untrusted pull requests.
func RunScanWithInstalledTools(dirPath string) (map[string]interface{}, []ScanError, error) {
	return runLocalScan(dirPath, true)
}

func runLocalScan(dirPath string, external bool) (map[string]interface{}, []ScanError, error) {
	language := ""
	if external {
		language = utils.DetectRepoLanguage(dirPath)
	}
	all, names := buildSimpleScanRunnersNamed(dirPath, language)
	var cfg *config.ArmurConfig
	if c, err := config.LoadProjectConfig(dirPath); err == nil {
		cfg = c
	}

	var runners []func() toolResult
	for i, run := range all {
		name := names[i]
		if !external && !builtinTools[name] {
			continue
		}
		if cfg != nil && !cfg.IsToolEnabled(name) {
			continue
		}
		runners = append(runners, run)
	}

	categorized, scanErrors := runParallel(dirPath, runners)
	newCatResult := utils.ConvertCategorizedResults(categorized)
	out := utils.ReformatScanResults(newCatResult)
	adv := utils.ReformatAdvancedScanResults(newCatResult)
	out[utils.INFRA_SECURITY] = sortFlatFindings(adv[utils.INFRA_SECURITY])
	out[utils.SECRET_DETECTION] = sortFlatFindings(adv[utils.SECRET_DETECTION])
	out[utils.AGENT_SECURITY] = sortFlatFindings(newCatResult[utils.AGENT_SECURITY])
	out[utils.EXPLOITABILITY] = correlatedExploitability(out, newCatResult)
	out[utils.VIBE_SECURITY] = sortFlatFindings(newCatResult[utils.VIBE_SECURITY])
	return out, scanErrors, nil
}
