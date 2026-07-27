package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run dispatches to the matching subcommand. Subcommands take precedence
// over the legacy "review a SQL file" mode so that operators using the
// new flow get clear UX. Unknown first-arg falls back to the legacy
// review-mode for backwards compat with existing CI pipelines.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "trial":
			return runTrial(args[1:], stdout, stderr)
		case "license":
			if len(args) > 1 && args[1] == "claim" {
				return runLicenseClaim(args[2:], stdout, stderr)
			}
			return runLicenseShow(args[1:], stdout, stderr)
		case "help", "--help", "-h":
			printHelp(stdout)
			return 0
		}
	}
	return runReview(args, stdin, stdout, stderr)
}

// printHelp renders the top-level subcommand list.
func printHelp(w io.Writer) {
	fmt.Fprintln(w, "Querycop CLI")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  querycop-cli [options] <file.sql or ->         Review a migration (default)")
	fmt.Fprintln(w, "  querycop-cli trial start --email=you@example.com --company=X [--days=30]")
	fmt.Fprintln(w, "  querycop-cli trial status                      Show locally cached trial license")
	fmt.Fprintln(w, "  querycop-cli license claim --order=... --email=... Claim a paid license")
	fmt.Fprintln(w, "  querycop-cli license [--path]                  Show / locate the active license")
	fmt.Fprintln(w, "  querycop-cli help                              This message")
}

// runReview is the legacy "review a SQL migration" entry point. Behavior
// preserved exactly so CI pipelines that already call `querycop-cli foo.sql`
// keep working after LIC-5 added the subcommand router.
func runReview(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("querycop-cli", flag.ContinueOnError)
	fs.SetOutput(stderr)

	apiURL := fs.String("url", getEnv("GATEKEEPER_URL", "http://localhost:8080"), "Querycop admin API URL")
	token := fs.String("token", getEnv("GATEKEEPER_TOKEN", ""), "API bearer token")
	failOn := fs.String("fail-on", "critical", "Fail on risk level: low, medium, high, critical")
	outputFormat := fs.String("format", "text", "Output format: text, json")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	remaining := fs.Args()
	if len(remaining) == 0 {
		fmt.Fprintln(stderr, "Usage: querycop-cli [options] <file.sql or ->")
		return 1
	}

	// SQL読み込み（ファイルまたはstdin）
	var sql string
	if remaining[0] == "-" {
		data, err := io.ReadAll(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "Error reading stdin: %v\n", err)
			return 1
		}
		sql = string(data)
	} else {
		data, err := os.ReadFile(remaining[0])
		if err != nil {
			fmt.Fprintf(stderr, "Error reading file: %v\n", err)
			return 1
		}
		sql = string(data)
	}

	// APIにリクエスト
	reqBody := fmt.Sprintf(`{"sql":%s}`, mustJSON(sql))
	req, err := http.NewRequest("POST", *apiURL+"/api/v1/review", strings.NewReader(reqBody))
	if err != nil {
		fmt.Fprintf(stderr, "Error creating request: %v\n", err)
		return 1
	}
	req.Header.Set("Content-Type", "application/json")
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden {
		// ENTITLEMENTS-4-A3: the API returns 403 with a stable JSON
		// envelope when the license lacks FeatureCICDGate. Render a
		// friendly upgrade message to stderr so CI logs are clean,
		// while keeping stdout untouched for machine-readable output.
		// Exit code stays 1 to match historical behavior of any
		// non-200 response from review.
		body, _ := io.ReadAll(resp.Body)
		var info struct {
			Error      string `json:"error"`
			UpgradeURL string `json:"upgrade_url"`
		}
		_ = json.Unmarshal(body, &info)
		msg := info.Error
		if msg == "" {
			msg = "CI/CD migration review requires a Pro license"
		}
		upgradeURL := info.UpgradeURL
		if upgradeURL == "" {
			upgradeURL = "https://querycop.com/pricing"
		}
		fmt.Fprintln(stderr, msg)
		fmt.Fprintln(stderr, "Upgrade: "+upgradeURL)
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		fmt.Fprintf(stderr, "API error (%d): %s\n", resp.StatusCode, body)
		return 1
	}

	var result BatchReviewResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		fmt.Fprintf(stderr, "Error decoding response: %v\n", err)
		return 1
	}

	if *outputFormat == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(result)
	} else {
		printTextReport(stdout, result)
	}

	// fail-on判定
	if shouldFail(result.OverallRisk, *failOn) {
		return 1
	}
	return 0
}

// BatchReviewResult はAPIレスポンスの型。
type BatchReviewResult struct {
	Results      []ReviewResult `json:"results"`
	MaxScore     int            `json:"max_score"`
	OverallRisk  string         `json:"overall_risk"`
	TotalQueries int            `json:"total_queries"`
}

// ReviewResult は個別SQLのレビュー結果。
type ReviewResult struct {
	Query       string `json:"query"`
	RiskScore   int    `json:"risk_score"`
	RiskReason  string `json:"risk_reason"`
	RiskLevel   string `json:"risk_level"`
	AutoApprove bool   `json:"auto_approve"`
}

func printTextReport(w io.Writer, result BatchReviewResult) {
	fmt.Fprintln(w, "=== Querycop Migration Review ===")
	fmt.Fprintf(w, "Total queries: %d\n", result.TotalQueries)
	fmt.Fprintf(w, "Overall risk: %s (max score: %d/100)\n\n", strings.ToUpper(result.OverallRisk), result.MaxScore)

	for i, r := range result.Results {
		icon := riskIcon(r.RiskLevel)
		fmt.Fprintf(w, "%s Query %d [%s - %d/100]\n", icon, i+1, strings.ToUpper(r.RiskLevel), r.RiskScore)
		// クエリの先頭80文字
		q := r.Query
		if len(q) > 80 {
			q = q[:80] + "..."
		}
		fmt.Fprintf(w, "   %s\n", q)
		if r.RiskReason != "" {
			fmt.Fprintf(w, "   Reason: %s\n", r.RiskReason)
		}
		fmt.Fprintln(w)
	}
}

func riskIcon(level string) string {
	switch level {
	case "low":
		return "[OK]"
	case "medium":
		return "[!!]"
	case "high":
		return "[**]"
	case "critical":
		return "[XX]"
	default:
		return "[??]"
	}
}

// shouldFail は overallRisk が failOn 閾値以上なら true（CI ゲート fail）。
//
// fail-safe: overallRisk が未知ラベル（"unknown" / 空 / 想定外）の場合は
// fail 扱い（true）にする。素朴な map lookup だと未知ラベルは levels[x]==0
// になり、どんな failOn でも「0 >= N」が false になって fail をすり抜ける
// fail-open になっていた。AI 解析が全滅した時の OverallRisk="unknown" を
// gate が見逃さないよう、未知＝危険方向へ倒す。
func shouldFail(overallRisk, failOn string) bool {
	levels := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

	risk, ok := levels[overallRisk]
	if !ok {
		// 未知 / 空の risk ラベルは fail-safe で fail 扱い。
		return true
	}

	threshold, ok := levels[failOn]
	if !ok {
		// 未知の failOn 指定は最も厳格な critical(=4) として扱う。
		// 設定ミスで gate が緩む（fail-open）のを防ぐ。
		threshold = levels["critical"]
	}

	return risk >= threshold
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
