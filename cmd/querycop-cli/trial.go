package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hundkraft/querycop/pkg/license"
)

// LIC-5 / ENTITLEMENTS-8: trial activation subcommand for querycop-cli.
//
// Usage:
//
//	querycop-cli trial start --email=ops@example.com --company="ACME Inc."
//	querycop-cli license            # show currently activated license
//	querycop-cli license path       # print where the file lives
//
// The trial subcommand POSTs to the Querycop license server (default
// https://api.querycop.com/v1/license/trial, override with
// GATEKEEPER_LICENSE_SERVER_URL) with the host's machine fingerprint
// from pkg/license. The server returns a signed Ed25519 trial license
// (Tier=Pro, Exp=+30d, IsTrial=true, MachineID=fingerprint, License=uuid).
//
// We persist it under the OS user config dir so the operator can run
// `querycop` and have the token picked up automatically by the startup
// license resolver when QUERYGUARD_LICENSE_KEY is unset. Operators can also
// use --no-save and copy the printed token into env in existing setups.
//
// We deliberately keep the trial flow self-contained: no auth, no account
// creation. The only identity is (email, fingerprint, company). The
// fingerprint binding (LIC-1) means the token is useless if copied to a
// different host.
const (
	defaultLicenseServer = "https://api.querycop.com/v1/license/trial"
	defaultTrialDays     = 30
)

// trialRequest is the body sent to the trial endpoint.
type trialRequest struct {
	Email         string `json:"email"`
	Company       string `json:"company"`
	MachineID     string `json:"machine_id"`
	RequestedDays int    `json:"requested_days"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
}

// trialResponse mirrors what the server returns.
type trialResponse struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
	Tier      string `json:"tier"`
	LicenseID string `json:"license_id"`
	Message   string `json:"message,omitempty"` // optional human-readable greeting
	Error     string `json:"error,omitempty"`
}

// runTrial dispatches `querycop-cli trial <subcommand> ...`.
func runTrial(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: querycop-cli trial <start|status>  [options]")
		return 2
	}
	switch args[0] {
	case "start":
		return runTrialStart(args[1:], stdout, stderr)
	case "status":
		return runLicenseShow(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown trial subcommand: %q (expected start|status)\n", args[0])
		return 2
	}
}

func runTrialStart(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("querycop-cli trial start", flag.ContinueOnError)
	fs.SetOutput(stderr)
	email := fs.String("email", "", "billing email (required)")
	company := fs.String("company", "", "organization name (required)")
	days := fs.Int("days", defaultTrialDays, "requested trial length in days (server may cap)")
	server := fs.String("server", getEnv("GATEKEEPER_LICENSE_SERVER_URL", defaultLicenseServer), "Querycop license server URL")
	noSave := fs.Bool("no-save", false, "do not write the token to disk; only print to stdout")
	dryRun := fs.Bool("dry-run", false, "print the request body and target URL without sending")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *email == "" {
		fmt.Fprintln(stderr, "--email is required")
		return 2
	}
	if *company == "" {
		fmt.Fprintln(stderr, "--company is required")
		return 2
	}

	body := trialRequest{
		Email:         *email,
		Company:       *company,
		MachineID:     license.MachineFingerprint(),
		RequestedDays: *days,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
	}
	encoded, _ := json.MarshalIndent(body, "", "  ")
	if *dryRun {
		fmt.Fprintf(stdout, "POST %s\n%s\n", *server, encoded)
		return 0
	}

	req, err := http.NewRequest("POST", *server, bytes.NewReader(encoded))
	if err != nil {
		fmt.Fprintf(stderr, "build request: %v\n", err)
		return 1
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "querycop-cli/trial")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "trial request failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		fmt.Fprintf(stderr, "license server returned HTTP %d: %s\n", resp.StatusCode, string(respBody))
		return 1
	}

	var tr trialResponse
	if err := json.Unmarshal(respBody, &tr); err != nil {
		fmt.Fprintf(stderr, "malformed response: %v\nbody: %s\n", err, string(respBody))
		return 1
	}
	if tr.Error != "" {
		fmt.Fprintf(stderr, "license server: %s\n", tr.Error)
		return 1
	}
	if tr.Token == "" {
		fmt.Fprintln(stderr, "license server returned no token")
		return 1
	}

	tier := tr.Tier
	if tier == "" {
		tier = license.TierPro
	}
	expires := time.Unix(tr.ExpiresAt, 0).UTC().Format(time.RFC3339)
	fmt.Fprintln(stdout, "Trial activated.")
	fmt.Fprintf(stdout, "  tier:       %s\n", tier)
	fmt.Fprintf(stdout, "  license_id: %s\n", tr.LicenseID)
	fmt.Fprintf(stdout, "  expires:    %s\n", expires)
	fmt.Fprintf(stdout, "  fingerprint:%s\n", body.MachineID[:16]+"...")
	if tr.Message != "" {
		fmt.Fprintf(stdout, "  note:       %s\n", tr.Message)
	}

	if *noSave {
		fmt.Fprintf(stdout, "\nSet QUERYGUARD_LICENSE_KEY to:\n%s\n", tr.Token)
		return 0
	}

	path, err := saveLicenseToken(tr.Token)
	if err != nil {
		fmt.Fprintf(stderr, "could not write token to disk: %v\n", err)
		fmt.Fprintf(stderr, "Set QUERYGUARD_LICENSE_KEY manually:\n%s\n", tr.Token)
		return 1
	}
	fmt.Fprintf(stdout, "\nToken saved to %s\n", path)
	fmt.Fprintln(stdout, "Querycop will pick it up automatically if QUERYGUARD_LICENSE_KEY is unset and this file exists.")
	return 0
}

// runLicenseShow prints metadata about the locally stored license token,
// without contacting the license server (offline, no network).
func runLicenseShow(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("querycop-cli license", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pathOnly := fs.Bool("path", false, "print only the license file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path, err := licenseFilePath()
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if *pathOnly {
		fmt.Fprintln(stdout, path)
		return 0
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stdout, "no license stored at %s\n", path)
		return 0
	}
	fmt.Fprintf(stdout, "License file: %s\n", path)
	fmt.Fprintf(stdout, "Token:        %s...\n", trimToken(string(data)))
	return 0
}

func trimToken(t string) string {
	t = string(bytes.TrimSpace([]byte(t)))
	if len(t) <= 32 {
		return t
	}
	return t[:32]
}

// licenseFilePath returns the on-disk path for the cached license token.
// Defaults to <os.UserConfigDir>/querycop/license.token, falling back to
// $HOME/.querycop/license.token if UserConfigDir fails.
func licenseFilePath() (string, error) {
	if v := getEnv("GATEKEEPER_LICENSE_FILE", ""); v != "" {
		return v, nil
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "querycop", "license.token"), nil
	}
	if home := getEnv("HOME", ""); home != "" {
		return filepath.Join(home, ".querycop", "license.token"), nil
	}
	return "", fmt.Errorf("could not determine config directory; set GATEKEEPER_LICENSE_FILE")
}

func saveLicenseToken(token string) (string, error) {
	path, err := licenseFilePath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// defaultClaimEndpoint resolves the claim URL. GATEKEEPER_LICENSE_SERVER_URL's
// documented semantic is the full TRIAL endpoint (see runTrialStart), so when
// only that is set we derive the sibling claim endpoint instead of posting a
// claim body at the trial URL. GATEKEEPER_LICENSE_CLAIM_URL overrides
// everything.
func defaultClaimEndpoint() string {
	if v := strings.TrimSpace(getEnv("GATEKEEPER_LICENSE_CLAIM_URL", "")); v != "" {
		return v
	}
	if v := strings.TrimSpace(getEnv("GATEKEEPER_LICENSE_SERVER_URL", "")); v != "" {
		if strings.HasSuffix(v, "/trial") {
			return strings.TrimSuffix(v, "/trial") + "/claim"
		}
	}
	return "https://api.querycop.com/v1/license/claim"
}

func runLicenseClaim(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("querycop-cli license claim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	orderID := fs.String("order", "", "Lemon Squeezy order ID (required)")
	email := fs.String("email", "", "billing email (required)")
	server := fs.String("server", defaultClaimEndpoint(), "Querycop license claim endpoint URL")
	noSave := fs.Bool("no-save", false, "do not write the token to disk; only print to stdout")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *orderID == "" || *email == "" {
		fmt.Fprintln(stderr, "--order and --email are required")
		return 2
	}

	body := map[string]string{
		"order_id": *orderID,
		"email":    *email,
	}
	encoded, _ := json.Marshal(body)

	req, err := http.NewRequest("POST", *server, bytes.NewReader(encoded))
	if err != nil {
		fmt.Fprintf(stderr, "build request: %v\n", err)
		return 1
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "querycop-cli/claim")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "claim request failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode != http.StatusOK {
		var errRes struct {
			Error string `json:"error"`
		}
		json.Unmarshal(respBody, &errRes)
		msg := errRes.Error
		if msg == "" {
			msg = string(respBody)
		}
		fmt.Fprintf(stderr, "license server returned HTTP %d: %s\n", resp.StatusCode, msg)
		return 1
	}

	var res struct {
		Token     string `json:"token"`
		Tier      string `json:"tier"`
		LicenseID string `json:"license_id"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(respBody, &res); err != nil {
		fmt.Fprintf(stderr, "malformed response: %v\nbody: %s\n", err, string(respBody))
		return 1
	}
	if res.Token == "" {
		fmt.Fprintln(stderr, "license server returned no token")
		return 1
	}

	tier := res.Tier
	if tier == "" {
		tier = license.TierPro
	}
	expires := "unknown (server sent no expires_at)"
	if res.ExpiresAt > 0 {
		expires = time.Unix(res.ExpiresAt, 0).UTC().Format(time.RFC3339)
	}

	fmt.Fprintln(stdout, "Paid license claimed successfully.")
	fmt.Fprintf(stdout, "  tier:       %s\n", tier)
	fmt.Fprintf(stdout, "  license_id: %s\n", res.LicenseID)
	fmt.Fprintf(stdout, "  expires:    %s\n", expires)

	if *noSave {
		fmt.Fprintln(stdout, "\nToken (not saved, --no-save):")
		fmt.Fprintln(stdout, res.Token)
		return 0
	}

	path, err := saveLicenseToken(res.Token)
	if err != nil {
		fmt.Fprintf(stderr, "could not write token to disk: %v\n", err)
		fmt.Fprintf(stderr, "Set QUERYGUARD_LICENSE_KEY manually:\n%s\n", res.Token)
		return 1
	}
	fmt.Fprintf(stdout, "\nToken saved to %s\n", path)
	fmt.Fprintln(stdout, "Querycop will pick it up automatically if QUERYGUARD_LICENSE_KEY is unset and this file exists.")
	return 0
}
