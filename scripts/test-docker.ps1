# Run `go test` inside a Linux container so it bypasses Windows
# Defender Application Control / Smart App Control restrictions
# on Windows hosts. PowerShell wrapper around scripts/test-docker.sh.
#
# ENCODING WARNING: this file MUST stay UTF-8 *with BOM* (+ CRLF; see
# .gitattributes). PowerShell 5.1 reads BOM-less files as ANSI, which
# garbles the Japanese comment below and silently corrupts the param
# binding -- the wrapper then runs only the repo-root package while
# looking green. Never rewrite this file with byte-oriented tools
# (bash `sed -i` strips the BOM; that is exactly how this broke once).
#
# Usage:
#   .\scripts\test-docker.ps1                      # full suite
#   .\scripts\test-docker.ps1 ./pkg/api/...        # specific package
#   $env:GO_TEST_FLAGS = '-v -count=2'; .\scripts\test-docker.ps1

param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Packages
)

$ErrorActionPreference = 'Stop'

$image       = if ($env:GO_IMAGE)      { $env:GO_IMAGE }      else { 'golang:1.25.12' }
$testTimeout = if ($env:TEST_TIMEOUT)  { $env:TEST_TIMEOUT }  else { '120s' }
$testSkip    = if ($env:TEST_SKIP)     { $env:TEST_SKIP }     else { 'TestE2E_|TestTracker_StripeMock' }
$flags       = if ($env:GO_TEST_FLAGS) { $env:GO_TEST_FLAGS } else { "-timeout $testTimeout -skip '$testSkip'" }
# CGO_ENABLED defaults to 0 (pure Go static build). Override to 1 when
# -race is in GO_TEST_FLAGS -- race detector requires cgo.
$cgo         = if ($env:CGO_ENABLED)   { $env:CGO_ENABLED }   else { '0' }

# landing-page/node_modules のゴミ Go file を避けるため明示。
# Defense-in-depth: filter empty/whitespace args and fall back to the
# default whenever the joined result is blank, so a future arg-binding
# regression fails toward "test everything" instead of silently testing
# only the repo-root package.
$pkgArg = @($Packages | Where-Object { $_ -and $_.Trim() -ne '' }) -join ' '
if ([string]::IsNullOrWhiteSpace($pkgArg)) { $pkgArg = './cmd/... ./pkg/...' }

$hostPath = (Get-Location).Path

Write-Host "Mounting:  $hostPath"
Write-Host "Image:     $image"
Write-Host "Packages:  $pkgArg"
Write-Host "Skip:      $testSkip"
Write-Host ""

# Compose go test arguments
$cmd = "go test $flags $pkgArg"

docker run --rm `
  -v "${hostPath}:/src" `
  -w /src `
  -e "CGO_ENABLED=$cgo" `
  $image `
  sh -c $cmd

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
