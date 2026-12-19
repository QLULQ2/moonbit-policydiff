param(
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$BenchmarkArguments
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$taskRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $taskRoot
try {
  & (Join-Path $PSScriptRoot 'moon.ps1') build --release --target native cmd/bench
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  & python (Join-Path $PSScriptRoot 'benchmark.py') @BenchmarkArguments
  $taskExitCode = $LASTEXITCODE
} finally { Pop-Location }
exit $taskExitCode
