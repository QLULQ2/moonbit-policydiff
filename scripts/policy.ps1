param(
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$PolicyArguments
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$taskRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $taskRoot
try {
  & (Join-Path $PSScriptRoot 'moon.ps1') build --target native cmd/policy |
    ForEach-Object { [Console]::Error.WriteLine($_) }
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  $taskProgram = Join-Path $taskRoot '_build\native\debug\build\cmd\policy\policy.exe'
  if (-not (Test-Path -LiteralPath $taskProgram)) { throw 'Expected executable not found after build.' }
  & $taskProgram @PolicyArguments
  $taskExitCode = $LASTEXITCODE
} finally {
  Pop-Location
}
exit $taskExitCode
