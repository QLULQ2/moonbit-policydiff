param(
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$MoonArguments
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$taskRoot = Split-Path -Parent $PSScriptRoot
$taskCandidates = @(
  $env:MOON_TOOLCHAIN_ROOT
  $env:MOON_HOME
  [Environment]::GetEnvironmentVariable('MOON_TOOLCHAIN_ROOT', 'User')
  [Environment]::GetEnvironmentVariable('MOON_HOME', 'User')
  (Join-Path ([Environment]::GetFolderPath('UserProfile')) '.moon')
)
$taskMoon = $null
foreach ($taskCandidate in $taskCandidates) {
  if ($taskCandidate) {
    $taskCandidateExe = Join-Path $taskCandidate 'bin\moon.exe'
    if (Test-Path -LiteralPath $taskCandidateExe -PathType Leaf) {
      $taskMoon = $taskCandidateExe
      break
    }
  }
}
if (-not $taskMoon) {
  $taskCommand = Get-Command moon.exe -ErrorAction SilentlyContinue
  if ($taskCommand) { $taskMoon = $taskCommand.Source }
}
if (-not $taskMoon) {
  throw 'MoonBit not found. Install it and configure MOON_HOME or PATH; see README.md.'
}
$taskToolchain = Split-Path -Parent (Split-Path -Parent $taskMoon)
$taskPreviousMoonHome = $env:MOON_HOME
Push-Location -LiteralPath $taskRoot
try {
  $env:MOON_HOME = $taskToolchain
  & $taskMoon @MoonArguments
  $taskExitCode = $LASTEXITCODE
} finally {
  $env:MOON_HOME = $taskPreviousMoonHome
  Pop-Location
}
exit $taskExitCode
