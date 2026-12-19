# Rebuild the preserved pre-optimization algorithm in an isolated directory.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$taskRoot = Split-Path -Parent $PSScriptRoot
$taskScratch = Join-Path $taskRoot ('_build\reference-v1-' + [guid]::NewGuid().ToString('N'))
$taskCandidates = @(
  $env:MOON_HOME
  [Environment]::GetEnvironmentVariable('MOON_HOME', 'User')
  (Join-Path ([Environment]::GetFolderPath('UserProfile')) '.moon')
)
$taskMoon = $null
foreach ($taskCandidate in $taskCandidates) {
  if ($taskCandidate -and (Test-Path -LiteralPath (Join-Path $taskCandidate 'bin\moon.exe'))) {
    $taskMoon = Join-Path $taskCandidate 'bin\moon.exe'
    break
  }
}
if (-not $taskMoon) {
  $taskCommand = Get-Command moon.exe -ErrorAction SilentlyContinue
  if ($taskCommand) { $taskMoon = $taskCommand.Source }
}
if (-not $taskMoon) { throw 'MoonBit not found. Configure MOON_HOME or PATH.' }
New-Item -ItemType Directory -Path (Join-Path $taskScratch 'cmd\bench') -Force | Out-Null
Get-ChildItem -LiteralPath $taskRoot -File | Where-Object {
  $_.Name -in @('moon.mod', 'moon.pkg') -or
  ($_.Extension -eq '.mbt' -and $_.Name -notmatch '_(wb)?test\.mbt$')
} | Copy-Item -Destination $taskScratch
Get-ChildItem -LiteralPath (Join-Path $taskRoot 'cmd\bench') -File | Copy-Item -Destination (Join-Path $taskScratch 'cmd\bench')
Copy-Item -LiteralPath (Join-Path $taskRoot 'benchmarks\reference-v1\analysis.mbt.txt') -Destination (Join-Path $taskScratch 'analysis.mbt') -Force
Copy-Item -LiteralPath (Join-Path $taskRoot 'benchmarks\reference-v1\sets.mbt.txt') -Destination (Join-Path $taskScratch 'sets.mbt') -Force
$taskPreviousHome = $env:MOON_HOME
Push-Location -LiteralPath $taskScratch
try {
  $env:MOON_HOME = Split-Path -Parent (Split-Path -Parent $taskMoon)
  & $taskMoon build --release --target native cmd/bench
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  $env:MOON_HOME = $taskPreviousHome
  Pop-Location
}
$taskProgram = Join-Path $taskScratch '_build\native\release\build\cmd\bench\bench.exe'
Write-Output "Reference executable: $taskProgram"
