# Windows installer for ircollect (collector+mulder).
# install.cmd runs this; it hands over to install.sh inside Git Bash, which
# ships with Git for Windows (needed anyway to clone the repository).
#   .\install.ps1 [--all-kits] [--no-test] [--no-launch] [--check]
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

$candidates = @(
  "$env:ProgramFiles\Git\bin\bash.exe",
  "${env:ProgramFiles(x86)}\Git\bin\bash.exe",
  "$env:LOCALAPPDATA\Programs\Git\bin\bash.exe"
)
$git = Get-Command git.exe -ErrorAction SilentlyContinue
if ($git) {
  # ...\Git\cmd\git.exe -> ...\Git\bin\bash.exe
  $candidates += Join-Path (Split-Path (Split-Path $git.Source -Parent) -Parent) 'bin\bash.exe'
}
$bash = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $bash) {
  Write-Host 'Git for Windows is required (it provides Git Bash, curl, tar and unzip).'
  Write-Host 'Install it with:  winget install --id Git.Git -e'
  Write-Host 'then run install.cmd again.'
  exit 1
}

Write-Host "Using $bash"
Push-Location $here
try {
  & $bash -lc ('cd "$(cygpath -u ''{0}'')" && ./install.sh {1}' -f $here, ($args -join ' '))
  exit $LASTEXITCODE
} finally {
  Pop-Location
}
