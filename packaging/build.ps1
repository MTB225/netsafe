# Builds NetSafe.exe in the project folder and packaging\dist\NetSafe-Setup-<version>.exe. Run from anywhere:
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = "$PSScriptRoot\.venv\Scripts\python.exe"
function Assert-Ok($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed ($LASTEXITCODE)" } }

if (-not (Test-Path $py)) { python -m venv .venv; Assert-Ok "venv" }
& $py -m pip install -q --disable-pip-version-check -r requirements-build.txt; Assert-Ok "pip"
& $py -m pip install -q --disable-pip-version-check --no-deps cicflowmeter==0.5.0; Assert-Ok "pip cicflowmeter"

& $py prepare_files.py; Assert-Ok "prepare_files"
& $py -m PyInstaller netsafe.spec --noconfirm --log-level WARN --distpath dist --workpath build\pyinstaller; Assert-Ok "PyInstaller"

$iscc = @("$PSScriptRoot\build\inno\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 not found. Install it with: winget install JRSoftware.InnoSetup" }
$version = & $py -c "import sys; sys.path.insert(0, '..'); from backend.config import VERSION; print(VERSION)"
& $iscc /Qp "/DAppVersion=$version" netsafe.iss; Assert-Ok "Inno Setup"

# put the ready-to-run app in the project folder: NetSafe.exe plus its _internal folder
$root = Split-Path $PSScriptRoot
robocopy dist\NetSafe\_internal "$root\_internal" /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "could not update $root\_internal. Close NetSafe and run this again." }
Copy-Item dist\NetSafe\NetSafe.exe $root -Force

$app = (Get-ChildItem dist\NetSafe -Recurse -File | Measure-Object Length -Sum).Sum / 1MB
$setup = Get-Item "dist\NetSafe-Setup-$version.exe"
"{0}  {1:N1} MB (installed: {2:N0} MB)" -f $setup.FullName, ($setup.Length / 1MB), $app
