$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPy = Join-Path $Root ".venv\Scripts\python.exe"
$TauriDir = Join-Path $Root "tauri_ui"
$BinDir = Join-Path $TauriDir "src-tauri\bin"

if (-not (Test-Path $VenvPy)) {
    throw ".venv bulunamadi. Once Python sanal ortami olusturun ve requirements.txt yukleyin."
}

Write-Host "[1/3] PyInstaller kontrol ediliyor ve backend_bridge.exe derleniyor..." -ForegroundColor Cyan
& $VenvPy -m PyInstaller --version 2>$null
if ($LASTEXITCODE -ne 0) {
    & $VenvPy -m pip install pyinstaller
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
& $VenvPy -m PyInstaller `
    --noconfirm `
    --onefile `
    --noconsole `
    --name backend_bridge `
    --distpath $BinDir `
    --workpath (Join-Path $Root "build\pyinstaller") `
    --specpath (Join-Path $Root "build") `
    (Join-Path $Root "backend_bridge.py")

if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller derlemesi basarisiz oldu."
}

Write-Host "[2/3] Tauri arayuz bagimliliklari kontrol ediliyor..." -ForegroundColor Cyan
Push-Location $TauriDir
try {
    if (-not (Test-Path (Join-Path $TauriDir "node_modules"))) {
        npm install
        if ($LASTEXITCODE -ne 0) { throw "npm install basarisiz." }
    }

    Write-Host "[3/3] Tauri + NSIS tek kurulum sihirbazi derleniyor..." -ForegroundColor Cyan
    npm run tauri build
    if ($LASTEXITCODE -ne 0) { throw "tauri build basarisiz." }
}
finally {
    Pop-Location
}

$NsisOut = Join-Path $TauriDir "src-tauri\target\release\bundle\nsis"
Write-Host ""
Write-Host "Kurulum sihirbazi hazir:" -ForegroundColor Green
Get-ChildItem -Path $NsisOut -Filter "*.exe" | Select-Object FullName, Length
