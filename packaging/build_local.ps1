# AGFO Vault - build on this computer and (optionally) install. No admin rights needed.
# The EXE is produced locally, so it carries no "downloaded from the internet" mark (no SmartScreen prompt).
# Usage:  Derle-ve-Kur.cmd   (or: powershell -File packaging\build_local.ps1 [-Install])
# ASCII-only on purpose (legacy Windows PowerShell encoding issues).
param([switch]$Install)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
. (Join-Path $PSScriptRoot 'python_runtime.ps1')

$appName = 'AGFO-Vault'
$cache = Join-Path $env:LOCALAPPDATA 'AGFO\Vault\build'
$venv = Join-Path $cache 'venv'
$dist = Join-Path $root 'dist'
$log = Join-Path $cache 'last-build.txt'
New-Item -ItemType Directory -Force -Path $cache | Out-Null
Set-Content -LiteralPath $log -Value ('AGFO Vault local build ' + (Get-Date -Format s)) -Encoding UTF8

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object {
            $line = "$_"
            Write-Host $line
            Add-Content -LiteralPath $log -Value $line
        }
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
}

try {
    $py = Find-AGFOPython
    if (-not $py) { throw 'Python 3.10+ (with tkinter) not found. Install it from https://www.python.org/downloads/windows/ and try again.' }
    Write-Host ('Python: ' + $py.Python)

    $vpy = Join-Path $venv 'Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $vpy)) {
        Write-Host 'Preparing build environment (first run only)...'
        if ((Invoke-Native $py.Python @('-m', 'venv', $venv)) -ne 0) { throw 'Could not create the build environment (venv).' }
    }
    Write-Host 'Checking libraries: PyInstaller, cryptography, tkinterdnd2 ...'
    $pipArgs = @('-m', 'pip', 'install', '--disable-pip-version-check', '--upgrade',
                 'PyInstaller>=6.16,<7', 'cryptography>=42,<47', 'tkinterdnd2>=0.4,<1')
    if ((Invoke-Native $vpy $pipArgs) -ne 0) { throw 'Libraries could not be installed. Check the internet connection.' }

    $testFile = Join-Path $root 'tests\test_core.py'
    if (Test-Path -LiteralPath $testFile) {
        Write-Host 'Running core tests...'
        $env:PYTHONUTF8 = '1'
        if ((Invoke-Native $vpy @('-I', $testFile, $root)) -ne 0) { throw 'Core tests failed.' }
    }

    Write-Host 'Building EXE (1-2 minutes)...'
    $ico = Join-Path $root 'assets\agfo-vault.ico'
    $pyiArgs = @('-m', 'PyInstaller', '--noconfirm', '--clean', '--onefile', '--windowed', '--name', $appName,
                 '--distpath', $dist, '--workpath', (Join-Path $cache 'work'), '--specpath', (Join-Path $cache 'spec'),
                 '--icon', $ico, '--paths', $root, '--add-data', ($ico + ';assets'),
                 '--hidden-import', 'vault_core', '--hidden-import', 'vault_update', '--hidden-import', 'vault_win', '--hidden-import', 'agfo_github_update',
                 '--collect-all', 'tkinterdnd2',
                 (Join-Path $root 'app.pyw'))
    if ((Invoke-Native $vpy $pyiArgs) -ne 0) { throw 'PyInstaller build failed.' }
    $exe = Join-Path $dist ($appName + '.exe')
    if (-not (Test-Path -LiteralPath $exe)) { throw 'Build finished but the EXE was not found.' }

    Write-Host 'EXE self-test (encryption + Windows DPAPI + window)...'
    $p = Start-Process -FilePath $exe -ArgumentList '--selftest' -PassThru -Wait
    if ($p.ExitCode -ne 0) { throw ('EXE self-test failed (exit ' + $p.ExitCode + ').') }
    Write-Host ('EXE ready: ' + $exe) -ForegroundColor Green

    if ($Install) {
        $dir = Join-Path $env:LOCALAPPDATA 'Programs\AGFO-Vault'
        $target = Join-Path $dir ($appName + '.exe')
        Get-Process -Name $appName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 800
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Copy-Item -LiteralPath $exe -Destination $target -Force
        Unblock-File -LiteralPath $target -ErrorAction SilentlyContinue
        $sh = New-Object -ComObject WScript.Shell
        $menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'AGFO'
        New-Item -ItemType Directory -Force -Path $menu | Out-Null
        foreach ($lnkPath in @((Join-Path $menu 'AGFO Vault.lnk'), (Join-Path ([Environment]::GetFolderPath('Desktop')) 'AGFO Vault.lnk'))) {
            $l = $sh.CreateShortcut($lnkPath)
            $l.TargetPath = $target
            $l.WorkingDirectory = $dir
            $l.IconLocation = $target + ',0'
            $l.Description = 'AGFO Vault'
            $l.Save()
        }
        Write-Host ('Installed: ' + $target) -ForegroundColor Green
        Start-Process -FilePath $target -WorkingDirectory $dir
    }
    exit 0
} catch {
    Write-Host ('ERROR: ' + $_.Exception.Message) -ForegroundColor Red
    Write-Host ('Details: ' + $log)
    exit 1
}
