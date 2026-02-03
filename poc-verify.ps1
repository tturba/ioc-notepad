# Script for automated IoC detection of Notepad++ attack (Backdoor Chrysalis)
# Run with Administrator privileges

$ErrorActionPreference = "SilentlyContinue"
Write-Host "--- Starting system scan for Notepad++ Hijack IoCs ---" -ForegroundColor Cyan

# 1. File system verification (%AppData%\Bluetooth)
$appDataPath = [IO.Path]::Combine($env:APPDATA, "Bluetooth")
if (Test-Path $appDataPath) {
    Write-Host "[!] ALERT: Suspicious directory detected: $appDataPath" -ForegroundColor Red
    $malFiles = Get-ChildItem -Path $appDataPath -File
    foreach ($file in $malFiles) {
        if ($file.Name -match "BluetoothService\.exe" -or $file.Name -match "log\.dll") {
            Write-Host "    [!!!] Malware component detected: $($file.FullName)" -ForegroundColor Red
        } else {
            Write-Host "    [?] File found: $($file.Name)" -ForegroundColor Yellow
        }
    }
} else {
    Write-Host "[+] No %AppData%\Bluetooth directory found." -ForegroundColor Green
}

# 2. Process analysis (BluetoothService.exe running from AppData)
$processes = Get-Process -Name "BluetoothService" -ErrorAction SilentlyContinue
if ($processes) {
    Write-Host "[!] Running process BluetoothService detected!" -ForegroundColor Red
    foreach ($p in $processes) {
        $path = $null

        # $p.Path may be empty on some systems / requires access; fallback to MainModule.FileName
        try { $path = $p.Path } catch {}
        if (-not $path) {
            try { $path = $p.MainModule.FileName } catch {}
        }

        if ($path -and $path -like "*AppData*") {
            Write-Host "    [!!!] CRITICAL: Process executed from user profile location: $path" -ForegroundColor Red
        } elseif ($path) {
            Write-Host "    [*] Process path: $path" -ForegroundColor Yellow
        } else {
            Write-Host "    [*] Process path: (unable to read - permissions/OS limitation)" -ForegroundColor Yellow
        }
    }
}

# 3. Mutex check (Global\Jdhfv_1.0.1)
# Note: Detecting the mutex confirms the malicious code is currently active in memory.
try {
    $mutexName = "Global\Jdhfv_1.0.1"
    $mutex = [System.Threading.Mutex]::OpenExisting($mutexName)
    Write-Host "[!!!] ALERT: Active mutex detected: $mutexName. Infection is active!" -ForegroundColor Red
    $mutex.Close()
} catch {
    Write-Host "[+] Mutex Global\Jdhfv_1.0.1 not detected." -ForegroundColor Green
}

# 4. Check TEMP directory for fake installers
$tempPath = $env:TEMP
$badFiles = @("update.exe", "AutoUpdater.exe")
foreach ($badFile in $badFiles) {
    $fullPath = [IO.Path]::Combine($tempPath, $badFile)
    if (Test-Path $fullPath) {
        Write-Host "[!] Suspicious file detected in %TEMP%: $fullPath" -ForegroundColor Yellow
    }
}

# 5. Monitor active connections for GUP.exe
$gupProc = Get-Process -Name "GUP" -ErrorAction SilentlyContinue
if ($gupProc) {
    Write-Host "[*] Active GUP.exe process found. Checking network connections..." -ForegroundColor Cyan
    $connections = Get-NetTCPConnection -ProcessId $gupProc.Id -ErrorAction SilentlyContinue

    foreach ($conn in $connections) {
        $remoteIP = $conn.RemoteAddress
        $remotePort = $conn.RemotePort
        Write-Host Write-Host ” [*] GUP.exe connected to: ${remoteIP}:${remotePort} (verify if this is an official endpoint)” -ForegroundColor Yellow
    }
}

Write-Host "`n--- Scan finished ---" -ForegroundColor Cyan
