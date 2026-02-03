# Skrypt do automatycznej detekcji IoC ataku na Notepad++ (Backdoor Chrysalis)
# Uruchom z uprawnieniami Administratora

$ErrorActionPreference = "SilentlyContinue"
Write-Host "--- Rozpoczynam skanowanie systemu pod kątem IoC Notepad++ Hijack ---" -ForegroundColor Cyan

# 1. Weryfikacja systemu plików (%AppData%\Bluetooth)
$appDataPath =::Combine($env:APPDATA, "Bluetooth")
if (Test-Path $appDataPath) {
    Write-Host "[!] ALARM: Wykryto podejrzany katalog: $appDataPath" -ForegroundColor Red
    $malFiles = Get-ChildItem -Path $appDataPath -File
    foreach ($file in $malFiles) {
        if ($file.Name -match "BluetoothService.exe" -or $file.Name -match "log.dll") {
            Write-Host "    [!!!] Wykryto komponent malware: $($file.FullName)" -ForegroundColor Red [1, 2]
        } else {
            Write-Host "    [?] Znaleziono plik: $($file.Name)" -ForegroundColor Yellow
        }
    }
} else {
    Write-Host "[+] Nie znaleziono katalogu %AppData%\Bluetooth." -ForegroundColor Green
}

# 2. Analiza procesów (BluetoothService.exe z AppData)
$processes = Get-Process "BluetoothService"
if ($processes) {
    Write-Host "[!] Wykryto uruchomiony proces BluetoothService!" -ForegroundColor Red
    foreach ($p in $processes) {
        $path = $p.Path
        if ($path -like "*AppData*") {
            Write-Host "    [!!!] KRYTYCZNE: Proces uruchomiony z lokalizacji użytkownika: $path" -ForegroundColor Red [1, 3]
        }
    }
}

# 3. Analiza Mutexów (Global\Jdhfv_1.0.1)
# Uwaga: Wykrycie mutexa potwierdza, że złośliwy kod jest aktualnie aktywny w pamięci.
try {
    $mutexName = "Global\Jdhfv_1.0.1"
    $mutex =::OpenExisting($mutexName)
    Write-Host "[!!!] ALARM: Wykryto aktywny Mutex: $mutexName. Infekcja jest aktywna!" -ForegroundColor Red [1]
    $mutex.Close()
} catch {
    Write-Host "[+] Nie wykryto mutexa Global\Jdhfv_1.0.1." -ForegroundColor Green
}

# 4. Sprawdzanie katalogu TEMP pod kątem fałszywych instalatorów
$tempPath = $env:TEMP
$badFiles = @("update.exe", "AutoUpdater.exe")
foreach ($badFile in $badFiles) {
    $fullPath =::Combine($tempPath, $badFile)
    if (Test-Path $fullPath) {
        Write-Host "[!] Wykryto podejrzany plik w %TEMP%: $fullPath" -ForegroundColor Yellow
    }
}

# 5. Monitoring aktywnych połączeń GUP.exe
$gupProc = Get-Process "GUP"
if ($gupProc) {
    Write-Host "[*] Znaleziono aktywny proces GUP.exe. Sprawdzam połączenia sieciowe..." -ForegroundColor Cyan
    $connections = Get-NetTCPConnection -ProcessId $gupProc.Id
    $allowedDomains = @("notepad-plus-plus.org", "github.com", "githubusercontent.com")
    
    foreach ($conn in $connections) {
        $remoteIP = $conn.RemoteAddress
        Write-Host "    [*] GUP.exe połączony z: $remoteIP. Zweryfikuj czy to adres oficjalny." -ForegroundColor Yellow
    }
}

Write-Host "`n--- Skanowanie zakończone ---" -ForegroundColor Cyan
