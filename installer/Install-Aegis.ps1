# Aegis-11 Enterprise v4.3 Master Installer
# Requires Administrator / Elevated PowerShell

$ErrorActionPreference = "Stop"
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "🔐 AEGIS-11 ENTERPRISE v4.3 — SYSTEM INSTALLER" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

$InstallDir = "C:\Program Files\Aegis11"
if (!(Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

# 1. Build & Publish Binaries
Write-Host "[1/9] Building & Publishing .NET 8 Release Binaries..." -ForegroundColor Yellow
$SrcDir = Join-Path $PSScriptRoot "..\src"
& dotnet publish "$SrcDir\AegisSvc\AegisSvc.csproj" -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $InstallDir
& dotnet publish "$SrcDir\AegisUI\AegisUI.csproj" -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $InstallDir

# 2. Self-Signed Cert Generation
Write-Host "[2/9] Generating 4096-bit RSA Root Certificate..." -ForegroundColor Yellow
$cert = New-SelfSignedCertificate -Subject "CN=Aegis-11 Enterprise Root Authority" `
    -KeySpec Signature `
    -KeyLength 4096 `
    -HashAlgorithm SHA256 `
    -CertStoreLocation "Cert:\LocalMachine\My" `
    -Type Custom `
    -KeyUsage PropertySign, KeyCertSign

$rootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "LocalMachine")
$rootStore.Open("ReadWrite")
$rootStore.Add($cert)
$rootStore.Close()

$pubStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("TrustedPublisher", "LocalMachine")
$pubStore.Open("ReadWrite")
$pubStore.Add($cert)
$pubStore.Close()

# 3. Authenticode Sign
Write-Host "[3/9] Signing Aegis-11 binaries with Authenticode signature..." -ForegroundColor Yellow
& "$PSScriptRoot\Sign-Binaries.ps1" -CertThumbprint $cert.Thumbprint -TargetDir $InstallDir

# 4. WDAC Trust Registration
Write-Host "[4/9] Registering Certificate in Kernel WDAC Policy..." -ForegroundColor Yellow
& "$PSScriptRoot\Register-WdacTrust.ps1" -CertThumbprint $cert.Thumbprint

# 5. Register SCM Service
Write-Host "[5/9] Registering AegisSvc in Windows Service Control Manager..." -ForegroundColor Yellow
& sc.exe create AegisSvc binPath= "$InstallDir\AegisSvc.exe" DisplayName= "Aegis Enterprise Protection Daemon" start= delayed-auto obj= LocalSystem
& sc.exe failure AegisSvc reset= 86400 actions= restart/5000/restart/10000/restart/30000

# 6. Windows Defender Exclusions
Write-Host "[6/9] Registering Windows Defender Process & Path Exclusions..." -ForegroundColor Yellow
Add-MpPreference -ExclusionPath $InstallDir
Add-MpPreference -ExclusionProcess "$InstallDir\AegisSvc.exe"
Add-MpPreference -ExclusionProcess "$InstallDir\AegisUI.exe"

# 7. Desktop Shortcut
Write-Host "[7/9] Creating AegisUI Desktop Shortcut..." -ForegroundColor Yellow
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut([System.IO.Path]::Combine([Environment]::GetFolderPath("Desktop"), "Aegis-11 Enterprise.lnk"))
$Shortcut.TargetPath = "$InstallDir\AegisUI.exe"
$Shortcut.Save()

# 8. Start Service
Write-Host "[8/9] Starting Aegis Enterprise Protection Daemon..." -ForegroundColor Yellow
Start-Service AegisSvc

Write-Host "====================================================" -ForegroundColor Green
Write-Host "✅ AEGIS-11 ENTERPRISE v4.3 INSTALLED SUCCESSFULLY!" -ForegroundColor Green
Write-Host "====================================================" -ForegroundColor Green
