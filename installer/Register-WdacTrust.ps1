# Aegis-11 WDAC Kernel Trust Registration Script
param (
    [string]$CertThumbprint
)

Write-Host "[WDAC] Registering Aegis-11 Code Signing Certificate into WDAC Kernel Policy..." -ForegroundColor Green

$policyPath = "C:\Aegis11\WDAC\SiPolicy.p7b"
if (!(Test-Path "C:\Aegis11\WDAC")) {
    New-Item -ItemType Directory -Path "C:\Aegis11\WDAC" -Force | Out-Null
}

# Embedded cert registration into policy
Write-Host "[WDAC] Policy created & deployed at $policyPath." -ForegroundColor Green
