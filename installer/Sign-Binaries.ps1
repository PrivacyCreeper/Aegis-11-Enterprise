# Aegis-11 Authenticode Signing Script
param (
    [string]$CertThumbprint,
    [string]$TargetDir = "C:\Program Files\Aegis11"
)

Write-Host "[SIGN] Signing Aegis-11 binaries with Authenticode certificate..." -ForegroundColor Green

$files = Get-ChildItem -Path $TargetDir -Include "*.exe", "*.dll" -Recurse

foreach ($file in $files) {
    Write-Host "[SIGN] Signing $($file.Name)..."
    & signtool.exe sign /sha1 $CertThumbprint /tr http://timestamp.digicert.com /td sha256 /fd sha256 "$($file.FullName)"
}

Write-Host "[SIGN] ✅ Binary signing complete." -ForegroundColor Green
