# PLC Demo Setup Script
# This script generates keys, signs payload, verifies signature, and prepares for PLC download

$ErrorActionPreference = "Stop"

# Define paths
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $scriptDir
$edSignExe = Join-Path $rootDir "\target\x86_64-pc-windows-gnu\release\edsign.exe"
$keyDir = Join-Path $rootDir "project\USER\to_plc\edsign"
$privateKey = Join-Path $rootDir "project\USER\to_plc\edsign.pem"
$publicKey = Join-Path $rootDir "project\USER\to_plc\edsign.pub.pem"
$signatureFile = Join-Path $rootDir "project\USER\to_plc\edsign_payload.sig"
$payloadFile = Join-Path $rootDir "project\USER\to_plc\edsign_payload.bin"

# Step 1: Generate keys
Write-Host "Step 1: Generating keys..." -ForegroundColor Cyan
& $edSignExe gen-key --output $keyDir
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Key generation failed" -ForegroundColor Red
    exit 1
}
Write-Host "Keys generated successfully in $keyDir" -ForegroundColor Green

# Step 2: Sign the payload
Write-Host "`nStep 2: Signing payload..." -ForegroundColor Cyan
if (-not (Test-Path $payloadFile)) {
    Write-Host "Error: Payload file not found at $payloadFile" -ForegroundColor Red
    exit 1
}
& $edSignExe sign --private-key $privateKey --input $payloadFile
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Signing failed" -ForegroundColor Red
    exit 1
}
Write-Host "Payload signed successfully" -ForegroundColor Green

# Step 3: Verify signature
Write-Host "`nStep 3: Verifying signature..." -ForegroundColor Cyan
& $edSignExe verify --input $payloadFile --signature $signatureFile --public-key $publicKey
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Signature verification failed" -ForegroundColor Red
    exit 1
}
Write-Host "Signature verified successfully" -ForegroundColor Green

# Step 4: Remove private key
Write-Host "`nStep 4: Removing private key..." -ForegroundColor Cyan
if (Test-Path $privateKey) {
    Remove-Item $privateKey -Force
    Write-Host "Private key removed" -ForegroundColor Green
} else {
    Write-Host "Warning: Private key not found" -ForegroundColor Yellow
}

# Step 5: Success message
Write-Host "`n"
Write-Host ("=" * 60) -ForegroundColor Green
Write-Host "Setup Complete!" -ForegroundColor Green
Write-Host ("=" * 60) -ForegroundColor Green
Write-Host "`nAll cryptographic operations completed successfully."
Write-Host "The public key and signed payload are ready in: $keyDir"
Write-Host "`nNext Step: Download project to PLC and run demo." -ForegroundColor Yellow
Write-Host ("=" * 60) -ForegroundColor Green