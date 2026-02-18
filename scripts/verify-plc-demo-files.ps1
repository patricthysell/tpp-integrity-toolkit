# PLC Demo Verify Script
# This script verifyies that signature recieved from the PLC is correct and that
# the payload can be verified with the public key.

$ErrorActionPreference = "Stop"

# Define paths
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $scriptDir
$sourceDir = Join-Path $rootDir "plc\project\TppIntegrityToolkit\Temp\Simulation\Config1\X20CP0410\USER\to_server"
$destDir = Join-Path $rootDir  "plc\USER\to_server"
$edSignExe = Join-Path $rootDir "\target\x86_64-pc-windows-gnu\release\edsign.exe"
$publicKey = Join-Path $rootDir "plc\\project\TppIntegrityToolkit\Temp\Simulation\Config1\X20CP0410\USER\to_server\plc_public.pem"
$signatureFile = Join-Path $rootDir "plc\project\TppIntegrityToolkit\Temp\Simulation\Config1\X20CP0410\USER\to_server\plc_payload.sig"
$payloadFile = Join-Path $rootDir "plc\\project\TppIntegrityToolkit\Temp\Simulation\Config1\X20CP0410\USER\to_server\plc_payload.bin"

# Copy files from source to destination
function Copy-FilesRecursive {
    param(
        [string]$SourceDirectory,
        [string]$DestinationDirectory
    )
    
    if (-not (Test-Path $SourceDirectory)) {
        Write-Host "Error: Source directory not found: $SourceDirectory" -ForegroundColor Red
        return $false
    }
    
    if (-not (Test-Path $DestinationDirectory)) {
        New-Item -ItemType Directory -Path $DestinationDirectory | Out-Null
    }
    
    Copy-Item -Path "$SourceDirectory\*" -Destination $DestinationDirectory -Recurse -Force
    Write-Host "Files copied successfully" -ForegroundColor Green
    Write-Debug "From $SourceDirectory`n To $DestinationDirectory"
    return $true
}

# Step 1: Copy files from PLC to server
Write-Host "Step 1: Copying files from PLC to server..." -ForegroundColor Cyan
Copy-FilesRecursive -SourceDirectory $sourceDir -DestinationDirectory $destDir

# Step 2: Verify signature
Write-Host "`nStep 2: Verifying signature..." -ForegroundColor Cyan
& $edSignExe verify --input $payloadFile --signature $signatureFile --public-key $publicKey
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Signature verification failed" -ForegroundColor Red
    exit 1
}
Write-Host "Signature verified successfully" -ForegroundColor Green

# Step 3: Success message
Write-Host "`n" + ("=" * 60) -ForegroundColor Green
Write-Host "Verification Complete!" -ForegroundColor Green
Write-Host "=" * 60 -ForegroundColor Green
Write-Host "`nAll cryptographic operations completed successfully."
Write-Host "`nRound trip verification complete!" -ForegroundColor Yellow
Write-Host "=" * 60 -ForegroundColor Green


