# Install qdx on Windows from GitHub Releases, verifying SHA-256 against manifest.json.
#
# Usage:
#   irm https://raw.githubusercontent.com/raihanlh/qdx/main/scripts/install.ps1 | iex
#   .\scripts\install.ps1 [-Version "v0.2.0"] [-InstallDir "$env:LOCALAPPDATA\qdx\bin"]

param(
    [string]$Version = "",
    [string]$InstallDir = "$env:LOCALAPPDATA\qdx\bin",
    [string]$Repo = "raihanlh/qdx"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ArtifactKey = "x86_64-pc-windows-msvc:desktop"
if ($Version -ne "") {
    $Tag = "v" + $Version.TrimStart("v")
    $ManifestUrl = "https://github.com/$Repo/releases/download/$Tag/manifest.json"
} else {
    $ManifestUrl = "https://github.com/$Repo/releases/latest/download/manifest.json"
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("qdx-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir | Out-Null

try {
    $ManifestPath = Join-Path $TempDir "manifest.json"
    Write-Host "Fetching release manifest from $ManifestUrl..."
    Invoke-WebRequest -Uri $ManifestUrl -OutFile $ManifestPath -UseBasicParsing

    $Manifest = Get-Content -Raw -Path $ManifestPath | ConvertFrom-Json
    $Artifact = $Manifest.artifacts.$ArtifactKey
    if ($null -eq $Artifact) {
        throw "No prebuilt artifact for '$ArtifactKey' in release v$($Manifest.version)"
    }

    $ZipPath = Join-Path $TempDir $Artifact.filename
    Write-Host "Downloading $($Artifact.filename)..."
    Invoke-WebRequest -Uri $Artifact.url -OutFile $ZipPath -UseBasicParsing

    $ActualSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $ExpectedSha = $Artifact.sha256.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 mismatch (expected $ExpectedSha, got $ActualSha)"
    }

    $ExtractDir = Join-Path $TempDir "extract"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $TargetExe = Join-Path $InstallDir "qdx.exe"
    $StagedExe = Join-Path $ExtractDir "qdx.exe"
    if (-not (Test-Path $StagedExe)) {
        throw "Release archive does not contain qdx.exe"
    }

    Move-Item -Path $StagedExe -Destination $TargetExe -Force
    Write-Host "Installed qdx to $TargetExe"

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (($UserPath -split ";") -notcontains $InstallDir) {
        Write-Host "Add '$InstallDir' to your PATH to run 'qdx' from anywhere."
    }
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
