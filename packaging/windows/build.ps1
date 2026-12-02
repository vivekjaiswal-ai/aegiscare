#requires -Version 5.1
<#
.SYNOPSIS
  Build, stage, test, sign and package AegisCare for Windows x64.

.DESCRIPTION
  Produces:
    dist/payload/                                portable staging payload
    dist/aegis-care-<ver>/                       versioned package directory
    dist/aegis-care-<ver>-win64.zip              portable archive
    dist/aegis-care-<ver>-win64-setup.exe        Inno Setup installer
    dist/aegis-care-<ver>-win64.msi              optional WiX v4 MSI
    dist/BUILD-INFO.json
    dist/SHA256SUMS
    dist/sbom/                                   dependency metadata

  Only AegisCare-authored binaries, resources and documentation are packaged.
  This script never installs a toolchain, Visual Studio, Inno Setup, WiX or the
  Windows SDK; missing prerequisites fail with the command to run.

.PARAMETER Version
  Package version. Defaults to the asc-core workspace package version (1.0.0).

.PARAMETER BuildWix
  Also build the WiX v4 MSI (requires wix.exe v4).

.PARAMETER SkipInstaller
  Build the payload and zip only.

.PARAMETER AllowMissingBins
  Development only: package whatever executable targets exist. Release builds
  must not use this switch.

.PARAMETER AllowMissingBranding
  Continue without resources/branding icons. The Windows exe icon is used for
  shortcuts and the installer; release builds should provide aegis.ico.
#>
[CmdletBinding()]
param(
    [ValidateSet('Release')]
    [string]$Configuration = 'Release',

    [string]$Target = 'x86_64-pc-windows-msvc',
    [string]$Version = '',
    [string]$OutputDir = '',

    [switch]$SkipTests,
    [switch]$SkipInstaller,
    [switch]$BuildWix,
    [switch]$AllowMissingBins,
    [switch]$AllowMissingBranding,
    [switch]$AllowVendorMatches,
    [switch]$Clean,
    [switch]$NoSign,
    [switch]$RequireSigning
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$script:Dist = if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    Join-Path $script:Root 'dist'
} elseif ([IO.Path]::IsPathRooted($OutputDir)) {
    [IO.Path]::GetFullPath($OutputDir)
} else {
    [IO.Path]::GetFullPath((Join-Path $script:Root $OutputDir))
}
$script:Payload = Join-Path $script:Dist 'payload'
$script:Resources = Join-Path $script:Root 'resources'
$script:Reference = Join-Path $script:Root 'reference\asc'
$script:Version = $Version
$script:SigningEnabled = $false
$script:SignTool = $null
$script:TimestampUrl = if ($env:AEGIS_TIMESTAMP_URL) { $env:AEGIS_TIMESTAMP_URL } else { 'http://timestamp.digicert.com' }

function Write-Step([string]$Message) {
    Write-Host ''
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Info([string]$Message) {
    Write-Host "    $Message"
}

function Fail {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [string]$Hint = ''
    )
    Write-Host ''
    Write-Host "ERROR: $Message" -ForegroundColor Red
    if ($Hint) {
        Write-Host "HINT:  $Hint" -ForegroundColor Yellow
    }
    exit 1
}

function Get-ExecutablePath([string]$Name) {
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -eq $command) { return $null }
    if ($command.Source) { return $command.Source }
    if ($command.Path) { return $command.Path }
    return $null
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $parent = Split-Path -Parent $Path
    if ($parent) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $utf8 = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    [IO.File]::WriteAllText($Path, $Text, $utf8)
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Invoke-Native {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$Description,
        [string]$Hint = ''
    )
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        Fail "$Description failed with exit code $LASTEXITCODE." $Hint
    }
}

function Get-CargoMetadata {
    $cargo = Get-ExecutablePath 'cargo'
    if (-not $cargo) {
        Fail "cargo was not found on PATH." "Install Rust with rustup (https://rustup.rs). This script does not install toolchains."
    }
    $json = & $cargo metadata --no-deps --format-version 1 --locked 2>$null
    if ($LASTEXITCODE -ne 0) {
        Fail "cargo metadata failed. Cargo.lock may be out of date." "Run 'cargo metadata --format-version 1' without --locked, review the lock changes, and commit Cargo.lock."
    }
    try {
        return ($json | Out-String | ConvertFrom-Json)
    } catch {
        Fail "Could not parse cargo metadata output." "Run 'cargo metadata --no-deps --format-version 1 --locked' manually."
    }
}

function Get-GitCommit {
    try {
        $commit = & git -C $script:Root rev-parse --short=12 HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $commit) { return $commit.Trim() }
    } catch {
        # git is optional
    }
    return 'unknown'
}

function Get-SourceDateEpoch {
    if ($env:SOURCE_DATE_EPOCH -match '^\d+$') { return [int64]$env:SOURCE_DATE_EPOCH }
    try {
        $epoch = & git -C $script:Root log -1 --format=%ct 2>$null
        if ($LASTEXITCODE -eq 0 -and $epoch -match '^\d+$') {
            $env:SOURCE_DATE_EPOCH = $epoch.Trim()
            return [int64]$epoch
        }
    } catch {
        # git is optional
    }
    return $null
}

function Get-SignTool {
    $direct = Get-ExecutablePath 'signtool.exe'
    if ($direct) { return $direct }

    $roots = @()
    if (${env:ProgramFiles(x86)}) { $roots += (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin') }
    if ($env:ProgramFiles) { $roots += (Join-Path $env:ProgramFiles 'Windows Kits\10\bin') }
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $found = Get-ChildItem -LiteralPath $root -Filter 'signtool.exe' -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

function Get-MtTool {
    $direct = Get-ExecutablePath 'mt.exe'
    if ($direct) { return $direct }

    $roots = @()
    if (${env:ProgramFiles(x86)}) {
        $roots += (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin')
        $roots += (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\8.1\bin')
    }
    if ($env:ProgramFiles) { $roots += (Join-Path $env:ProgramFiles 'Windows Kits\10\bin') }
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $found = Get-ChildItem -LiteralPath $root -Filter 'mt.exe' -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

function Get-Iscc {
    $direct = Get-ExecutablePath 'iscc.exe'
    if ($direct) { return $direct }

    $roots = @()
    if ($env:INNO_SETUP_HOME) { $roots += $env:INNO_SETUP_HOME }
    if (${env:ProgramFiles(x86)}) { $roots += (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6') }
    if ($env:ProgramFiles) { $roots += (Join-Path $env:ProgramFiles 'Inno Setup 6') }
    foreach ($root in $roots) {
        $candidate = Join-Path $root 'ISCC.exe'
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

function Get-WixTool {
    $direct = Get-ExecutablePath 'wix.exe'
    if ($direct) { return $direct }
    $legacy = Get-ExecutablePath 'wix'
    if ($legacy) { return $legacy }

    $roots = @()
    if ($env:ProgramFiles) { $roots += (Join-Path $env:ProgramFiles 'WiX Toolset v4\bin') }
    if (${env:ProgramFiles(x86)}) { $roots += (Join-Path ${env:ProgramFiles(x86)} 'WiX Toolset v4\bin') }
    foreach ($root in $roots) {
        $candidate = Join-Path $root 'wix.exe'
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

function Initialize-Signing {
    if ($NoSign) {
        if ($RequireSigning) {
            Fail "-NoSign and -RequireSigning cannot be combined."
        }
        Write-Step 'Signing skipped (-NoSign)'
        return
    }

    if (-not $env:AEGIS_CERT) {
        if ($RequireSigning) {
            Fail "Signing is required but AEGIS_CERT is not set." "Set AEGIS_CERT to a PFX path or a 40-hex SHA-1 certificate thumbprint, and AEGIS_CERT_PASSWORD for a password-protected PFX."
        }
        Write-Step 'Signing skipped (AEGIS_CERT is not set)'
        return
    }

    $signTool = Get-SignTool
    if (-not $signTool) {
        Fail "signtool.exe was not found." "Install the Windows SDK signing tools, or run from a Developer PowerShell with the SDK on PATH. This script does not install SDK components."
    }
    $script:SignTool = $signTool

    if (Test-Path -LiteralPath $env:AEGIS_CERT) {
        $script:CertIsPfx = $true
        $script:CertPath = (Resolve-Path -LiteralPath $env:AEGIS_CERT).Path
        $script:CertPassword = $env:AEGIS_CERT_PASSWORD
        if ($env:CI -and -not $script:CertPassword) {
            Fail "AEGIS_CERT points to a PFX but AEGIS_CERT_PASSWORD is empty in CI." "Provide the PFX password or use a certificate-store thumbprint."
        }
        Write-Info "certificate: PFX $script:CertPath"
    } elseif ($env:AEGIS_CERT -match '^[0-9A-Fa-f]{40}$') {
        $script:CertIsPfx = $false
        $script:CertThumbprint = $env:AEGIS_CERT
        Write-Info "certificate: store thumbprint $script:CertThumbprint"
    } else {
        Fail "AEGIS_CERT is neither an existing PFX path nor a 40-hex SHA-1 thumbprint."
    }

    $script:SigningEnabled = $true
    Write-Step "Signing enabled ($signTool)"
}

function Invoke-SignFile([string]$Path) {
    if (-not $script:SigningEnabled) { return }

    $arguments = @(
        'sign',
        '/fd', 'sha256',
        '/td', 'sha256',
        '/tr', $script:TimestampUrl,
        '/d', 'AegisCare'
    )
    if ($script:CertIsPfx) {
        $arguments += @('/f', $script:CertPath)
        if ($script:CertPassword) { $arguments += @('/p', $script:CertPassword) }
    } else {
        $arguments += @('/sha1', $script:CertThumbprint)
    }
    $arguments += $Path

    & $script:SignTool @arguments | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Fail "signtool sign failed for $Path." "Check AEGIS_CERT, AEGIS_CERT_PASSWORD, AEGIS_TIMESTAMP_URL and certificate expiry."
    }

    & $script:SignTool verify /pa /v $Path | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Fail "signtool verify failed for $Path." "The signature was created but does not validate."
    }
    Write-Info "signed $(Split-Path -Leaf $Path)"
}

function Test-CleanRoom([string]$Directory) {
    if (-not (Test-Path -LiteralPath $script:Reference)) {
        Write-Host "    WARNING: reference/asc is absent; clean-room hash gate not run." -ForegroundColor Yellow
        return
    }

    Write-Step 'Clean-room hash gate'
    $referenceHashes = @{}
    Get-ChildItem -LiteralPath $script:Reference -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Length -eq 0) { return }
        try {
            $hash = Get-Sha256 $_.FullName
            if (-not $referenceHashes.ContainsKey($hash)) {
                $referenceHashes[$hash] = $_.FullName
            }
        } catch {
            # A locked evidence file cannot participate in the gate.
        }
    }

    $vendorMatches = New-Object System.Collections.Generic.List[string]
    Get-ChildItem -LiteralPath $Directory -Recurse -File -Force | ForEach-Object {
        if ($_.Length -eq 0) { return }
        try {
            $hash = Get-Sha256 $_.FullName
            if ($referenceHashes.ContainsKey($hash)) {
                $vendorMatches.Add($_.FullName)
            }
        } catch {
            Fail "Could not hash packaged file: $($_.FullName)"
        }
    }

    if ($vendorMatches.Count -gt 0) {
        $preview = ($vendorMatches | Select-Object -First 20) -join [Environment]::NewLine
        if ($AllowVendorMatches) {
            Write-Host '    WARNING: clean-room gate overridden. Matching files:' -ForegroundColor Yellow
            Write-Host $preview -ForegroundColor Yellow
        } else {
            Fail "Clean-room gate failed: packaged files are byte-identical to reference/asc." "Remove the matching file from the package.`n$preview"
        }
    } else {
        Write-Info 'no packaged file matches reference/asc'
    }
}

function Invoke-StageResources {
    Write-Step 'Staging AegisCare resources with xtask'
    Push-Location $script:Root
    try {
        & cargo run -q -p xtask -- stage-resources | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Fail "xtask stage-resources failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }

    $sourceManifest = Join-Path $script:Resources 'manifest.json'
    if (-not (Test-Path -LiteralPath $sourceManifest)) {
        Fail "resources/manifest.json was not produced by xtask."
    }
    $resourceManifest = Get-Content -LiteralPath $sourceManifest -Raw | ConvertFrom-Json
    $entries = @($resourceManifest.files)
    if ($entries.Count -eq 0) {
        Fail "resources/manifest.json contains no files."
    }

    $hashLines = New-Object System.Collections.Generic.List[string]
    $hashLines.Add('# AegisCare original resource manifest')
    $hashLines.Add('# Generated by packaging/windows/build.ps1 from resources/manifest.json')
    $hashLines.Add('# Contains only AegisCare-authored resources.')
    $hashLines.Add('# Verify from the install directory with: sha256sum -c RESOURCE-MANIFEST.sha256')

    foreach ($entry in $entries) {
        $relative = [string]$entry.path
        $sourceLabel = ([string]$entry.source).Replace('\', '/')
        if ($sourceLabel -match '(^|/)reference(/|$)') {
            Fail "Resource $relative is sourced from reference/: $sourceLabel"
        }
        if ([string]::IsNullOrWhiteSpace($relative) -or
            [IO.Path]::IsPathRooted($relative) -or
            $relative -match '(^|[\\/])\.\.([\\/]|$)' -or
            $relative -match '^local([\\/]|$)') {
            Fail "Unsafe resource path in resources/manifest.json: $relative"
        }
        $source = Join-Path $script:Resources ($relative -replace '/', '\')
        if (-not (Test-Path -LiteralPath $source)) {
            Fail "Manifest resource is missing on disk: $relative" "Run 'cargo run -p xtask -- stage-resources'."
        }
        $actual = Get-Sha256 $source
        if ($entry.sha256 -and $actual -ne [string]$entry.sha256) {
            Fail "Resource hash mismatch for $relative." "Re-stage resources; do not hand-edit resources/manifest.json."
        }
        $destination = Join-Path $script:Payload ($relative -replace '/', '\')
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
        Copy-Item -LiteralPath $source -Destination $destination -Force
        $hashLines.Add("$actual  $relative")
    }

    Copy-Item -LiteralPath $sourceManifest -Destination (Join-Path $script:Payload 'RESOURCE-MANIFEST.json') -Force
    Write-Utf8NoBom (Join-Path $script:Payload 'RESOURCE-MANIFEST.sha256') ($hashLines -join "`n")
    Write-Info "staged $($entries.Count) resource file(s)"
}

function Copy-Branding {
    $branding = Join-Path $script:Resources 'branding'
    $icon = $null
    if (Test-Path -LiteralPath $branding) {
        $files = @(Get-ChildItem -LiteralPath $branding -File -Force)
        if ($files.Count -gt 0) {
            $destination = Join-Path $script:Payload 'branding'
            New-Item -ItemType Directory -Force -Path $destination | Out-Null
            foreach ($file in $files) {
                Copy-Item -LiteralPath $file.FullName -Destination $destination -Force
            }
            $candidate = Join-Path $branding 'aegis.ico'
            if (Test-Path -LiteralPath $candidate) { $icon = $candidate }
            Write-Info "copied $($files.Count) brand file(s)"
        }
    }

    if (-not $icon) {
        if ($AllowMissingBranding) {
            Write-Host '    WARNING: resources/branding/aegis.ico is missing; using the executable icon.' -ForegroundColor Yellow
        } else {
            Fail "resources/branding/aegis.ico is missing." "Add the AegisCare brand assets or pass -AllowMissingBranding for a development payload."
        }
    }
    return $icon
}

function Copy-PayloadDocs {
    $docs = Join-Path $script:Payload 'docs'
    New-Item -ItemType Directory -Force -Path $docs | Out-Null
    foreach ($name in @('WINDOWS.md', 'BUILD.md', 'RELEASE.md')) {
        $source = Join-Path $script:Root "docs\$name"
        if (Test-Path -LiteralPath $source) { Copy-Item -LiteralPath $source -Destination $docs -Force }
    }
    foreach ($name in @('LICENSE', 'NOTICE')) {
        $source = Join-Path $script:Root $name
        if (Test-Path -LiteralPath $source) { Copy-Item -LiteralPath $source -Destination $docs -Force }
    }
    $packagingReadme = Join-Path $script:Root 'packaging\README.md'
    if (Test-Path -LiteralPath $packagingReadme) {
        Copy-Item -LiteralPath $packagingReadme -Destination (Join-Path $docs 'PACKAGING.md') -Force
    }

    $readme = @"
AegisCare $script:Version - Windows x64
================================================================================

Offline system care for Windows, Linux and macOS.

This package contains only AegisCare binaries and AegisCare-authored resources.
There is no licence key, activation step, trial, PRO badge or network account.
Every feature is available offline.

Executables:
  aegis-gui.exe     desktop application
  aegis.exe         command line (aegis scan --json)
  AegisService.exe  background scheduler and local IPC
  AegisTray.exe     tray icon and notifications

Install with the setup EXE or MSI. The portable payload can be extracted and
run in place. The application resolves bundled resources from its install
directory; set AEGIS_INSTALL_DIR to override the resource root and ASC_ROOT for
an isolated writable data root during testing.

Service (administrator):
  sc.exe query AegisCareService
  sc.exe start AegisCareService
  sc.exe stop  AegisCareService
  sc.exe delete AegisCareService

User data:
  %APPDATA%\AegisCare             settings, logs, backups
  %LOCALAPPDATA%\AegisCare        caches
Uninstall never removes these directories.

Documentation: docs/WINDOWS.md, docs/BUILD.md, docs/RELEASE.md.
License: MIT. See docs/LICENSE and docs/NOTICE.
"@
    Write-Utf8NoBom (Join-Path $script:Payload 'README.txt') $readme
}

function Write-BuildInfo {
    $epoch = Get-SourceDateEpoch
    if ($null -ne $epoch) {
        $generated = [DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime.ToString('o')
    } else {
        $generated = (Get-Date).ToUniversalTime().ToString('o')
    }

    $manifest = Join-Path $script:Payload 'RESOURCE-MANIFEST.sha256'
    $payloadFiles = @(Get-ChildItem -LiteralPath $script:Payload -Recurse -File -Force)
    $resourceManifestHash = if (Test-Path -LiteralPath $manifest) { Get-Sha256 $manifest } else { $null }
    $info = [ordered]@{
        product = 'AegisCare'
        package = "aegis-care-$script:Version"
        version = $script:Version
        target = $Target
        profile = 'release'
        toolchain = (& rustc --version)
        cargo = (& cargo --version)
        commit = (Get-GitCommit)
        generated_utc = $generated
        signed = $script:SigningEnabled
        clean_room = $true
        payload_files = $payloadFiles.Count
        resources_manifest = $resourceManifestHash
    }
    Write-Utf8NoBom (Join-Path $script:Dist 'BUILD-INFO.json') ($info | ConvertTo-Json -Depth 6)
}

function Write-Sbom {
    $sbom = Join-Path $script:Dist 'sbom'
    New-Item -ItemType Directory -Force -Path $sbom | Out-Null
    $cargo = Get-ExecutablePath 'cargo'
    $json = & $cargo metadata --format-version 1 --locked 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Utf8NoBom (Join-Path $sbom 'cargo-metadata.json') (($json | Out-String).Trim())
    } else {
        Write-Host '    WARNING: cargo metadata for SBOM failed; skipping cargo-metadata.json' -ForegroundColor Yellow
    }

    $tree = & $cargo tree --locked --edges normal,build 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Utf8NoBom (Join-Path $sbom 'cargo-tree.txt') (($tree | Out-String).Trim())
    }
}

function Embed-Manifests {
    $manifestSource = Join-Path $PSScriptRoot 'app.manifest'
    if (-not (Test-Path -LiteralPath $manifestSource)) {
        Fail "Missing manifest: $manifestSource"
    }

    $executables = @(Get-ChildItem -LiteralPath $script:Payload -Filter '*.exe' -File)
    $mt = Get-MtTool
    if (-not $mt) {
        Write-Host '    WARNING: mt.exe not found; using external <exe>.manifest files only.' -ForegroundColor Yellow
        foreach ($exe in $executables) {
            Copy-Item -LiteralPath $manifestSource -Destination "$($exe.FullName).manifest" -Force
        }
        return
    }

    foreach ($exe in $executables) {
        $resourceArg = "-outputresource:$($exe.FullName);#1"
        & $mt -nologo -manifest $manifestSource $resourceArg 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "    WARNING: mt.exe could not embed the manifest into $($exe.Name)." -ForegroundColor Yellow
            Copy-Item -LiteralPath $manifestSource -Destination "$($exe.FullName).manifest" -Force
        } else {
            Write-Info "embedded manifest: $($exe.Name)"
        }
    }
}

function New-PackageDirectory {
    $packageDir = Join-Path $script:Dist "aegis-care-$script:Version"
    if (Test-Path -LiteralPath $packageDir) {
        Remove-Item -LiteralPath $packageDir -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $packageDir | Out-Null
    Copy-Item -Path (Join-Path $script:Payload '*') -Destination $packageDir -Recurse -Force
    return $packageDir
}

function New-ZipPackage([string]$PackageDir) {
    $zip = Join-Path $script:Dist "aegis-care-$script:Version-win64.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $PackageDir '*') -DestinationPath $zip -CompressionLevel Optimal -Force
    Write-Info "zip: $zip"
    return $zip
}

function Invoke-InnoSetup([string]$IconPath) {
    if ($SkipInstaller) {
        Write-Step 'Inno Setup skipped (-SkipInstaller)'
        return $null
    }

    $iscc = Get-Iscc
    if (-not $iscc) {
        Fail "Inno Setup 6 ISCC.exe was not found." "Install Inno Setup 6 from https://jrsoftware.org/isinfo.php, or pass -SkipInstaller."
    }

    Write-Step 'Building Inno Setup installer'
    $env:AEGIS_VERSION = $script:Version
    $env:AEGIS_VERSION_QUAD = $script:VersionQuad
    $env:AEGIS_PAYLOAD_DIR = $script:PackageDir
    $env:AEGIS_OUTPUT_DIR = $script:Dist
    $env:AEGIS_OUTPUT_BASE = "aegis-care-$script:Version-win64-setup"
    if ($IconPath) { $env:AEGIS_ICO = $IconPath } else { Remove-Item Env:\AEGIS_ICO -ErrorAction SilentlyContinue }

    $iss = Join-Path $PSScriptRoot 'aegis-care.iss'
    & $iscc $iss | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Fail "Inno Setup compilation failed." "Run ISCC.exe with the same AEGIS_* environment variables to see the full compiler error."
    }

    $installer = Join-Path $script:Dist "aegis-care-$script:Version-win64-setup.exe"
    if (-not (Test-Path -LiteralPath $installer)) {
        $found = Get-ChildItem -LiteralPath $script:Dist -Filter '*setup*.exe' -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($found) { $installer = $found.FullName } else {
            Fail "Inno Setup reported success but no installer was found in $script:Dist."
        }
    }
    Write-Info "installer: $installer"
    return $installer
}

function Invoke-WixBuild([string]$IconPath) {
    if (-not $BuildWix) { return $null }

    $wix = Get-WixTool
    if (-not $wix) {
        Fail "WiX v4 wix.exe was not found." "Install WiX Toolset v4 (dotnet tool install --global wix) or drop -BuildWix."
    }

    Write-Step 'Harvesting payload for WiX'
    $fragmentDir = Join-Path $script:Dist 'wix'
    New-Item -ItemType Directory -Force -Path $fragmentDir | Out-Null
    $fragment = Join-Path $fragmentDir 'payload.wxs'
    & (Join-Path $PSScriptRoot 'harvest-payload.ps1') `
        -PayloadDir $script:PackageDir `
        -Output $fragment `
        -Exclude @('AegisService.exe')
    if (-not (Test-Path -LiteralPath $fragment)) {
        Fail "WiX payload harvest did not produce $fragment."
    }

    Write-Step 'Building WiX MSI'
    $msi = Join-Path $script:Dist "aegis-care-$script:Version-win64.msi"
    $wxs = Join-Path $PSScriptRoot 'aegis-care.wxs'
    $wixArgs = @(
        'build',
        '-arch', 'x64',
        '-d', "ProductVersion=$script:Version",
        '-d', "PayloadDir=$script:PackageDir",
        '-I', $fragmentDir,
        '-o', $msi
    )
    if ($IconPath) {
        $wixArgs += @('-d', "IconSource=$IconPath")
    }
    $wixArgs += $wxs
    & $wix @wixArgs | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Fail "WiX build failed."
    }
    Write-Info "msi: $msi"
    return $msi
}

function Write-Checksums {
    $lines = New-Object System.Collections.Generic.List[string]
    # Match directory boundaries so the versioned .zip/.exe/.msi are hashed
    # even though their names start with the staged package directory's name.
    $separator = [IO.Path]::DirectorySeparatorChar
    $payloadPrefix = $script:Payload + $separator
    $wixPrefix = (Join-Path $script:Dist 'wix') + $separator
    $packagePrefix = $script:PackageDir + $separator
    $files = Get-ChildItem -LiteralPath $script:Dist -Recurse -File -Force |
        Where-Object {
            $_.Name -ne 'SHA256SUMS' -and
            -not $_.FullName.StartsWith($payloadPrefix, [StringComparison]::OrdinalIgnoreCase) -and
            -not $_.FullName.StartsWith($wixPrefix, [StringComparison]::OrdinalIgnoreCase) -and
            -not $_.FullName.StartsWith($packagePrefix, [StringComparison]::OrdinalIgnoreCase)
        } |
        Sort-Object FullName
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($script:Dist.Length).TrimStart('\', '/').Replace('\', '/')
        $lines.Add("$(Get-Sha256 $file.FullName)  $relative")
    }
    $sums = Join-Path $script:Dist 'SHA256SUMS'
    Write-Utf8NoBom $sums ($lines -join "`n")
    Write-Info "checksums: $sums"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if ($script:Dist -eq [IO.Path]::GetPathRoot($script:Dist)) {
    Fail "OutputDir must not be a filesystem root: $script:Dist"
}
$localResources = Join-Path $script:Root 'resources\local'
$referenceTree = Join-Path $script:Root 'reference'
if ($script:Dist.StartsWith($localResources, [StringComparison]::OrdinalIgnoreCase) -or
    $script:Dist.StartsWith($referenceTree, [StringComparison]::OrdinalIgnoreCase)) {
    Fail "OutputDir must not be inside resources/local or reference/: $script:Dist"
}

Write-Step 'AegisCare Windows package build'
Write-Info "root:    $script:Root"
Write-Info "dist:    $script:Dist"
Write-Info "target:  $Target"

if ($Clean) {
    $defaultDist = Join-Path $script:Root 'dist'
    if ($script:Dist -eq $defaultDist -and (Test-Path -LiteralPath $script:Dist)) {
        Write-Step 'Cleaning dist/'
        Remove-Item -LiteralPath $script:Dist -Recurse -Force
    } elseif (Test-Path -LiteralPath $script:Payload) {
        Remove-Item -LiteralPath $script:Payload -Recurse -Force
    }
}
New-Item -ItemType Directory -Force -Path $script:Dist | Out-Null
if (Test-Path -LiteralPath $script:Payload) {
    Remove-Item -LiteralPath $script:Payload -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $script:Payload | Out-Null

$cargo = Get-ExecutablePath 'cargo'
$rustc = Get-ExecutablePath 'rustc'
$rustup = Get-ExecutablePath 'rustup'
if (-not $cargo) { Fail "cargo was not found on PATH." "Install Rust with rustup." }
if (-not $rustc) { Fail "rustc was not found on PATH." "Install Rust with rustup." }
if (-not $rustup) { Fail "rustup was not found on PATH." "Install Rust with rustup." }

$installedTargets = & $rustup target list --installed 2>$null
if ($LASTEXITCODE -ne 0) { Fail "'rustup target list --installed' failed." }
if (-not ($installedTargets -contains $Target)) {
    Fail "Rust target '$Target' is not installed." "Run exactly: rustup target add $Target"
}

$rustcVerbose = & $rustc -vV
$hostLine = $rustcVerbose | Where-Object { $_ -like 'host:*' } | Select-Object -First 1
$hostTriple = if ($hostLine) { ($hostLine -replace '^host:\s*', '').Trim() } else { '' }
if (-not $hostTriple) { Fail "Could not determine the rustc host triple." }
Write-Info "host:    $hostTriple"

if (-not $SkipTests -and $hostTriple -ne $Target) {
    Fail "Tests cannot run: host $hostTriple does not match target $Target." "Run on Windows x64 or pass -SkipTests for a cross-target payload."
}

$metadata = Get-CargoMetadata
$targetDirectory = $metadata.target_directory
if (-not $targetDirectory) { Fail "cargo metadata did not report target_directory." }

if ([string]::IsNullOrWhiteSpace($script:Version)) {
    $core = $metadata.packages | Where-Object { $_.name -eq 'asc-core' } | Select-Object -First 1
    if ($core) {
        $script:Version = $core.version
    } else {
        $cargoToml = Get-Content -LiteralPath (Join-Path $script:Root 'Cargo.toml') -Raw
        $match = [regex]::Match($cargoToml, '(?m)^version\s*=\s*"([^"]+)"')
        if ($match.Success) { $script:Version = $match.Groups[1].Value }
    }
}
if ([string]::IsNullOrWhiteSpace($script:Version)) {
    Fail "Could not determine the package version."
}
$script:Version = $script:Version.Trim().TrimStart('v')
if ($script:Version -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') {
    Fail "Version '$script:Version' is not numeric x.y.z or x.y.z.w."
}
$script:VersionQuad = if (($script:Version -split '\.').Count -eq 3) { "$script:Version.0" } else { $script:Version }
Write-Info "version: $script:Version (quad $script:VersionQuad)"

Initialize-Signing

if (-not $SkipTests) {
    Write-Step 'Running tests'
    Push-Location $script:Root
    try {
        & $cargo test --workspace --locked
        if ($LASTEXITCODE -ne 0) {
            Fail "cargo test failed." "Fix the failing test, or pass -SkipTests for a development payload."
        }
    } finally {
        Pop-Location
    }
}

Write-Step 'Building release binaries'
$env:CARGO_INCREMENTAL = '0'
Get-SourceDateEpoch | Out-Null
Push-Location $script:Root
try {
    & $cargo build --release --target $Target --locked --workspace
    if ($LASTEXITCODE -ne 0) {
        Fail "cargo build failed for $Target." "If link.exe is missing, run from a Visual Studio Developer PowerShell."
    }
} finally {
    Pop-Location
}

Write-Step 'Collecting AegisCare executables'
$binSpecs = @(
    [pscustomobject]@{ Package = 'asc-cli';     Dest = 'aegis.exe';        Fallback = 'asc';        Required = $true;  Role = 'CLI' },
    [pscustomobject]@{ Package = 'asc-gui';     Dest = 'aegis-gui.exe';    Fallback = 'asc-gui';    Required = $true;  Role = 'GUI' },
    [pscustomobject]@{ Package = 'asc-service'; Dest = 'AegisService.exe'; Fallback = 'ASCService'; Required = $true;  Role = 'service' },
    [pscustomobject]@{ Package = 'asc-tray';    Dest = 'AegisTray.exe';    Fallback = 'ASCTray';    Required = $true;  Role = 'tray' }
)

$missing = New-Object System.Collections.Generic.List[string]
$collected = 0
foreach ($spec in $binSpecs) {
    $package = $metadata.packages | Where-Object { $_.name -eq $spec.Package } | Select-Object -First 1
    $binName = $null
    if ($package) {
        $binTargets = @($package.targets | Where-Object { $_.kind -contains 'bin' })
        if ($binTargets.Count -gt 0) {
            $names = @($binTargets | ForEach-Object { $_.name })
            $preferred = $spec.Dest -replace '\.exe$', ''
            if ($names -contains $preferred) {
                $binName = $preferred
            } elseif ($names -contains $spec.Fallback) {
                $binName = $spec.Fallback
            } else {
                $binName = $binTargets[0].name
            }
        }
    }
    if (-not $binName) { $binName = $spec.Fallback }

    $source = Join-Path $targetDirectory (Join-Path $Target (Join-Path 'release' "$binName.exe"))
    if (-not (Test-Path -LiteralPath $source)) {
        if ($spec.Required) {
            $missing.Add("$($spec.Package) -> $source (not built)")
        } else {
            Write-Info "optional $($spec.Package) was not built; skipping $($spec.Dest)"
        }
        continue
    }

    Copy-Item -LiteralPath $source -Destination (Join-Path $script:Payload $spec.Dest) -Force
    Write-Info "$($spec.Dest) <- $($spec.Package)/$binName.exe ($($spec.Role))"
    $collected++
}

if ($missing.Count -gt 0) {
    $text = ($missing | Select-Object -First 20) -join [Environment]::NewLine
    if ($AllowMissingBins) {
        Write-Host '    WARNING: missing executable targets (development mode):' -ForegroundColor Yellow
        Write-Host $text -ForegroundColor Yellow
    } else {
        Fail "Missing executable targets.`n$text" "Build all four core crates or pass -AllowMissingBins for a development payload."
    }
}
if ($collected -eq 0) { Fail "No AegisCare executables were found." }

Invoke-StageResources
$iconPath = Copy-Branding
Copy-PayloadDocs
Write-Sbom
Embed-Manifests

if ($script:SigningEnabled) {
    Write-Step 'Signing payload executables'
    foreach ($exe in @(Get-ChildItem -LiteralPath $script:Payload -Filter '*.exe' -File)) {
        Invoke-SignFile $exe.FullName
    }
}

Write-BuildInfo
$script:PackageDir = New-PackageDirectory
$zip = New-ZipPackage $script:PackageDir
$installer = Invoke-InnoSetup $iconPath
$msi = Invoke-WixBuild $iconPath

if ($script:SigningEnabled) {
    Write-Step 'Signing installers'
    foreach ($artifact in @($installer, $msi)) {
        if ($artifact -and (Test-Path -LiteralPath $artifact)) {
            Invoke-SignFile $artifact
        }
    }
}

Test-CleanRoom $script:PackageDir
Write-Checksums

Write-Step 'Artifacts'
Get-ChildItem -LiteralPath $script:Dist -File | Sort-Object Name |
    Select-Object Name, @{ Name = 'MiB'; Expression = { [math]::Round($_.Length / 1MB, 2) } } |
    Format-Table -AutoSize
Write-Host ''
Write-Host "Done. Verify with: Get-FileHash -Algorithm SHA256 (Get-ChildItem '$script:Dist' -File) -ErrorAction SilentlyContinue"
Write-Host "Checksums: $(Join-Path $script:Dist 'SHA256SUMS')"
