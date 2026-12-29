<#
.SYNOPSIS
  Builds the FreshWarden Windows x64 MSI installer using WiX Toolset v4.

.DESCRIPTION
  Stages `freshwarden.exe` (and Flutter runtime assets/plugins), `fw-agent.exe`,
  `fw.exe`, `fw_frb.dll`, and optional `browser/dist/{chrome,firefox}` bundles,
  generates the `FlutterBundleFiles` WiX fragment, runs `wix build`, optionally
  signs the MSI with `signtool.exe`, and emits a `.sha256` checksum file.
#>
[CmdletBinding()]
param(
  [string]$Version = "",
  [string]$FlutterBundleDir = "",
  [string]$BinDir = "",
  [string]$BrowserDistDir = "",
  [string]$OutDir = "",
  [string]$CertificatePath = "",
  [string]$CertificatePassword = "",
  [string]$TimestampUrl = "https://timestamp.digicert.com",
  [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir '..\..')

function Get-WorkspaceVersion {
  $cargoToml = Get-Content -Raw -Path (Join-Path $RepoRoot 'Cargo.toml')
  $match = [regex]::Match($cargoToml, '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"')
  if (-not $match.Success) {
    throw 'Unable to read workspace.package.version from Cargo.toml'
  }
  return $match.Groups[1].Value
}

function ConvertTo-MsiVersion([string]$SemVer) {
  $core = ($SemVer -split '[-+]')[0]
  $parts = $core.Split('.')
  while ($parts.Count -lt 3) { $parts += '0' }
  return "$($parts[0]).$($parts[1]).$($parts[2]).0"
}

if ([string]::IsNullOrWhiteSpace($Version)) {
  $Version = Get-WorkspaceVersion
}
$MsiVersion = ConvertTo-MsiVersion $Version

if ([string]::IsNullOrWhiteSpace($FlutterBundleDir)) {
  $FlutterBundleDir = Join-Path $RepoRoot 'app\build\windows\x64\runner\Release'
}
if ([string]::IsNullOrWhiteSpace($BinDir)) {
  $targetRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot 'target' }
  $BinDir = Join-Path $targetRoot 'release'
}
if ([string]::IsNullOrWhiteSpace($BrowserDistDir)) {
  $BrowserDistDir = Join-Path $RepoRoot 'browser\dist'
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $OutDir = Join-Path $RepoRoot 'dist\windows'
}

$WxsPath = Join-Path $ScriptDir 'freshwarden.wxs'
$IconPath = Join-Path $RepoRoot 'app\windows\runner\resources\app_icon.ico'
$MsiName = "FreshWarden-$Version-x64.msi"
$MsiPath = Join-Path $OutDir $MsiName

if ($DryRun) {
  Write-Host "==> [dry-run] Windows MSI plan for $MsiPath (MSI version $MsiVersion)"
  Write-Host "    flutter-bundle: $FlutterBundleDir"
  Write-Host "    bin-dir:        $BinDir"
  Write-Host "    browser-dist:   $BrowserDistDir"
  Write-Host "    wxs:            $WxsPath"
  Write-Host "    icon:           $IconPath"
  if ($CertificatePath) {
    Write-Host "    signing:        Authenticode ($CertificatePath)"
  } else {
    Write-Host "    signing:        unsigned fallback"
  }
  exit 0
}

$requiredFiles = @(
  (Join-Path $FlutterBundleDir 'freshwarden.exe'),
  (Join-Path $BinDir 'fw-agent.exe'),
  (Join-Path $BinDir 'fw.exe'),
  (Join-Path $BinDir 'fw_frb.dll'),
  $WxsPath,
  $IconPath
)
foreach ($req in $requiredFiles) {
  if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
    throw "Required build input missing: $req"
  }
}

$wixCmd = Get-Command wix -ErrorAction SilentlyContinue
if (-not $wixCmd) {
  throw 'WiX Toolset v4 CLI (`wix`) not found. Install with: dotnet tool install --global wix --version 4.*'
}

$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("freshwarden-msi-" + [System.Guid]::NewGuid().ToString('N'))
$StageDir = Join-Path $TempRoot 'stage'
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

try {
  Copy-Item -Path (Join-Path $FlutterBundleDir '*') -Destination $StageDir -Recurse -Force
  Copy-Item -LiteralPath (Join-Path $BinDir 'fw-agent.exe') -Destination (Join-Path $StageDir 'fw-agent.exe') -Force
  Copy-Item -LiteralPath (Join-Path $BinDir 'fw.exe') -Destination (Join-Path $StageDir 'fw.exe') -Force
  Copy-Item -LiteralPath (Join-Path $BinDir 'fw_frb.dll') -Destination (Join-Path $StageDir 'fw_frb.dll') -Force

  foreach ($browser in @('chrome', 'firefox')) {
    $srcBrowser = Join-Path $BrowserDistDir $browser
    if (Test-Path -LiteralPath $srcBrowser -PathType Container) {
      $dstBrowser = Join-Path $StageDir "browser\$browser"
      New-Item -ItemType Directory -Force -Path $dstBrowser | Out-Null
      Copy-Item -Path (Join-Path $srcBrowser '*') -Destination $dstBrowser -Recurse -Force
    }
  }

  # Generate FlutterBundleFiles fragment for all staged files except the 4 core
  # binaries explicitly declared in freshwarden.wxs.
  $coreNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
  foreach ($n in @('freshwarden.exe', 'fw-agent.exe', 'fw.exe', 'fw_frb.dll')) {
    [void]$coreNames.Add($n)
  }

  $fragmentPath = Join-Path $TempRoot 'FlutterBundleFiles.wxs'
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.AppendLine('<?xml version="1.0" encoding="UTF-8"?>')
  [void]$sb.AppendLine('<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">')
  [void]$sb.AppendLine('  <Fragment>')

  $dirs = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
  $files = Get-ChildItem -LiteralPath $StageDir -File -Recurse | Sort-Object FullName
  $dirIndex = 0
  $fileIndex = 0

  foreach ($f in $files) {
    $rel = $f.FullName.Substring($StageDir.Length).TrimStart('\', '/')
    if ($coreNames.Contains($rel)) { continue }
    $relDir = Split-Path -Parent $rel
    if (-not [string]::IsNullOrEmpty($relDir) -and -not $dirs.ContainsKey($relDir)) {
      $dirIndex++
      $dirs[$relDir] = "BundleDir_$dirIndex"
    }
  }

  if ($dirs.Count -gt 0) {
    [void]$sb.AppendLine('    <DirectoryRef Id="INSTALLFOLDER">')
    $rootNodes = @{}
    foreach ($relDir in @($dirs.Keys | Sort-Object)) {
      $parts = $relDir -split '[\\/]'
      $curr = $rootNodes
      $accum = ''
      foreach ($part in $parts) {
        $accum = if ($accum) { "$accum\$part" } else { $part }
        if (-not $curr.ContainsKey($part)) {
          if (-not $dirs.ContainsKey($accum)) {
            $dirIndex++
            $dirs[$accum] = "BundleDir_$dirIndex"
          }
          $curr[$part] = @{ Id = $dirs[$accum]; Children = @{} }
        }
        $curr = $curr[$part].Children
      }
    }
    function Write-DirTree($nodes, [int]$depth) {
      $pad = '  ' * $depth
      foreach ($key in ($nodes.Keys | Sort-Object)) {
        $node = $nodes[$key]
        $escapedName = [System.Security.SecurityElement]::Escape($key)
        if ($node.Children.Count -eq 0) {
          [void]$sb.AppendLine("$pad<Directory Id=`"$($node.Id)`" Name=`"$escapedName`" />")
        } else {
          [void]$sb.AppendLine("$pad<Directory Id=`"$($node.Id)`" Name=`"$escapedName`">")
          Write-DirTree $node.Children ($depth + 1)
          [void]$sb.AppendLine("$pad</Directory>")
        }
      }
    }
    Write-DirTree $rootNodes 3
    [void]$sb.AppendLine('    </DirectoryRef>')
  }

  [void]$sb.AppendLine('    <ComponentGroup Id="FlutterBundleFiles">')
  $sha256 = [System.Security.Cryptography.SHA256]::Create()
  foreach ($f in $files) {
    $rel = $f.FullName.Substring($StageDir.Length).TrimStart('\', '/')
    if ($coreNames.Contains($rel)) { continue }
    $fileIndex++
    $relDir = Split-Path -Parent $rel
    $dirId = if ([string]::IsNullOrEmpty($relDir)) { 'INSTALLFOLDER' } else { $dirs[$relDir] }
    $escapedSrc = [System.Security.SecurityElement]::Escape($f.FullName)
    $normBytes = [System.Text.Encoding]::UTF8.GetBytes($rel.Replace('\', '/').ToLowerInvariant())
    $hashBytes = $sha256.ComputeHash($normBytes)[0..15]
    $hashBytes[6] = ($hashBytes[6] -band 0x0F) -bor 0x50
    $hashBytes[8] = ($hashBytes[8] -band 0x3F) -bor 0x80
    $guid = ([System.Guid]::new([byte[]]$hashBytes)).ToString().ToUpperInvariant()
    [void]$sb.AppendLine("      <Component Id=`"BundleCmp_$fileIndex`" Directory=`"$dirId`" Guid=`"$guid`">")
    [void]$sb.AppendLine("        <File Id=`"BundleFile_$fileIndex`" Source=`"$escapedSrc`" KeyPath=`"yes`" />")
    [void]$sb.AppendLine('      </Component>')
  }
  $sha256.Dispose()
  [void]$sb.AppendLine('    </ComponentGroup>')
  [void]$sb.AppendLine('  </Fragment>')
  [void]$sb.AppendLine('</Wix>')

  [System.IO.File]::WriteAllText($fragmentPath, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))

  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
  Write-Host "==> Building MSI via WiX v4: $MsiPath"
  & $wixCmd.Source build `
    -arch x64 `
    -d "ProductVersion=$MsiVersion" `
    -d "StageDir=$StageDir" `
    -d "IconPath=$IconPath" `
    -o $MsiPath `
    $WxsPath `
    $fragmentPath
  if ($LASTEXITCODE -ne 0) {
    throw "wix build failed with exit code $LASTEXITCODE"
  }

  if ($CertificatePath) {
    $signtoolPath = $null
    $signtool = Get-Command signtool -ErrorAction SilentlyContinue
    if ($signtool) {
      $signtoolPath = $signtool.Source
    } elseif (${env:ProgramFiles(x86)}) {
      $kitsGlob = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\*\x64\signtool.exe'
      $candidates = @(Get-ChildItem -Path $kitsGlob -File -ErrorAction SilentlyContinue)
      if ($candidates.Count -gt 0) {
        $signtoolPath = (
          $candidates |
            Sort-Object -Property @{
              Expression = {
                $verText = Split-Path -Leaf (Split-Path -Parent $_.DirectoryName)
                $parsed = $null
                if ([System.Version]::TryParse($verText, [ref]$parsed)) { $parsed } else { [System.Version]'0.0.0.0' }
              }
            }, FullName -Descending |
            Select-Object -First 1
        ).FullName
      }
    }
    if (-not $signtoolPath) {
      throw 'signtool.exe not found on PATH or under Windows Kits\10\bin\*\x64; refusing to emit an unsigned MSI when -CertificatePath was provided.'
    }
    Write-Host "==> Signing MSI with Authenticode certificate ($signtoolPath)"
    $signArgs = @('sign', '/fd', 'SHA256', '/tr', $TimestampUrl, '/td', 'SHA256', '/f', $CertificatePath)
    $effectivePassword = $CertificatePassword
    if (-not $effectivePassword -and $env:WINDOWS_SIGN_CERT_PASSWORD) {
      $effectivePassword = $env:WINDOWS_SIGN_CERT_PASSWORD
    } elseif ($CertificatePassword) {
      Write-Warning 'Passing -CertificatePassword on the command line may expose it in process logs; prefer WINDOWS_SIGN_CERT_PASSWORD or a certificate store thumbprint.'
    }
    if ($effectivePassword) {
      $signArgs += @('/p', $effectivePassword)
    }
    $signArgs += $MsiPath
    & $signtoolPath @signArgs
    if ($LASTEXITCODE -ne 0) {
      throw "signtool failed with exit code $LASTEXITCODE"
    }
  } else {
    Write-Warning 'No Authenticode certificate provided; produced unsigned MSI.'
  }

  $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $MsiPath).Hash.ToLowerInvariant()
  "$hash  $MsiName" | Set-Content -LiteralPath "$MsiPath.sha256" -Encoding Ascii
  Write-Host "==> Built Windows MSI: $MsiPath (sha256=$hash)"
}
finally {
  if (Test-Path -LiteralPath $TempRoot) {
    Remove-Item -LiteralPath $TempRoot -Recurse -Force
  }
}
