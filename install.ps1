# Installs the dewtrap binary from GitHub Releases on Windows, after checking its SHA-256.
#   irm https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.ps1 | iex
# Environment: DEWTRAP_VERSION (default: latest, or a tag like v0.1.0)
#              DEWTRAP_INSTALL_DIR (default: %LOCALAPPDATA%\dewtrap\bin)
$ErrorActionPreference = 'Stop'

$repo = 'yairlavy/dewtrap'
$version = if ($env:DEWTRAP_VERSION) { $env:DEWTRAP_VERSION } else { 'latest' }
$dir = if ($env:DEWTRAP_INSTALL_DIR) { $env:DEWTRAP_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'dewtrap\bin' }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'x86_64' }
  'ARM64' { 'aarch64' }
  default { throw "dewtrap install: unsupported CPU $($env:PROCESSOR_ARCHITECTURE)" }
}
$target = "$arch-pc-windows-msvc"
$archive = "dewtrap-$target.zip"
$base = if ($version -eq 'latest') { "https://github.com/$repo/releases/latest/download" } else { "https://github.com/$repo/releases/download/$version" }

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("dewtrap-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Write-Host "dewtrap install: downloading $archive ($version)"
  Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile (Join-Path $tmp $archive)
  Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive.sha256" -OutFile (Join-Path $tmp "$archive.sha256")

  $expected = ((Get-Content (Join-Path $tmp "$archive.sha256") -Raw).Trim() -split '\s+')[0].ToLower()
  $actual = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $archive)).Hash.ToLower()
  if (-not $expected -or $expected -ne $actual) { throw "dewtrap install: checksum mismatch: expected $expected, got $actual" }

  Expand-Archive -Path (Join-Path $tmp $archive) -DestinationPath $tmp
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Copy-Item (Join-Path $tmp "dewtrap-$target\dewtrap.exe") (Join-Path $dir 'dewtrap.exe') -Force
  Write-Host "dewtrap install: installed $(& (Join-Path $dir 'dewtrap.exe') --version) to $dir"

  if (-not (($env:PATH -split ';') -contains $dir)) {
    Write-Host "dewtrap install: add $dir to your PATH, for example:"
    Write-Host "  [Environment]::SetEnvironmentVariable('Path', `"$dir;`" + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
  }
} finally {
  Remove-Item -Recurse -Force $tmp
}
