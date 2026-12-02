#!/bin/env pwsh

param(
    [Parameter(Mandatory=$true)]
	[ValidateSet('x64', 'arm64')]
	[string] $Architecture,

    [string] $Destination = "."
)

$ErrorActionPreference = "Stop"

if (-Not (Test-Path $Destination)) {
    New-Item -Path $Destination -ItemType Directory | Out-Null
}

# Downloads and archives go to a scratch folder that is not removed: right after extraction, a scanner can still hold
# the new files open, and removing the folder then fails with "not empty". The runner empties RUNNER_TEMP after each job.
$TempRoot = if ($Env:RUNNER_TEMP) { $Env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$Scratch = Join-Path $TempRoot ([System.Guid]::NewGuid())
New-Item -Path $Scratch -ItemType Directory | Out-Null

$WintunVersion = "0.14.1"
$WintunArch = @{'x64'='amd64';'arm64'='arm64'}[$Architecture]
$WintunBaseUrl = "https://www.wintun.net/builds"
$WintunZipFile = Join-Path $Scratch "wintun-$WintunVersion.zip"
Invoke-WebRequest -Uri "$WintunBaseUrl/wintun-$WintunVersion.zip" -OutFile $WintunZipFile -ErrorAction Stop
Expand-Archive $WintunZipFile -Destination $Scratch -Force
Move-Item (Join-Path $Scratch "wintun/bin/$WintunArch/wintun.dll") (Join-Path $Destination "wintun.dll") -Force

$Tun2SocksVersion = "v2.5.2"
$Tun2SocksArch = @{'x64'='amd64';'arm64'='arm64'}[$Architecture]
$Tun2SocksBaseUrl = "https://github.com/xjasonlyu/tun2socks/releases/download/$Tun2SocksVersion"
$Tun2SocksZipFileName = "tun2socks-windows-$Tun2SocksArch.zip"
$Tun2SocksZipFile = Join-Path $Scratch $Tun2SocksZipFileName
Invoke-WebRequest -Uri "$Tun2SocksBaseUrl/$Tun2SocksZipFileName" -OutFile $Tun2SocksZipFile -ErrorAction Stop
Expand-Archive $Tun2SocksZipFile -Destination $Scratch -Force
Move-Item (Join-Path $Scratch "tun2socks-windows-$Tun2SocksArch.exe") (Join-Path $Destination "tun2socks.exe") -Force
