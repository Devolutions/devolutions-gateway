#!/usr/bin/env pwsh

param(
	[Parameter(Mandatory=$true)]
	[ValidateSet('win', 'linux', 'osx')]
	[string] $Platform,

	[Parameter(Mandatory=$true)]
	[ValidateSet('x64', 'arm64')]
	[string] $Architecture,

	[string] $Version = "0.12.0"
)

$ErrorActionPreference = "Stop"

$Arch = @{'x64'='x86_64'; 'arm64'='aarch64'}[$Architecture]
$downloadFolder = Join-Path ([System.IO.Path]::GetTempPath()) ([System.Guid]::NewGuid())
New-Item -ItemType Directory -Path $downloadFolder | Out-Null

# Retries every failure because the release CDN fails in ways that are hard to classify (DNS errors, 5xx, and a
# non-standard "618 jwt:expired" for an expired download token); each retry follows a fresh redirect and token.
function Invoke-WebRequestWithRetry {
	param([hashtable]$Parameters, [int]$MaxAttempts = 5)

	for ($attempt = 1; $true; $attempt++) {
		try {
			return Invoke-WebRequest @Parameters
		} catch {
			if ($attempt -ge $MaxAttempts) {
				throw
			}
			$delay = 5 * [Math]::Pow(2, $attempt - 1)
			Write-Warning "Request to $($Parameters.Uri) failed on attempt ${attempt}, retrying in ${delay}s: $_"
			Start-Sleep -Seconds $delay
		}
	}
}

function Get-ExpectedChecksum {
	param([string]$ChecksumUrl)

	$response = Invoke-WebRequestWithRetry @{ Uri = $ChecksumUrl; UseBasicParsing = $true }
	# Convert byte array to string if needed.
	$checksumText = if ($response.Content -is [byte[]]) {
		[System.Text.Encoding]::UTF8.GetString($response.Content)
	} else {
		$response.Content
	}
	# The .sha256 file format is: <hash>  <filename>
	$expectedHash = ($checksumText -split '\s+')[0].Trim().ToUpper()
	return $expectedHash
}

function Test-FileChecksum {
	param([string]$FilePath, [string]$ExpectedHash)

	$actualHash = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToUpper()
	if ($actualHash -ne $ExpectedHash) {
		throw "Checksum verification failed. Expected: $ExpectedHash, Actual: $actualHash"
	}
	Write-Host "Checksum verified: $actualHash"
}

try
{
	if ($Platform -eq "win") {
		$Archive = "sccache-v${Version}-${Arch}-pc-windows-msvc"
		$ArchiveFile = "${Archive}.zip"
		$Url = "https://github.com/mozilla/sccache/releases/download/v${Version}/${ArchiveFile}"
		$ChecksumUrl = "${Url}.sha256"
		$DownloadPath = Join-Path $downloadFolder $ArchiveFile

		Write-Host "Downloading sccache from $Url"
		Invoke-WebRequestWithRetry @{ Uri = $Url; OutFile = $DownloadPath }

		Write-Host "Verifying checksum"
		$expectedHash = Get-ExpectedChecksum -ChecksumUrl $ChecksumUrl
		Test-FileChecksum -FilePath $DownloadPath -ExpectedHash $expectedHash

		# Install to RUNNER_TOOL_CACHE so the binary persists across steps.
		$installFolder = Join-Path $Env:RUNNER_TOOL_CACHE "sccache" $Version $Arch
		New-Item -ItemType Directory -Path $installFolder -Force | Out-Null
		Expand-Archive -Path $DownloadPath -DestinationPath $installFolder -Force
		$binFolder = Join-Path $installFolder $Archive
		Write-Output $binFolder | Out-File -FilePath $Env:GITHUB_PATH -Encoding utf8 -Append
		# GITHUB_PATH applies from the next step; the caller may run sccache in this one.
		$Env:PATH = $binFolder + [System.IO.Path]::PathSeparator + $Env:PATH
	} else {
		$Suffix = @{'linux'='unknown-linux-musl'; 'osx'='apple-darwin'}[$Platform]
		$Archive = "sccache-v${Version}-${Arch}-${Suffix}"
		$ArchiveFile = "${Archive}.tar.gz"
		$Url = "https://github.com/mozilla/sccache/releases/download/v${Version}/${ArchiveFile}"
		$ChecksumUrl = "${Url}.sha256"
		$DownloadPath = Join-Path $downloadFolder $ArchiveFile

		Write-Host "Downloading sccache from $Url"
		Invoke-WebRequestWithRetry @{ Uri = $Url; OutFile = $DownloadPath }

		Write-Host "Verifying checksum"
		$expectedHash = Get-ExpectedChecksum -ChecksumUrl $ChecksumUrl
		Test-FileChecksum -FilePath $DownloadPath -ExpectedHash $expectedHash

		tar -xzf $DownloadPath -C /usr/local/bin --strip-components=1 "${Archive}/sccache"
		if ($LASTEXITCODE -ne 0) {
			throw "tar extraction failed with exit code $LASTEXITCODE"
		}

		chmod +x /usr/local/bin/sccache
		if ($LASTEXITCODE -ne 0) {
			throw "chmod failed with exit code $LASTEXITCODE"
		}
	}

	Write-Host "sccache installed successfully"
}
catch
{
	throw
}
finally
{
	# Clean up the download folder (not the install folder on Windows).
	Remove-Item -Path $downloadFolder -Recurse -Force -ErrorAction SilentlyContinue
}
