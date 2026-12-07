#!/bin/env pwsh

param(
	[Parameter(Mandatory=$true)]
	[ValidateSet('devolutions-gateway', 'jetsocat')]
	[string] $Package,

	[Parameter(Mandatory=$true)]
	[ValidateSet('x86_64-unknown-linux-gnu', 'x86_64-pc-windows-msvc')]
	[string] $Target
)

$ErrorActionPreference = "Stop"

$tree = cargo tree --locked -p $Package --target $Target -e normal,build --prefix none -f '{p}|{f}'
if ($LASTEXITCODE -ne 0) {
	throw "Could not resolve the dependency tree for $Package on $Target"
}

$rustls = @($tree) -cmatch '^rustls v' -cnotmatch ' \(\*\)$'
if (-not $rustls) {
	throw "Rustls is missing from the dependency tree for $Package on $Target"
}

foreach ($entry in $rustls) {
	$crate, $features = $entry -split '\|', 2
	$enabled = $features -split ','
	if ('aws-lc-rs' -cnotin $enabled -or 'ring' -cin $enabled) {
		throw "Expected AWS-LC without the ring provider for $Package on $Target; found $crate with $features"
	}
}

Write-Host "Rustls uses AWS-LC without the ring provider for $Package on $Target"
