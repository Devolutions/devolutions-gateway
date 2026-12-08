#!/bin/env pwsh

param(
	[Parameter(Mandatory=$true)]
	[ValidateSet('devolutions-gateway', 'devolutions-agent', 'jetsocat')]
	[string] $Package,

	[Parameter(Mandatory=$true)]
	[ValidateSet('aws-lc-rs', 'ring')]
	[string] $UnwantedDependency,

	[Parameter(Mandatory=$true)]
	[ValidateSet('x86_64-unknown-linux-gnu', 'x86_64-pc-windows-msvc')]
	[string] $Target
)

$ErrorActionPreference = "Stop"

$tree = cargo tree --locked -p "$Package" --target "$Target" -e normal,build --prefix none -f '{p}'
if ($LASTEXITCODE -ne 0) {
	throw "Could not resolve the dependency tree for $Package on $Target"
}

$result = @($tree) -cmatch "^$([regex]::Escape($UnwantedDependency)) v"

if (-not $result) {
	Write-Host "$UnwantedDependency is nowhere to be found in the dependency tree of $Package crate"
} else {
	throw "$UnwantedDependency was found in the dependency tree of $Package crate"
}
