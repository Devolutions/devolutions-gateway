<#
.SYNOPSIS
Runs an elevated Chocolatey plan of the package broker as LocalSystem in session 0 and checks what its package script sees.

.DESCRIPTION
Prepares the runner, then runs the ignored test `local_system_runs_an_elevated_chocolatey_plan_in_session_0` as LocalSystem through PsExec.

The preparation sets `BROKER_E2E_USER_VARIABLE` and a user module folder in the runner user's `HKCU\Environment`.
It limits the runner's machine module folders to administrators, as the broker requires of every folder an elevated Chocolatey run loads modules from.
It publishes a probe package, whose script reports its identity, session, `TEMP`, that variable and whether that module is available, in a folder source only administrators can write.
The probe's script also installs a second package through a nested Chocolatey run, whose script reports the cache folder that run uses.
It then installs the probe as the runner user, which must see the variable and the module, so the test's checks can fail.

As LocalSystem, Chocolatey deletes `NuGetScratch` from the machine `TEMP` at the end of every run, after clearing the attributes of every file below it, through any junction.
The runner user plants such a junction to a read-only file: a LocalSystem Chocolatey run outside the broker must clear the file's attribute, and the broker's run must leave it.
The broker's run must also delete the junction rather than rename it, and leave `NuGetScratch` and `x` there as folders only administrators can change; `NuGetScratch` is still there because the broker keeps it open while Chocolatey tries to delete it.
A nested Chocolatey run as LocalSystem downloads into `chocolatey` there, so the runner user plants that folder for users to change, and the broker's run must leave it as a folder only administrators can change too.
A second plan of the same broker process must secure the folders again, and its Chocolatey run must still succeed.

Changing machine ACLs and Chocolatey sources is only allowed on a disposable GitHub-hosted runner.
#>

$ErrorActionPreference = 'Stop'

if ($Env:GITHUB_ACTIONS -ne 'true' -or $Env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'this script changes machine ACLs and Chocolatey sources, so it runs only on a GitHub-hosted runner'
}

function Invoke-Checked {
    param([string] $What, [scriptblock] $Command)

    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$What failed with exit code $LASTEXITCODE"
    }
}

$testName = 'executor::windows::tests::local_system_runs_an_elevated_chocolatey_plan_in_session_0'
$packageId = 'brokere2eprobe'
$nestedId = 'brokere2enested'
$sourceName = 'broker-e2e'
$userValue = 'set-by-the-requester'
$work = Join-Path $Env:RUNNER_TEMP 'broker-local-system-chocolatey'
$userModules = Join-Path $work 'user-modules'
$probe = Join-Path $work 'probe'
$nested = Join-Path $work 'nested'
$packageSource = Join-Path $Env:ProgramData 'broker-e2e-packages'
# Only SYSTEM and Administrators change these folders, and users read them.
$adminOnly = @('/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX')

$artifacts = cargo test --locked -p now-package-broker --lib --no-run --message-format=json
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
$testExe = $artifacts |
    ForEach-Object { ConvertFrom-Json -InputObject $_ } |
    Where-Object { $_.reason -eq 'compiler-artifact' -and $_.profile.test -and $_.executable } |
    Select-Object -ExpandProperty executable -Last 1
if (-not $testExe) {
    throw 'cargo did not report the now-package-broker test executable'
}
$testExe = [System.IO.Path]::GetFullPath($testExe)

$previousVariable = [Environment]::GetEnvironmentVariable('BROKER_E2E_USER_VARIABLE', 'User')
$previousModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'User')
try {
    New-Item -ItemType Directory -Force -Path (Join-Path $userModules 'BrokerE2EMarker'), (Join-Path $probe 'tools'), (Join-Path $nested 'tools') | Out-Null
    Set-Content -Path (Join-Path $userModules 'BrokerE2EMarker\BrokerE2EMarker.psm1') -Value 'function Get-BrokerE2EMarker { "marker" }'
    [Environment]::SetEnvironmentVariable('BROKER_E2E_USER_VARIABLE', $userValue, 'User')
    [Environment]::SetEnvironmentVariable('PSModulePath', $userModules, 'User')

    # The runner image lets users change some of its module folders, and lists `C:\Modules` in the machine `PSModulePath`.
    Invoke-Checked 'resetting the Windows PowerShell module folder ACLs' {
        icacls (Join-Path $Env:ProgramFiles 'WindowsPowerShell\Modules\*') /reset /T /C /Q
    }
    if (Test-Path -Path 'C:\Modules') {
        Invoke-Checked 'resetting the C:\Modules ACL' { icacls 'C:\Modules' /reset /Q }
        Invoke-Checked 'limiting C:\Modules to administrators' { icacls 'C:\Modules' @adminOnly /Q }
        Invoke-Checked 'resetting the ACLs under C:\Modules' { icacls 'C:\Modules\*' /reset /T /C /Q }
    }

    New-Item -ItemType Directory -Force -Path $packageSource | Out-Null
    Invoke-Checked 'limiting the package source to administrators' { icacls $packageSource @adminOnly /Q }
    foreach ($package in @(
            @{ Id = $packageId; Folder = $probe; Description = 'Reports the identity and environment its install script sees.' }
            @{ Id = $nestedId; Folder = $nested; Description = 'Reports the cache folder of the Chocolatey run that installs it.' }
        )) {
        Set-Content -Path (Join-Path $package.Folder "$($package.Id).nuspec") -Value @(
            '<?xml version="1.0"?>'
            '<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">'
            '  <metadata>'
            "    <id>$($package.Id)</id>"
            '    <version>1.0.0</version>'
            "    <title>$($package.Id)</title>"
            '    <authors>Devolutions</authors>'
            "    <description>$($package.Description)</description>"
            '  </metadata>'
            '  <files><file src="tools\**" target="tools" /></files>'
            '</package>'
        )
    }
    # Chocolatey sets a package script's `TEMP` to the cache folder of the run.
    Set-Content -Path (Join-Path $nested 'tools\chocolateyInstall.ps1') -Value 'Write-Host "BROKER_E2E nested-temp=$env:TEMP"'
    Set-Content -Path (Join-Path $probe 'tools\chocolateyInstall.ps1') -Value @(
        'function Write-Report($Key, $Value) { Write-Host "BROKER_E2E $Key=$Value" }'
        'Write-Report identity ([Security.Principal.WindowsIdentity]::GetCurrent().Name)'
        'Write-Report session ([Diagnostics.Process]::GetCurrentProcess().SessionId)'
        'Write-Report user-variable $env:BROKER_E2E_USER_VARIABLE'
        'Write-Report user-module ([bool](Get-Module -ListAvailable BrokerE2EMarker))'
        'Write-Report temp $env:TEMP'
        '$created = Join-Path $env:TEMP "broker-e2e-owner-$PID"'
        'New-Item -ItemType File -Path $created -Force | Out-Null'
        'Write-Report created-owner ([IO.File]::GetAccessControl($created).GetOwner([Security.Principal.SecurityIdentifier]).Value)'
        'Remove-Item $created'
        ('& "$env:ChocolateyInstall\choco.exe" install {0} --source {1} -y --no-progress --force' -f $nestedId, $sourceName)
        'if ($LASTEXITCODE -ne 0) { throw "the nested Chocolatey run failed with exit code $LASTEXITCODE" }'
        'Update-SessionEnvironment'
        'Write-Report refreshed-user-variable $env:BROKER_E2E_USER_VARIABLE'
        'Write-Report refreshed-temp $env:TEMP'
    )
    Invoke-Checked 'packing the probe package' {
        choco pack (Join-Path $probe "$packageId.nuspec") --output-directory $packageSource
    }
    Invoke-Checked 'packing the nested package' {
        choco pack (Join-Path $nested "$nestedId.nuspec") --output-directory $packageSource
    }
    Invoke-Checked 'registering the probe source' {
        choco source add --name=$sourceName --source=$packageSource --priority=1
    }

    # The runner user is not LocalSystem, so its Chocolatey run sees the variable and the module.
    $control = choco install $packageId --source $sourceName -y --no-progress --force 2>&1 | Out-String
    $controlExit = $LASTEXITCODE
    $control
    if ($controlExit -ne 0) {
        throw "the control install failed with exit code $controlExit"
    }
    foreach ($expected in "BROKER_E2E user-variable=$userValue", 'BROKER_E2E user-module=True') {
        if (-not $control.Contains($expected)) {
            throw "the control install did not report '$expected', so the LocalSystem checks could not fail"
        }
    }
    Invoke-Checked 'uninstalling the control install' { choco uninstall $packageId $nestedId -y --no-progress }

    $machineTemp = [Environment]::ExpandEnvironmentVariables([Environment]::GetEnvironmentVariable('TEMP', 'Machine'))
    $scratch = Join-Path $machineTemp 'NuGetScratch'
    $junctionTarget = Join-Path $work 'junction-target'
    $targetFile = Join-Path $junctionTarget 'kept.txt'
    function Set-ScratchJunction {
        $existing = Get-Item -LiteralPath $scratch -Force -ErrorAction SilentlyContinue
        if ($existing.LinkType) {
            $existing.Delete()
        } elseif ($existing) {
            Remove-Item -LiteralPath $scratch -Recurse -Force
        }
        New-Item -ItemType Directory -Force -Path $junctionTarget | Out-Null
        if (Test-Path -LiteralPath $targetFile) {
            Set-ItemProperty -LiteralPath $targetFile -Name IsReadOnly -Value $false
        }
        Set-Content -LiteralPath $targetFile -Value 'kept'
        Set-ItemProperty -LiteralPath $targetFile -Name IsReadOnly -Value $true
        New-Item -ItemType Junction -Path $scratch -Target $junctionTarget | Out-Null
    }

    Set-ScratchJunction
    Invoke-Checked 'running Chocolatey as LocalSystem outside the broker' {
        psexec -accepteula -nobanner -s (Get-Command choco).Source source list --limit-output
    }
    if ((Get-Item -LiteralPath $targetFile).IsReadOnly) {
        throw 'a LocalSystem Chocolatey run kept the attribute of a file below a junction at NuGetScratch, so the junction check could not fail'
    }
    Set-ScratchJunction
    $renamedBefore = @(Get-ChildItem -LiteralPath $machineTemp -Filter 'NuGetScratch.untrusted-*' -Force -Name)

    # A cache folder users can change, as a user could create before any LocalSystem Chocolatey run.
    $cache = Join-Path $machineTemp 'chocolatey'
    $existing = Get-Item -LiteralPath $cache -Force -ErrorAction SilentlyContinue
    if ($existing.LinkType) {
        $existing.Delete()
    } elseif ($existing) {
        Remove-Item -LiteralPath $cache -Recurse -Force
    }
    New-Item -ItemType Directory -Path $cache | Out-Null
    Invoke-Checked 'letting users change the planted cache folder' { icacls $cache /grant '*S-1-5-32-545:(OI)(CI)M' /Q }

    # PsExec drops the end of a LocalSystem process's output, so a batch file redirects it on that side.
    # Requiring one passed test keeps a renamed test from matching nothing and passing.
    $outPath = Join-Path $work 'local-system.out'
    $batchPath = Join-Path $work 'local-system.cmd'
    Set-Content -Path $batchPath -Encoding ascii -Value @(
        "@set `"BROKER_E2E_CHOCOLATEY_SOURCE=$sourceName`""
        "@set `"BROKER_E2E_CHOCOLATEY_PACKAGE=$packageId`""
        "@`"$testExe`" --ignored --exact $testName > `"$outPath`" 2>&1"
        '@exit /b %ERRORLEVEL%'
    )
    psexec -accepteula -nobanner -s cmd.exe /c $batchPath
    $exitCode = $LASTEXITCODE
    if (Test-Path -Path $outPath) {
        Get-Content -Path $outPath
    }
    if ($exitCode -ne 0) {
        exit $exitCode
    }
    if (-not (Select-String -Path $outPath -SimpleMatch -Quiet 'test result: ok. 1 passed')) {
        throw 'the LocalSystem Chocolatey test did not run'
    }

    if (-not (Get-Item -LiteralPath $targetFile).IsReadOnly -or (Get-Content -LiteralPath $targetFile) -ne 'kept') {
        throw 'the LocalSystem plan changed a file below the junction the runner user planted at NuGetScratch'
    }
    $renamedAfter = @(Get-ChildItem -LiteralPath $machineTemp -Filter 'NuGetScratch.untrusted-*' -Force -Name)
    if ($renamedAfter | Where-Object { $_ -notin $renamedBefore }) {
        throw 'the LocalSystem plan renamed the junction the runner user planted at NuGetScratch rather than deleting it'
    }
    $administrators = 'S-1-5-18', 'S-1-5-32-544'
    foreach ($name in 'NuGetScratch', 'x', 'chocolatey') {
        $folder = Get-Item -LiteralPath (Join-Path $machineTemp $name) -Force -ErrorAction SilentlyContinue
        if (-not $folder) {
            throw "after the LocalSystem plan, the machine TEMP has no $name, so something deleted it while the broker kept it open"
        }
        $acl = Get-Acl -LiteralPath $folder.FullName
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $grantees = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value })
        # OWNER RIGHTS grants the owner, which must be one of the administrators.
        $others = @($grantees | Where-Object { $_ -notin ($administrators + 'S-1-3-4') })
        if ($folder.LinkType -or -not $folder.PSIsContainer -or $owner -notin $administrators -or -not $acl.AreAccessRulesProtected -or $others) {
            throw "after the LocalSystem plan, $($folder.FullName) is not a folder only administrators can change: $($acl.Sddl)"
        }
    }
} finally {
    [Environment]::SetEnvironmentVariable('BROKER_E2E_USER_VARIABLE', $previousVariable, 'User')
    [Environment]::SetEnvironmentVariable('PSModulePath', $previousModulePath, 'User')
    choco uninstall $packageId $nestedId -y --no-progress | Out-Null
    choco source remove --name=$sourceName | Out-Null
    Remove-Item -Path $packageSource -Recurse -Force -ErrorAction SilentlyContinue
}
