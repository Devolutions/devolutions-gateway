param(
    [ValidateSet("Orchestrate", "Stage", "Server", "Signal", "Cleanup")]
    [string] $Action = "Orchestrate",
    [string] $TesterPath,
    [string] $StagedTesterPath,
    [string] $StagingPath,
    [string] $AgentPath,
    [string] $ReadyPath,
    [string] $StopPath,
    [string] $StatusPath,
    [string] $ServerOutputPath,
    [string] $Nonce,
    [string] $ClientSid
)

# Runs one captured package operation through a LocalSystem Agent.
# The client is the account running this script, because the Agent starts the operation in the client's session.

$ErrorActionPreference = "Stop"

if ($Action -eq "Stage") {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class AgentCaptureTesterDirectory
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        internal int Length;
        internal IntPtr SecurityDescriptor;
        internal int InheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateDirectoryW(string path, ref SecurityAttributes securityAttributes);

    public static void Create(string path, byte[] securityDescriptor)
    {
        GCHandle pinnedDescriptor = GCHandle.Alloc(securityDescriptor, GCHandleType.Pinned);
        try
        {
            SecurityAttributes attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = pinnedDescriptor.AddrOfPinnedObject(),
                InheritHandle = 0,
            };
            if (!CreateDirectoryW(path, ref attributes))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }
        finally
        {
            pinnedDescriptor.Free();
        }
    }
}
'@
    # The client reads the readiness file from this directory, so its account gets read access.
    $directorySecurity = [System.Security.AccessControl.DirectorySecurity]::new()
    $directorySecurity.SetSecurityDescriptorSddlForm(
        "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GR;;;$ClientSid)"
    )
    [AgentCaptureTesterDirectory]::Create(
        $StagingPath,
        $directorySecurity.GetSecurityDescriptorBinaryForm()
    )
    if (Get-ChildItem -LiteralPath $StagingPath -Force) {
        throw "The atomically protected staged tester directory was not empty"
    }

    Copy-Item -LiteralPath $TesterPath -Destination $StagedTesterPath
    & icacls.exe $StagedTesterPath /setowner '*S-1-5-18'
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to set the staged tester owner"
    }
    & icacls.exe $StagedTesterPath /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' "*$($ClientSid):(RX)"
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to protect the staged tester executable"
    }
    exit 0
}

if ($Action -eq "Server") {
    try {
        & $StagedTesterPath $AgentPath capture-server $ReadyPath $StopPath $Nonce 2>&1 |
            Out-File -LiteralPath $ServerOutputPath
        $exitCode = $LASTEXITCODE
    } catch {
        $_ | Out-File -LiteralPath $ServerOutputPath -Append
        $exitCode = 1
    } finally {
        # The status file is the completion signal, so it is written last and atomically.
        $temporaryPath = "$StatusPath.tmp"
        [System.IO.File]::WriteAllText($temporaryPath, ([int] $exitCode).ToString([System.Globalization.CultureInfo]::InvariantCulture))
        [System.IO.File]::Move($temporaryPath, $StatusPath)
    }
    exit $exitCode
}

if ($Action -eq "Signal") {
    if (-not (Test-Path -LiteralPath $StopPath)) {
        New-Item -ItemType File -Path $StopPath -ErrorAction Stop | Out-Null
    }
    exit 0
}

if ($Action -eq "Cleanup") {
    for ($attempt = 0; $attempt -lt 20 -and (Test-Path -LiteralPath $StagingPath); $attempt++) {
        try {
            Remove-Item -LiteralPath $StagingPath -Recurse -Force
        } catch {
            if ($attempt -eq 19) {
                throw "Failed to remove $StagingPath after 20 attempts: $_"
            }
            Start-Sleep -Milliseconds 250
        }
    }
    exit 0
}

$workspacePath = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$testerPath = Join-Path $workspacePath "target/debug/agent-policy-tester.exe"
$agentPath = Join-Path $workspacePath "target/debug/devolutions-agent.exe"
$outputPath = Join-Path $PSScriptRoot "agent-policy-tester-capture.out"
$stagingPath = Join-Path $env:ProgramData "dgw-agent-capture-tester-$([guid]::NewGuid().ToString('N'))"
$stagedTesterPath = Join-Path $stagingPath "agent-policy-tester.exe"
$readyPath = Join-Path $stagingPath "capture-ready.json"
$stopPath = Join-Path $stagingPath "capture-stop"
$statusPath = Join-Path $stagingPath "capture-server.status"
$serverOutputPath = Join-Path $stagingPath "capture-server.out"
$nonce = [guid]::NewGuid().ToString("N")
$exitCode = 1
$serverLaunched = $false

try {
    Set-Content -LiteralPath $outputPath -Value ""
    $clientSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($clientSid -ceq 'S-1-5-18') {
        throw "The capture client must be the logged-on account, not LocalSystem"
    }

    $stageOutput = & psexec.exe -accepteula -s pwsh.exe -NoProfile -File $PSCommandPath `
        -Action Stage -TesterPath $testerPath -StagedTesterPath $stagedTesterPath -StagingPath $stagingPath `
        -ClientSid $clientSid 2>&1
    $stageExitCode = $LASTEXITCODE
    $stageOutput | Out-File $outputPath -Append
    if ($stageExitCode -ne 0) {
        throw "LocalSystem tester staging failed with exit code $stageExitCode"
    }

    $serverLaunched = $true
    & psexec.exe -accepteula -s -d pwsh.exe -NoProfile -File $PSCommandPath `
        -Action Server -StagedTesterPath $stagedTesterPath -AgentPath $agentPath -ReadyPath $readyPath `
        -StopPath $stopPath -StatusPath $statusPath -ServerOutputPath $serverOutputPath -Nonce $nonce 2>&1 |
        Out-File $outputPath -Append

    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while (-not (Test-Path -LiteralPath $readyPath)) {
        if (Test-Path -LiteralPath $statusPath) {
            throw "The LocalSystem capture server exited before publishing readiness"
        }
        if ([DateTime]::UtcNow -ge $deadline) {
            throw "Timed out waiting for the LocalSystem capture server readiness"
        }
        Start-Sleep -Milliseconds 100
    }
    $readiness = Get-Content -LiteralPath $readyPath -Raw | ConvertFrom-Json
    if ($readiness.Nonce -cne $nonce) {
        throw "Capture server readiness nonce mismatch"
    }
    if ($readiness.AgentSid -cne 'S-1-5-18') {
        throw "The capture Agent runs as $($readiness.AgentSid), not LocalSystem"
    }

    $clientSession = (Get-Process -Id $PID).SessionId
    $agentSession = (Get-Process -Id $readiness.AgentPid).SessionId
    "Capture client session: $clientSession, account: $clientSid" | Out-File $outputPath -Append
    "Capture Agent session: $agentSession, pipe: $($readiness.PipeName)" | Out-File $outputPath -Append
    "Sessions:" | Out-File $outputPath -Append
    & qwinsta.exe 2>&1 | Out-File $outputPath -Append
    # The Agent authenticates the client executable, which must not sit in a directory others can write.
    # The staged copy lives in the protected directory, unlike the build output.
    if ($agentSession -ne 0 -or $clientSession -eq 0) {
        throw "The Agent runs in session $agentSession and the client in session $clientSession; " +
            "this check would no longer cover a spawn from session 0 into the client's session"
    }

    & $stagedTesterPath $agentPath capture-client $readyPath $nonce 2>&1 | Out-File $outputPath -Append
    $exitCode = $LASTEXITCODE
} catch {
    $_ | Out-File $outputPath -Append
    $exitCode = 1
} finally {
    if ($serverLaunched) {
        & psexec.exe -accepteula -s pwsh.exe -NoProfile -File $PSCommandPath -Action Signal -StopPath $stopPath 2>&1 |
            Out-File $outputPath -Append
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        while (-not (Test-Path -LiteralPath $statusPath) -and [DateTime]::UtcNow -lt $deadline) {
            Start-Sleep -Milliseconds 100
        }
        if (Test-Path -LiteralPath $serverOutputPath) {
            Get-Content -LiteralPath $serverOutputPath | Out-File $outputPath -Append
        }
        if (-not (Test-Path -LiteralPath $statusPath)) {
            "Timed out waiting for the LocalSystem capture server shutdown" | Out-File $outputPath -Append
            $exitCode = 1
        } elseif ((Get-Content -LiteralPath $statusPath -Raw) -ne "0" -and $exitCode -eq 0) {
            $exitCode = 1
        }
    }

    $cleanupOutput = & psexec.exe -accepteula -s pwsh.exe -NoProfile -File $PSCommandPath `
        -Action Cleanup -StagingPath $stagingPath 2>&1
    $cleanupExitCode = $LASTEXITCODE
    $cleanupOutput | Out-File $outputPath -Append
    if ($cleanupExitCode -ne 0 -and $exitCode -eq 0) {
        $exitCode = $cleanupExitCode
    }
}

exit $exitCode
