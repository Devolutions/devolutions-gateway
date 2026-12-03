param(
    [ValidateSet("Orchestrate", "Server")]
    [string] $Action = "Orchestrate",
    [string] $StagedTesterPath,
    [string] $AgentPath,
    [string] $ReadyPath,
    [string] $StopPath,
    [string] $StatusPath,
    [string] $ServerOutputPath,
    [string] $Nonce
)

# Runs one captured package operation through a LocalSystem Agent.
# The client is the account running this script, because the Agent starts the operation in the client's session.

$ErrorActionPreference = "Stop"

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
$stageScriptPath = Join-Path $PSScriptRoot "run-unelevated.ps1"
$exitCode = 1
$serverLaunched = $false

try {
    Set-Content -LiteralPath $outputPath -Value ""
    $clientSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($clientSid -ceq 'S-1-5-18') {
        throw "The capture client must be the logged-on account, not LocalSystem"
    }

    # The staging directory is readable by Users, so the client account can read the readiness file and run the staged tester.
    $stageOutput = & psexec.exe -accepteula -s pwsh.exe -NoProfile -File $stageScriptPath `
        -Action Stage -TesterPath $testerPath -StagedTesterPath $stagedTesterPath -StagingPath $stagingPath 2>&1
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
    # The check covers a spawn from session 0 into the client's session, so both sessions are asserted.
    if ($agentSession -ne 0 -or $clientSession -eq 0) {
        throw "The Agent runs in session $agentSession and the client in session $clientSession; " +
            "this check would no longer cover a spawn from session 0 into the client's session"
    }

    # The Agent rejects a client executable under a directory that others can write, so the client runs from the staged copy.
    & $stagedTesterPath $agentPath capture-client $readyPath $nonce 2>&1 | Out-File $outputPath -Append
    $exitCode = $LASTEXITCODE
} catch {
    $_ | Out-File $outputPath -Append
    $exitCode = 1
} finally {
    if ($serverLaunched) {
        & psexec.exe -accepteula -s pwsh.exe -NoProfile -File $stageScriptPath -Action Signal -StopPath $stopPath 2>&1 |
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

    $cleanupOutput = & psexec.exe -accepteula -s pwsh.exe -NoProfile -File $stageScriptPath `
        -Action Cleanup -StagingPath $stagingPath 2>&1
    $cleanupExitCode = $LASTEXITCODE
    $cleanupOutput | Out-File $outputPath -Append
    if ($cleanupExitCode -ne 0 -and $exitCode -eq 0) {
        $exitCode = $cleanupExitCode
    }
}

exit $exitCode
