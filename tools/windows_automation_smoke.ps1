# Runs the two shipped automation clients against a running window.
#
# The channel is only reachable while the window runs, so this launches the
# packaged executable into a disposable configuration directory, waits for it to
# publish `.instance-ipc`, and then speaks to it twice: once with
# `automation/SSHBoss.Automation.psm1` and once with the .NET client in
# `automation/SshbossAutomationClient.cs`, which is compiled here because source
# that has never been built is not a client.
#
# Both clients are unmodified copies of what ships; the only thing this script
# adds is the caller.
param(
    [Parameter(Mandatory = $true)][string]$Binary,
    [string]$Module = '',
    [string]$Client = '',
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not $Module) { $Module = Join-Path $repo 'automation/SSHBoss.Automation.psm1' }
if (-not $Client) { $Client = Join-Path $repo 'automation/SshbossAutomationClient.cs' }

$root = Join-Path $env:RUNNER_TEMP ('sshboss-automation-' + [guid]::NewGuid().ToString('N'))
$appDir = Join-Path $root 'application directory'
$configDir = Join-Path $root 'configuration'
$workingDir = Join-Path $root 'unrelated working directory'
New-Item -ItemType Directory -Force -Path $appDir, $configDir, $workingDir | Out-Null

$exe = Join-Path $appDir 'sshboss-gui.exe'
Copy-Item -LiteralPath $Binary -Destination $exe
$env:SSHBOSS_CONFIG_DIR = $configDir
$env:USERPROFILE = $workingDir
$env:APPDATA = Join-Path $root 'appdata'
New-Item -ItemType Directory -Force -Path $env:APPDATA | Out-Null

function Format-Reply {
    # A red run has to say what the service said. The window's answers carry their
    # reason in the payload, and the step log that would show it is on a blob host
    # an annotation reader cannot open - run 47480044437 failed here and reported
    # only that the step exited 1.
    param($Reply)
    $text = '<unreadable payload>'
    try { $text = $Reply.Payload | ConvertTo-Json -Compress -Depth 8 } catch { }
    return "status $($Reply.Status): $text"
}

function Get-ServicePayload {
    # The channel answers the `{status, payload}` object the page receives, not
    # the route's own payload (docs/automation-channel.md). Reading a field
    # straight off the envelope is how run 47524417743 failed: `/api/vault/unlock`
    # answered 200 and the harness still reported a refusal, because `success`
    # is one level below the field it looked at.
    param($Reply)
    if ($null -eq $Reply.Payload) {
        throw "The client received an empty payload: $(Format-Reply $Reply)"
    }
    if ($null -eq $Reply.Payload.PSObject.Properties['payload']) {
        throw "The reply carried no payload member: $(Format-Reply $Reply)"
    }
    return $Reply.Payload.payload
}

function Invoke-WhenReady {
    # "Configuration is busy; try again." is the service's answer while it is
    # loading or migrating its own configuration, which outlasts the endpoint
    # file by a moment on a cold start. That is an invitation rather than a
    # verdict, so it is retried against a deadline; every other answer, including
    # another 503, is returned for the caller to report.
    param([scriptblock] $Call, [int] $Seconds = 60)
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ($true) {
        $reply = & $Call
        if ($reply.Status -ne 503) { return $reply }
        $text = ''
        try { $text = $reply.Payload | ConvertTo-Json -Compress -Depth 8 } catch { }
        if ($text -notmatch '(?i)busy|try again') { return $reply }
        if ([DateTime]::UtcNow -gt $deadline) { return $reply }
        Start-Sleep -Milliseconds 500
    }
}

$endpointFile = Join-Path $configDir '.instance-ipc'
$app = $null
try {
    $app = Start-Process -FilePath $exe -WorkingDirectory $workingDir -PassThru
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while (-not (Test-Path -LiteralPath $endpointFile)) {
        if ($app.HasExited) {
            throw "The window exited before it published an endpoint (exit $($app.ExitCode))."
        }
        if ([DateTime]::UtcNow -gt $deadline) {
            throw "The window did not publish '$endpointFile' within $TimeoutSeconds seconds."
        }
        Start-Sleep -Milliseconds 250
    }

    # The record is written before the listener accepts. A refusal that is not
    # the token's fault (ERR unsupported, ERR bad-envelope) still surfaces as
    # itself, so this pause is short on purpose.
    Start-Sleep -Milliseconds 500

    Import-Module $Module -Force
    $reply = Invoke-WhenReady { Invoke-SshBossRequest -ConfigDir $configDir -Method 'GET' -Path '/api/status' }
    if ($reply.Status -ne 200) {
        throw "The PowerShell module reached /api/status and it answered $(Format-Reply $reply)."
    }
    $statusPayload = Get-ServicePayload $reply
    if ($null -eq $statusPayload) {
        throw 'The PowerShell module received an empty payload.'
    }
    Write-Output "::notice::the PowerShell module reached /api/status and read a payload"

    # A read proves the channel; a write proves the envelope. The vault is set up
    # by this call because the window started with an empty configuration
    # directory, so the .NET client below can read the state it produced.
    $setup = Invoke-WhenReady {
        Invoke-SshBossRequest -ConfigDir $configDir -Method 'POST' -Path '/api/vault/unlock' `
            -Body @{ password = 'automation smoke vault password' }
    }
    if ($setup.Status -ne 200 -or -not (Get-ServicePayload $setup).success) {
        throw "The PowerShell module could not set up the vault: $(Format-Reply $setup)."
    }
    Write-Output '::notice::the PowerShell module carried a state-changing POST and the vault was set up'

    # A /api/ path outside the API is refused by the client before any socket is
    # opened; assert the guard here so the refusal stays a property of the file.
    $refused = $false
    try {
        Invoke-SshBossRequest -ConfigDir $configDir -Method 'GET' -Path '/etc/passwd' | Out-Null
    } catch {
        $refused = $true
    }
    if (-not $refused) { throw 'The PowerShell module accepted a path outside /api/.' }

    # Compile and run the .NET client in a throwaway console project. The file is
    # copied verbatim, so a client that does not build fails here.
    $project = Join-Path $root 'dotnet client'
    New-Item -ItemType Directory -Force -Path $project | Out-Null
    Copy-Item -LiteralPath $Client -Destination (Join-Path $project 'SshbossAutomationClient.cs')
    @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
</Project>
'@ | Set-Content -LiteralPath (Join-Path $project 'automation-client.csproj') -Encoding utf8

    @'
using System;
using System.Text.Json;
using SshBoss.Automation;

public static class Program
{
    public static int Main(string[] args)
    {
        var status = AutomationClient.Send(args[0], "GET", "/api/status");
        Console.WriteLine("status=" + status.Status);
        if (status.Status != 200 || status.PayloadJson.Length == 0) { return 1; }

        // The vault was set up through the other client a moment ago. Reading
        // that state here is what makes this a second client rather than a
        // second copy of the same call.
        var vault = AutomationClient.Send(args[0], "GET", "/api/vault/status");
        using var document = JsonDocument.Parse(vault.PayloadJson);
        // The envelope is the `{status, payload}` object the page receives
        // (docs/automation-channel.md). A reply without that member is a
        // protocol change, not a vault in an unexpected state, so say which.
        if (!document.RootElement.TryGetProperty("payload", out var payload)) {
            Console.WriteLine("envelope=" + vault.PayloadJson);
            return 1;
        }
        var state = payload.TryGetProperty("vault", out var value) ? value.GetString() : null;
        Console.WriteLine("vault=" + state);
        if (state != "unlocked") { Console.WriteLine("payload=" + payload.GetRawText()); return 1; }
        return 0;

    }
}
'@ | Set-Content -LiteralPath (Join-Path $project 'Program.cs') -Encoding utf8

    & dotnet run --project $project --configuration Release -- $configDir
    if ($LASTEXITCODE -ne 0) {
        # The program writes `status=` and `vault=` before it decides, and those
        # two lines are the difference between a client that could not connect and
        # a vault that was in a state the harness did not expect.
        throw "The .NET client exited $LASTEXITCODE without seeing the vault it expected; see the status= and vault= lines above."
    }
    Write-Output '::notice::the .NET client compiled and reached /api/status'
}
finally {
    if ($null -ne $app -and -not $app.HasExited) {
        $app.CloseMainWindow() | Out-Null
        if (-not $app.WaitForExit(15000)) { $app.Kill() }
    }
    if ($null -ne $app) { $app.Dispose() }
}
