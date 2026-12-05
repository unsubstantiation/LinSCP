# Runs the two shipped automation clients against a running window.
#
# The channel is only reachable while the window runs, so this launches the
# packaged executable into a disposable configuration directory, waits for it to
# publish `.instance-ipc`, and then speaks to it twice: once with
# `automation/LinSCP.Automation.psm1` and once with the .NET client in
# `automation/LinscpAutomationClient.cs`, which is compiled here because source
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
if (-not $Module) { $Module = Join-Path $repo 'automation/LinSCP.Automation.psm1' }
if (-not $Client) { $Client = Join-Path $repo 'automation/LinscpAutomationClient.cs' }

$root = Join-Path $env:RUNNER_TEMP ('linscp-automation-' + [guid]::NewGuid().ToString('N'))
$appDir = Join-Path $root 'application directory'
$configDir = Join-Path $root 'configuration'
$workingDir = Join-Path $root 'unrelated working directory'
New-Item -ItemType Directory -Force -Path $appDir, $configDir, $workingDir | Out-Null

$exe = Join-Path $appDir 'linscp-gui.exe'
Copy-Item -LiteralPath $Binary -Destination $exe
$env:LINSCP_CONFIG_DIR = $configDir
$env:USERPROFILE = $workingDir
$env:APPDATA = Join-Path $root 'appdata'
New-Item -ItemType Directory -Force -Path $env:APPDATA | Out-Null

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
    $reply = Invoke-LinScpRequest -ConfigDir $configDir -Method 'GET' -Path '/api/status'
    if ($reply.Status -ne 200) {
        throw "The PowerShell module reached /api/status and it answered $($reply.Status)."
    }
    if ($null -eq $reply.Payload) {
        throw 'The PowerShell module received an empty payload.'
    }
    Write-Output "::notice::the PowerShell module reached /api/status and read a payload"

    # A /api/ path outside the API is refused by the client before any socket is
    # opened; assert the guard here so the refusal stays a property of the file.
    $refused = $false
    try {
        Invoke-LinScpRequest -ConfigDir $configDir -Method 'GET' -Path '/etc/passwd' | Out-Null
    } catch {
        $refused = $true
    }
    if (-not $refused) { throw 'The PowerShell module accepted a path outside /api/.' }

    # Compile and run the .NET client in a throwaway console project. The file is
    # copied verbatim, so a client that does not build fails here.
    $project = Join-Path $root 'dotnet client'
    New-Item -ItemType Directory -Force -Path $project | Out-Null
    Copy-Item -LiteralPath $Client -Destination (Join-Path $project 'LinscpAutomationClient.cs')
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
using LinScp.Automation;

public static class Program
{
    public static int Main(string[] args)
    {
        var reply = AutomationClient.Send(args[0], "GET", "/api/status");
        Console.WriteLine("status=" + reply.Status);
        Console.WriteLine("bytes=" + reply.PayloadJson.Length);
        return reply.Status == 200 && reply.PayloadJson.Length > 0 ? 0 : 1;
    }
}
'@ | Set-Content -LiteralPath (Join-Path $project 'Program.cs') -Encoding utf8

    & dotnet run --project $project --configuration Release -- $configDir
    if ($LASTEXITCODE -ne 0) {
        throw "The .NET client did not reach /api/status (dotnet exited $LASTEXITCODE)."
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
