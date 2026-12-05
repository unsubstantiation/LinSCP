<#
.SYNOPSIS
    Drive a running SSHBoss instance from PowerShell.

.DESCRIPTION
    SSHBoss ships as one native application: there is no command line to script.
    What it does have is an authenticated loopback channel that the running
    window publishes for the length of its run, and this module speaks it.

    The protocol is three steps and needs nothing built from this repository:

      1. read <config dir>/.instance-ipc, which holds "<loopback addr> <64-hex
         token>" and is created owner-only while the application runs;
      2. connect to that address and send one line:
             REQUEST <token> <base64(utf8 envelope)>
         where the envelope is {"method":"GET|POST","path":"/api/...","body":...};
      3. read one line back, "OK <status> <base64(utf8 payload)>", and decode
         the payload.

    The channel carries the same envelopes the window itself sends, so it
    reaches what the page reaches - no more. It is not a second API and it does
    not carry privileges: a route that withholds a stored secret from the page
    withholds it here too.

.NOTES
    This file has not been executed: the workspace that wrote it has neither
    pwsh nor the application. The transport it speaks is covered by Rust cases
    in crates/sshboss-platform and the envelope rules by a case in
    crates/sshboss-service; treat the wrapper as unverified until a run says
    otherwise.
#>

function Get-SshBossEndpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $ConfigDir
    )

    $path = Join-Path -Path $ConfigDir -ChildPath '.instance-ipc'
    if (-not (Test-Path -LiteralPath $path)) {
        throw 'SSHBoss is not running for this configuration directory.'
    }
    $record = (Get-Content -LiteralPath $path -Raw).Trim()
    $parts = $record -split '\s+'
    if ($parts.Count -lt 2 -or $parts[1].Length -ne 64) {
        throw 'The endpoint record is not one this client can use.'
    }
    [pscustomobject]@{
        Address = $parts[0]
        Token   = $parts[1]
    }
}

function Invoke-SshBossRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $ConfigDir,

        [Parameter(Mandatory)]
        [ValidateSet('GET', 'POST')]
        [string] $Method,

        [Parameter(Mandatory)]
        [string] $Path,

        $Body = $null
    )

    if (-not $Path.StartsWith('/api/')) {
        throw 'Automation requests address the local API only (/api/...).'
    }

    $endpoint = Get-SshBossEndpoint -ConfigDir $ConfigDir
    $parts = $endpoint.Address.Split(':')
    $hostPart = $parts[0]
    $portPart = [int] $parts[1]
    if ($hostPart -ne '127.0.0.1' -and $hostPart -ne '::1') {
        throw 'The published endpoint is not a loopback address.'
    }

    $envelope = @{ method = $Method; path = $Path; body = $Body } |
        ConvertTo-Json -Depth 64 -Compress
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($envelope))

    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $client.Connect($hostPart, $portPart)
        $stream = $client.GetStream()
        $utf8 = [Text.UTF8Encoding]::new($false)
        $writer = [IO.StreamWriter]::new($stream, $utf8)
        try {
            $writer.NewLine = "`n"
            $writer.WriteLine("REQUEST $($endpoint.Token) $encoded")
            $writer.Flush()

            $reader = [IO.StreamReader]::new($stream, $utf8)
            $statusLine = $reader.ReadLine()
            if ($null -eq $statusLine) {
                # A wrong token is answered with silence, by design: a process
                # that cannot read the endpoint file learns nothing.
                throw 'The instance did not answer; check that the token in the endpoint file is current.'
            }
            if ($statusLine -eq 'ERR unsupported') { throw 'This build has no automation channel.' }
            if ($statusLine -eq 'ERR bad-envelope') { throw 'The instance refused the envelope as unreadable.' }
            # The reply is one line: `OK <status> <base64 payload>`. Base64 never
            # contains a space, so the first two fields are the answer and the
            # third is the whole payload.
            $parts = $statusLine.Split(' ')
            if ($parts.Count -lt 3 -or $parts[0] -ne 'OK') { throw "Unexpected reply: $statusLine" }
            $status = 0
            if (-not [int]::TryParse($parts[1], [ref] $status)) {
                throw "The instance answered with a status this client cannot read: $statusLine"
            }
            $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[2]))
            [pscustomobject]@{
                Status  = $status
                Payload = ($json | ConvertFrom-Json)
            }
        } finally {
            $writer.Dispose()
        }
    } finally {
        $client.Dispose()
    }
}

Export-ModuleMember -Function Get-SshBossEndpoint, Invoke-SshBossRequest
