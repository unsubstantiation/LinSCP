<#
.SYNOPSIS
Checks the packaged Windows GUI exposes only its authenticated activation socket.

.DESCRIPTION
Windows counterpart of tools/check_native_listeners.py. It verifies that
  * the activation record in the configuration directory carries a protected
    owner-only DACL and a 127.0.0.1 endpoint with a 64-hex token,
  * the GUI process itself listens only on that loopback port,
  * no process in the GUI tree (including WebView2 children) binds a
    non-loopback address, and
  * unauthenticated HTTP and wrong-token ACTIVATE requests receive no reply.
This is a smoke check of the packaged IPC entry point, not an IPC isolation or
same-user security proof. Run it against a disposable GUI process.
#>
param(
    [Parameter(Mandatory = $true)][int]$ProcessId,
    [Parameter(Mandatory = $true)][string]$ConfigDir
)
$ErrorActionPreference = 'Stop'

function Send-UnauthenticatedProbe([int]$Port, [string]$Request) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.ReceiveTimeout = 3000
        $client.SendTimeout = 3000
        $client.Connect('127.0.0.1', $Port)
        $stream = $client.GetStream()
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($Request)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $client.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
        $buffer = New-Object byte[] 1024
        try {
            $read = $stream.Read($buffer, 0, $buffer.Length)
        } catch [System.IO.IOException] {
            $read = 0 # A reset or timeout is the expected refusal.
        } catch [System.Net.Sockets.SocketException] {
            $read = 0
        }
        if ($read -gt 0) {
            throw "Unauthenticated request received a reply: $([System.Text.Encoding]::ASCII.GetString($buffer, 0, $read))"
        }
    } finally {
        $client.Close()
    }
}

$record = Join-Path $ConfigDir '.instance-ipc'
if (-not (Test-Path -LiteralPath $record)) { throw "No activation record at $record" }
$acl = Get-Acl -LiteralPath $record
if (-not $acl.AreAccessRulesProtected) { throw 'Activation record inherits its DACL' }
$rules = @($acl.Access)
if ($rules.Count -ne 1 -or $rules[0].IsInherited -or $rules[0].AccessControlType -ne 'Allow') {
    throw "Unexpected activation record DACL: $($acl.Sddl)"
}
$principal = $rules[0].IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
if ($principal -ne 'S-1-3-4') { throw "Activation record DACL principal is $principal" }

$content = (Get-Content -LiteralPath $record -Raw).Trim()
$fields = @($content -split '\s+')
if ($fields.Count -ne 2 -or $fields[0] -notlike '127.0.0.1:*' -or $fields[1] -notmatch '^[0-9a-f]{64}$') {
    throw "Unexpected activation record contents: $content"
}
$port = [int]($fields[0].Split(':')[-1])
$token = $fields[1]

# Walk the GUI tree so WebView2 helper processes are included in the audit.
$tree = New-Object System.Collections.Generic.List[int]
$pending = New-Object System.Collections.Generic.Queue[int]
$pending.Enqueue($ProcessId)
while ($pending.Count -gt 0) {
    $current = $pending.Dequeue()
    if ($tree.Contains($current)) { continue }
    $tree.Add($current)
    foreach ($child in (Get-CimInstance Win32_Process -Filter "ParentProcessId=$current" -ErrorAction SilentlyContinue)) {
        $pending.Enqueue([int]$child.ProcessId)
    }
}

$own = @(Get-NetTCPConnection -State Listen -OwningProcess $ProcessId -ErrorAction SilentlyContinue)
if ($own.Count -ne 1 -or $own[0].LocalPort -ne $port -or $own[0].LocalAddress -ne '127.0.0.1') {
    throw "Unexpected GUI listeners: $(($own | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ', ')"
}
foreach ($treePid in $tree) {
    foreach ($listener in @(Get-NetTCPConnection -State Listen -OwningProcess $treePid -ErrorAction SilentlyContinue)) {
        if ($listener.LocalAddress -notin @('127.0.0.1', '::1')) {
            throw "GUI process $treePid listens on a routable address: $($listener.LocalAddress):$($listener.LocalPort)"
        }
    }
}

Send-UnauthenticatedProbe -Port $port -Request "GET /api/status HTTP/1.1`r`nHost: localhost`r`n`r`n"
$wrong = if ($token.StartsWith('0')) { '1' + $token.Substring(1) } else { '0' + $token.Substring(1) }
Send-UnauthenticatedProbe -Port $port -Request "ACTIVATE $wrong c2Z0cDovL2V4YW1wbGUudGVzdA==`n"
Write-Output "GUI process $ProcessId (tree of $($tree.Count)) listens only on 127.0.0.1:$port; unauthenticated HTTP and activation were refused"
