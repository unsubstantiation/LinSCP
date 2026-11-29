# Exercises the packaged native window from a disposable executable directory.
# The working directory is deliberately different from the executable directory.
param([Parameter(Mandatory=$true)][string]$Binary)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:RUNNER_TEMP ('linscp-vault-smoke-' + [guid]::NewGuid().ToString('N'))
$appDir = Join-Path $root 'application directory'
$configDir = Join-Path $root 'configuration'
$workingDir = Join-Path $root 'unrelated working directory'
New-Item -ItemType Directory -Force -Path $appDir, $configDir, $workingDir | Out-Null
$exe = Join-Path $appDir 'linscp-gui.exe'
Copy-Item -LiteralPath $Binary -Destination $exe
$env:LINSCP_CONFIG_DIR = $configDir
$env:APPDATA = Join-Path $root 'appdata'
New-Item -ItemType Directory -Force -Path $env:APPDATA | Out-Null
$vault = Join-Path $appDir 'linscp.dat'
$lock = "$vault.lock"
$directoryBefore = (Get-Acl -LiteralPath $appDir).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
$shell = New-Object -ComObject WScript.Shell
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class LinScpSmokeWin32 {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
'@
$app = $null
function Wait-Condition([string]$message, [scriptblock]$condition, [int]$seconds = 90) {
    $until = [DateTime]::UtcNow.AddSeconds($seconds)
    while ([DateTime]::UtcNow -lt $until) {
        if ($null -ne $script:app) { $script:app.Refresh(); if ($script:app.HasExited) { throw "GUI exited while waiting for $message (exit $($script:app.ExitCode))" } }
        if (& $condition) { return }
        Start-Sleep -Milliseconds 300
    }
    throw "Timed out waiting for $message"
}
function Start-App {
    $script:app = Start-Process -FilePath $exe -WorkingDirectory $workingDir -PassThru
    Wait-Condition 'native window' { $script:app.Refresh(); $script:app.MainWindowHandle -ne [IntPtr]::Zero -and $script:app.MainWindowTitle -like 'LinSCP*' } 120
    [void][LinScpSmokeWin32]::ShowWindow($script:app.MainWindowHandle, 9)
    [void][LinScpSmokeWin32]::SetForegroundWindow($script:app.MainWindowHandle)
    [void]$shell.AppActivate($script:app.Id)
    # Native window creation precedes webview boot and vault input focus.
    Start-Sleep -Seconds 10
}
function Stop-App {
    if ($null -ne $script:app) {
        $script:app.Refresh()
        if (-not $script:app.HasExited) { Stop-Process -Id $script:app.Id -Force; $script:app.WaitForExit() }
        $script:app = $null
    }
}
function Test-LockHeld {
    if (-not (Test-Path -LiteralPath $lock)) { return $false }
    $f = [System.IO.File]::Open($lock, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
    try {
        try { $f.Lock(0, 1); $f.Unlock(0, 1); return $false }
        catch [System.IO.IOException] { return $true }
    } finally { $f.Dispose() }
}
function Assert-PrivateAcl([string]$path) {
    $acl = Get-Acl -LiteralPath $path
    if (-not $acl.AreAccessRulesProtected) { throw "File inherits its DACL: $path" }
    $rules = @($acl.Access)
    if ($rules.Count -ne 1 -or $rules[0].IsInherited -or $rules[0].AccessControlType -ne 'Allow') { throw "Unexpected DACL on $path : $($acl.Sddl)" }
    $sid = $rules[0].IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($sid -ne 'S-1-3-4') { throw "Unexpected DACL principal on $path : $sid" }
    if (($rules[0].FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl) { throw "Owner lacks full file access: $path" }
}
function Assert-DirectoryUnchanged {
    $after = (Get-Acl -LiteralPath $appDir).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    if ($directoryBefore -ne $after) { throw "Application directory DACL changed: before=$directoryBefore after=$after" }
}
try {
    Start-App
    if (Test-Path -LiteralPath $vault) { throw 'A fresh install unexpectedly created a vault before setup' }
    $shell.SendKeys('correctVaultPass9{TAB}correctVaultPass9{ENTER}')
    Wait-Condition 'encrypted vault creation' { Test-Path -LiteralPath $vault } 120
    Wait-Condition 'unlocked vault ownership lock' { Test-LockHeld } 120
    $bytes = [IO.File]::ReadAllBytes($vault)
    if ([Text.Encoding]::ASCII.GetString($bytes, 0, 8) -ne 'LSCPDAT1') { throw 'Unexpected vault format' }
    if ([Text.Encoding]::UTF8.GetString($bytes).Contains('correctVaultPass9')) { throw 'Vault password appeared in plaintext' }
    Assert-PrivateAcl $vault
    Assert-PrivateAcl $lock
    Assert-DirectoryUnchanged
    $before = (Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash
    Stop-App
    if (Test-LockHeld) { throw 'Vault lock was not released after exit' }
    Start-App
    if (Test-LockHeld) { throw 'Vault unlocked before a password was supplied' }
    $shell.SendKeys('wrongVaultPass9{ENTER}')
    Start-Sleep -Seconds 5
    if (Test-LockHeld) { throw 'An incorrect password unlocked the vault' }
    if ((Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash -ne $before) { throw 'Incorrect password changed vault bytes' }
    # On failure the page selects the password input for retry.
    $shell.SendKeys('correctVaultPass9{ENTER}')
    Wait-Condition 'correct password unlock' { Test-LockHeld } 120
    if ((Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash -ne $before) { throw 'Unlock changed vault bytes' }
    foreach ($path in @((Join-Path $workingDir 'linscp.dat'), (Join-Path $configDir 'linscp.dat'), (Join-Path $configDir 'sessions.key'), (Join-Path $configDir 'sessions.ini'))) {
        if (Test-Path -LiteralPath $path) { throw "Unexpected legacy or working-directory vault: $path" }
    }
    Assert-PrivateAcl $vault
    Assert-PrivateAcl $lock
    Assert-DirectoryUnchanged
    # A portable copy and its vault must reopen independently of the original
    # working/configuration paths. Do not move an active lock file.
    Stop-App
    $originalVault = $vault
    $originalHash = (Get-FileHash -LiteralPath $originalVault -Algorithm SHA256).Hash
    $appDir = Join-Path $root 'moved application'
    $configDir = Join-Path $root 'moved configuration'
    New-Item -ItemType Directory -Force -Path $appDir, $configDir | Out-Null
    $exe = Join-Path $appDir 'linscp-gui.exe'
    Copy-Item -LiteralPath $Binary -Destination $exe
    $vault = Join-Path $appDir 'linscp.dat'
    Move-Item -LiteralPath $originalVault -Destination $vault
    $lock = "$vault.lock"
    $env:LINSCP_CONFIG_DIR = $configDir
    $directoryBefore = (Get-Acl -LiteralPath $appDir).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    Start-App
    $shell.SendKeys('correctVaultPass9{ENTER}')
    Wait-Condition 'moved vault unlock' { Test-LockHeld } 120
    if (Test-Path -LiteralPath $originalVault) { throw 'Vault remained at the original location' }
    if ((Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash -ne $originalHash) { throw 'Unlock changed the moved vault' }
    Assert-PrivateAcl $vault
    Assert-PrivateAcl $lock
    Assert-DirectoryUnchanged
    if (Test-Path -LiteralPath (Join-Path $configDir 'linscp.dat')) { throw 'Moved vault created in config directory' }
    Write-Host 'Native Windows GUI: executable-relative vault, DACLs, setup, restart, password checks and portable move passed.'
} catch {
    Write-Host ("::error title=Windows portable vault smoke::{0}" -f ($_.ToString() -replace "`r|`n", ' '))
    throw
} finally {
    Stop-App
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
