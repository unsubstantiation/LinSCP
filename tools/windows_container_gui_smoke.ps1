# Exercises the packaged native window from a disposable executable directory.
# The working directory is deliberately different from the executable directory.
param([Parameter(Mandatory=$true)][string]$Binary)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:RUNNER_TEMP ('sshboss-vault-smoke-' + [guid]::NewGuid().ToString('N'))
$appDir = Join-Path $root 'application directory'
$configDir = Join-Path $root 'configuration'
$workingDir = Join-Path $root 'unrelated working directory'
New-Item -ItemType Directory -Force -Path $appDir, $configDir, $workingDir | Out-Null
$exe = Join-Path $appDir 'sshboss-gui.exe'
Copy-Item -LiteralPath $Binary -Destination $exe
$env:SSHBOSS_CONFIG_DIR = $configDir
$env:USERPROFILE = $workingDir
New-Item -ItemType Directory -Force -Path (Join-Path $workingDir 'Desktop'), (Join-Path $workingDir 'Documents'), (Join-Path $workingDir 'Downloads') | Out-Null
$env:APPDATA = Join-Path $root 'appdata'
New-Item -ItemType Directory -Force -Path $env:APPDATA | Out-Null
$vault = Join-Path $appDir 'sshboss.dat'
$lock = "$vault.lock"
$directoryBefore = (Get-Acl -LiteralPath $appDir).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
$shell = New-Object -ComObject WScript.Shell
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class SshBossSmokeWin32 {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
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
    Wait-Condition 'native window' { $script:app.Refresh(); $script:app.MainWindowHandle -ne [IntPtr]::Zero -and $script:app.MainWindowTitle -like 'SSHBoss*' } 120
    [void][SshBossSmokeWin32]::ShowWindow($script:app.MainWindowHandle, 9)
    [void][SshBossSmokeWin32]::SetForegroundWindow($script:app.MainWindowHandle)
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
# Query only the application's own window, excluding other runner processes.
function Find-Control([string]$name, [string]$kind = '') {
    $rootElement = [System.Windows.Automation.AutomationElement]::FromHandle($script:app.MainWindowHandle)
    if ($null -eq $rootElement) { return $null }
    $condition = New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::NameProperty, $name)
    $elements = $rootElement.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
    foreach ($item in $elements) {
        if (-not $item.Current.IsOffscreen -and ($kind -eq '' -or $item.Current.ControlType.ProgrammaticName -eq "ControlType.$kind")) { return $item }
    }
    return $null
}
function Find-VisibleNameContaining([string]$text) {
    $rootElement = [System.Windows.Automation.AutomationElement]::FromHandle($script:app.MainWindowHandle)
    try {
        $elements = $rootElement.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($item in $elements) {
            if (-not $item.Current.IsOffscreen -and $item.Current.Name -like "*$text*") { return $item }
        }
    } catch { return $null } # WebView accessibility tree can be rebuilt after a native picker closes.
    return $null
}
function Wait-Control([string]$name, [string]$kind = '') {
    $script:foundControl = $null
    Wait-Condition "control $name ($kind)" { $script:foundControl = Find-Control $name $kind; $null -ne $script:foundControl } 60
    return $script:foundControl
}
function Click-Control([string]$name, [string]$kind = '') {
    $item = Wait-Control $name $kind
    $pattern = $null
    if ($item.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) { $pattern.Invoke(); return }
    if ($item.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$pattern)) { $pattern.Toggle(); return }
    $rect = $item.Current.BoundingRectangle
    if ($rect.IsEmpty -or $rect.Width -lt 1 -or $rect.Height -lt 1) { throw "Control $name has no clickable bounds" }
    [void][SshBossSmokeWin32]::SetCursorPos([int]($rect.X + $rect.Width / 2), [int]($rect.Y + $rect.Height / 2))
    [SshBossSmokeWin32]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)
    [SshBossSmokeWin32]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
}
function Read-ControlText([string]$name) {
    # $null means "this field does not report its text", which is not the same as
    # an empty field: an accessible name is a label, never the typed value.
    $item = Wait-Control $name 'Edit'
    $pattern = $null
    if ($item.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$pattern)) { return $pattern.Current.Value }
    return $null
}
function Set-ControlText([string]$name, [string]$value) {
    # SendKeys types into whatever holds the foreground, so a dialog that stole
    # focus or a click that landed late puts the text somewhere else and the
    # failure only shows up later as a timeout on an assertion about the vault.
    # The harness therefore reads the field back: a mismatch is retried, and a
    # field that never accepts its text fails here naming the value it does hold.
    $observed = ''
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $item = Wait-Control $name 'Edit'
        $rect = $item.Current.BoundingRectangle
        if ($rect.IsEmpty -or $rect.Width -lt 1 -or $rect.Height -lt 1) { throw "Input $name has no clickable bounds" }
        [void][SshBossSmokeWin32]::ShowWindow($app.MainWindowHandle, 9)
        [void][SshBossSmokeWin32]::SetForegroundWindow($app.MainWindowHandle)
        [void]$shell.AppActivate($app.Id)
        [void][SshBossSmokeWin32]::SetCursorPos([int]($rect.X + $rect.Width / 2), [int]($rect.Y + $rect.Height / 2))
        [SshBossSmokeWin32]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)
        [SshBossSmokeWin32]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 250
        $shell.SendKeys('^a'); $shell.SendKeys($value)
        Start-Sleep -Milliseconds 400
        $observed = Read-ControlText $name
        if ($observed -eq $value) { return }
        # A field that reports nothing, or only masking bullets, cannot be
        # compared; the assertions that follow still prove the value was used.
        if ($null -eq $observed -or $observed -notmatch '[^\u2022\u25CF\u25AA*]') { return }
        Write-Output "Input $name reads '$observed' after attempt $attempt; expected '$value'"
    }
    throw "Input $name never accepted '$value'; it still reads '$observed'"
}
function Vault-Hash { (Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash }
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
    # The packaged IPC entry point must be the authenticated loopback activation
    # socket only, before any vault exists.
    & "$PSScriptRoot/check_windows_native_listeners.ps1" -ProcessId $app.Id -ConfigDir $configDir
    if (Test-Path -LiteralPath $vault) { throw 'A fresh install unexpectedly created a vault before setup' }
    Set-ControlText 'Vault password' 'correctVaultPass9'
    Set-ControlText 'Confirm vault password' 'correctVaultPass9'
    Click-Control 'Create vault' 'Button'
    Wait-Condition 'encrypted vault creation' { Test-Path -LiteralPath $vault } 120
    Wait-Condition 'unlocked vault ownership lock' { Test-LockHeld } 120
    $bytes = [IO.File]::ReadAllBytes($vault)
    if ([Text.Encoding]::ASCII.GetString($bytes, 0, 8) -ne 'SSHBOSSDAT1') { throw 'Unexpected vault format' }
    if ([Text.Encoding]::UTF8.GetString($bytes).Contains('correctVaultPass9')) { throw 'Vault password appeared in plaintext' }
    Assert-PrivateAcl $vault
    Assert-PrivateAcl $lock
    Assert-DirectoryUnchanged
    $before = (Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash
    Stop-App
    if (Test-LockHeld) { throw 'Vault lock was not released after exit' }
    # A forced exit cannot run the listener's own cleanup, so the record may
    # survive. What must not survive is a usable endpoint: the port has to be
    # closed, and the next instance has to publish a fresh token.
    $record = Join-Path $configDir '.instance-ipc'
    $stale = if (Test-Path -LiteralPath $record) { @((Get-Content -LiteralPath $record -Raw).Trim() -split '\s+') } else { $null }
    if ($stale) {
        $stalePort = [int]($stale[0].Split(':')[-1])
        $probe = New-Object System.Net.Sockets.TcpClient
        try {
            if ($probe.ConnectAsync('127.0.0.1', $stalePort).Wait(3000) -and $probe.Connected) {
                throw "The exited instance still accepts activation on port $stalePort"
            }
        } catch [System.AggregateException] {
            # Refused or unreachable is the expected answer for a dead listener.
        } finally {
            $probe.Close()
        }
    }
    Start-App
    # The restarted instance listener must still be private, and a second launch
    # must activate through it instead of opening another port or window.
    & "$PSScriptRoot/check_windows_native_listeners.ps1" -ProcessId $app.Id -ConfigDir $configDir
    if ($stale) {
        $fresh = @((Get-Content -LiteralPath $record -Raw).Trim() -split '\s+')
        if ($fresh[1] -eq $stale[1]) { throw 'A restarted instance reused the previous activation token' }
    }
    $second = Start-Process -FilePath $exe -WorkingDirectory $workingDir -PassThru
    if (-not $second.WaitForExit(90000)) { Stop-Process -Id $second.Id -Force; throw 'The second instance did not hand off to the primary and exit' }
    if ($second.ExitCode -ne 0) { throw "The second instance exited $($second.ExitCode) instead of activating the primary" }
    $app.Refresh()
    if ($app.HasExited) { throw 'The primary instance exited when a second instance activated it' }
    & "$PSScriptRoot/check_windows_native_listeners.ps1" -ProcessId $app.Id -ConfigDir $configDir
    if (Test-LockHeld) { throw 'Vault unlocked before a password was supplied' }
    Set-ControlText 'Vault password' 'wrongVaultPass9'
    Click-Control 'Unlock vault' 'Button'
    Start-Sleep -Seconds 5
    if (Test-LockHeld) { throw 'An incorrect password unlocked the vault' }
    if ((Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash -ne $before) { throw 'Incorrect password changed vault bytes' }
    # On failure the page selects the password input for retry.
    Set-ControlText 'Vault password' 'correctVaultPass9'
    Click-Control 'Unlock vault' 'Button'
    Wait-Condition 'correct password unlock' { Test-LockHeld } 120
    if ((Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash -ne $before) { throw 'Unlock changed vault bytes' }
    foreach ($path in @((Join-Path $workingDir 'sshboss.dat'), (Join-Path $configDir 'sshboss.dat'), (Join-Path $configDir 'sessions.key'), (Join-Path $configDir 'sessions.ini'))) {
        if (Test-Path -LiteralPath $path) { throw "Unexpected legacy or working-directory vault: $path" }
    }
    Assert-PrivateAcl $vault
    Assert-PrivateAcl $lock
    Assert-DirectoryUnchanged
    # Real WebView2 accessibility and native picker exercise the same GUI that
    # users see. Backups go to a disposable local-pane directory.
    Click-Control 'Site Manager' 'Button'
    Set-ControlText 'Site name:' 'smoke-site'
    Set-ControlText 'Host name:' 'smoke.example.test'
    Set-ControlText 'User Password:' 'siteSecretSmoke9'
    $siteBefore = Vault-Hash
    Click-Control 'Save' 'Button'
    Wait-Condition 'saved site' { (Vault-Hash) -ne $siteBefore } 90
    Set-ControlText 'Host name:' 'edited.example.test'
    $siteBefore = Vault-Hash
    Click-Control 'Save' 'Button'
    Wait-Condition 'edited site' { (Vault-Hash) -ne $siteBefore } 90
    $shell.SendKeys('{ESC}'); Start-Sleep -Seconds 1
    Click-Control 'Options' 'Button'
    Click-Control 'Full application backup…'
    Set-ControlText 'Backup password:' 'backupPassword123'
    Set-ControlText 'Confirm password (export):' 'backupPassword123'
    Click-Control 'Export encrypted backup' 'Button'
    $script:backup = $null
    Wait-Condition 'encrypted backup' { $script:backup = Get-ChildItem -LiteralPath $workingDir -Filter '*.sshbossbak' | Select-Object -First 1; $null -ne $script:backup } 90
    $backupBytes = [IO.File]::ReadAllBytes($script:backup.FullName)
    if ([Text.Encoding]::ASCII.GetString($backupBytes, 0, 8) -ne 'SSHBOSSBKC1' -or [Text.Encoding]::UTF8.GetString($backupBytes).Contains('siteSecretSmoke9')) { throw 'Invalid or plaintext backup' }
    $shell.SendKeys('{ESC}'); Start-Sleep -Seconds 1
    Click-Control 'Site Manager' 'Button'
    Set-ControlText 'Site name:' 'after-backup-site'
    Set-ControlText 'Host name:' 'after.example.test'
    $siteBefore = Vault-Hash
    Click-Control 'Save' 'Button'
    Wait-Condition 'second saved site' { (Vault-Hash) -ne $siteBefore } 90
    $afterBackup = Vault-Hash
    $shell.SendKeys('{ESC}'); Start-Sleep -Seconds 1
    Click-Control 'Options' 'Button'
    Click-Control 'Full application backup…'
    Click-Control 'Backup file (restore):'
    Start-Sleep -Seconds 3
    # Activate the separate native dialog explicitly: invoking the WebView
    # control does not reliably transfer the runner's foreground window.
    $dialog = [System.Windows.Automation.AutomationElement]::RootElement.FindFirst(
        [System.Windows.Automation.TreeScope]::Descendants,
        (New-Object System.Windows.Automation.AndCondition(
            (New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::NameProperty, 'Open')),
            (New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Window)))))
    if ($null -eq $dialog) { throw 'Native Open dialog was not found' }
    [void][SshBossSmokeWin32]::SetForegroundWindow([IntPtr]$dialog.Current.NativeWindowHandle)
    [void]$shell.AppActivate('Open')
    $shell.SendKeys('%n')
    Start-Sleep -Milliseconds 500
    $shell.SendKeys('^a')
    $shell.SendKeys($script:backup.FullName)
    $shell.SendKeys('{ENTER}')
    Wait-Condition 'backup file selection' { $null -ne (Find-VisibleNameContaining $script:backup.Name) -and $null -eq (Find-VisibleNameContaining 'No file chosen') } 60
    Click-Control 'Replace saved sessions, vault SSH keys and settings on this device'
    Set-ControlText 'Backup password:' 'incorrectPassword123'
    Click-Control 'Restore backup' 'Button'
    Start-Sleep -Seconds 6
    if ((Vault-Hash) -ne $afterBackup) { throw 'Wrong backup password changed vault' }
    [void](Wait-Control 'Wrong backup password or corrupted backup')
    Set-ControlText 'Backup password:' 'backupPassword123'
    Click-Control 'Restore backup' 'Button'
    Wait-Condition 'restored backup' { (Vault-Hash) -ne $afterBackup } 90
    [void](Wait-Control 'Full backup restored.')
    $shell.SendKeys('{ESC}'); Start-Sleep -Seconds 2
    [void](Wait-Control 'smoke-site SFTP user@edited.example.test' 'Button')
    if ($null -ne (Find-Control 'after-backup-site SFTP user@after.example.test' 'Button')) { throw 'Restore retained the later site' }
    Click-Control 'Options' 'Button'
    Click-Control 'Preferences...'
    Click-Control 'Confirmations & Logging'
    Click-Control 'Change vault password…' 'Button'
    $oldVault = Vault-Hash
    Set-ControlText 'Current vault password:' 'wrongVaultPass9'
    Set-ControlText 'New vault password:' 'newVaultPass9'
    Set-ControlText 'Confirm new vault password:' 'newVaultPass9'
    Click-Control 'Change vault password' 'Button'
    Start-Sleep -Seconds 5
    if ((Vault-Hash) -ne $oldVault) { throw 'Wrong current password changed vault' }
    Set-ControlText 'Current vault password:' 'correctVaultPass9'
    Set-ControlText 'New vault password:' 'newVaultPass9'
    Set-ControlText 'Confirm new vault password:' 'newVaultPass9'
    Click-Control 'Change vault password' 'Button'
    Wait-Condition 'password change' { (Vault-Hash) -ne $oldVault } 90
    Stop-App
    Start-App
    Set-ControlText 'Vault password' 'correctVaultPass9'
    Click-Control 'Unlock vault' 'Button'
    Start-Sleep -Seconds 5
    if (Test-LockHeld) { throw 'Old password unlocked rekeyed vault' }
    Set-ControlText 'Vault password' 'newVaultPass9'
    Click-Control 'Unlock vault' 'Button'
    Wait-Condition 'new password unlock after restart' { Test-LockHeld } 90
    Write-Host 'Native Windows GUI: saved sites, backup restore and password change passed.'
    # A portable copy and its vault must reopen independently of the original
    # working/configuration paths. Do not move an active lock file.
    Stop-App
    $originalVault = $vault
    $originalHash = (Get-FileHash -LiteralPath $originalVault -Algorithm SHA256).Hash
    $appDir = Join-Path $root 'moved application'
    $configDir = Join-Path $root 'moved configuration'
    New-Item -ItemType Directory -Force -Path $appDir, $configDir | Out-Null
    $exe = Join-Path $appDir 'sshboss-gui.exe'
    Copy-Item -LiteralPath $Binary -Destination $exe
    $vault = Join-Path $appDir 'sshboss.dat'
    Move-Item -LiteralPath $originalVault -Destination $vault
    $lock = "$vault.lock"
    $env:SSHBOSS_CONFIG_DIR = $configDir
    $directoryBefore = (Get-Acl -LiteralPath $appDir).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    Start-App
    Set-ControlText 'Vault password' 'newVaultPass9'
    Click-Control 'Unlock vault' 'Button'
    Wait-Condition 'moved vault unlock' { Test-LockHeld } 120
    if (Test-Path -LiteralPath $originalVault) { throw 'Vault remained at the original location' }
    if ((Get-FileHash -LiteralPath $vault -Algorithm SHA256).Hash -ne $originalHash) { throw 'Unlock changed the moved vault' }
    Assert-PrivateAcl $vault
    Assert-PrivateAcl $lock
    Assert-DirectoryUnchanged
    if (Test-Path -LiteralPath (Join-Path $configDir 'sshboss.dat')) { throw 'Moved vault created in config directory' }
    Write-Host 'Native Windows GUI: executable-relative vault, DACLs, setup, restart, password checks and portable move passed.'
} catch {
    Write-Host ("::error title=Windows portable vault smoke::{0}" -f ($_.ToString() -replace "`r|`n", ' '))
    throw
} finally {
    Stop-App
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
