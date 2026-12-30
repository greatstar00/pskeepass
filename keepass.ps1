param(
    [switch]$ShowWindow
)

if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    throw "This script must be run in Single-Threaded Apartment (STA) mode. Restart with: powershell.exe -STA"
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
#WHFB (windows hello for business
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]

[System.Windows.Forms.Application]::EnableVisualStyles()
[System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
[System.Windows.Forms.Application]::add_ThreadException({
        param($sender, $e)
        if ($e.Exception -is [System.Management.Automation.PipelineStoppedException]) { return }
        [System.Windows.Forms.MessageBox]::Show($e.Exception.Message, "Application Error", "OK", "Error") | Out-Null
    })

if (-not ('Console.Window' -as [type])) {
    Add-Type -Name Window -Namespace Console -MemberDefinition '
[DllImport("kernel32.dll")]
public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")]
public static extern IntPtr GetAncestor(IntPtr hWnd, uint gaFlags);
[DllImport("user32.dll")]
public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
[DllImport("user32.dll")]
public static extern bool IsWindowVisible(IntPtr hWnd);
[DllImport("user32.dll")]
public static extern bool IsWindow(IntPtr hWnd);
[DllImport("user32.dll")]
public static extern bool DestroyIcon(IntPtr hIcon);

public static IntPtr GetHostWindow() {
    IntPtr hWnd = GetConsoleWindow();
    if (hWnd == IntPtr.Zero) return IntPtr.Zero;
    IntPtr root = GetAncestor(hWnd, 3); // GA_ROOTOWNER: targets Windows Terminal wrapper if present, or conhost.exe directly
    return (root != IntPtr.Zero) ? root : hWnd;
}
'
}

if (-not ('MiniPass.WinHelloInterop' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace MiniPass {
    [ComImport]
    [Guid("39E050C3-4E74-441A-8DC0-B81104DF949C")]
    [InterfaceType(ComInterfaceType.InterfaceIsIInspectable)]
    public interface IUserConsentVerifierInterop {
        [return: MarshalAs(UnmanagedType.IInspectable)]
        object RequestVerificationForWindowAsync(
            IntPtr appWindow,
            [MarshalAs(UnmanagedType.HString)] string message,
            ref Guid riid
        );
    }

    public static class WinHelloHelper {
        [DllImport("combase.dll", PreserveSig = false)]
        private static extern void RoGetActivationFactory(
            [MarshalAs(UnmanagedType.HString)] string activatableClassId,
            ref Guid iid,
            [MarshalAs(UnmanagedType.Interface)] out object factory
        );

        private static Guid GetAsyncOpGuid() {
            Type t = Type.GetType(
                "Windows.Foundation.IAsyncOperation`1[[Windows.Security.Credentials.UI.UserConsentVerificationResult, Windows.Security.Credentials.UI, ContentType=WindowsRuntime]], Windows.Foundation, ContentType=WindowsRuntime"
            );
            return (t != null) ? t.GUID : new Guid("88924C72-97B4-547C-A7E6-1D6523A247E9");
        }

        public static object RequestForWindow(IntPtr hwnd, string message) {
            Guid interopGuid = new Guid("39E050C3-4E74-441A-8DC0-B81104DF949C");
            object factory = null;
            try {
                RoGetActivationFactory("Windows.Security.Credentials.UI.UserConsentVerifier", ref interopGuid, out factory);
                var interop = (IUserConsentVerifierInterop)factory;
                Guid asyncOpGuid = GetAsyncOpGuid();
                return interop.RequestVerificationForWindowAsync(hwnd, message, ref asyncOpGuid);
            }
            finally {
                if (factory != null && Marshal.IsComObject(factory)) {
                    Marshal.ReleaseComObject(factory);
                }
            }
        }
    }
}
'@
}

function Invoke-WinRtAsync {
    param(
        $AsyncOp,
        [Type]$ResultType,
        [switch]$NoDoEvents
    )
    $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.IsGenericMethod
    })[0].MakeGenericMethod($ResultType)
    $task = $asTask.Invoke($null, @($AsyncOp))
    $asyncResult = [System.IAsyncResult]$task
    while (-not $asyncResult.AsyncWaitHandle.WaitOne(20)) {
        if (-not $NoDoEvents) {
            [System.Windows.Forms.Application]::DoEvents()
        }
    }
    if ($task.IsFaulted) {
        throw $task.Exception.InnerException
    }
    return $task.Result
}

function Test-WindowsHelloAvailable {
    try {
        $op = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()
        $res = Invoke-WinRtAsync -AsyncOp $op -ResultType ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]) -NoDoEvents
        return ($res -eq [Windows.Security.Credentials.UI.UserConsentVerifierAvailability]::Available)
    }
    catch { return $false }
}

$script:whfbInProgress = $false

function Request-WindowsHelloVerification {
    param(
        [string]$Message = "Verify your identity to unlock MiniPass Vault",
        [IntPtr]$OwnerHandle = [IntPtr]::Zero
    )
    if ($script:whfbInProgress) { return $false }
    $script:whfbInProgress = $true
    try {
        if ($OwnerHandle -ne [IntPtr]::Zero -and [Console.Window]::IsWindow($OwnerHandle)) {
            $op = [MiniPass.WinHelloHelper]::RequestForWindow($OwnerHandle, $Message)
        }
        else {
            $op = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($Message)
        }

        $res = Invoke-WinRtAsync -AsyncOp $op -ResultType ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
        return ($res -eq [Windows.Security.Credentials.UI.UserConsentVerificationResult]::Verified)
    }
    catch {
        return $false
    }
    finally {
        $script:whfbInProgress = $false
    }
}

function Save-WhfbWrappedKey {
    param([byte[]]$AesKey, [string]$MasterPassword, [string]$OutPath)
    Add-Type -AssemblyName System.Security
    $payload = [PSCustomObject]@{
        KeyB64  = [Convert]::ToBase64String($AesKey)
        PassB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($MasterPassword))
    } | ConvertTo-Json -Compress
    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
    # Scope = CurrentUser ties decryption strictly to your Windows logon session
    $protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect(
        $plainBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )
    [System.IO.File]::WriteAllBytes($OutPath, $protectedBytes)
    [Array]::Clear($plainBytes, 0, $plainBytes.Length)
}

function Get-WhfbWrappedKey {
    param([string]$InPath)
    if (-not (Test-Path -LiteralPath $InPath)) { return $null }
    Add-Type -AssemblyName System.Security
    try {
        $protectedBytes = [System.IO.File]::ReadAllBytes($InPath)
        $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $protectedBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )
        $obj = ([System.Text.Encoding]::UTF8.GetString($plainBytes)) | ConvertFrom-Json
        [Array]::Clear($plainBytes, 0, $plainBytes.Length)
        return @{
            AesKey   = [Convert]::FromBase64String($obj.KeyB64)
            Password = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($obj.PassB64))
        }
    }
    catch { return $null }
}

function Remove-WhfbWrappedKey {
    param([string]$InPath = $script:WhfbKeyPath)
    if (-not [string]::IsNullOrWhiteSpace($InPath) -and (Test-Path -LiteralPath $InPath)) {
        try {
            # Overwrite with zeros before deleting
            $len = (Get-Item -LiteralPath $InPath).Length
            if ($len -gt 0) {
                [System.IO.File]::WriteAllBytes($InPath, (New-Object byte[] $len))
            }
            Remove-Item -LiteralPath $InPath -Force -ErrorAction Stop
        }
        catch {
            Remove-Item -LiteralPath $InPath -Force -ErrorAction SilentlyContinue
        }
    }
}

$toggleConsoleAction = {
    $consolePtr = [Console.Window]::GetHostWindow()
    if ($consolePtr -eq [IntPtr]::Zero) {
        [System.Windows.Forms.MessageBox]::Show("No console window is attached to this process.", "Console Window", "OK", "Information") | Out-Null
        return
    }
    if ([Console.Window]::IsWindowVisible($consolePtr)) {
        [Console.Window]::ShowWindow($consolePtr, 0) | Out-Null # SW_HIDE
    }
    else {
        [Console.Window]::ShowWindow($consolePtr, 9) | Out-Null # SW_RESTORE (un-minimizes and brings to front)
    }
}

$getConsoleMenuLabel = {
    $consolePtr = [Console.Window]::GetHostWindow()
    if ($consolePtr -ne [IntPtr]::Zero -and [Console.Window]::IsWindowVisible($consolePtr)) {
        return "Hide Console Window"
    }
    return "Show Console Window"
}
write-host "This will be automatically hidden after a few seconds."

$script:AppVersion = "1.0.0"
$script:InitialLoginShown = $false
$script:mutexCreated = $false
$script:instanceMutex = New-Object System.Threading.Mutex($true, "Local\MiniPassVault_SingleInstance_Mutex", [ref]$script:mutexCreated)
$script:wakeEvent = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::AutoReset, "Local\MiniPassVault_WakeUp_Event")

if (-not $script:mutexCreated) {
    try { [void]$script:wakeEvent.Set() } catch { }
    if ($script:wakeEvent) { $script:wakeEvent.Dispose() }
    if ($script:instanceMutex) { $script:instanceMutex.Dispose() }
    [Environment]::Exit(0)
}

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$ConfigPath = Join-Path $scriptDir "keepass.config.json"

function Resolve-VaultConfigPath {
    param([string]$RawPath)
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return "" }
    if ([System.IO.Path]::IsPathRooted($RawPath)) { return $RawPath }
    $cleanRel = $RawPath -replace '^\.[\\/]', ''
    return [System.IO.Path]::GetFullPath((Join-Path $scriptDir $cleanRel))
}

function ConvertTo-PortableConfigPath {
    param([string]$FullPath)
    if ([string]::IsNullOrWhiteSpace($FullPath)) { return "" }
    $baseWithSlash = $scriptDir.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    if ($FullPath.StartsWith($baseWithSlash, [System.StringComparison]::OrdinalIgnoreCase)) {
        return ".\" + $FullPath.Substring($baseWithSlash.Length)
    }
    return $FullPath
}

if (-not (Test-Path $ConfigPath)) {
    $defaultConfig = [ordered]@{
        VaultPath             = ".\vault.s3db"
        DllPath               = ".\dev\System.Data.SQLite.dll"
        CertPath              = ".\certs\vault_cert.pfx.b64"
        WordListPath          = ".\wordlist.txt"
        IdleLockMinutes       = 5
        ClipboardSeconds      = 15
        PasswordExpiryDays    = 180
        TrashRetentionDays    = 30
        MaxHistoryPerEntry    = 10
        DefaultPasswordLength = 20
        LockOnMinimize        = $false
        MinimizeToTray        = $true
        MinimizeAfterCopy     = $false
		IsDarkTheme           = $true
        DoubleClickAction     = "CopyPass"
        HiddenColumns         = @()
    }
    $defaultConfig | ConvertTo-Json -Depth 2 | Set-Content -Path $ConfigPath -Encoding UTF8
}

$config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
$VaultPath = Resolve-VaultConfigPath -RawPath $config.VaultPath
$dllPath = Resolve-VaultConfigPath -RawPath $config.DllPath
$CertPath = if ($config.CertPath) {
    Resolve-VaultConfigPath -RawPath $config.CertPath
}
else {
    Join-Path (Split-Path -Path $VaultPath -Parent) "certs\vault_cert.pfx.b64"
}
$WordListPath = if ($config.WordListPath) {
    Resolve-VaultConfigPath -RawPath $config.WordListPath
}
else {
    Join-Path $scriptDir "wordlist.txt"
}
$IdleLockMinutes = if ($null -ne $config.IdleLockMinutes) { [int]$config.IdleLockMinutes }       else { 5 }
$ClipboardSecs = if ($null -ne $config.ClipboardSeconds) { [int]$config.ClipboardSeconds }      else { 15 }
$PasswordExpiryDays = if ($null -ne $config.PasswordExpiryDays) { [int]$config.PasswordExpiryDays }    else { 180 }
$TrashRetentionDays = if ($null -ne $config.TrashRetentionDays) { [int]$config.TrashRetentionDays } else { 30 }
$MaxHistoryPerEntry = if ($null -ne $config.MaxHistoryPerEntry) { [int]$config.MaxHistoryPerEntry }    else { 10 }
$DefaultPasswordLength = if ($null -ne $config.DefaultPasswordLength) { [int]$config.DefaultPasswordLength } else { 20 }
$LockOnMinimize = if ($null -ne $config.LockOnMinimize) { [bool]$config.LockOnMinimize }       else { $false }
$MinimizeToTray = if ($null -ne $config.MinimizeToTray) { [bool]$config.MinimizeToTray }       else { $true }
$MinimizeAfterCopy = if ($null -ne $config.MinimizeAfterCopy) { [bool]$config.MinimizeAfterCopy }    else { $false }
$script:isDarkTheme = if ($null -ne $config.IsDarkTheme) { [bool]$config.IsDarkTheme }          else { $true }
$script:EnableWhfb = if ($null -ne $config.EnableWhfb) { [bool]$config.EnableWhfb } else { $false }
$script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($CertPath, ".whfb")
$DoubleClickAction = if (-not [string]::IsNullOrWhiteSpace($config.DoubleClickAction)) { [string]$config.DoubleClickAction } else { "CopyPass" }
$script:hiddenGridCols = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
if ($null -ne $config.HiddenColumns) {
    foreach ($hc in $config.HiddenColumns) {
        if (-not [string]::IsNullOrWhiteSpace([string]$hc)) {
            [void]$script:hiddenGridCols.Add([string]$hc)
        }
    }
}

function Save-AppConfig {
    $cfgObj = [ordered]@{
        VaultPath             = (ConvertTo-PortableConfigPath -FullPath $VaultPath)
        DllPath               = (ConvertTo-PortableConfigPath -FullPath $dllPath)
        CertPath              = (ConvertTo-PortableConfigPath -FullPath $CertPath)
        WordListPath          = (ConvertTo-PortableConfigPath -FullPath $WordListPath)
        IdleLockMinutes       = $IdleLockMinutes
        ClipboardSeconds      = $ClipboardSecs
        PasswordExpiryDays    = $PasswordExpiryDays
        MaxHistoryPerEntry    = $MaxHistoryPerEntry
        DefaultPasswordLength = $DefaultPasswordLength
        LockOnMinimize        = $LockOnMinimize
        MinimizeToTray        = $MinimizeToTray
        MinimizeAfterCopy     = $MinimizeAfterCopy
        IsDarkTheme           = $script:isDarkTheme
        DoubleClickAction     = $DoubleClickAction
        TrashRetentionDays    = $TrashRetentionDays
        EnableWhfb            = $script:EnableWhfb
        HiddenColumns         = @($script:hiddenGridCols)		
    }
    $cfgObj | ConvertTo-Json -Depth 2 | Set-Content -Path $ConfigPath -Encoding UTF8
}

$script:sqliteLoaded = $false
$script:sqliteChecked = $false
$script:sqliteAvailable = $false

function Test-SqliteAvailable {
    if ($script:sqliteChecked) { return $script:sqliteAvailable }
    $script:sqliteChecked = $true

    if ([string]::IsNullOrWhiteSpace($dllPath) -or -not (Test-Path -LiteralPath $dllPath)) {
        $script:sqliteAvailable = $false
        return $false
    }

    $dllDir = Split-Path -Path $dllPath -Parent
    if ($env:PATH -notlike "*$dllDir*") { $env:PATH = "$dllDir;$env:PATH" }
    try {
        Add-Type -Path $dllPath -ErrorAction Stop
        $null = [System.Data.SQLite.SQLiteConnection]
        $script:sqliteLoaded = $true
        $script:sqliteAvailable = $true
        return $true
    }
    catch {
        $script:sqliteLoaded = $false
        $script:sqliteAvailable = $false
        return $false
    }
}

function Ensure-SqliteLoaded {
    if (-not (Test-SqliteAvailable)) {
        throw "SQLite (.s3db) support is disabled."
    }
}
$null = Test-SqliteAvailable
function Ensure-VaultDirectories {
    $vDir = Split-Path -Path $VaultPath -Parent
    if ($vDir -and -not (Test-Path $vDir)) { New-Item -ItemType Directory -Path $vDir -Force | Out-Null }
    $cDir = Split-Path -Path $CertPath -Parent
    if ($cDir -and -not (Test-Path $cDir)) { New-Item -ItemType Directory -Path $cDir -Force | Out-Null }
}

function Get-DerivedKey {
    param([string]$Password, [byte[]]$Salt)
    $pbkdf2 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
        $Password, $Salt, 100000, [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )
    return [byte[]]$pbkdf2.GetBytes(32)
}

function Protect-Bytes {
    param([byte[]]$PlainBytes, [byte[]]$Key)
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = $Key
    $aes.GenerateIV()
    [byte[]]$iv = $aes.IV
    $encryptor = $aes.CreateEncryptor()
    [byte[]]$cipher = $encryptor.TransformFinalBlock($PlainBytes, 0, $PlainBytes.Length)
    $encryptor.Dispose()
    $aes.Dispose()

    # Encrypt-then-MAC: HMAC-SHA256 over IV || Cipher
    $authBuf = New-Object byte[] ($iv.Length + $cipher.Length)
    [Buffer]::BlockCopy($iv, 0, $authBuf, 0, $iv.Length)
    [Buffer]::BlockCopy($cipher, 0, $authBuf, $iv.Length, $cipher.Length)

    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, $Key)
    [byte[]]$tag = $hmac.ComputeHash($authBuf)
    $hmac.Dispose()

    [byte[]]$taggedCipher = New-Object byte[] ($cipher.Length + 32)
    [Buffer]::BlockCopy($cipher, 0, $taggedCipher, 0, $cipher.Length)
    [Buffer]::BlockCopy($tag, 0, $taggedCipher, $cipher.Length, 32)

    return @{ Cipher = $taggedCipher; IV = $iv }
}

function Unprotect-Bytes {
    param([byte[]]$Cipher, [byte[]]$IV, [byte[]]$Key)
    if ($null -eq $Cipher -or $Cipher.Length -eq 0) { return [byte[]]@() }

    [byte[]]$rawCipher = $Cipher
    $isAuthenticated = $false

    # Check if ciphertext includes a trailing 32-byte HMAC-SHA256 tag (leaving >= 16 bytes of AES block data)
    if ($Cipher.Length -ge 48 -and (($Cipher.Length - 32) % 16 -eq 0)) {
        $payloadLen = $Cipher.Length - 32
        $candidateCipher = New-Object byte[] $payloadLen
        $storedTag = New-Object byte[] 32
        [Buffer]::BlockCopy($Cipher, 0, $candidateCipher, 0, $payloadLen)
        [Buffer]::BlockCopy($Cipher, $payloadLen, $storedTag, 0, 32)

        $authBuf = New-Object byte[] ($IV.Length + $payloadLen)
        [Buffer]::BlockCopy($IV, 0, $authBuf, 0, $IV.Length)
        [Buffer]::BlockCopy($candidateCipher, 0, $authBuf, $IV.Length, $payloadLen)

        $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, $Key)
        [byte[]]$computedTag = $hmac.ComputeHash($authBuf)
        $hmac.Dispose()

        $diff = 0
        for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($storedTag[$i] -bxor $computedTag[$i]) }
        if ($diff -eq 0) {
            $rawCipher = $candidateCipher
            $isAuthenticated = $true
        }
        elseif ($Cipher.Length % 16 -ne 0) {
            throw [System.Security.Cryptography.CryptographicException]::new("Ciphertext HMAC integrity check failed.")
        }
    }

    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = $Key
    $aes.IV = $IV
    $decryptor = $aes.CreateDecryptor()
    try {
        return [byte[]]$decryptor.TransformFinalBlock($rawCipher, 0, $rawCipher.Length)
    }
    catch {
        if (-not $isAuthenticated) {
            throw [System.Security.Cryptography.CryptographicException]::new("Decryption or integrity check failed.")
        }
        throw
    }
    finally {
        $decryptor.Dispose()
        $aes.Dispose()
    }
}

function Protect-Secret {
    param([string]$PlainText, [byte[]]$Key)
    if ($null -eq $PlainText) { $PlainText = "" }
    [byte[]]$bytes = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
    try {
        return Protect-Bytes -PlainBytes $bytes -Key $Key
    }
    finally {
        if ($bytes.Length -gt 0) { [Array]::Clear($bytes, 0, $bytes.Length) }
    }
}

function Unprotect-Secret {
    param([byte[]]$Cipher, [byte[]]$IV, [byte[]]$Key)
    if ($null -eq $Cipher -or $Cipher.Length -eq 0) { return "" }
    [byte[]]$plainBytes = Unprotect-Bytes -Cipher $Cipher -IV $IV -Key $Key
    if ($null -eq $plainBytes -or $plainBytes.Length -eq 0) { return "" }
    try {
        return [System.Text.Encoding]::UTF8.GetString($plainBytes)
    }
    finally {
        [Array]::Clear($plainBytes, 0, $plainBytes.Length)
    }
}

function Get-PasswordStrength {
    param([string]$Password)
    if ([string]::IsNullOrEmpty($Password)) {
        return @{ Score = 0; Label = "Empty"; Entropy = 0; Color = [System.Drawing.Color]::Gray }
    }

    $pool = 0
    if ($Password -cmatch '[a-z]') { $pool += 26 }
    if ($Password -cmatch '[A-Z]') { $pool += 26 }
    if ($Password -match '[0-9]') { $pool += 10 }
    if ($Password -match '[^a-zA-Z0-9]') { $pool += 32 }
    if ($pool -eq 0) { $pool = 26 }

    $entropy = [int][Math]::Round($Password.Length * [Math]::Log($pool, 2))
    $uniqueChars = ($Password.ToCharArray() | Select-Object -Unique).Count
    if ($uniqueChars -le ($Password.Length / 2)) {
        $entropy = [int]($entropy * 0.75)
    }

    if ($entropy -lt 36) {
        return @{ Score = 20; Label = "Weak ($entropy bits)"; Entropy = $entropy; Color = [System.Drawing.Color]::Crimson }
    }
    elseif ($entropy -lt 55) {
        return @{ Score = 45; Label = "Fair ($entropy bits)"; Entropy = $entropy; Color = [System.Drawing.Color]::DarkOrange }
    }
    elseif ($entropy -lt 75) {
        return @{ Score = 70; Label = "Good ($entropy bits)"; Entropy = $entropy; Color = [System.Drawing.Color]::Goldenrod }
    }
    elseif ($entropy -lt 95) {
        return @{ Score = 90; Label = "Strong ($entropy bits)"; Entropy = $entropy; Color = [System.Drawing.Color]::SeaGreen }
    }
    else {
        return @{ Score = 100; Label = "Very Strong ($entropy bits)"; Entropy = $entropy; Color = [System.Drawing.Color]::ForestGreen }
    }
}
function Get-TotpCode {
    param([string]$Base32Secret)
    if ([string]::IsNullOrWhiteSpace($Base32Secret)) { return $null }

    $rawInput = $Base32Secret.Trim()
    $period = 30
    $digitsCount = 6

    if ($rawInput -match '^otpauth://') {
        $uriObj = $null
        if ([Uri]::TryCreate($rawInput, [UriKind]::Absolute, [ref]$uriObj)) {
            $query = $uriObj.Query.TrimStart('?')
            $foundSecret = $null
            foreach ($pair in ($query -split '&')) {
                $kv = $pair -split '=', 2
                if ($kv.Count -eq 2) {
                    $k = [Uri]::UnescapeDataString($kv[0]).ToLower()
                    $v = [Uri]::UnescapeDataString($kv[1])
                    if ($k -eq 'secret') {
                        $foundSecret = $v
                    }
                    elseif ($k -eq 'period' -and $v -match '^\d+$' -and [int]$v -gt 0) {
                        $period = [int]$v
                    }
                    elseif ($k -eq 'digits' -and $v -match '^(6|8)$') {
                        $digitsCount = [int]$v
                    }
                }
            }
            if ([string]::IsNullOrWhiteSpace($foundSecret)) { return $null }
            $rawInput = $foundSecret
        }
        else {
            return $null
        }
    }

    $cleaned = ($rawInput.ToUpper() -replace '[^A-Z2-7]', '')
    if ([string]::IsNullOrEmpty($cleaned)) { return $null }

    $alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    $byteList = New-Object System.Collections.Generic.List[byte]
    $buffer = 0
    $bitsLeft = 0

    foreach ($ch in $cleaned.ToCharArray()) {
        $val = $alphabet.IndexOf($ch)
        if ($val -lt 0) { continue }
        $buffer = ($buffer -shl 5) -bor $val
        $bitsLeft += 5
        if ($bitsLeft -ge 8) {
            $bitsLeft -= 8
            $byteList.Add([byte](($buffer -shr $bitsLeft) -band 0xFF))
        }
    }

    if ($byteList.Count -eq 0) { return $null }
    [byte[]]$secretBytes = $byteList.ToArray()

    $unixSeconds = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $counter = [int64][Math]::Floor($unixSeconds / $period)
    $remaining = $period - ($unixSeconds % $period)

    [byte[]]$counterBytes = [BitConverter]::GetBytes($counter)
    if ([BitConverter]::IsLittleEndian) {
        [Array]::Reverse($counterBytes)
    }

    $hmac = New-Object System.Security.Cryptography.HMACSHA1 -ArgumentList (, $secretBytes)
    [byte[]]$hash = $hmac.ComputeHash($counterBytes)
    $hmac.Dispose()
	[Array]::Clear($secretBytes, 0, $secretBytes.Length)

    $offset = $hash[$hash.Length - 1] -band 0x0F
    $binary = (($hash[$offset] -band 0x7F) -shl 24) -bor
    (($hash[$offset + 1] -band 0xFF) -shl 16) -bor
    (($hash[$offset + 2] -band 0xFF) -shl 8) -bor
    ($hash[$offset + 3] -band 0xFF)

    $divisor = [int][Math]::Pow(10, $digitsCount)
    $otp = ($binary % $divisor).ToString("D$digitsCount")
    return @{ Code = $otp; Remaining = $remaining; Period = $period }
}

function Save-EncryptedBase64PfxFile {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [string]$Password,
        [byte[]]$AesKey,
        [string]$OutFile
    )
    [byte[]]$pfxBytes = $Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Password)
    try {
        $encPfx = Protect-Bytes -PlainBytes $pfxBytes -Key $AesKey

        $payload = New-Object byte[] ($encPfx.IV.Length + $encPfx.Cipher.Length)
        [Buffer]::BlockCopy($encPfx.IV, 0, $payload, 0, $encPfx.IV.Length)
        [Buffer]::BlockCopy($encPfx.Cipher, 0, $payload, $encPfx.IV.Length, $encPfx.Cipher.Length)

        $pfxBase64 = [Convert]::ToBase64String($payload)
        Set-Content -Path $OutFile -Value $pfxBase64 -Encoding ASCII -NoNewline
    }
    finally {
        if ($null -ne $pfxBytes -and $pfxBytes.Length -gt 0) {
            [Array]::Clear($pfxBytes, 0, $pfxBytes.Length)
        }
    }
}

function New-AndSaveEncryptedPfx {
    param([string]$Password, [byte[]]$AesKey, [string]$OutFile)

    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $tempCert = $null
    [byte[]]$pfxBytes = $null
    try {
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=MiniPassVaultCert",
            $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $now = [DateTimeOffset]::UtcNow
        $tempCert = $req.CreateSelfSigned($now.AddDays(-1), $now.AddYears(10))

        Save-EncryptedBase64PfxFile -Cert $tempCert -Password $Password -AesKey $AesKey -OutFile $OutFile

        $pfxBytes = $tempCert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Password)
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pfxBytes, $Password, $flags)
    }
    finally {
        if ($null -ne $pfxBytes -and $pfxBytes.Length -gt 0) {
            [Array]::Clear($pfxBytes, 0, $pfxBytes.Length)
        }
        if ($null -ne $tempCert) { $tempCert.Dispose() }
        if ($null -ne $rsa) { $rsa.Dispose() }
    }
}

function Import-EncryptedBase64PfxFile {
    param([string]$InFile, [string]$Password, [byte[]]$AesKey)
    $pfxBase64 = (Get-Content -Path $InFile -Raw).Trim()
    [byte[]]$payload = [Convert]::FromBase64String($pfxBase64)
    $iv = New-Object byte[] 16
    $cipher = New-Object byte[] ($payload.Length - 16)
    [Buffer]::BlockCopy($payload, 0, $iv, 0, 16)
    [Buffer]::BlockCopy($payload, 16, $cipher, 0, $cipher.Length)
    [byte[]]$pfxBytes = Unprotect-Bytes -Cipher $cipher -IV $iv -Key $AesKey
    try {
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pfxBytes, $Password, $flags)
    }
    finally {
        if ($null -ne $pfxBytes -and $pfxBytes.Length -gt 0) {
            [Array]::Clear($pfxBytes, 0, $pfxBytes.Length)
        }
    }
}

function Get-CryptoIndex {
    param([System.Security.Cryptography.RandomNumberGenerator]$Rng, [int]$Max)
    $b = New-Object byte[] 4
    $Rng.GetBytes($b)
    return [int]([BitConverter]::ToUInt32($b, 0) % [uint32]$Max)
}

function New-RandomPassword {
    param(
        [int]$Length = 18,
        [bool]$UseUpper = $true,
        [bool]$UseLower = $true,
        [bool]$UseDigits = $true,
        [bool]$UseSymbols = $true,
        [string]$CustomCharset = ""
    )
    $upperPool = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    $lowerPool = "abcdefghijkmnopqrstuvwxyz"
    $digitPool = "23456789"
    $symbolPool = '!@#$%^&*_-+=~?.,:;<>()[]{}|/'

    if (-not [string]::IsNullOrEmpty($CustomCharset)) {
        $uniqueChars = [System.Linq.Enumerable]::ToArray([System.Linq.Enumerable]::Distinct($CustomCharset.ToCharArray()))
        $allChars = -join $uniqueChars
        if ([string]::IsNullOrEmpty($allChars)) { return "" }

        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $resultChars = New-Object System.Collections.Generic.List[char]

        $subPools = @()
        if ($UseUpper) { $subPools += ( -join ($uniqueChars | Where-Object { $_ -cmatch '[A-Z]' })) }
        if ($UseLower) { $subPools += ( -join ($uniqueChars | Where-Object { $_ -cmatch '[a-z]' })) }
        if ($UseDigits) { $subPools += ( -join ($uniqueChars | Where-Object { $_ -match '[0-9]' })) }
        if ($UseSymbols) { $subPools += ( -join ($uniqueChars | Where-Object { $_ -match '[^a-zA-Z0-9]' })) }

        foreach ($sp in $subPools) {
            if ($sp.Length -gt 0 -and $resultChars.Count -lt $Length) {
                $idx = Get-CryptoIndex -Rng $rng -Max $sp.Length
                $resultChars.Add($sp.Chars($idx))
            }
        }
        while ($resultChars.Count -lt $Length) {
            $idx = Get-CryptoIndex -Rng $rng -Max $allChars.Length
            $resultChars.Add($allChars.Chars($idx))
        }
        for ($i = $resultChars.Count - 1; $i -gt 0; $i--) {
            $j = Get-CryptoIndex -Rng $rng -Max ($i + 1)
            $tmp = $resultChars.Item($i)
            $resultChars.Item($i) = $resultChars.Item($j)
            $resultChars.Item($j) = $tmp
        }
        $rng.Dispose()
        return (-join $resultChars)
    }

    $activePools = New-Object System.Collections.Generic.List[string]
    if ($UseUpper) { $activePools.Add($upperPool) }
    if ($UseLower) { $activePools.Add($lowerPool) }
    if ($UseDigits) { $activePools.Add($digitPool) }
    if ($UseSymbols) { $activePools.Add($symbolPool) }
    if ($activePools.Count -eq 0) { return "" }
    $allChars = -join $activePools
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $resultChars = New-Object System.Collections.Generic.List[char]
    foreach ($pool in $activePools) {
        if ($resultChars.Count -lt $Length) {
            $idx = Get-CryptoIndex -Rng $rng -Max $pool.Length
            $resultChars.Add($pool.Chars($idx))
        }
    }
    while ($resultChars.Count -lt $Length) {
        $idx = Get-CryptoIndex -Rng $rng -Max $allChars.Length
        $resultChars.Add($allChars.Chars($idx))
    }
    for ($i = $resultChars.Count - 1; $i -gt 0; $i--) {
        $j = Get-CryptoIndex -Rng $rng -Max ($i + 1)
        $tmp = $resultChars.Item($i)
        $resultChars.Item($i) = $resultChars.Item($j)
        $resultChars.Item($j) = $tmp
    }
    $rng.Dispose()
    return (-join $resultChars)
}
$script:customWordList = $null
function Get-WordList {
    if ($null -ne $script:customWordList -and $script:customWordList.Count -gt 0) {
        return $script:customWordList
    }

    if (-not [string]::IsNullOrWhiteSpace($WordListPath) -and (Test-Path $WordListPath)) {
        $loaded = @(
            Get-Content -Path $WordListPath -Encoding UTF8 |
            ForEach-Object { ($PSItem -replace '[^a-zA-Z]', '').Trim().ToLower() } |
            Where-Object { $PSItem.Length -ge 3 -and $PSItem.Length -le 10 } |
            Select-Object -Unique
        )
        if ($loaded.Count -gt 0) {
            $script:customWordList = $loaded
            return $script:customWordList
        }
    }

    $script:customWordList = @(
        "amber", "apple", "arrow", "atlas", "badge", "baker", "beach", "berry", "birch", "blade",
        "bloom", "board", "brave", "brick", "brook", "cabin", "camel", "cedar", "chair", "chalk",
        "charm", "chess", "cliff", "cloud", "coach", "coast", "coral", "crane", "creek", "crown",
        "daisy", "dance", "delta", "dream", "drift", "eagle", "earth", "ember", "fable", "flame",
        "flint", "flora", "forest", "frost", "garden", "giant", "glade", "globe", "grace", "grain",
        "grape", "green", "grove", "harbor", "haven", "hazel", "heron", "honey", "horse", "island",
        "ivory", "jolly", "judge", "kayak", "lemon", "light", "lilac", "linen", "lotus", "lunar",
        "mango", "maple", "marsh", "meadow", "melon", "merry", "minty", "mirth", "moose", "noble",
        "north", "ocean", "olive", "orbit", "otter", "panda", "paper", "peach", "pearl", "pebble",
        "petal", "piano", "pilot", "pine", "pixel", "planet", "plaza", "plum", "polar", "pond",
        "prism", "pulse", "quail", "quartz", "quest", "quiet", "radar", "raven", "ridge", "river",
        "robin", "rocket", "rose", "ruby", "sable", "sailor", "scout", "shadow", "shell", "shore",
        "silver", "slate", "smile", "solar", "spark", "spice", "spruce", "star", "stone", "storm",
        "stream", "sugar", "sunny", "swift", "table", "tiger", "timber", "topaz", "tower", "trail",
        "tulip", "turtle", "valley", "velvet", "violet", "walnut", "water", "whale", "wheat", "willow",
        "windy", "winter", "wonder", "zenith", "zephyr"
    )
    return $script:customWordList
}

function New-EasyPassword {
    param(
        [int]$Length = 18,
        [bool]$UseUpper = $true,
        [bool]$UseLower = $true,
        [bool]$UseDigits = $true,
        [bool]$UseSymbols = $true
    )
    if (-not ($UseUpper -or $UseLower -or $UseDigits -or $UseSymbols)) { return "" }
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $words = Get-WordList
    $digits = "23456789"
    $symbols = '!@#$%&*_-+=?'
    $sep = if ($UseSymbols) { "-" } else { "" }
    $suffix = ""
    if ($UseDigits -and $Length -ge 6) {
        $d1 = $digits.Chars((Get-CryptoIndex -Rng $rng -Max $digits.Length))
        $d2 = $digits.Chars((Get-CryptoIndex -Rng $rng -Max $digits.Length))
        $suffix += "$d1$d2"
    }
    if ($UseSymbols -and $Length -ge 5) {
        $sym = $symbols.Chars((Get-CryptoIndex -Rng $rng -Max $symbols.Length))
        $suffix += $sym
    }
    if (-not ($UseUpper -or $UseLower)) {
        $sbNum = New-Object System.Text.StringBuilder
        while ($sbNum.Length -lt $Length) {
            if ($UseDigits) {
                [void]$sbNum.Append($digits.Chars((Get-CryptoIndex -Rng $rng -Max $digits.Length)))
            }
            else {
                [void]$sbNum.Append($symbols.Chars((Get-CryptoIndex -Rng $rng -Max $symbols.Length)))
            }
        }
        $rng.Dispose()
        return $sbNum.ToString().Substring(0, $Length)
    }
    $targetWordArea = [Math]::Max(3, $Length - $suffix.Length)
    $pickedWords = New-Object System.Collections.Generic.List[string]
    $currentLen = 0
    while ($currentLen -lt $targetWordArea) {
        $neededSep = if ($pickedWords.Count -gt 0) { $sep.Length } else { 0 }
        $remaining = $targetWordArea - $currentLen - $neededSep
        if ($remaining -le 0) { break }
        $exactMatches = @($words | Where-Object { $PSItem.Length -eq $remaining })
        if ($exactMatches.Count -gt 0) {
            $w = $exactMatches[(Get-CryptoIndex -Rng $rng -Max $exactMatches.Count)]
        }
        else {
            $fits = @($words | Where-Object { $PSItem.Length -le $remaining })
            if ($fits.Count -gt 0) {
                $w = $fits[(Get-CryptoIndex -Rng $rng -Max $fits.Count)]
            }
            else {
                $w = $words[(Get-CryptoIndex -Rng $rng -Max $words.Count)].Substring(0, $remaining)
            }
        }
        if ($UseUpper -and -not $UseLower) {
            $w = $w.ToUpper()
        }
        elseif ($UseUpper -and $UseLower) {
            $w = $w.Substring(0, 1).ToUpper() + $w.Substring(1)
        }
        $pickedWords.Add($w)
        $currentLen += $neededSep + $w.Length
    }
    $wordPart = $pickedWords -join $sep
    $finalPass = $wordPart + $suffix
    while ($finalPass.Length -lt $Length) {
        if ($UseDigits) {
            $finalPass += $digits.Chars((Get-CryptoIndex -Rng $rng -Max $digits.Length))
        }
        elseif ($UseSymbols) {
            $finalPass += $symbols.Chars((Get-CryptoIndex -Rng $rng -Max $symbols.Length))
        }
        elseif ($UseLower) {
            $finalPass += "a"
        }
        else {
            $finalPass += "A"
        }
    }
    $rng.Dispose()
    return $finalPass.Substring(0, $Length)
}

function Show-TextPromptDialog {
    param(
        [string]$Title,
        [string]$LabelText,
        [string]$DefaultValue = "",
        [bool]$IsPassword = $false,
        [System.Windows.Forms.IWin32Window]$Owner = $null
    )
    $t = Get-Theme

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = $Title
    $dlg.Size = New-Object System.Drawing.Size(370, 175)
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false
    $dlg.MinimizeBox = $false
    $dlg.Font = $uiFont
    $dlg.BackColor = $t.Bg
    $dlg.ForeColor = $t.Text

    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $LabelText
    $lbl.Location = "18,16"
    $lbl.Size = "320,20"
    $lbl.ForeColor = $t.Muted

    $inputWrap = New-Object System.Windows.Forms.Panel
    $inputWrap.Location = "18,42"
    $inputWrap.Size = "318,30"
    $inputWrap.BackColor = $t.Surface
    Set-RoundedRegion -Ctrl $inputWrap -Radius 8

    $txt = New-Object System.Windows.Forms.TextBox
    $txt.Text = $DefaultValue
    $txt.Location = "9,5"
    $txt.Size = "300,20"
    $txt.BorderStyle = "None"
    $txt.BackColor = $t.Surface
    $txt.ForeColor = $t.Text
    $txt.Font = $uiFont
    if ($IsPassword) { $txt.UseSystemPasswordChar = $true }
    $inputWrap.Controls.Add($txt)

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text = "OK"
    $btnOk.Location = "172,88"
    $btnOk.Size = "78,30"
    $btnOk.DialogResult = "OK"
    Style-DialogButton -Btn $btnOk -Role "Primary"

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Cancel"
    $btnCancel.Location = "258,88"
    $btnCancel.Size = "78,30"
    $btnCancel.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCancel -Role "Default"

    $dlg.Controls.AddRange(@($lbl, $inputWrap, $btnOk, $btnCancel))
    $dlg.AcceptButton = $btnOk
    $dlg.CancelButton = $btnCancel

    $val = $null
    try {
        $res = if ($null -ne $Owner) { $dlg.ShowDialog($Owner) } else { $dlg.ShowDialog() }
        if ($res -eq [System.Windows.Forms.DialogResult]::OK) {
            $val = $txt.Text
            if ($IsPassword) { return $val }
            return $val.Trim()
        }
        return $null
    }
    finally {
        $val = $null
        $txt.Clear()
        $dlg.Dispose()
    }
}

$script:conn = $null
$script:vaultMode = "SQLite"
$script:vaultStore = $null
$script:vaultSalt = $null

function Get-VaultModeFromPath {
    param([string]$Path)
    if ([System.IO.Path]::GetExtension($Path).Equals(".vault", [System.StringComparison]::OrdinalIgnoreCase)) {
        return "File"
    }
    return "SQLite"
}

function Protect-FieldBox {
    param([string]$PlainText, [byte[]]$Key = $script:aesKey)
    $enc = Protect-Secret -PlainText $PlainText -Key $Key
    return [PSCustomObject]@{
        C  = [Convert]::ToBase64String($enc.Cipher)
        IV = [Convert]::ToBase64String($enc.IV)
    }
}

function Unprotect-FieldBox {
    param([object]$Box, [byte[]]$Key = $script:aesKey)
    if ($null -eq $Box -or [string]::IsNullOrEmpty($Box.C) -or [string]::IsNullOrEmpty($Box.IV)) { return "" }
    return Unprotect-Secret -Cipher ([Convert]::FromBase64String($Box.C)) -IV ([Convert]::FromBase64String($Box.IV)) -Key $Key
}

function Protect-BytesBox {
    param([byte[]]$PlainBytes, [byte[]]$Key = $script:aesKey)
    $enc = Protect-Bytes -PlainBytes $PlainBytes -Key $Key
    return [PSCustomObject]@{
        C  = [Convert]::ToBase64String($enc.Cipher)
        IV = [Convert]::ToBase64String($enc.IV)
    }
}

function Unprotect-BytesBox {
    param([object]$Box, [byte[]]$Key = $script:aesKey)
    if ($null -eq $Box -or [string]::IsNullOrEmpty($Box.C) -or [string]::IsNullOrEmpty($Box.IV)) { return [byte[]]@() }
    return Unprotect-Bytes -Cipher ([Convert]::FromBase64String($Box.C)) -IV ([Convert]::FromBase64String($Box.IV)) -Key $Key
}

function Write-DualEncryptedVaultFile {
    param(
        [string]$TargetPath,
        [object]$StoreObj,
        [byte[]]$Key,
        [byte[]]$Salt
    )
    $vDir = Split-Path -Path $TargetPath -Parent
    if ($vDir -and -not (Test-Path $vDir)) { New-Item -ItemType Directory -Path $vDir -Force | Out-Null }

    $jsonText = $null
    [byte[]]$authBuffer = $null
    try {
        $jsonText = $StoreObj | ConvertTo-Json -Depth 10 -Compress
        $outerEnc = Protect-Secret -PlainText $jsonText -Key $Key
        $jsonText = $null

        [byte[]]$iv = $outerEnc.IV
        [byte[]]$cipher = $outerEnc.Cipher

        $authBuffer = New-Object byte[] (32 + $cipher.Length)
        [Buffer]::BlockCopy($Salt, 0, $authBuffer, 0, 16)
        [Buffer]::BlockCopy($iv, 0, $authBuffer, 16, 16)
        [Buffer]::BlockCopy($cipher, 0, $authBuffer, 32, $cipher.Length)

        $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, $Key)
        try {
            [byte[]]$tag = $hmac.ComputeHash($authBuffer)
        }
        finally {
            $hmac.Dispose()
        }

        [byte[]]$fileBytes = New-Object byte[] (64 + $cipher.Length)
        [Buffer]::BlockCopy($Salt, 0, $fileBytes, 0, 16)
        [Buffer]::BlockCopy($iv, 0, $fileBytes, 16, 16)
        [Buffer]::BlockCopy($tag, 0, $fileBytes, 32, 32)
        [Buffer]::BlockCopy($cipher, 0, $fileBytes, 64, $cipher.Length)

        $tmpPath = "$TargetPath.tmp"
        [System.IO.File]::WriteAllBytes($tmpPath, $fileBytes)
        Move-Item -Path $tmpPath -Destination $TargetPath -Force
    }
    finally {
        $jsonText = $null
        if ($null -ne $authBuffer -and $authBuffer.Length -gt 0) {
            [Array]::Clear($authBuffer, 0, $authBuffer.Length)
        }
    }
}

function Save-EncryptedVaultFile {
    if ($script:vaultMode -ne "File" -or $null -eq $script:vaultStore -or $null -eq $script:aesKey -or $null -eq $script:vaultSalt) { return }
    Write-DualEncryptedVaultFile -TargetPath $VaultPath -StoreObj $script:vaultStore -Key $script:aesKey -Salt $script:vaultSalt
}

function Open-EncryptedVaultFile {
    param([string]$TargetPath, [string]$Password)
    if (-not (Test-Path $TargetPath)) { return $false }
    [byte[]]$fileBytes = [System.IO.File]::ReadAllBytes($TargetPath)
    if ($fileBytes.Length -lt 80) { return $false }

    $salt = New-Object byte[] 16
    $iv = New-Object byte[] 16
    $storedTag = New-Object byte[] 32
    $cipherLen = $fileBytes.Length - 64
    $cipher = New-Object byte[] $cipherLen
    [Buffer]::BlockCopy($fileBytes, 0, $salt, 0, 16)
    [Buffer]::BlockCopy($fileBytes, 16, $iv, 0, 16)
    [Buffer]::BlockCopy($fileBytes, 32, $storedTag, 0, 32)
    [Buffer]::BlockCopy($fileBytes, 64, $cipher, 0, $cipherLen)

    [byte[]]$candidateKey = Get-DerivedKey -Password $Password -Salt $salt
    [byte[]]$authBuffer = $null
    $jsonText = $null
    $unlocked = $false

    try {
        $authBuffer = New-Object byte[] (32 + $cipherLen)
        [Buffer]::BlockCopy($salt, 0, $authBuffer, 0, 16)
        [Buffer]::BlockCopy($iv, 0, $authBuffer, 16, 16)
        [Buffer]::BlockCopy($cipher, 0, $authBuffer, 32, $cipherLen)

        $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, $candidateKey)
        try {
            [byte[]]$computedTag = $hmac.ComputeHash($authBuffer)
        }
        finally {
            $hmac.Dispose()
        }

        $diff = 0
        for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($storedTag[$i] -bxor $computedTag[$i]) }
        if ($diff -ne 0) { return $false }

        $jsonText = Unprotect-Secret -Cipher $cipher -IV $iv -Key $candidateKey
        $parsed = $jsonText | ConvertFrom-Json
        $jsonText = $null

        $grpList = New-Object System.Collections.Generic.List[object]
        foreach ($g in $parsed.groups) { $grpList.Add($g) }

        $entList = New-Object System.Collections.Generic.List[object]
        foreach ($e in $parsed.entries) {
            if ($null -eq $e.history) { $e | Add-Member -NotePropertyName history -NotePropertyValue @() -Force }
            if ($null -eq $e.extra_fields) { $e | Add-Member -NotePropertyName extra_fields -NotePropertyValue @() -Force }
            if ($null -eq $e.attachments) { $e | Add-Member -NotePropertyName attachments -NotePropertyValue @() -Force }
            $entList.Add($e)
        }

        $script:vaultSalt = $salt
        $script:aesKey = $candidateKey
        $script:vaultStore = [PSCustomObject]@{
            nextGroupId = [int]$parsed.nextGroupId
            nextEntryId = [int]$parsed.nextEntryId
            groups      = $grpList
            entries     = $entList
        }
        $unlocked = $true
        return $true
    }
    finally {
        $jsonText = $null
        if ($null -ne $authBuffer -and $authBuffer.Length -gt 0) {
            [Array]::Clear($authBuffer, 0, $authBuffer.Length)
        }
        if (-not $unlocked -and $null -ne $candidateKey) {
            [Array]::Clear($candidateKey, 0, $candidateKey.Length)
        }
    }
}

function Initialize-VaultDatabase {
    param([string]$TargetVaultPath)
    $script:vaultMode = Get-VaultModeFromPath -Path $TargetVaultPath

    if ($script:vaultMode -eq "SQLite" -and -not (Test-SqliteAvailable)) {
        $fallbackPath = [System.IO.Path]::ChangeExtension($TargetVaultPath, ".vault")
        $script:VaultPath = $fallbackPath
        $TargetVaultPath = $fallbackPath
        $script:vaultMode = "File"
        Save-AppConfig
    }

    if ($null -ne $script:conn) {
        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
        try { $script:conn.Close(); $script:conn.Dispose() } catch { }
        $script:conn = $null
        if ($script:sqliteLoaded) { [System.Data.SQLite.SQLiteConnection]::ClearAllPools() }
    }
    Ensure-VaultDirectories

    if ($script:vaultMode -eq "File") {
        $script:vaultStore = $null
        $script:vaultSalt = $null
        return (-not (Test-Path $TargetVaultPath))
    }

    Ensure-SqliteLoaded
    $script:conn = New-Object System.Data.SQLite.SQLiteConnection("Data Source=$TargetVaultPath;Version=3;Pooling=False;")
    $script:conn.Open()
    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = @"
CREATE TABLE IF NOT EXISTS meta (
id INTEGER PRIMARY KEY CHECK (id = 1),
salt BLOB NOT NULL,
verifier BLOB NOT NULL,
ver_iv BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
id INTEGER PRIMARY KEY AUTOINCREMENT,
parent_id INTEGER NULL,
name BLOB NOT NULL,
name_iv BLOB NOT NULL,
sort_order INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS entries (
id INTEGER PRIMARY KEY AUTOINCREMENT,
group_id INTEGER NULL,
title BLOB NOT NULL,
title_iv BLOB NOT NULL,
username BLOB NOT NULL,
user_iv BLOB NOT NULL,
encrypted_password BLOB NOT NULL,
iv BLOB NOT NULL,
url BLOB NULL,
url_iv BLOB NULL,
totp_secret BLOB NULL,
totp_iv BLOB NULL,
notes BLOB NOT NULL,
notes_iv BLOB NOT NULL,
updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS password_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id INTEGER NOT NULL,
    encrypted_password BLOB NOT NULL,
    iv BLOB NOT NULL,
    changed_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS entry_fields (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id INTEGER NOT NULL,
    field_name BLOB NOT NULL,
    name_iv BLOB NOT NULL,
    field_value BLOB NOT NULL,
    val_iv BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS entry_attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id INTEGER NOT NULL,
    file_name BLOB NOT NULL,
    name_iv BLOB NOT NULL,
    file_data BLOB NOT NULL,
    data_iv BLOB NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0
);
"@
    $cmd.ExecuteNonQuery() | Out-Null

    $grpColCmd = $script:conn.CreateCommand()
    $grpColCmd.CommandText = "PRAGMA table_info(groups);"
    $grpColReader = $grpColCmd.ExecuteReader()
    $hasSortOrder = $false
    while ($grpColReader.Read()) {
        if ([string]$grpColReader["name"] -eq "sort_order") { $hasSortOrder = $true }
    }
    $grpColReader.Close()

    if (-not $hasSortOrder) {
        $alterGrpCmd = $script:conn.CreateCommand()
        $alterGrpCmd.CommandText = "ALTER TABLE groups ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0; UPDATE groups SET sort_order = id;"
        $alterGrpCmd.ExecuteNonQuery() | Out-Null
    }

    $colCheckCmd = $script:conn.CreateCommand()
    $colCheckCmd.CommandText = "PRAGMA table_info(entries);"
    $colReader = $colCheckCmd.ExecuteReader()
    $existingCols = @{}
    while ($colReader.Read()) {
        $existingCols[[string]$colReader["name"]] = $true
    }
    $colReader.Close()
    foreach ($colName in @("group_id", "upn", "upn_iv", "url", "url_iv", "totp_secret", "totp_iv", "is_pinned", "deleted_at")) {
        if (-not $existingCols.ContainsKey($colName)) {
            $colType = if ($colName -eq "group_id") {
                "INTEGER NULL"
            }
            elseif ($colName -eq "is_pinned") {
                "INTEGER NOT NULL DEFAULT 0"
            }
            elseif ($colName -eq "deleted_at") {
                "TEXT NULL"
            }
            else {
                "BLOB NULL"
            }
            $alterCmd = $script:conn.CreateCommand()
            $alterCmd.CommandText = "ALTER TABLE entries ADD COLUMN $colName $colType;"
            $alterCmd.ExecuteNonQuery() | Out-Null
        }
    }
    $metaCheckCmd = $script:conn.CreateCommand()
    $metaCheckCmd.CommandText = "SELECT COUNT(*) FROM meta WHERE id = 1;"
    $hasMeta = ([int]$metaCheckCmd.ExecuteScalar() -gt 0)
    return (-not $hasMeta)
}
function Invoke-AutoPurgeTrash {
    if ($TrashRetentionDays -le 0) { return 0 }
    $cutoffUtc = [DateTime]::UtcNow.AddDays(-$TrashRetentionDays)
    if ($script:vaultMode -eq "File") {
        if ($null -eq $script:vaultStore) { return 0 }
        $removed = 0
        for ($i = $script:vaultStore.entries.Count - 1; $i -ge 0; $i--) {
            $ent = $script:vaultStore.entries[$i]
            if (-not [string]::IsNullOrWhiteSpace([string]$ent.deleted_at)) {
                $delDate = [DateTime]::MinValue
                if ([DateTime]::TryParse([string]$ent.deleted_at, [ref]$delDate)) {
                    if ($delDate.ToUniversalTime() -le $cutoffUtc) {
                        $script:vaultStore.entries.RemoveAt($i)
                        $removed++
                    }
                }
            }
        }
        if ($removed -gt 0) { Save-EncryptedVaultFile }
        return $removed
    }

    if ($null -eq $script:conn) { return 0 }
    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "SELECT id, deleted_at FROM entries WHERE deleted_at IS NOT NULL AND deleted_at <> '';"
    $r = $cmd.ExecuteReader()

    $expiredIds = New-Object System.Collections.Generic.List[int]
    while ($r.Read()) {
        $delStr = [string]$r["deleted_at"]
        $delDate = [DateTime]::MinValue
        if ([DateTime]::TryParse($delStr, [ref]$delDate)) {
            if ($delDate.ToUniversalTime() -le $cutoffUtc) {
                $expiredIds.Add([int]$r["id"])
            }
        }
    }
    $r.Close()

    foreach ($eid in $expiredIds) {
        $d1 = $script:conn.CreateCommand(); $d1.CommandText = "DELETE FROM entries WHERE id = @id;"; $d1.Parameters.AddWithValue("@id", $eid) | Out-Null; $d1.ExecuteNonQuery() | Out-Null
        $d2 = $script:conn.CreateCommand(); $d2.CommandText = "DELETE FROM password_history WHERE entry_id = @id;"; $d2.Parameters.AddWithValue("@id", $eid) | Out-Null; $d2.ExecuteNonQuery() | Out-Null
        $d3 = $script:conn.CreateCommand(); $d3.CommandText = "DELETE FROM entry_fields WHERE entry_id = @id;"; $d3.Parameters.AddWithValue("@id", $eid) | Out-Null; $d3.ExecuteNonQuery() | Out-Null
        $d4 = $script:conn.CreateCommand(); $d4.CommandText = "DELETE FROM entry_attachments WHERE entry_id = @id;"; $d4.Parameters.AddWithValue("@id", $eid) | Out-Null; $d4.ExecuteNonQuery() | Out-Null
    }

    return $expiredIds.Count
}

function Select-VaultFileDialog {
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Title = "Open Existing or Create New Vault (.vault / .s3db)"
    $sfd.Filter = if ($script:sqliteAvailable) {
        "Encrypted File Vault (*.vault)|*.vault|SQLite Vault (*.s3db)|*.s3db|All Files (*.*)|*.*"
    } else {
        "Encrypted File Vault (*.vault)|*.vault|All Files (*.*)|*.*"
    }
    $sfd.FilterIndex = if ($script:vaultMode -eq "File") { 1 } else { 2 }
    $sfd.AddExtension = $true
    $sfd.OverwritePrompt = $false
    $sfd.CheckFileExists = $false
    $sfd.InitialDirectory = Split-Path -Path $VaultPath -Parent
    $sfd.FileName = Split-Path -Path $VaultPath -Leaf
    if ($sfd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        return $sfd.FileName
    }
    return $null
}

function New-VaultFileDialog {
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Title = "Create New Vault (Choose .vault or .s3db)"
    $sfd.Filter = if ($script:sqliteAvailable) {
    "Encrypted File Vault (*.vault)|*.vault|SQLite Vault (*.s3db)|*.s3db|All Files (*.*)|*.*"
    } else {
        "Encrypted File Vault (*.vault)|*.vault|All Files (*.*)|*.*"
    }
    $sfd.FilterIndex = 1
    $sfd.AddExtension = $true
    $sfd.OverwritePrompt = $true
    $sfd.CheckFileExists = $false
    $sfd.InitialDirectory = Split-Path -Path $VaultPath -Parent
    $sfd.FileName = "new_vault"
    if ($sfd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        return $sfd.FileName
    }
    return $null
}

$newVaultAction = {
    $picked = New-VaultFileDialog
    if ([string]::IsNullOrWhiteSpace($picked) -or $picked -eq $VaultPath) { return }

    $prevVault = $VaultPath
    $prevCert = $CertPath
    $prevKey = $script:aesKey
    $prevVcert = $script:vaultCert
    $prevMode = $script:vaultMode
    $prevStore = $script:vaultStore
    $prevSalt = $script:vaultSalt

    if (Test-Path $picked) {
        Remove-Item -Path $picked -Force -ErrorAction SilentlyContinue
    }

    $script:VaultPath = $picked
    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($picked)
    $parentDir = Split-Path -Path $picked -Parent
    $script:CertPath = Join-Path (Join-Path $parentDir "certs") "${baseName}_cert.pfx.b64"
	$script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($script:CertPath, ".whfb")
    if (Test-Path $script:CertPath) {
		Remove-Item -Path $script:CertPath -Force -ErrorAction SilentlyContinue
	}
	Remove-WhfbWrappedKey -InPath $script:WhfbKeyPath

    $null = Initialize-VaultDatabase -TargetVaultPath $VaultPath
    $script:aesKey = $null
    $script:vaultCert = $null

    $created = Show-VaultUnlockDialog -CreatingNew $true -AllowSwitch $false
    if ($created -and $null -ne $script:aesKey) {
        if ($prevVcert) { $prevVcert.Dispose() }
        if ($prevKey) { [Array]::Clear($prevKey, 0, $prevKey.Length) }
        Save-AppConfig
        $mainForm.Text = "MiniPass Vault v$($script:AppVersion) - $VaultPath"
        $lblVaultBadge.Text = "$(Split-Path $VaultPath -Leaf)"
        Update-GroupTree -SelectGroupId $null
        Update-Grid -Filter $txtSearch.Text
        & $updateInspector
        $statusLabel.Text = "Created and opened new vault: $VaultPath"
    }
    else {
        if ($script:conn) {
            try { $script:conn.Close(); $script:conn.Dispose() } catch { }
            if ($script:sqliteLoaded) { [System.Data.SQLite.SQLiteConnection]::ClearAllPools() }
        }
        if (Test-Path $picked) {
            Remove-Item -Path $picked -Force -ErrorAction SilentlyContinue
        }
        $script:VaultPath = $prevVault
        $script:CertPath = $prevCert
		$script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($script:CertPath, ".whfb")
        $script:vaultMode = $prevMode
        if ($prevMode -eq "SQLite") {
            $null = Initialize-VaultDatabase -TargetVaultPath $VaultPath
        }
        else {
            $script:vaultStore = $prevStore
            $script:vaultSalt = $prevSalt
        }
        $script:aesKey = $prevKey
        $script:vaultCert = $prevVcert
        $statusLabel.Text = "New vault creation cancelled."
    }
}

$isNew = Initialize-VaultDatabase -TargetVaultPath $VaultPath
$uiFont = New-Object System.Drawing.Font("Segoe UI", 9.5)
$uiFontBold = New-Object System.Drawing.Font("Segoe UI", 9.5, [System.Drawing.FontStyle]::Bold)
$uiTitleFont = New-Object System.Drawing.Font("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
$uiSmallFont = New-Object System.Drawing.Font("Segoe UI", 8.5)

$script:styledButtons = New-Object System.Collections.Generic.List[hashtable]

$themes = @{
    Dark  = @{
        Bg           = [System.Drawing.Color]::FromArgb(15, 23, 42)
        Surface      = [System.Drawing.Color]::FromArgb(30, 41, 59)
        SurfaceAlt   = [System.Drawing.Color]::FromArgb(24, 33, 49)
        HeaderBg     = [System.Drawing.Color]::FromArgb(20, 29, 47)
        Border       = [System.Drawing.Color]::FromArgb(51, 65, 85)
        Hover        = [System.Drawing.Color]::FromArgb(51, 65, 85)
        Primary      = [System.Drawing.Color]::FromArgb(99, 102, 241)
        PrimaryHover = [System.Drawing.Color]::FromArgb(79, 70, 229)
        AccentText   = [System.Drawing.Color]::FromArgb(129, 140, 248)
        Text         = [System.Drawing.Color]::FromArgb(241, 245, 249)
        Muted        = [System.Drawing.Color]::FromArgb(148, 163, 184)
        SelBg        = [System.Drawing.Color]::FromArgb(49, 46, 129)
        SelText      = [System.Drawing.Color]::FromArgb(224, 231, 255)
        RowHover     = [System.Drawing.Color]::FromArgb(38, 50, 71)
        DangerBg     = [System.Drawing.Color]::FromArgb(127, 29, 29)
        DangerText   = [System.Drawing.Color]::FromArgb(254, 202, 202)
    }
    Light = @{
        Bg           = [System.Drawing.Color]::FromArgb(241, 245, 249)
        Surface      = [System.Drawing.Color]::White
        SurfaceAlt   = [System.Drawing.Color]::FromArgb(248, 250, 252)
        HeaderBg     = [System.Drawing.Color]::FromArgb(248, 250, 252)
        Border       = [System.Drawing.Color]::FromArgb(203, 213, 225)
        Hover        = [System.Drawing.Color]::FromArgb(226, 232, 240)
        Primary      = [System.Drawing.Color]::FromArgb(79, 70, 229)
        PrimaryHover = [System.Drawing.Color]::FromArgb(67, 56, 202)
        AccentText   = [System.Drawing.Color]::FromArgb(79, 70, 229)
        Text         = [System.Drawing.Color]::FromArgb(15, 23, 42)
        Muted        = [System.Drawing.Color]::FromArgb(100, 116, 139)
        SelBg        = [System.Drawing.Color]::FromArgb(224, 231, 255)
        SelText      = [System.Drawing.Color]::FromArgb(49, 46, 129)
        RowHover     = [System.Drawing.Color]::FromArgb(241, 245, 249)
        DangerBg     = [System.Drawing.Color]::FromArgb(254, 226, 226)
        DangerText   = [System.Drawing.Color]::FromArgb(185, 28, 28)
    }
}

function Get-Theme {
    if ($script:isDarkTheme) { return $themes.Dark }
    return $themes.Light
}
function Set-PurePsMenuTheme {
    param(
        [System.Windows.Forms.ToolStrip]$Strip,
        [hashtable]$Theme
    )
    if ($null -eq $Strip) { return }

    $isTopBar = ($Strip -is [System.Windows.Forms.MenuStrip])
    $bgColor = if ($isTopBar) { $Theme.HeaderBg } else { $Theme.Surface }

    $Strip.RenderMode = [System.Windows.Forms.ToolStripRenderMode]::System
    $Strip.BackColor = $bgColor
    $Strip.ForeColor = $Theme.Text
    $Strip.Tag = $Theme

    if (-not $Strip.PSObject.Properties['ThemeHooked']) {
        $Strip | Add-Member -NotePropertyName ThemeHooked -NotePropertyValue $true
        $Strip.Add_Paint({
                param($s, $e)
                $t = $s.Tag
                if ($null -eq $t) { return }
                $pen = New-Object System.Drawing.Pen($t.Border, 1)
                if ($s -is [System.Windows.Forms.MenuStrip]) {
                    $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
                }
                else {
                    $e.Graphics.DrawRectangle($pen, 0, 0, ($s.Width - 1), ($s.Height - 1))
                }
                $pen.Dispose()
            })
    }

    function Update-MenuItems {
        param([System.Windows.Forms.ToolStripItemCollection]$Items, [hashtable]$T)
        foreach ($item in $Items) {
            $item.BackColor = $T.Surface
            $item.ForeColor = $T.Text
            $item.Tag = $T

            if ($item -is [System.Windows.Forms.ToolStripSeparator]) {
                if (-not $item.PSObject.Properties['SepHooked']) {
                    $item | Add-Member -NotePropertyName SepHooked -NotePropertyValue $true
                    $item.Add_Paint({
                            param($s, $e)
                            $th = $s.Tag
                            if ($null -eq $th) { return }
                            $bgBrush = New-Object System.Drawing.SolidBrush($th.Surface)
                            $e.Graphics.FillRectangle($bgBrush, $e.ClipRectangle)
                            $bgBrush.Dispose()

                            $pen = New-Object System.Drawing.Pen($th.Border, 1)
                            $midY = [int]($s.Height / 2)
                            $e.Graphics.DrawLine($pen, 8, $midY, ($s.Width - 8), $midY)
                            $pen.Dispose()
                        })
                }
            }
            elseif ($item -is [System.Windows.Forms.ToolStripMenuItem]) {
                if (-not $item.PSObject.Properties['ItemHooked']) {
                    $item | Add-Member -NotePropertyName ItemHooked -NotePropertyValue $true
                    $item.Add_Paint({
                            param($s, $e)
                            $th = $s.Tag
                            if ($null -eq $th) { return }

                            $isTopLevel = ($s.Owner -is [System.Windows.Forms.MenuStrip])
                            $fillColor = if ($s.Selected -or $s.Pressed) { $th.Hover } elseif ($isTopLevel) { $th.HeaderBg } else { $th.Surface }
                            $bgBrush = New-Object System.Drawing.SolidBrush($fillColor)
                            $e.Graphics.FillRectangle($bgBrush, 0, 0, $s.Width, $s.Height)
                            $bgBrush.Dispose()

                            if ($isTopLevel) {
                                $textRect = New-Object System.Drawing.Rectangle(0, 0, $s.Width, $s.Height)
                                $flags = [System.Windows.Forms.TextFormatFlags]::VerticalCenter -bor [System.Windows.Forms.TextFormatFlags]::HorizontalCenter -bor [System.Windows.Forms.TextFormatFlags]::SingleLine -bor [System.Windows.Forms.TextFormatFlags]::NoPadding
                                [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, $s.Text, $s.Font, $textRect, $th.Text, $flags)
                            }
                            else {
                                $padLeft = 18
                                if ($s.Checked) {
                                    $chkBrush = New-Object System.Drawing.SolidBrush($th.AccentText)
                                    $e.Graphics.FillEllipse($chkBrush, 6, [int](($s.Height - 7) / 2), 7, 7)
                                    $chkBrush.Dispose()
                                }

                                $textRect = New-Object System.Drawing.Rectangle($padLeft, 0, ($s.Width - $padLeft - 18), $s.Height)
                                $flags = [System.Windows.Forms.TextFormatFlags]::VerticalCenter -bor [System.Windows.Forms.TextFormatFlags]::Left -bor [System.Windows.Forms.TextFormatFlags]::SingleLine
                                [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, $s.Text, $s.Font, $textRect, $th.Text, $flags)

                                if ($s.HasDropDownItems) {
                                    $e.Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
                                    $midY = [int]($s.Height / 2)
                                    $arrowX = $s.Width - 13
                                    $pts = [System.Drawing.Point[]]@(
                                        (New-Object System.Drawing.Point($arrowX, ($midY - 4))),
                                        (New-Object System.Drawing.Point(($arrowX + 4), $midY)),
                                        (New-Object System.Drawing.Point($arrowX, ($midY + 4)))
                                    )
                                    $arrowBrush = New-Object System.Drawing.SolidBrush($th.Muted)
                                    $e.Graphics.FillPolygon($arrowBrush, $pts)
                                    $arrowBrush.Dispose()
                                }
                            }
                        })
                }

                if ($item.HasDropDownItems) {
                    $dd = $item.DropDown
                    $dd.RenderMode = [System.Windows.Forms.ToolStripRenderMode]::System
                    $dd.BackColor = $T.Surface
                    $dd.ForeColor = $T.Text
                    $dd.Tag = $T
                    if (-not $dd.PSObject.Properties['DdHooked']) {
                        $dd | Add-Member -NotePropertyName DdHooked -NotePropertyValue $true
                        $dd.Add_Paint({
                                param($s, $e)
                                $th = $s.Tag
                                if ($null -eq $th) { return }
                                $pen = New-Object System.Drawing.Pen($th.Border, 1)
                                $e.Graphics.DrawRectangle($pen, 0, 0, ($s.Width - 1), ($s.Height - 1))
                                $pen.Dispose()
                            })
                    }
                    Update-MenuItems -Items $item.DropDownItems -T $T
                }
            }
        }
    }

    Update-MenuItems -Items $Strip.Items -T $Theme
}

function Set-RoundedRegion {
    param([System.Windows.Forms.Control]$Ctrl, [int]$Radius = 8)
    if ($Ctrl.Width -le 0 -or $Ctrl.Height -le 0) { return }
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $Radius * 2
    $path.AddArc(0, 0, $d, $d, 180, 90)
    $path.AddArc(($Ctrl.Width - $d), 0, $d, $d, 270, 90)
    $path.AddArc(($Ctrl.Width - $d), ($Ctrl.Height - $d), $d, $d, 0, 90)
    $path.AddArc(0, ($Ctrl.Height - $d), $d, $d, 90, 90)
    $path.CloseFigure()
    $oldRegion = $Ctrl.Region
    $Ctrl.Region = New-Object System.Drawing.Region($path)
    if ($null -ne $oldRegion) { $oldRegion.Dispose() }
    $path.Dispose()
}

function Style-DialogButton {
    param(
        [System.Windows.Forms.Button]$Btn,
        [string]$Role = "Default"
    )
    $t = Get-Theme
    $Btn.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $Btn.FlatAppearance.BorderSize = 0
    $Btn.Cursor = [System.Windows.Forms.Cursors]::Hand
    $Btn.Font = if ($Role -eq "Primary") { $uiFontBold } else { $uiFont }
    if ($Role -eq "Primary") {
        $Btn.BackColor = $t.Primary
        $Btn.ForeColor = [System.Drawing.Color]::White
        $Btn.FlatAppearance.MouseOverBackColor = $t.PrimaryHover
    }
    elseif ($Role -eq "Subtle") {
        $Btn.BackColor = $t.Surface
        $Btn.ForeColor = $t.AccentText
        $Btn.FlatAppearance.MouseOverBackColor = $t.Hover
    }
    else {
        $Btn.BackColor = $t.SurfaceAlt
        $Btn.ForeColor = $t.Text
        $Btn.FlatAppearance.MouseOverBackColor = $t.Hover
    }
    Set-RoundedRegion -Ctrl $Btn -Radius 8
    $Btn.Add_Resize({ param($s, $e) Set-RoundedRegion -Ctrl $s -Radius 8 })
}

function Register-UnsavedCloseGuard {
    param(
        [Parameter(Mandatory)] [System.Windows.Forms.Form]$Form,
        [Parameter(Mandatory)] [System.Windows.Forms.Button]$SaveButton,
        [Parameter(Mandatory)] [scriptblock]$IsDirtyScript,
        [Parameter(Mandatory)] [scriptblock]$ValidateScript,
        [string]$PromptTitle = "Unsaved Changes",
        [string]$PromptMessage = "You have unsaved changes.`n`nSave changes before closing?"
    )

    $state = [PSCustomObject]@{ Saving = $false }

    $SaveButton.Add_Click({
            $state.Saving = $true
        }.GetNewClosure())

    $Form.Add_FormClosing({
            param($sender, $e)
            if ($state.Saving) {
                if (-not (& $ValidateScript)) {
                    $state.Saving = $false
                    $e.Cancel = $true
                }
                return
            }

            if (& $IsDirtyScript) {
                $choice = [System.Windows.Forms.MessageBox]::Show(
                    $PromptMessage,
                    $PromptTitle,
                    [System.Windows.Forms.MessageBoxButtons]::YesNoCancel,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                )

                if ($choice -eq [System.Windows.Forms.DialogResult]::Yes) {
                    if (-not (& $ValidateScript)) {
                        $e.Cancel = $true
                        return
                    }
                    $state.Saving = $true
                    $Form.DialogResult = [System.Windows.Forms.DialogResult]::OK
                }
                elseif ($choice -eq [System.Windows.Forms.DialogResult]::Cancel) {
                    $e.Cancel = $true
                }
            }
        }.GetNewClosure())
}
function Register-PillButton {
    param(
        [System.Windows.Forms.Button]$Btn,
        [string]$Role = "Default"
    )
    Style-DialogButton -Btn $Btn -Role $Role
    $script:styledButtons.Add(@{ Button = $Btn; Role = $Role })
}

function Show-VaultUnlockDialog {
    param(
        [bool]$CreatingNew,
        [bool]$AllowSwitch = $true
    )

    $t = Get-Theme
    $localCreating = $CreatingNew

    $loginForm = New-Object System.Windows.Forms.Form
    $loginForm.StartPosition = "CenterScreen"
    $loginForm.FormBorderStyle = "FixedDialog"
    $loginForm.MaximizeBox = $false
    $loginForm.MinimizeBox = $false
    $loginForm.Font = $uiFont
    $loginForm.BackColor = $t.Bg
    $loginForm.ForeColor = $t.Text

    $dlgHeader = New-Object System.Windows.Forms.Panel
    $dlgHeader.Location = New-Object System.Drawing.Point(0, 0)
    $dlgHeader.Size = New-Object System.Drawing.Size(470, 44)
    $dlgHeader.BackColor = $t.HeaderBg
    $dlgHeader.Add_Paint({
            param($s, $e)
            $g = $e.Graphics
            $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
            $br = New-Object System.Drawing.SolidBrush($t.Primary)
            $g.FillEllipse($br, 16, 10, 24, 24)
            $br.Dispose()
            $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, 1.6)
            $g.DrawArc($pen, 23, 14, 10, 8, 180, 180)
            $g.DrawRectangle($pen, 22, 19, 12, 8)
            $pen.Dispose()

            $linePen = New-Object System.Drawing.Pen($t.Border, 1)
            $g.DrawLine($linePen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
            $linePen.Dispose()
        })
    $loginForm.Controls.Add($dlgHeader)

    $lblHeaderTitle = New-Object System.Windows.Forms.Label
    $lblHeaderTitle.Font = $uiFontBold
    $lblHeaderTitle.ForeColor = $t.Text
    $lblHeaderTitle.Location = New-Object System.Drawing.Point(48, 12)
    $lblHeaderTitle.Size = New-Object System.Drawing.Size(380, 22)
    $dlgHeader.Controls.Add($lblHeaderTitle)

    $lblVaultPath = New-Object System.Windows.Forms.Label
    $lblVaultPath.Font = $uiSmallFont
    $lblVaultPath.Location = New-Object System.Drawing.Point(20, 54)
    $lblVaultPath.Size = New-Object System.Drawing.Size(415, 34)
    $lblVaultPath.ForeColor = $t.AccentText
    $loginForm.Controls.Add($lblVaultPath)

    $lblPrompt = New-Object System.Windows.Forms.Label
    $lblPrompt.Location = New-Object System.Drawing.Point(20, 92)
    $lblPrompt.Size = New-Object System.Drawing.Size(415, 20)
    $lblPrompt.ForeColor = $t.Muted
    $loginForm.Controls.Add($lblPrompt)

    $passBoxWrap = New-Object System.Windows.Forms.Panel
    $passBoxWrap.Location = New-Object System.Drawing.Point(20, 116)
    $passBoxWrap.Size = New-Object System.Drawing.Size(415, 32)
    $passBoxWrap.BackColor = $t.Surface
    Set-RoundedRegion -Ctrl $passBoxWrap -Radius 8
    $loginForm.Controls.Add($passBoxWrap)

    $txtMaster = New-Object System.Windows.Forms.TextBox
    $txtMaster.Location = New-Object System.Drawing.Point(10, 6)
    $txtMaster.Size = New-Object System.Drawing.Size(395, 22)
    $txtMaster.BorderStyle = "None"
    $txtMaster.BackColor = $t.Surface
    $txtMaster.ForeColor = $t.Text
    $txtMaster.Font = $uiFont
    $txtMaster.UseSystemPasswordChar = $true
    $passBoxWrap.Controls.Add($txtMaster)

    $lblConfirmPrompt = New-Object System.Windows.Forms.Label
    $lblConfirmPrompt.Text = "Confirm Master Password:"
    $lblConfirmPrompt.Location = New-Object System.Drawing.Point(20, 156)
    $lblConfirmPrompt.Size = New-Object System.Drawing.Size(415, 20)
    $lblConfirmPrompt.ForeColor = $t.Muted
    $loginForm.Controls.Add($lblConfirmPrompt)

    $confirmBoxWrap = New-Object System.Windows.Forms.Panel
    $confirmBoxWrap.Location = New-Object System.Drawing.Point(20, 180)
    $confirmBoxWrap.Size = New-Object System.Drawing.Size(415, 32)
    $confirmBoxWrap.BackColor = $t.Surface
    Set-RoundedRegion -Ctrl $confirmBoxWrap -Radius 8
    $loginForm.Controls.Add($confirmBoxWrap)

    $txtConfirmMaster = New-Object System.Windows.Forms.TextBox
    $txtConfirmMaster.Location = New-Object System.Drawing.Point(10, 6)
    $txtConfirmMaster.Size = New-Object System.Drawing.Size(395, 22)
    $txtConfirmMaster.BorderStyle = "None"
    $txtConfirmMaster.BackColor = $t.Surface
    $txtConfirmMaster.ForeColor = $t.Text
    $txtConfirmMaster.Font = $uiFont
    $txtConfirmMaster.UseSystemPasswordChar = $true
    $confirmBoxWrap.Controls.Add($txtConfirmMaster)

        $btnNewLogin = New-Object System.Windows.Forms.Button
    $btnNewLogin.Text = "New..."
    $btnNewLogin.Size = New-Object System.Drawing.Size(64, 32)
    $btnNewLogin.Visible = $AllowSwitch
    Style-DialogButton -Btn $btnNewLogin -Role "Subtle"
    $loginForm.Controls.Add($btnNewLogin)

    $btnSwitchLogin = New-Object System.Windows.Forms.Button
    $btnSwitchLogin.Text = "Switch..."
    $btnSwitchLogin.Size = New-Object System.Drawing.Size(72, 32)
    $btnSwitchLogin.Visible = $AllowSwitch
    Style-DialogButton -Btn $btnSwitchLogin -Role "Subtle"
    $loginForm.Controls.Add($btnSwitchLogin)

    $btnWhfb = New-Object System.Windows.Forms.Button
    $btnWhfb.Text = "Windows Hello"
    $btnWhfb.Size = New-Object System.Drawing.Size(112, 32)
    Style-DialogButton -Btn $btnWhfb -Role "Subtle"
    $loginForm.Controls.Add($btnWhfb)

    $btnUnlock = New-Object System.Windows.Forms.Button
    $btnUnlock.Size = New-Object System.Drawing.Size(92, 32)
    $btnUnlock.DialogResult = [System.Windows.Forms.DialogResult]::OK
    Style-DialogButton -Btn $btnUnlock -Role "Primary"
    $loginForm.AcceptButton = $btnUnlock
    $loginForm.Controls.Add($btnUnlock)

    $btnExit = New-Object System.Windows.Forms.Button
    $btnExit.Text = "Cancel"
    $btnExit.Size = New-Object System.Drawing.Size(74, 32)
    $btnExit.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    Style-DialogButton -Btn $btnExit -Role "Default"
    $loginForm.CancelButton = $btnExit
    $loginForm.Controls.Add($btnExit)

    $tryWhfbUnlock = {
		$btnWhfb.Enabled = $false
		try{
			if (-not (Request-WindowsHelloVerification -Message "Unlock $(Split-Path $VaultPath -Leaf)" -OwnerHandle $loginForm.Handle)) {
				return $false
			}
		}
		finally {
			if (-not $loginForm.IsDisposed) { $btnWhfb.Enabled = $true }
		}
        $unwrapped = Get-WhfbWrappedKey -InPath $script:WhfbKeyPath
        if ($null -eq $unwrapped) {
            [System.Windows.Forms.MessageBox]::Show(
                "Windows Hello cache missing or invalid. Please unlock with your Master Password once to re-link.",
                "Windows Hello", "OK", "Warning"
            ) | Out-Null
            return $false
        }

        try {
            if ($script:vaultMode -eq "File") {
                if (Open-EncryptedVaultFile -TargetPath $VaultPath -Password $unwrapped.Password) {
                    if ($null -ne $unwrapped.AesKey) {
                        [Array]::Clear($unwrapped.AesKey, 0, $unwrapped.AesKey.Length)
                    }
                    if (-not (Test-Path $CertPath)) {
                        $script:vaultCert = New-AndSaveEncryptedPfx -Password $unwrapped.Password -AesKey $script:aesKey -OutFile $CertPath
                    }
                    else {
                        $script:vaultCert = Import-EncryptedBase64PfxFile -InFile $CertPath -Password $unwrapped.Password -AesKey $script:aesKey
                    }
                    return $true
                }
            }
            else {
                $script:aesKey = $unwrapped.AesKey
                if (-not (Test-Path $CertPath)) {
                    $script:vaultCert = New-AndSaveEncryptedPfx -Password $unwrapped.Password -AesKey $script:aesKey -OutFile $CertPath
                }
                else {
                    $script:vaultCert = Import-EncryptedBase64PfxFile -InFile $CertPath -Password $unwrapped.Password -AesKey $script:aesKey
                }
                return $true
            }
            return $false
        }
        finally {
            if ($null -ne $unwrapped) {
                $unwrapped.Password = $null
                $unwrapped.AesKey = $null
                $unwrapped = $null
            }
        }
    }

    $btnWhfb.Add_Click({
            if (& $tryWhfbUnlock) {
                $loginForm.Tag = "WHFB_UNLOCKED"
                $loginForm.DialogResult = [System.Windows.Forms.DialogResult]::OK
                $loginForm.Close()
            }
        })

    $updateLoginDialogMode = {
        param([bool]$CreatingFlag)
        $modeTag = if ($script:vaultMode -eq "File") { "[Encrypted File]" } else { "[SQLite]" }
        $loginForm.Text = if ($CreatingFlag) { "Create New Vault $modeTag" } else { "Unlock Vault $modeTag" }
        $lblHeaderTitle.Text = if ($CreatingFlag) { "Create New Encrypted Vault $modeTag" } else { "Unlock MiniPass Vault $modeTag" }
        $lblVaultPath.Text = "Vault: $VaultPath"
        $lblPrompt.Text = if ($CreatingFlag) { "Create a Master Password for your new vault:" } else { "Enter Master Password to unlock:" }
        $btnUnlock.Text = if ($CreatingFlag) { "Create Vault" } else { "Unlock" }

        $lblConfirmPrompt.Visible = $CreatingFlag
        $confirmBoxWrap.Visible = $CreatingFlag

        $whfbReady = (-not $CreatingFlag -and $script:EnableWhfb -and (Test-Path -LiteralPath $script:WhfbKeyPath) -and (Test-WindowsHelloAvailable))
        $btnWhfb.Visible = $whfbReady

        $btnY = if ($CreatingFlag) { 228 } else { 164 }
        $formH = if ($CreatingFlag) { 318 } else { 255 }

        $btnNewLogin.Location = New-Object System.Drawing.Point(20, $btnY)
        $btnSwitchLogin.Location = New-Object System.Drawing.Point(88, $btnY)
        $btnWhfb.Location = New-Object System.Drawing.Point($(if ($AllowSwitch) { 166 } else { 20 }), $btnY)
        $btnUnlock.Location = New-Object System.Drawing.Point(285, $btnY)
        $btnExit.Location = New-Object System.Drawing.Point(381, $btnY)
        $loginForm.Size = New-Object System.Drawing.Size(490, $formH)

        $txtMaster.Clear()
        $txtConfirmMaster.Clear()
        $txtMaster.Focus()
    }

    & $updateLoginDialogMode $localCreating

    $btnNewLogin.Add_Click({
            $picked = New-VaultFileDialog
            if (-not [string]::IsNullOrWhiteSpace($picked)) {
                if (Test-Path $picked) {
                    if ($null -ne $script:conn -and $picked -eq $VaultPath) {
                        try { $script:conn.Close(); $script:conn.Dispose() } catch { }
                        if ($script:sqliteLoaded) { [System.Data.SQLite.SQLiteConnection]::ClearAllPools() }
                        $script:conn = $null
                    }
                    Remove-Item -Path $picked -Force -ErrorAction SilentlyContinue
                }

                $script:VaultPath = $picked
                $baseName = [System.IO.Path]::GetFileNameWithoutExtension($picked)
                $parentDir = Split-Path -Path $picked -Parent
                $script:CertPath = Join-Path (Join-Path $parentDir "certs") "${baseName}_cert.pfx.b64"
                $script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($script:CertPath, ".whfb")
                if (Test-Path $script:CertPath) {
                    Remove-Item -Path $script:CertPath -Force -ErrorAction SilentlyContinue
                }
                if (Test-Path $script:WhfbKeyPath) {
					Remove-WhfbWrappedKey -InPath $script:WhfbKeyPath
                }
                Save-AppConfig

                $localCreating = Initialize-VaultDatabase -TargetVaultPath $VaultPath
                & $updateLoginDialogMode $localCreating
            }
        })

    $btnSwitchLogin.Add_Click({
            $picked = Select-VaultFileDialog
            if (-not [string]::IsNullOrWhiteSpace($picked) -and $picked -ne $VaultPath) {
                $script:VaultPath = $picked
                $baseName = [System.IO.Path]::GetFileNameWithoutExtension($picked)
                $parentDir = Split-Path -Path $picked -Parent
                $script:CertPath = Join-Path (Join-Path $parentDir "certs") "${baseName}_cert.pfx.b64"
                $script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($script:CertPath, ".whfb")
                Save-AppConfig

                $localCreating = Initialize-VaultDatabase -TargetVaultPath $VaultPath
                & $updateLoginDialogMode $localCreating
            }
        })

    $loginForm.Add_Shown({
            $loginForm.Activate()
			
            if (-not $ShowWindow) {
                $consolePtr = [Console.Window]::GetHostWindow()
                if ($consolePtr -ne [IntPtr]::Zero) {
                    [Console.Window]::ShowWindow($consolePtr, 0) | Out-Null # SW_HIDE
                }
            }
			
			# Record the first display before reqeusting  verification
			$isInitialLaunch = -not $script:InitialLoginShown
			$script:InitialLoginShown = $true
			
            if ($isInitialLaunch -and -not $localCreating -and $script:EnableWhfb -and (Test-Path -LiteralPath $script:WhfbKeyPath) -and (Test-WindowsHelloAvailable)) {
                if (& $tryWhfbUnlock) {
                    $loginForm.Tag = "WHFB_UNLOCKED"
                    $loginForm.DialogResult = [System.Windows.Forms.DialogResult]::OK
                    $loginForm.Close()
                }
            }
        })

    $masterPass = $null
    try {
        while ($true) {
            $loginForm.DialogResult = [System.Windows.Forms.DialogResult]::None
            $loginForm.Tag = $null
            $res = $loginForm.ShowDialog()

            if ($res -ne [System.Windows.Forms.DialogResult]::OK) {
                return $false
            }

            if ($loginForm.Tag -eq "WHFB_UNLOCKED") {
                return $true
            }

            $masterPass = $txtMaster.Text
            if ([string]::IsNullOrWhiteSpace($masterPass)) {
                $masterPass = $null
                [System.Windows.Forms.MessageBox]::Show("Password cannot be empty.", "Warning", "OK", "Warning") | Out-Null
                $txtMaster.Focus()
                continue
            }

            if ($localCreating) {
                if ($masterPass -cne $txtConfirmMaster.Text) {
                    $masterPass = $null
                    [System.Windows.Forms.MessageBox]::Show("Master Passwords do not match. Please re-enter.", "Password Mismatch", "OK", "Warning") | Out-Null
                    $txtMaster.Clear()
                    $txtConfirmMaster.Clear()
                    $txtMaster.Focus()
                    continue
                }

                $salt = New-Object byte[] 16
                $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
                $rng.GetBytes($salt)
                $rng.Dispose()

                $script:aesKey = Get-DerivedKey -Password $masterPass -Salt $salt
                $script:vaultCert = New-AndSaveEncryptedPfx -Password $masterPass -AesKey $script:aesKey -OutFile $CertPath

                if ($script:vaultMode -eq "File") {
                    $script:vaultSalt = $salt
                    $grpList = New-Object System.Collections.Generic.List[object]
                    $grpList.Add([PSCustomObject]@{
                            id         = 1
                            parent_id  = $null
                            name       = (Protect-FieldBox -PlainText "General" -Key $script:aesKey)
                            sort_order = 1
                        })
                    $script:vaultStore = [PSCustomObject]@{
                        nextGroupId = 2
                        nextEntryId = 1
                        groups      = $grpList
                        entries     = (New-Object System.Collections.Generic.List[object])
                    }
                    Save-EncryptedVaultFile
                }
                else {
                    $verEnc = Protect-Secret -PlainText "VAULT_OK" -Key $script:aesKey
                    $cmd = $script:conn.CreateCommand()
                    $cmd.CommandText = "INSERT INTO meta (id, salt, verifier, ver_iv) VALUES (1, @salt, @ver, @iv);"
                    $cmd.Parameters.AddWithValue("@salt", $salt) | Out-Null
                    $cmd.Parameters.AddWithValue("@ver", $verEnc.Cipher) | Out-Null
                    $cmd.Parameters.AddWithValue("@iv", $verEnc.IV) | Out-Null
                    $cmd.ExecuteNonQuery() | Out-Null
                    $defGrpEnc = Protect-Secret -PlainText "General" -Key $script:aesKey
                    $grpInitCmd = $script:conn.CreateCommand()
                    $grpInitCmd.CommandText = "INSERT INTO groups (parent_id, name, name_iv) VALUES (NULL, @n, @niv);"
                    $grpInitCmd.Parameters.AddWithValue("@n", $defGrpEnc.Cipher) | Out-Null
                    $grpInitCmd.Parameters.AddWithValue("@niv", $defGrpEnc.IV) | Out-Null
                    $grpInitCmd.ExecuteNonQuery() | Out-Null
                }

                if ($script:EnableWhfb -and (Test-WindowsHelloAvailable)) {
                    Save-WhfbWrappedKey -AesKey $script:aesKey -MasterPassword $masterPass -OutPath $script:WhfbKeyPath
                }

                return $true
            }
            else {
                if ($script:vaultMode -eq "File") {
                    if (Open-EncryptedVaultFile -TargetPath $VaultPath -Password $masterPass) {
                        if (-not (Test-Path $CertPath)) {
                            $script:vaultCert = New-AndSaveEncryptedPfx -Password $masterPass -AesKey $script:aesKey -OutFile $CertPath
                        }
                        else {
                            $script:vaultCert = Import-EncryptedBase64PfxFile -InFile $CertPath -Password $masterPass -AesKey $script:aesKey
                        }

                        if ($script:EnableWhfb -and (Test-WindowsHelloAvailable)) {
                            Save-WhfbWrappedKey -AesKey $script:aesKey -MasterPassword $masterPass -OutPath $script:WhfbKeyPath
                        }

                        return $true
                    }
                    $masterPass = $null
                    [System.Windows.Forms.MessageBox]::Show("Incorrect Master Password or corrupted vault file.", "Access Denied", "OK", "Error") | Out-Null
                    $txtMaster.Clear()
                    $txtMaster.Focus()
                    continue
                }

                $cmd = $script:conn.CreateCommand()
                $cmd.CommandText = "SELECT salt, verifier, ver_iv FROM meta WHERE id = 1;"
                $reader = $cmd.ExecuteReader()
                if (-not $reader.Read()) {
                    $reader.Close()
                    [System.Windows.Forms.MessageBox]::Show("Corrupt vault metadata.", "Error", "OK", "Error") | Out-Null
                    return $false
                }
                $salt = [byte[]]$reader["salt"]
                $storedVer = [byte[]]$reader["verifier"]
                $verIv = [byte[]]$reader["ver_iv"]
                $reader.Close()

                [byte[]]$candidateKey = Get-DerivedKey -Password $masterPass -Salt $salt
                $keyAccepted = $false
                try {
                    $check = Unprotect-Secret -Cipher $storedVer -IV $verIv -Key $candidateKey
                    if ($check -eq "VAULT_OK") {
                        $script:aesKey = $candidateKey
                        $keyAccepted = $true
                        if (-not (Test-Path $CertPath)) {
                            $script:vaultCert = New-AndSaveEncryptedPfx -Password $masterPass -AesKey $script:aesKey -OutFile $CertPath
                        }
                        else {
                            $script:vaultCert = Import-EncryptedBase64PfxFile -InFile $CertPath -Password $masterPass -AesKey $script:aesKey
                        }

                        if ($script:EnableWhfb -and (Test-WindowsHelloAvailable)) {
                            Save-WhfbWrappedKey -AesKey $script:aesKey -MasterPassword $masterPass -OutPath $script:WhfbKeyPath
                        }

                        return $true
                    }
                }
                catch { }
                finally {
                    if (-not $keyAccepted -and $null -ne $candidateKey) {
                        [Array]::Clear($candidateKey, 0, $candidateKey.Length)
                    }
                }

                $masterPass = $null
                [System.Windows.Forms.MessageBox]::Show("Incorrect Master Password.", "Access Denied", "OK", "Error") | Out-Null
                $txtMaster.Clear()
                $txtMaster.Focus()
            }
        }
    }
    finally {
        $masterPass = $null
        $txtMaster.Clear()
        $txtConfirmMaster.Clear()
        $loginForm.Dispose()
        [System.GC]::Collect()
    }
}
$script:aesKey = $null
$script:vaultCert = $null
$null = Show-VaultUnlockDialog -CreatingNew $isNew -AllowSwitch $true
if ($null -eq $script:aesKey) {
    if ($script:conn) {
        $script:conn.Close()
        $script:conn.Dispose()
    }
    [Environment]::Exit(0)
}
$script:selectedGroupId = $null
$script:groupNameMap = @{}
$script:groupParentMap = @{}
$script:lastActivity = [DateTime]::UtcNow
$script:isLocking = $false
$script:dragStartPoint = [System.Drawing.Point]::Empty
$script:dragEntryId = $null

$mainForm = New-Object System.Windows.Forms.Form
$mainForm.Text = "MiniPass Vault - $VaultPath"
$mainForm.Size = New-Object System.Drawing.Size(1120, 650)
$mainForm.MinimumSize = New-Object System.Drawing.Size(920, 500)
$mainForm.StartPosition = "CenterScreen"
$mainForm.KeyPreview = $true
$mainForm.Font = $uiFont

$menuStrip = New-Object System.Windows.Forms.MenuStrip
$menuStrip.Font = $uiFont
$menuStrip.Padding = New-Object System.Windows.Forms.Padding(6, 3, 6, 3)

$mnuFile = New-Object System.Windows.Forms.ToolStripMenuItem("File")
$miFileNewVault = $mnuFile.DropDownItems.Add("New Vault... (Ctrl+Shift+N)")
$miFileSwitch = $mnuFile.DropDownItems.Add("Switch / Open Vault... (Ctrl+O)")
$miFileMigrate = $mnuFile.DropDownItems.Add("Migrate SQLite (.s3db) to Encrypted File (.vault)...")
$miFileMigrate.Enabled = $script:sqliteAvailable
$mnuFile.DropDownItems.Add("-") | Out-Null
$miFileBackup = $mnuFile.DropDownItems.Add("Export Encrypted Backup...")
$miFileRestore = $mnuFile.DropDownItems.Add("Restore Encrypted Backup...")
$mnuFile.DropDownItems.Add("-") | Out-Null
$miFileImportCsv = $mnuFile.DropDownItems.Add("Import from CSV (Chrome / Bitwarden / KeePass)...")
$miFileImportXml = $mnuFile.DropDownItems.Add("Import from KeePass XML (.xml)...")
$miFileExportCsv = $mnuFile.DropDownItems.Add("Export to CSV (Unencrypted)...")
$mnuFile.DropDownItems.Add("-") | Out-Null
$miFileTray = $mnuFile.DropDownItems.Add("Minimize to Tray & Lock (Ctrl+M)")
$miFileLock = $mnuFile.DropDownItems.Add("Lock Vault (Ctrl+L)")
$miFileExit = $mnuFile.DropDownItems.Add("Exit")

$mnuEdit = New-Object System.Windows.Forms.ToolStripMenuItem("Edit")
$miEditAdd = $mnuEdit.DropDownItems.Add("New Entry... (Ctrl+N)")
$miEditView = $mnuEdit.DropDownItems.Add("Quick View Entry... (Space / F3)")
$miEditMod = $mnuEdit.DropDownItems.Add("Edit Selected Entry... (Ctrl+E)")
$miEditPin = $mnuEdit.DropDownItems.Add("Add / Remove Favorite (Ctrl+P)")
$miEditDup = $mnuEdit.DropDownItems.Add("Duplicate Entry (Ctrl+D)")
$miEditSep1 = $mnuEdit.DropDownItems.Add("-")
$miEditDel = $mnuEdit.DropDownItems.Add("Delete Entry")
$miEditRestore = $mnuEdit.DropDownItems.Add("Restore Entry")
$miEditRestore.Add_Click({ & $restoreEntryAction })
$miEditSep2 = $mnuEdit.DropDownItems.Add("-")

$mnuEdit.Add_DropDownOpening({
        $inTrash = ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3)
        $miEditAdd.Visible = -not $inTrash
        $miEditView.Visible = -not $inTrash
        $miEditMod.Visible = -not $inTrash
        $miEditPin.Visible = -not $inTrash
        $miEditDup.Visible = -not $inTrash
        $miEditSep1.Visible = -not $inTrash
        $miEditSep2.Visible = -not $inTrash
        $mnuGroups.Visible = -not $inTrash

        $miEditRestore.Visible = $inTrash
        $miEditDel.Text = if ($inTrash) { "Delete Permanently" } else { "Move to Recycle Bin" }
    })

$mnuGroups = New-Object System.Windows.Forms.ToolStripMenuItem("Groups")
$miGrpNewRoot = $mnuGroups.DropDownItems.Add("New Top-Level Group...")
$miGrpNewSub = $mnuGroups.DropDownItems.Add("New Subgroup...")
$miGrpRename = $mnuGroups.DropDownItems.Add("Rename Selected Group...")
$miGrpDelete = $mnuGroups.DropDownItems.Add("Delete Selected Group")
$mnuGroups.DropDownItems.Add("-") | Out-Null
$miGrpMoveUp = $mnuGroups.DropDownItems.Add("Move Group Up (Alt+Up)")
$miGrpMoveDown = $mnuGroups.DropDownItems.Add("Move Group Down (Alt+Down)")
$miGrpMoveUp.Add_Click({ Move-SelectedGroup -Direction -1 })
$miGrpMoveDown.Add_Click({ Move-SelectedGroup -Direction 1 })
[void]$mnuEdit.DropDownItems.Add($mnuGroups)

$mnuTools = New-Object System.Windows.Forms.ToolStripMenuItem("Tools")
$miToolPassGen = $mnuTools.DropDownItems.Add("Password Generator... (Ctrl+G)")
$mnuTools.DropDownItems.Add("-") | Out-Null
$miToolMaster = $mnuTools.DropDownItems.Add("Change Master Password...")
$miToolSettings = $mnuTools.DropDownItems.Add("Settings...")
$mnuTools.DropDownItems.Add("-") | Out-Null
$miToolConsole = $mnuTools.DropDownItems.Add("Show Console Window")
$miToolTuneup = $mnuTools.DropDownItems.Add("Compact & Purge Vault (Tuneup)")

$miToolConsole.Add_Click($toggleConsoleAction)
$mnuTools.Add_DropDownOpening({
        $miToolConsole.Text = (& $getConsoleMenuLabel)
    })

$mnuView = New-Object System.Windows.Forms.ToolStripMenuItem("View")
$miViewExpired = New-Object System.Windows.Forms.ToolStripMenuItem("Filter: Old Passwords (>${PasswordExpiryDays}d)")
$miViewExpired.CheckOnClick = $true
$miViewTheme = $mnuView.DropDownItems.Add("Switch to Light Mode")
[void]$mnuView.DropDownItems.Insert(0, $miViewExpired)

$mnuHelp = New-Object System.Windows.Forms.ToolStripMenuItem("Help")
$miHelpGuide = $mnuHelp.DropDownItems.Add("User Guide & Shortcuts (F1)")
$mnuHelp.DropDownItems.Add("-") | Out-Null
$miHelpAbout = $mnuHelp.DropDownItems.Add("About MiniPass Vault")

[void]$menuStrip.Items.AddRange(@($mnuFile, $mnuEdit, $mnuView, $mnuTools, $mnuHelp))
$mainForm.MainMenuStrip = $menuStrip
$mainForm.Controls.Add($menuStrip)

$topBar = New-Object System.Windows.Forms.Panel
$topBar.Location = New-Object System.Drawing.Point(0, $menuStrip.Height)
$topBar.Size = New-Object System.Drawing.Size($mainForm.ClientSize.Width, 48)
$topBar.Anchor = "Top, Left, Right"
$topBar.Add_Paint({
        param($s, $e)
        $t = Get-Theme
        $g = $e.Graphics
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias

        $brushBadge = New-Object System.Drawing.SolidBrush($t.Primary)
        $g.FillEllipse($brushBadge, 12, 11, 26, 26)
        $brushBadge.Dispose()

        $penLock = New-Object System.Drawing.Pen([System.Drawing.Color]::White, 1.8)
        $g.DrawArc($penLock, 20, 16, 10, 9, 180, 180)
        $g.DrawRectangle($penLock, 19, 21, 12, 9)
        $penLock.Dispose()

        $penLine = New-Object System.Drawing.Pen($t.Border, 1)
        $g.DrawLine($penLine, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
        $penLine.Dispose()
    })
$mainForm.Controls.Add($topBar)

$lblVaultBadge = New-Object System.Windows.Forms.Label
$lblVaultBadge.Text = "$(Split-Path $VaultPath -Leaf)"
$lblVaultBadge.Font = $uiFontBold
$lblVaultBadge.Location = New-Object System.Drawing.Point(46, 14)
$lblVaultBadge.Size = New-Object System.Drawing.Size(175, 20)
$topBar.Controls.Add($lblVaultBadge)

$searchBoxWrap = New-Object System.Windows.Forms.Panel
$searchBoxWrap.Location = New-Object System.Drawing.Point(228, 9)
$searchBoxWrap.Size = New-Object System.Drawing.Size(270, 30)
Set-RoundedRegion -Ctrl $searchBoxWrap -Radius 8
$topBar.Controls.Add($searchBoxWrap)

$lblSearchIcon = New-Object System.Windows.Forms.Label
$lblSearchIcon.Text = "Search:"
$lblSearchIcon.Font = $uiSmallFont
$lblSearchIcon.Location = New-Object System.Drawing.Point(10, 7)
$lblSearchIcon.Size = New-Object System.Drawing.Size(44, 16)
$searchBoxWrap.Controls.Add($lblSearchIcon)

$txtSearch = New-Object System.Windows.Forms.TextBox
$txtSearch.Location = New-Object System.Drawing.Point(56, 5)
$txtSearch.Size = New-Object System.Drawing.Size(184, 20)
$txtSearch.BorderStyle = "None"
$txtSearch.Font = $uiFont
$searchBoxWrap.Controls.Add($txtSearch)

$btnClearSearch = New-Object System.Windows.Forms.Button
$btnClearSearch.Text = "×"
$btnClearSearch.Font = New-Object System.Drawing.Font("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
$btnClearSearch.Location = New-Object System.Drawing.Point(242, 3)
$btnClearSearch.Size = New-Object System.Drawing.Size(24, 24)
$btnClearSearch.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$btnClearSearch.FlatAppearance.BorderSize = 0
$btnClearSearch.Cursor = [System.Windows.Forms.Cursors]::Hand
$btnClearSearch.TabStop = $false
$btnClearSearch.Visible = $false
Set-RoundedRegion -Ctrl $btnClearSearch -Radius 6
$btnClearSearch.Add_Click({
        $txtSearch.Clear()
        $txtSearch.Focus()
        $statusLabel.Text = "Search filter cleared."
    })
$searchBoxWrap.Controls.Add($btnClearSearch)

$addDropMenu = New-Object System.Windows.Forms.ContextMenuStrip
$addDropMenu.Font = $uiFont
$miDropNewEntry = $addDropMenu.Items.Add("New Password Entry (Ctrl+N)")
$addDropMenu.Items.Add("-") | Out-Null
$miDropNewGroup = $addDropMenu.Items.Add("New Top-Level Group")
$miDropNewSub = $addDropMenu.Items.Add("New Subgroup")

$btnAdd = New-Object System.Windows.Forms.Button
$btnAdd.Text = "+ Add  ▾"
$btnAdd.Location = New-Object System.Drawing.Point(510, 9)
$btnAdd.Size = New-Object System.Drawing.Size(88, 30)
Register-PillButton -Btn $btnAdd -Role "Primary"
$topBar.Controls.Add($btnAdd)

$copyDropMenu = New-Object System.Windows.Forms.ContextMenuStrip
$copyDropMenu.Font = $uiFont
$miDropCopyPass = $copyDropMenu.Items.Add("Copy Password (Ctrl+C)")
$miDropCopyUser = $copyDropMenu.Items.Add("Copy Username (Ctrl+B)")
$miDropCopyUpn = $copyDropMenu.Items.Add("Copy UPN (Ctrl+Shift+B)")
$miDropCopyTotp = $copyDropMenu.Items.Add("Copy 2FA Code (Ctrl+T)")
$miDropShowTotp = $copyDropMenu.Items.Add("Pop-Out Live 2FA (Ctrl+Shift+T)")
$copyDropMenu.Items.Add("-") | Out-Null
$miDropCopyUrl = $copyDropMenu.Items.Add("Copy URL (Ctrl+U)")
$miDropOpenUrl = $copyDropMenu.Items.Add("Open URL in Browser (Ctrl+Shift+U)")

$btnCopyMenu = New-Object System.Windows.Forms.Button
$btnCopyMenu.Text = "Quick Copy  ▾"
$btnCopyMenu.Location = New-Object System.Drawing.Point(606, 9)
$btnCopyMenu.Size = New-Object System.Drawing.Size(108, 30)
Register-PillButton -Btn $btnCopyMenu -Role "Subtle"
$topBar.Controls.Add($btnCopyMenu)

$btnLock = New-Object System.Windows.Forms.Button
$btnLock.Text = "Lock"
$btnLock.Location = New-Object System.Drawing.Point(($topBar.Width - 76), 9)
$btnLock.Size = New-Object System.Drawing.Size(64, 30)
$btnLock.Anchor = "Top, Right"
Register-PillButton -Btn $btnLock -Role "Default"
$topBar.Controls.Add($btnLock)

$btnTray = New-Object System.Windows.Forms.Button
$btnTray.Text = "Tray"
$btnTray.Location = New-Object System.Drawing.Point(($topBar.Width - 138), 9)
$btnTray.Size = New-Object System.Drawing.Size(56, 30)
$btnTray.Anchor = "Top, Right"
Register-PillButton -Btn $btnTray -Role "Subtle"
$topBar.Controls.Add($btnTray)

$splitContainer = New-Object System.Windows.Forms.SplitContainer
$splitContainer.Location = New-Object System.Drawing.Point(8, ($menuStrip.Height + $topBar.Height + 6))
$splitContainer.Size = New-Object System.Drawing.Size(($mainForm.ClientSize.Width - 16), ($mainForm.ClientSize.Height - $menuStrip.Height - $topBar.Height - 36))
$splitContainer.Anchor = "Top, Bottom, Left, Right"
$splitContainer.SplitterDistance = 255
$splitContainer.SplitterWidth = 8
$splitContainer.BorderStyle = "None"
$mainForm.Controls.Add($splitContainer)

$leftCard = New-Object System.Windows.Forms.Panel
$leftCard.Dock = "Fill"
$leftCard.Padding = New-Object System.Windows.Forms.Padding(1)
$splitContainer.Panel1.Controls.Add($leftCard)
$lblGroupsHeader = New-Object System.Windows.Forms.Label
$lblGroupsHeader.Text = "  GROUPS"
$lblGroupsHeader.Font = $uiSmallFont
$lblGroupsHeader.Dock = "Top"
$lblGroupsHeader.Height = 30
$lblGroupsHeader.TextAlign = "MiddleLeft"
$leftCard.Controls.Add($lblGroupsHeader)
$treeGroups = New-Object System.Windows.Forms.TreeView
$treeGroups.Dock = "Fill"
$treeGroups.HideSelection = $false
$treeGroups.BorderStyle = "None"
$treeGroups.Font = $uiFont
$treeGroups.ItemHeight = 28
$treeGroups.FullRowSelect = $false
$treeGroups.ShowLines = $true
$treeGroups.ShowPlusMinus = $true
$treeGroups.ShowRootLines = $true
$treeGroups.AllowDrop = $true
$leftCard.Controls.Add($treeGroups)
$treeGroups.BringToFront()
$treeIcons = New-Object System.Windows.Forms.ImageList
$treeIcons.ColorDepth = [System.Windows.Forms.ColorDepth]::Depth32Bit
$treeIcons.ImageSize = New-Object System.Drawing.Size(18, 18)

function New-FolderTreeBitmap {
    param(
        [System.Drawing.Color]$FillColor,
        [System.Drawing.Color]$TabColor,
        [bool]$IsOpen = $false
    )
    $bmp = New-Object System.Drawing.Bitmap(18, 18)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $tabBrush = New-Object System.Drawing.SolidBrush($TabColor)
    $bodyBrush = New-Object System.Drawing.SolidBrush($FillColor)

    $g.FillRectangle($tabBrush, 2, 3, 6, 3)
    $g.FillRectangle($tabBrush, 2, 5, 13, 10)

    if ($IsOpen) {
        $innerBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(120, 53, 15))
        $g.FillRectangle($innerBrush, 3, 6, 11, 4)
        $innerBrush.Dispose()

        $pts = [System.Drawing.Point[]]@(
            (New-Object System.Drawing.Point(4, 8)),
            (New-Object System.Drawing.Point(17, 8)),
            (New-Object System.Drawing.Point(15, 15)),
            (New-Object System.Drawing.Point(2, 15))
        )
        $g.FillPolygon($bodyBrush, $pts)
    }
    else {
        $g.FillRectangle($bodyBrush, 2, 6, 13, 9)
    }

    $tabBrush.Dispose()
    $bodyBrush.Dispose()
    $g.Dispose()
    return $bmp
}

[void]$treeIcons.Images.Add((New-FolderTreeBitmap -FillColor ([System.Drawing.Color]::FromArgb(245, 158, 11)) -TabColor ([System.Drawing.Color]::FromArgb(217, 119, 6)) -IsOpen $false))
[void]$treeIcons.Images.Add((New-FolderTreeBitmap -FillColor ([System.Drawing.Color]::FromArgb(251, 191, 36)) -TabColor ([System.Drawing.Color]::FromArgb(217, 119, 6)) -IsOpen $true))

$blankBmp = New-Object System.Drawing.Bitmap(18, 18)
$bgG = [System.Drawing.Graphics]::FromImage($blankBmp)
$bgG.Clear([System.Drawing.Color]::Transparent)
$bgG.Dispose()
[void]$treeIcons.Images.Add($blankBmp)

$treeGroups.ImageList = $treeIcons
$treeGroups.DrawMode = [System.Windows.Forms.TreeViewDrawMode]::OwnerDrawAll
$treeGroups.Add_DrawNode({
        param($sender, $e)
        $t = Get-Theme
        $node = $e.Node
        $isSelected = (($e.State -band [System.Windows.Forms.TreeNodeStates]::Selected) -eq [System.Windows.Forms.TreeNodeStates]::Selected)

        $bgColor = if ($isSelected) { $t.Primary } else { $t.Surface }
        $fgColor = if ($isSelected) { [System.Drawing.Color]::White } else { $t.Text }

        $rowBrush = New-Object System.Drawing.SolidBrush($t.Surface)
        $e.Graphics.FillRectangle($rowBrush, $e.Bounds)
        $rowBrush.Dispose()

        $g = $e.Graphics
        $midY = $e.Bounds.Top + [int]($e.Bounds.Height / 2)
        $step = $treeGroups.Indent

        $dotPen = New-Object System.Drawing.Pen($treeGroups.LineColor, 1)
        $dotPen.DashStyle = [System.Drawing.Drawing2D.DashStyle]::Dot

        $ancestors = New-Object System.Collections.Generic.List[System.Windows.Forms.TreeNode]
        $p = $node.Parent
        while ($null -ne $p) {
            $ancestors.Insert(0, $p)
            $p = $p.Parent
        }
        for ($lvl = 0; $lvl -lt $ancestors.Count; $lvl++) {
            if ($null -ne $ancestors[$lvl].NextNode) {
                $vx = 13 + ($lvl * $step)
                $g.DrawLine($dotPen, $vx, $e.Bounds.Top, $vx, $e.Bounds.Bottom)
            }
        }
        $indentX = 8 + ($node.Level * $step)
        $centerX = $indentX + 5
        $topY = if ($node.Level -eq 0 -and $null -eq $node.PrevNode) { $midY } else { $e.Bounds.Top }
        $botY = if ($null -ne $node.NextNode) { $e.Bounds.Bottom } else { $midY }
        if ($topY -lt $botY) {
            $g.DrawLine($dotPen, $centerX, $topY, $centerX, $botY)
        }
        $g.DrawLine($dotPen, $centerX, $midY, ($indentX + 15), $midY)
        $dotPen.Dispose()

        if ($node.Nodes.Count -gt 0) {
            $boxRect = New-Object System.Drawing.Rectangle($indentX, ($midY - 5), 10, 10)
            $boxFill = New-Object System.Drawing.SolidBrush($t.Surface)
            $g.FillRectangle($boxFill, $boxRect)
            $boxFill.Dispose()

            $boxPen = New-Object System.Drawing.Pen($t.Muted, 1)
            $g.DrawRectangle($boxPen, $boxRect)
            $g.DrawLine($boxPen, ($indentX + 2), $midY, ($indentX + 8), $midY)
            if (-not $node.IsExpanded) {
                $g.DrawLine($boxPen, ($indentX + 5), ($midY - 3), ($indentX + 5), ($midY + 3))
            }
            $boxPen.Dispose()
        }

        $contentX = $indentX + 16
        $isFolderNode = ($null -eq $node.Tag -or [int]$node.Tag -gt 0)

        if ($isFolderNode -and $null -ne $treeIcons -and $treeIcons.Images.Count -ge 2) {
            $imgIdx = if ($isSelected) { 1 } else { 0 }
            $iconY = $e.Bounds.Top + [int](($e.Bounds.Height - 18) / 2)
            $g.DrawImage($treeIcons.Images[$imgIdx], $contentX, $iconY, 18, 18)
            $contentX += 22
        }

        $textSize = [System.Windows.Forms.TextRenderer]::MeasureText($g, $node.Text, $treeGroups.Font)
        $pillRect = New-Object System.Drawing.Rectangle(($contentX - 2), ($e.Bounds.Top + 2), ($textSize.Width + 6), ($e.Bounds.Height - 4))
        if ($isSelected) {
            $selBrush = New-Object System.Drawing.SolidBrush($bgColor)
            $g.FillRectangle($selBrush, $pillRect)
            $selBrush.Dispose()
        }

        $textRect = New-Object System.Drawing.Rectangle($contentX, $e.Bounds.Top, ($e.Bounds.Width - $contentX), $e.Bounds.Height)
        $flags = [System.Windows.Forms.TextFormatFlags]::VerticalCenter -bor [System.Windows.Forms.TextFormatFlags]::Left -bor [System.Windows.Forms.TextFormatFlags]::SingleLine -bor [System.Windows.Forms.TextFormatFlags]::NoPrefix
        [System.Windows.Forms.TextRenderer]::DrawText($g, $node.Text, $treeGroups.Font, $textRect, $fgColor, $flags)
    })
$treeGroups.ImageIndex = 0
$treeGroups.SelectedImageIndex = 1

$treeMenu = New-Object System.Windows.Forms.ContextMenuStrip
$treeMenu.Font = $uiFont
$miAddEntry = $treeMenu.Items.Add("Add Password Entry Here")
$miTreeSep1 = $treeMenu.Items.Add("-")
$miAddRootGrp = $treeMenu.Items.Add("Add Top-Level Group")
$miAddSubGrp = $treeMenu.Items.Add("Add Subgroup")
$miRenameGrp = $treeMenu.Items.Add("Rename Group")
$miDeleteGrp = $treeMenu.Items.Add("Delete Group")
$miTreeMoveSep = $treeMenu.Items.Add("-")
$miTreeMoveUp = $treeMenu.Items.Add("Move Group Up (Alt+Up)")
$miTreeMoveDown = $treeMenu.Items.Add("Move Group Down (Alt+Down)")
$miTreeSep2 = $treeMenu.Items.Add("-")
$miEmptyTrash = $treeMenu.Items.Add("Empty Recycle Bin")
$miTreeMoveUp.Add_Click({ Move-SelectedGroup -Direction -1 })
$miTreeMoveDown.Add_Click({ Move-SelectedGroup -Direction 1 })
$miEmptyTrash.Add_Click({ & $emptyRecycleBinAction })
$treeGroups.ContextMenuStrip = $treeMenu

$treeGroups.Add_KeyDown({
        param($sender, $e)
        $script:lastActivity = [DateTime]::UtcNow
        if ($e.Alt -and $e.KeyCode -eq [System.Windows.Forms.Keys]::Up) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            Move-SelectedGroup -Direction -1
        }
        elseif ($e.Alt -and $e.KeyCode -eq [System.Windows.Forms.Keys]::Down) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            Move-SelectedGroup -Direction 1
        }
    })

$rightCard = New-Object System.Windows.Forms.Panel
$rightCard.Dock = "Fill"
$rightCard.Padding = New-Object System.Windows.Forms.Padding(1)
$splitContainer.Panel2.Controls.Add($rightCard)

$inspectorCard = New-Object System.Windows.Forms.Panel
$inspectorCard.Dock = "Bottom"
$inspectorCard.Height = 84
$rightCard.Controls.Add($inspectorCard)

$lblInspTitle = New-Object System.Windows.Forms.Label
$lblInspTitle.Text = "Select an entry to view quick actions & live 2FA"
$lblInspTitle.Font = $uiFontBold
$lblInspTitle.Location = New-Object System.Drawing.Point(12, 10)
$lblInspTitle.Size = New-Object System.Drawing.Size(340, 22)
$inspectorCard.Controls.Add($lblInspTitle)

$lblInspSub = New-Object System.Windows.Forms.Label
$lblInspSub.Text = ""
$lblInspSub.Font = $uiSmallFont
$lblInspSub.Location = New-Object System.Drawing.Point(12, 34)
$lblInspSub.Size = New-Object System.Drawing.Size(340, 18)
$inspectorCard.Controls.Add($lblInspSub)

$lblInspTotp = New-Object System.Windows.Forms.Label
$lblInspTotp.Text = ""
$lblInspTotp.Font = New-Object System.Drawing.Font("Consolas", 13, [System.Drawing.FontStyle]::Bold)
$lblInspTotp.Location = New-Object System.Drawing.Point(12, 54)
$lblInspTotp.Size = New-Object System.Drawing.Size(260, 22)
$lblInspTotp.Cursor = [System.Windows.Forms.Cursors]::Hand
$inspectorCard.Controls.Add($lblInspTotp)

$lblInspTotp.Add_Click({
        if ([string]::IsNullOrWhiteSpace($script:selectedTotpSecret) -or $null -eq $script:aesKey) { return }
        $res = Get-TotpCode -Base32Secret $script:selectedTotpSecret
        if ($null -ne $res) {
            [System.Windows.Forms.Clipboard]::SetText($res.Code)
            $lblInspTotp.Text = "2FA: $($res.Code)  (Copied!)"
            Start-ClipboardCountdown -MessagePrefix "Copied 2FA code $($res.Code)"
            & $invokePostCopyMinimize
        }
    })
$pnlCopyGroup = New-Object System.Windows.Forms.Panel
$pnlCopyGroup.Location = New-Object System.Drawing.Point(($inspectorCard.Width - 404), 10)
$pnlCopyGroup.Size = New-Object System.Drawing.Size(194, 62)
$pnlCopyGroup.Anchor = "Top, Right"
Set-RoundedRegion -Ctrl $pnlCopyGroup -Radius 8
$inspectorCard.Controls.Add($pnlCopyGroup)

$lblCopyGroupHdr = New-Object System.Windows.Forms.Label
$lblCopyGroupHdr.Text = "QUICK COPY"
$lblCopyGroupHdr.Font = New-Object System.Drawing.Font("Segoe UI", 7.5, [System.Drawing.FontStyle]::Bold)
$lblCopyGroupHdr.Location = New-Object System.Drawing.Point(8, 4)
$lblCopyGroupHdr.Size = New-Object System.Drawing.Size(178, 14)
$pnlCopyGroup.Controls.Add($lblCopyGroupHdr)

$btnInspUser = New-Object System.Windows.Forms.Button
$btnInspUser.Text = "User"
$btnInspUser.Location = New-Object System.Drawing.Point(8, 22)
$btnInspUser.Size = New-Object System.Drawing.Size(56, 30)
Register-PillButton -Btn $btnInspUser -Role "Default"
$pnlCopyGroup.Controls.Add($btnInspUser)

$btnInspPass = New-Object System.Windows.Forms.Button
$btnInspPass.Text = "Pass"
$btnInspPass.Location = New-Object System.Drawing.Point(70, 22)
$btnInspPass.Size = New-Object System.Drawing.Size(56, 30)
Register-PillButton -Btn $btnInspPass -Role "Primary"
$pnlCopyGroup.Controls.Add($btnInspPass)

$btnInspTotp = New-Object System.Windows.Forms.Button
$btnInspTotp.Text = "2FA"
$btnInspTotp.Location = New-Object System.Drawing.Point(132, 22)
$btnInspTotp.Size = New-Object System.Drawing.Size(54, 30)
Register-PillButton -Btn $btnInspTotp -Role "Subtle"
$pnlCopyGroup.Controls.Add($btnInspTotp)

$pnlActionGroup = New-Object System.Windows.Forms.Panel
$pnlActionGroup.Location = New-Object System.Drawing.Point(($inspectorCard.Width - 202), 10)
$pnlActionGroup.Size = New-Object System.Drawing.Size(194, 62)
$pnlActionGroup.Anchor = "Top, Right"
Set-RoundedRegion -Ctrl $pnlActionGroup -Radius 8
$inspectorCard.Controls.Add($pnlActionGroup)

$lblActionGroupHdr = New-Object System.Windows.Forms.Label
$lblActionGroupHdr.Text = "ENTRY ACTIONS"
$lblActionGroupHdr.Font = New-Object System.Drawing.Font("Segoe UI", 7.5, [System.Drawing.FontStyle]::Bold)
$lblActionGroupHdr.Location = New-Object System.Drawing.Point(8, 4)
$lblActionGroupHdr.Size = New-Object System.Drawing.Size(178, 14)
$pnlActionGroup.Controls.Add($lblActionGroupHdr)

$btnInspUrl = New-Object System.Windows.Forms.Button
$btnInspUrl.Text = "Open URL"
$btnInspUrl.Location = New-Object System.Drawing.Point(8, 22)
$btnInspUrl.Size = New-Object System.Drawing.Size(76, 30)
Register-PillButton -Btn $btnInspUrl -Role "Default"
$pnlActionGroup.Controls.Add($btnInspUrl)

$btnInspEdit = New-Object System.Windows.Forms.Button
$btnInspEdit.Text = "Edit"
$btnInspEdit.Location = New-Object System.Drawing.Point(90, 22)
$btnInspEdit.Size = New-Object System.Drawing.Size(48, 30)
Register-PillButton -Btn $btnInspEdit -Role "Default"
$pnlActionGroup.Controls.Add($btnInspEdit)

$btnInspDel = New-Object System.Windows.Forms.Button
$btnInspDel.Text = "Del"
$btnInspDel.Location = New-Object System.Drawing.Point(144, 22)
$btnInspDel.Size = New-Object System.Drawing.Size(42, 30)
Register-PillButton -Btn $btnInspDel -Role "Danger"
$pnlActionGroup.Controls.Add($btnInspDel)

$grid = New-Object System.Windows.Forms.DataGridView
$grid.Dock = "Fill"
$grid.BorderStyle = "None"
$grid.CellBorderStyle = "SingleHorizontal"
$grid.EnableHeadersVisualStyles = $false
$grid.ColumnHeadersBorderStyle = "None"
$grid.ColumnHeadersHeightSizeMode = "DisableResizing"
$grid.ColumnHeadersHeight = 36
$grid.ColumnHeadersDefaultCellStyle.Font = $uiFontBold
$grid.ColumnHeadersDefaultCellStyle.Padding = New-Object System.Windows.Forms.Padding(8, 0, 8, 0)
$grid.DefaultCellStyle.Font = $uiFont
$grid.DefaultCellStyle.Padding = New-Object System.Windows.Forms.Padding(8, 0, 8, 0)
$grid.RowTemplate.Height = 34
$grid.ReadOnly = $true
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.SelectionMode = "FullRowSelect"
$grid.MultiSelect = $true
$grid.RowHeadersVisible = $false
$grid.AutoSizeColumnsMode = "Fill"
$rightCard.Controls.Add($grid)
$grid.BringToFront()

$grid.Add_CellMouseEnter({
        param($s, $e)
        if ($e.RowIndex -ge 0) {
            $t = Get-Theme
            $grid.Rows[$e.RowIndex].DefaultCellStyle.BackColor = $t.RowHover
        }
    })

$grid.Add_CellClick({
        param($sender, $e)
        if ($e.RowIndex -ge 0 -and $e.ColumnIndex -ge 0) {
            $colName = $grid.Columns[$e.ColumnIndex].Name
            if ($colName -eq "Pin") {
                & $togglePinAction
            }
        }
    })

$grid.Add_CellMouseLeave({
        param($s, $e)
        if ($e.RowIndex -ge 0) {
            $t = Get-Theme
            $grid.Rows[$e.RowIndex].DefaultCellStyle.BackColor = if ($e.RowIndex % 2 -eq 1) { $t.SurfaceAlt } else { $t.Surface }
        }
    })

$gridMenu = New-Object System.Windows.Forms.ContextMenuStrip
$gridMenu.Font = $uiFont
$miGridAdd = $gridMenu.Items.Add("New Entry... (Ctrl+N)")
$miGridView = $gridMenu.Items.Add("Quick View (Space / F3)")
$miGridAdd.Add_Click({ Show-EntryDialog -EntryId $null -DefaultGroupId $script:selectedGroupId })
$miGridEdit = $gridMenu.Items.Add("Edit Entry (Ctrl+E)")
$miGridPin = $gridMenu.Items.Add("Add / Remove Favorite (Ctrl+P)")
$miGridDup = $gridMenu.Items.Add("Duplicate Entry (Ctrl+D)")
$miGridRestore = $gridMenu.Items.Add("Restore Entry")
$miGridRestore.Add_Click({ & $restoreEntryAction })
$miGridSep1 = $gridMenu.Items.Add("-")
$miGridCopyUser = $gridMenu.Items.Add("Copy Username (Ctrl+B)")
$miGridCopyUpn = $gridMenu.Items.Add("Copy UPN (Ctrl+Shift+B)")
$miGridCopyPass = $gridMenu.Items.Add("Copy Password (Ctrl+C)")
$miGridCopyTotp = $gridMenu.Items.Add("Copy 2FA Code (Ctrl+T)")
$miGridShowTotp = $gridMenu.Items.Add("Show Live 2FA Code (Ctrl+Shift+T)")
$miGridCopyUrl = $gridMenu.Items.Add("Copy URL (Ctrl+U)")
$miGridOpenUrl = $gridMenu.Items.Add("Open URL in Browser (Ctrl+Shift+U)")
$miGridSep2 = $gridMenu.Items.Add("-")
$miGridDelete = $gridMenu.Items.Add("Delete Entry")
$grid.ContextMenuStrip = $gridMenu

$getSelectedEntryIds = {
    $ids = New-Object System.Collections.Generic.List[int]
    foreach ($r in $grid.SelectedRows) {
        if ($null -ne $r.Cells["ID"].Value) { [void]$ids.Add([int]$r.Cells["ID"].Value) }
    }
    return , $ids
}

$bulkPinAction = {
    param([int]$PinState)
    $ids = & $getSelectedEntryIds
    if ($ids.Count -eq 0) { return }

    if ($script:vaultMode -eq "File") {
        foreach ($ent in $script:vaultStore.entries) {
            if ($ids.Contains([int]$ent.id)) {
                $ent.is_pinned = $PinState
            }
        }
        Save-EncryptedVaultFile
    }
    else {
        foreach ($eid in $ids) {
            $c = $script:conn.CreateCommand()
            $c.CommandText = "UPDATE entries SET is_pinned = @pin WHERE id = @id;"
            $c.Parameters.AddWithValue("@pin", $PinState) | Out-Null
            $c.Parameters.AddWithValue("@id", $eid) | Out-Null
            $c.ExecuteNonQuery() | Out-Null
        }
    }

    Update-Grid -Filter $txtSearch.Text
    $statusLabel.Text = if ($PinState -eq 1) { "Added $($ids.Count) entries to Favorites." } else { "Removed $($ids.Count) entries from Favorites." }
}

$bulkMoveAction = {
    $ids = & $getSelectedEntryIds
    if ($ids.Count -eq 0) { return }
    $t = Get-Theme
    $mvDlg = New-Object System.Windows.Forms.Form
    $mvDlg.Text = "Move $($ids.Count) Entries to Group"
    $mvDlg.Size = "380,175"; $mvDlg.StartPosition = "CenterParent"; $mvDlg.FormBorderStyle = "FixedDialog"
    $mvDlg.MaximizeBox = $false; $mvDlg.MinimizeBox = $false; $mvDlg.BackColor = $t.Bg; $mvDlg.ForeColor = $t.Text; $mvDlg.Font = $uiFont

    $cmbDest = New-Object System.Windows.Forms.ComboBox
    $cmbDest.Location = "18,24"; $cmbDest.Size = "328,25"; $cmbDest.DropDownStyle = "DropDownList"; $cmbDest.BackColor = $t.Surface; $cmbDest.ForeColor = $t.Text
    [void]$cmbDest.Items.Add([PSCustomObject]@{ Id = $null; Label = "All Groups (Unassigned)" })
    foreach ($gid in $script:groupNameMap.Keys) {
        [void]$cmbDest.Items.Add([PSCustomObject]@{ Id = [int]$gid; Label = (Get-GroupFullPath -GroupId $gid) })
    }
    $cmbDest.DisplayMember = "Label"; $cmbDest.SelectedIndex = 0

    $btnOk = New-Object System.Windows.Forms.Button; $btnOk.Text = "Move"; $btnOk.Location = "182,78"; $btnOk.Size = "78,30"; $btnOk.DialogResult = "OK"; Style-DialogButton -Btn $btnOk -Role "Primary"
    $btnCan = New-Object System.Windows.Forms.Button; $btnCan.Text = "Cancel"; $btnCan.Location = "268,78"; $btnCan.Size = "78,30"; $btnCan.DialogResult = "Cancel"; Style-DialogButton -Btn $btnCan -Role "Default"
    $mvDlg.Controls.AddRange(@($cmbDest, $btnOk, $btnCan)); $mvDlg.AcceptButton = $btnOk; $mvDlg.CancelButton = $btnCan

    if ($mvDlg.ShowDialog() -eq "OK") {
        $destId = $cmbDest.SelectedItem.Id
        if ($script:vaultMode -eq "File") {
            foreach ($ent in $script:vaultStore.entries) {
                if ($ids.Contains([int]$ent.id)) { $ent.group_id = $destId; $ent.deleted_at = $null }
            }
            Save-EncryptedVaultFile
        }
        else {
            $gidParam = if ($null -eq $destId) { [DBNull]::Value } else { [int]$destId }
            foreach ($eid in $ids) {
                $c = $script:conn.CreateCommand()
                $c.CommandText = "UPDATE entries SET group_id = @gid, deleted_at = NULL WHERE id = @id;"
                $c.Parameters.AddWithValue("@gid", $gidParam) | Out-Null
                $c.Parameters.AddWithValue("@id", $eid) | Out-Null
                $c.ExecuteNonQuery() | Out-Null
            }
        }
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Moved $($ids.Count) entries to '$(Get-GroupFullPath -GroupId $destId)'."
    }
    $mvDlg.Dispose()
}

$bulkDeleteAction = {
    $ids = & $getSelectedEntryIds
    if ($ids.Count -eq 0) { return }
    $inTrash = ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3)
    $msg = if ($inTrash) { "Permanently delete $($ids.Count) selected entries?" } else { "Move $($ids.Count) selected entries to Recycle Bin?" }
    if ([System.Windows.Forms.MessageBox]::Show($msg, "Confirm Bulk Delete", "YesNo", "Warning") -ne "Yes") { return }

    foreach ($eid in $ids) {
        if ($inTrash) {
            & $permanentlyDeleteEntryById $eid
        }
        elseif ($script:vaultMode -eq "File") {
            $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $eid } | Select-Object -First 1
            if ($null -ne $ent) { $ent.deleted_at = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss") }
        }
        else {
            $c = $script:conn.CreateCommand()
            $c.CommandText = "UPDATE entries SET deleted_at = CURRENT_TIMESTAMP WHERE id = @id;"
            $c.Parameters.AddWithValue("@id", $eid) | Out-Null
            $c.ExecuteNonQuery() | Out-Null
        }
    }
    if (-not $inTrash -and $script:vaultMode -eq "File") { Save-EncryptedVaultFile }
    Update-Grid -Filter $txtSearch.Text
    $statusLabel.Text = if ($inTrash) { "Permanently deleted $($ids.Count) entries." } else { "Moved $($ids.Count) entries to Recycle Bin." }
}

$bulkRestoreAction = {
    $ids = & $getSelectedEntryIds
    if ($ids.Count -eq 0) { return }

    if ($script:vaultMode -eq "File") {
        foreach ($ent in $script:vaultStore.entries) {
            if ($ids.Contains([int]$ent.id)) {
                $ent.deleted_at = $null
            }
        }
        Save-EncryptedVaultFile
    }
    else {
        foreach ($eid in $ids) {
            $c = $script:conn.CreateCommand()
            $c.CommandText = "UPDATE entries SET deleted_at = NULL WHERE id = @id;"
            $c.Parameters.AddWithValue("@id", $eid) | Out-Null
            $c.ExecuteNonQuery() | Out-Null
        }
    }

    Update-Grid -Filter $txtSearch.Text
    $statusLabel.Text = "Restored $($ids.Count) entries from Recycle Bin."
}

$miGridBulkRestore = $gridMenu.Items.Add("Bulk Restore Selected")
$miGridBulkRestore.Add_Click($bulkRestoreAction)


$miGridBulkStar   = $gridMenu.Items.Add("Add Selected to Favorites")
$miGridBulkUnstar = $gridMenu.Items.Add("Remove Selected from Favorites")
$miGridBulkMove   = $gridMenu.Items.Add("Bulk Move to Group...")
$miGridBulkDel    = $gridMenu.Items.Add("Bulk Delete Selected")

$miGridBulkStar.Add_Click({ & $bulkPinAction 1 })
$miGridBulkUnstar.Add_Click({ & $bulkPinAction 0 })
$miGridBulkMove.Add_Click($bulkMoveAction)
$miGridBulkDel.Add_Click($bulkDeleteAction)
$mnuCols = New-Object System.Windows.Forms.ToolStripMenuItem("Columns")
foreach ($colName in @("Group", "Username", "UPN", "URL", "2FA", "Age", "Notes", "Updated")) {
    $miCol = New-Object System.Windows.Forms.ToolStripMenuItem($colName)
    $miCol.Checked = (-not $script:hiddenGridCols.Contains($colName))
    $miCol.CheckOnClick = $true
    $miCol.Tag = $colName
    $miCol.Add_Click({
            param($s, $e)
            $cn = [string]$s.Tag
            if ($s.Checked) {
                [void]$script:hiddenGridCols.Remove($cn)
            }
            else {
                [void]$script:hiddenGridCols.Add($cn)
            }
            if ($grid.Columns[$cn]) { $grid.Columns[$cn].Visible = $s.Checked }
            Save-AppConfig
        })
    [void]$mnuCols.DropDownItems.Add($miCol)
}

$mnuCols.DropDownItems.Add("-") | Out-Null
$miResetCols = $mnuCols.DropDownItems.Add("Reset to Default")
$miResetCols.Add_Click({
        $script:hiddenGridCols.Clear()
        foreach ($item in $mnuCols.DropDownItems) {
            if ($item -is [System.Windows.Forms.ToolStripMenuItem] -and $null -ne $item.Tag) {
                $item.Checked = $true
            }
        }
        Save-AppConfig
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Reset grid columns to default."
    })

[void]$mnuView.DropDownItems.Add($mnuCols)


$statusStrip = New-Object System.Windows.Forms.StatusStrip
$statusStrip.Font = $uiSmallFont
$statusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel
$statusLabel.Text = "Drag entries onto any group to move. Idle lock: ${IdleLockMinutes}m | Clipboard clear: ${ClipboardSecs}s"
$statusStrip.Items.Add($statusLabel) | Out-Null
$mainForm.Controls.Add($statusStrip)

$script:selectedTotpSecret = ""

$updateInspector = {
    $inTrash = ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3)
    $lblInspTotp.Cursor = if ([string]::IsNullOrWhiteSpace($script:selectedTotpSecret)) { [System.Windows.Forms.Cursors]::Default } else { [System.Windows.Forms.Cursors]::Hand }
    $btnCopyMenu.Enabled = -not $inTrash
    $inspectorCard.Visible = -not $inTrash
    if ($inTrash) {
        $script:selectedTotpSecret = ""
        return
    }

    $btnInspEdit.Text = "Edit"
    $inspBtns = @($btnInspUser, $btnInspPass, $btnInspTotp, $btnInspUrl, $btnInspEdit, $btnInspDel)
    if ($null -eq $script:aesKey -or $grid.SelectedRows.Count -eq 0) {
        $lblInspTitle.Text = "No entry selected"
        $lblInspSub.Text = "Click a row above or press Ctrl+N to create an entry"
        $lblInspTotp.Text = ""
        $script:selectedTotpSecret = ""
        foreach ($b in $inspBtns) { $b.Enabled = $false }
        return
    }

    foreach ($b in $inspBtns) { $b.Enabled = $true }
    $row = $grid.SelectedRows.Item(0)
    $eid = [int]$row.Cells["ID"].Value
    $lblInspTitle.Text = [string]$row.Cells["Title"].Value
    $uTxt = [string]$row.Cells["Username"].Value
    $upnTxt = [string]$row.Cells["UPN"].Value
    $urlTxt = [string]$row.Cells["URL"].Value
    $lblInspSub.Text = (@($uTxt, $upnTxt, $urlTxt) | Where-Object { -not [string]::IsNullOrWhiteSpace($PSItem) }) -join "  •  "

    if ($script:vaultMode -eq "File") {
        $matchEnt = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $eid } | Select-Object -First 1
        $script:selectedTotpSecret = if ($null -ne $matchEnt) { Unprotect-FieldBox -Box $matchEnt.totp -Key $script:aesKey } else { "" }
    }
    else {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "SELECT totp_secret, totp_iv FROM entries WHERE id = @id;"
        $cmd.Parameters.AddWithValue("@id", $eid) | Out-Null
        $r = $cmd.ExecuteReader()
        if ($r.Read()) {
            $script:selectedTotpSecret = if ($r["totp_secret"] -is [DBNull] -or $r["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["totp_secret"]) -IV ([byte[]]$r["totp_iv"]) -Key $script:aesKey }
        }
        else {
            $script:selectedTotpSecret = ""
        }
        $r.Close()
    }

    if ([string]::IsNullOrWhiteSpace($script:selectedTotpSecret)) {
        $lblInspTotp.Text = ""
    }
    else {
        $res = Get-TotpCode -Base32Secret $script:selectedTotpSecret
        if ($null -ne $res) {
            $lblInspTotp.Text = "2FA: $($res.Code)  ($($res.Remaining)s)"
        }
        else {
            $lblInspTotp.Text = "2FA: Invalid secret"
        }
    }
}

$inspectorTotpTimer = New-Object System.Windows.Forms.Timer
$inspectorTotpTimer.Interval = 1000
$inspectorTotpTimer.Add_Tick({
        if (-not [string]::IsNullOrWhiteSpace($script:selectedTotpSecret) -and $null -ne $script:aesKey) {
            $res = Get-TotpCode -Base32Secret $script:selectedTotpSecret
            if ($null -ne $res) {
                $lblInspTotp.Text = "2FA: $($res.Code)  ($($res.Remaining)s)"
            }
        }
    })
$inspectorTotpTimer.Start()

$grid.Add_SelectionChanged($updateInspector)

function Apply-AppTheme {
    $t = Get-Theme

    $mainForm.BackColor = $t.Bg
    $mainForm.ForeColor = $t.Text

    foreach ($strip in @($menuStrip, $addDropMenu, $copyDropMenu, $treeMenu, $gridMenu, $trayMenu)) {
        Set-PurePsMenuTheme -Strip $strip -Theme $t
    }

    $topBar.BackColor = $t.Surface
    $lblVaultBadge.ForeColor = $t.AccentText

    $splitContainer.BackColor = $t.Bg
    $leftCard.BackColor = $t.Border
    $rightCard.BackColor = $t.Border

    $lblGroupsHeader.BackColor = $t.HeaderBg
    $lblGroupsHeader.ForeColor = $t.Muted

    $inspectorCard.BackColor = $t.HeaderBg
    $lblInspTitle.ForeColor = $t.Text
    $lblInspSub.ForeColor = $t.Muted
    $lblInspTotp.ForeColor = $t.AccentText
    $pnlCopyGroup.BackColor = $t.Bg
    $lblCopyGroupHdr.ForeColor = $t.Muted
    $pnlActionGroup.BackColor = $t.Bg
    $lblActionGroupHdr.ForeColor = $t.Muted
    $searchBoxWrap.BackColor = $t.Bg
    $lblSearchIcon.ForeColor = $t.Muted
    $txtSearch.BackColor = $t.Bg
    $txtSearch.ForeColor = $t.Text
	$btnClearSearch.BackColor = $t.Bg
    $btnClearSearch.ForeColor = $t.Muted
	$btnClearSearch.FlatAppearance.MouseOverBackColor = $t.Hover
    $treeGroups.BackColor = $t.Surface
    $treeGroups.ForeColor = $t.Text
    $treeGroups.LineColor = if ($script:isDarkTheme) { [System.Drawing.Color]::FromArgb(148, 163, 184) } else { [System.Drawing.Color]::FromArgb(100, 116, 139) }
    $grid.BackgroundColor = $t.Surface
    $grid.GridColor = $t.Border
    $grid.ColumnHeadersDefaultCellStyle.BackColor = $t.HeaderBg
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = $t.Muted
    $grid.DefaultCellStyle.BackColor = $t.Surface
    $grid.DefaultCellStyle.ForeColor = $t.Text
    $grid.DefaultCellStyle.SelectionBackColor = $t.SelBg
    $grid.DefaultCellStyle.SelectionForeColor = $t.SelText
    $grid.AlternatingRowsDefaultCellStyle.BackColor = $t.SurfaceAlt
    $statusStrip.BackColor = $t.HeaderBg
    $statusLabel.ForeColor = $t.Muted
    foreach ($entry in $script:styledButtons) {
        $b = $entry.Button
        $role = $entry.Role
        if ($role -eq "Primary") {
            $b.BackColor = $t.Primary
            $b.ForeColor = [System.Drawing.Color]::White
            $b.FlatAppearance.MouseOverBackColor = $t.PrimaryHover
        }
        elseif ($role -eq "Danger") {
            $b.BackColor = $t.SurfaceAlt
            $b.ForeColor = $t.DangerText
            $b.FlatAppearance.MouseOverBackColor = $t.DangerBg
        }
        elseif ($role -eq "Subtle") {
            $b.BackColor = $t.SurfaceAlt
            $b.ForeColor = $t.AccentText
            $b.FlatAppearance.MouseOverBackColor = $t.Hover
        }
        else {
            $b.BackColor = $t.SurfaceAlt
            $b.ForeColor = $t.Text
            $b.FlatAppearance.MouseOverBackColor = $t.Hover
        }
    }
    $miViewTheme.Text = if ($script:isDarkTheme) { "Switch to Light Mode" } else { "Switch to Dark Mode" }
    $topBar.Invalidate()
}
Apply-AppTheme
$script:clipRemainingSecs = 0
$script:clipBaseStatus = ""

$script:lastCopiedSecret = $null

function Set-VaultClipboard {
    param(
        [Parameter(Mandatory)] [string]$SecretText,
        [Parameter(Mandatory)] [string]$MessagePrefix
    )
    if ([string]::IsNullOrEmpty($SecretText)) { return }
    [System.Windows.Forms.Clipboard]::SetText($SecretText)
    $script:lastCopiedSecret = $SecretText
    Start-ClipboardCountdown -MessagePrefix $MessagePrefix
}


$clipTimer = New-Object System.Windows.Forms.Timer
$clipTimer.Interval = 1000
$clipTimer.Add_Tick({
        $script:clipRemainingSecs--
        if ($script:clipRemainingSecs -le 0) {
            $clipTimer.Stop()
            try {
                if ($null -ne $script:lastCopiedSecret -and [System.Windows.Forms.Clipboard]::ContainsText() -and ([System.Windows.Forms.Clipboard]::GetText() -ceq $script:lastCopiedSecret)) {
                    [System.Windows.Forms.Clipboard]::Clear()
                }
            }
            catch { }
            $script:lastCopiedSecret = $null
            $statusLabel.Text = "Clipboard cleared automatically."
        }
        else {
            $statusLabel.Text = "$($script:clipBaseStatus) (clears in $($script:clipRemainingSecs)s)..."
        }
    })

function Start-ClipboardCountdown {
    param([string]$MessagePrefix)
    $script:clipRemainingSecs = [Math]::Max(1, $ClipboardSecs)
    $script:clipBaseStatus = $MessagePrefix
    $statusLabel.Text = "$($script:clipBaseStatus) (clears in $($script:clipRemainingSecs)s)..."
    $clipTimer.Stop()
    $clipTimer.Start()
}

$lockVaultAction = {
    if ($script:isLocking -or $null -eq $script:aesKey) { return }
    $script:isLocking = $true
    $idleTimer.Stop()
    $clipTimer.Stop()
    [System.Windows.Forms.Clipboard]::Clear()

    [Array]::Clear($script:aesKey, 0, $script:aesKey.Length)
    $script:aesKey = $null
    $script:vaultStore = $null
    $script:vaultSalt = $null
    if ($script:vaultCert) {
        $script:vaultCert.Dispose()
        $script:vaultCert = $null
    }

    $grid.DataSource = $null
    $treeGroups.Nodes.Clear()
    & $updateInspector
    $statusLabel.Text = "Vault locked."

    $null = Show-VaultUnlockDialog -CreatingNew $false -AllowSwitch $true
    if ($null -ne $script:aesKey) {
        $mainForm.Text = "MiniPass Vault - $VaultPath"
        $lblVaultBadge.Text = "$(Split-Path $VaultPath -Leaf)"
        Update-GroupTree -SelectGroupId $null
        $null = Invoke-AutoPurgeTrash
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Vault unlocked."
        $script:lastActivity = [DateTime]::UtcNow
        if ($IdleLockMinutes -gt 0) { $idleTimer.Start() }
    }
    else {
        $script:forceExit = $true
        $mainForm.Close()
    }
	$script:lastCopiedSecret = $null
    $script:isLocking = $false
}

$idleTimer = New-Object System.Windows.Forms.Timer
$idleTimer.Interval = 1000
$idleTimer.Add_Tick({
        if ($null -ne $script:wakeEvent -and $script:wakeEvent.WaitOne(0)) {
            if ($script:isTrayLocked -or -not $mainForm.Visible) {
                & $restoreFromTrayAction
            }
            else {
                if ($mainForm.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
                    $mainForm.WindowState = [System.Windows.Forms.FormWindowState]::Normal
                }
                $mainForm.Activate()
                $mainForm.BringToFront()
            }
        }

        if ($IdleLockMinutes -gt 0 -and $null -ne $script:aesKey -and -not $script:isLocking) {
            if ([System.Windows.Forms.Application]::OpenForms.Count -gt 1) { return }
            $elapsed = ([DateTime]::UtcNow - $script:lastActivity).TotalSeconds
            if ($elapsed -ge ($IdleLockMinutes * 60)) {
                & $lockVaultAction
            }
        }
    })

$resetIdle = { $script:lastActivity = [DateTime]::UtcNow }
$mainForm.Add_MouseMove($resetIdle)
$mainForm.Add_KeyPress({ param($s, $e) $script:lastActivity = [DateTime]::UtcNow })
$grid.Add_MouseMove($resetIdle)
$treeGroups.Add_MouseMove($resetIdle)

function Get-GroupFullPath {
    param([object]$GroupId)
    if ($null -eq $GroupId -or $GroupId -is [DBNull]) { return "All Groups" }
    $id = [int]$GroupId
    switch ($id) {
        -2 { return "★ Favorite" }
        -3 { return "🗑 Recycle Bin" }
        -4 { return "🔐 2FA Enabled" }
        -5 { return "⚠ Weak / Reused" }
        -6 { return "⏳ Old Passwords (>${PasswordExpiryDays}d)" }
        -8 { return "📂 Unassigned" }
        -9 { return "🔍 Smart Filters" }
    }
    if (-not $script:groupNameMap.ContainsKey($id)) { return "All Groups" }
    $parts = New-Object System.Collections.Generic.List[string]
    $visited = New-Object System.Collections.Generic.HashSet[int]
    $curr = $id
    while ($null -ne $curr -and $script:groupNameMap.ContainsKey($curr) -and -not $visited.Contains($curr)) {
        [void]$visited.Add($curr)
        $parts.Insert(0, $script:groupNameMap[$curr])
        $curr = $script:groupParentMap[$curr]
    }
    return ($parts -join " / ")
}

function Get-DescendantGroupIds {
    param([int]$RootGroupId)
    $result = New-Object System.Collections.Generic.HashSet[int]
    $queue = New-Object System.Collections.Generic.Queue[int]
    [void]$result.Add($RootGroupId)
    $queue.Enqueue($RootGroupId)

    while ($queue.Count -gt 0) {
        $curr = $queue.Dequeue()
        foreach ($kvp in $script:groupParentMap.GetEnumerator()) {
            if ($null -ne $kvp.Value -and [int]$kvp.Value -eq $curr) {
                $childId = [int]$kvp.Key
                if ($result.Add($childId)) {
                    $queue.Enqueue($childId)
                }
            }
        }
    }
    return , $result
}

function Move-SelectedGroup {
    param([int]$Direction)
    if ($null -eq $script:selectedGroupId -or [int]$script:selectedGroupId -lt 0) { return }

    $gid = [int]$script:selectedGroupId
    $parentId = $script:groupParentMap[$gid]

    $siblings = New-Object System.Collections.Generic.List[PSCustomObject]
    if ($script:vaultMode -eq "File") {
        foreach ($g in $script:vaultStore.groups) {
            $sameP = (($null -eq $parentId -and $null -eq $g.parent_id) -or ($null -ne $parentId -and $null -ne $g.parent_id -and [int]$parentId -eq [int]$g.parent_id))
            if ($sameP) {
                $siblings.Add([PSCustomObject]@{
                        Id        = [int]$g.id
                        Name      = Unprotect-FieldBox -Box $g.name -Key $script:aesKey
                        SortOrder = [int]$g.sort_order
                    })
            }
        }
    }
    else {
        $sibCmd = $script:conn.CreateCommand()
        if ($null -eq $parentId) {
            $sibCmd.CommandText = "SELECT id, name, name_iv, COALESCE(sort_order, id) AS sort_order FROM groups WHERE parent_id IS NULL;"
        }
        else {
            $sibCmd.CommandText = "SELECT id, name, name_iv, COALESCE(sort_order, id) AS sort_order FROM groups WHERE parent_id = @pid;"
            $sibCmd.Parameters.AddWithValue("@pid", [int]$parentId) | Out-Null
        }

        $r = $sibCmd.ExecuteReader()
        while ($r.Read()) {
            $siblings.Add([PSCustomObject]@{
                    Id        = [int]$r["id"]
                    Name      = Unprotect-Secret -Cipher ([byte[]]$r["name"]) -IV ([byte[]]$r["name_iv"]) -Key $script:aesKey
                    SortOrder = [int]$r["sort_order"]
                })
        }
        $r.Close()
    }

    $ordered = @($siblings | Sort-Object -Property @{ Expression = "SortOrder"; Ascending = $true }, @{ Expression = "Name"; Ascending = $true })
    $idx = -1
    for ($i = 0; $i -lt $ordered.Count; $i++) {
        if ($ordered[$i].Id -eq $gid) { $idx = $i; break }
    }

    $targetIdx = $idx + $Direction
    if ($idx -lt 0 -or $targetIdx -lt 0 -or $targetIdx -ge $ordered.Count) { return }

    $temp = $ordered[$idx]
    $ordered[$idx] = $ordered[$targetIdx]
    $ordered[$targetIdx] = $temp

    if ($script:vaultMode -eq "File") {
        for ($i = 0; $i -lt $ordered.Count; $i++) {
            $gObj = $script:vaultStore.groups | Where-Object { [int]$PSItem.id -eq $ordered[$i].Id } | Select-Object -First 1
            if ($null -ne $gObj) { $gObj.sort_order = ($i + 1) }
        }
        Save-EncryptedVaultFile
    }
    else {
        $tx = $script:conn.BeginTransaction()
        try {
            for ($i = 0; $i -lt $ordered.Count; $i++) {
                $uCmd = $script:conn.CreateCommand()
                $uCmd.Transaction = $tx
                $uCmd.CommandText = "UPDATE groups SET sort_order = @so WHERE id = @id;"
                $uCmd.Parameters.AddWithValue("@so", ($i + 1)) | Out-Null
                $uCmd.Parameters.AddWithValue("@id", $ordered[$i].Id) | Out-Null
                $uCmd.ExecuteNonQuery() | Out-Null
            }
            $tx.Commit()
        }
        catch {
            $tx.Rollback()
            return
        }
    }

    Update-GroupTree -SelectGroupId $gid
    $statusLabel.Text = "Moved group '$($script:groupNameMap[$gid])' $(if ($Direction -lt 0) { 'up' } else { 'down' })."
}
function Move-GroupToTarget {
    param(
        [int]$DraggedGroupId,
        [object]$TargetNodeTag,
        [bool]$NestInside = $false
    )
    if ($DraggedGroupId -lt 0) { return }

    if ($null -eq $TargetNodeTag) {
        $newParentId = $null
        $insertBeforeId = $null
    }
    else {
        $tId = [int]$TargetNodeTag
        if ($tId -lt 0 -or $tId -eq $DraggedGroupId) { return }

        $descendants = Get-DescendantGroupIds -RootGroupId $DraggedGroupId
        if ($descendants.Contains($tId)) {
            $statusLabel.Text = "Cannot move a group inside its own subgroup."
            return
        }

        if ($NestInside) {
            $newParentId = $tId
            $insertBeforeId = $null
        }
        else {
            $newParentId = $script:groupParentMap[$tId]
            $insertBeforeId = $tId
        }
    }

    $oldParentId = $script:groupParentMap[$DraggedGroupId]
    $sameParent = (($null -eq $oldParentId -and $null -eq $newParentId) -or
        ($null -ne $oldParentId -and $null -ne $newParentId -and [int]$oldParentId -eq [int]$newParentId))

    if (-not $sameParent) {
        $dragName = $script:groupNameMap[$DraggedGroupId]
        if (-not (Test-ValidGroupName -GroupName $dragName -ParentId $newParentId -ExcludeGroupId $DraggedGroupId)) {
            return
        }
    }

    if ($script:vaultMode -eq "File") {
        $dragObj = $script:vaultStore.groups | Where-Object { [int]$PSItem.id -eq $DraggedGroupId } | Select-Object -First 1
        if ($null -eq $dragObj) { return }
        $dragObj.parent_id = $newParentId

        $siblings = New-Object System.Collections.Generic.List[PSCustomObject]
        foreach ($g in $script:vaultStore.groups) {
            $isSib = (($null -eq $newParentId -and $null -eq $g.parent_id) -or ($null -ne $newParentId -and $null -ne $g.parent_id -and [int]$newParentId -eq [int]$g.parent_id))
            if ($isSib) {
                $siblings.Add([PSCustomObject]@{
                        Id        = [int]$g.id
                        Name      = Unprotect-FieldBox -Box $g.name -Key $script:aesKey
                        SortOrder = [int]$g.sort_order
                    })
            }
        }

        $ordered = @($siblings | Sort-Object -Property @{ Expression = "SortOrder"; Ascending = $true }, @{ Expression = "Name"; Ascending = $true })
        $finalList = New-Object System.Collections.Generic.List[PSCustomObject]
        $draggedItem = $null
        $oldIdx = -1
        $targetIdx = -1

        for ($i = 0; $i -lt $ordered.Count; $i++) {
            if ($ordered[$i].Id -eq $DraggedGroupId) {
                $draggedItem = $ordered[$i]
                $oldIdx = $i
            }
            if ($null -ne $insertBeforeId -and $ordered[$i].Id -eq $insertBeforeId) {
                $targetIdx = $i
            }
        }

        if ($null -ne $draggedItem) {
            $placeAfter = ($sameParent -and $oldIdx -ge 0 -and $targetIdx -gt $oldIdx)

            foreach ($item in $ordered) {
                if ($item.Id -eq $DraggedGroupId) { continue }
                if ($null -ne $insertBeforeId -and $item.Id -eq $insertBeforeId -and -not $placeAfter) {
                    $finalList.Add($draggedItem)
                }
                $finalList.Add($item)
                if ($null -ne $insertBeforeId -and $item.Id -eq $insertBeforeId -and $placeAfter) {
                    $finalList.Add($draggedItem)
                }
            }
            if ($null -eq $insertBeforeId) {
                $finalList.Add($draggedItem)
            }

            for ($i = 0; $i -lt $finalList.Count; $i++) {
                $gObj = $script:vaultStore.groups | Where-Object { [int]$PSItem.id -eq $finalList[$i].Id } | Select-Object -First 1
                if ($null -ne $gObj) { $gObj.sort_order = ($i + 1) }
            }
        }
        Save-EncryptedVaultFile
    }
    else {
        $tx = $script:conn.BeginTransaction()
        try {
            $updParent = $script:conn.CreateCommand()
            $updParent.Transaction = $tx
            $updParent.CommandText = "UPDATE groups SET parent_id = @pid WHERE id = @id;"
            $updParent.Parameters.AddWithValue("@pid", $(if ($null -eq $newParentId) { [DBNull]::Value } else { [int]$newParentId })) | Out-Null
            $updParent.Parameters.AddWithValue("@id", $DraggedGroupId) | Out-Null
            $updParent.ExecuteNonQuery() | Out-Null

            $sibCmd = $script:conn.CreateCommand()
            $sibCmd.Transaction = $tx
            if ($null -eq $newParentId) {
                $sibCmd.CommandText = "SELECT id, name, name_iv, COALESCE(sort_order, id) AS sort_order FROM groups WHERE parent_id IS NULL;"
            }
            else {
                $sibCmd.CommandText = "SELECT id, name, name_iv, COALESCE(sort_order, id) AS sort_order FROM groups WHERE parent_id = @pid;"
                $sibCmd.Parameters.AddWithValue("@pid", [int]$newParentId) | Out-Null
            }

            $r = $sibCmd.ExecuteReader()
            $siblings = New-Object System.Collections.Generic.List[PSCustomObject]
            while ($r.Read()) {
                $siblings.Add([PSCustomObject]@{
                        Id        = [int]$r["id"]
                        Name      = Unprotect-Secret -Cipher ([byte[]]$r["name"]) -IV ([byte[]]$r["name_iv"]) -Key $script:aesKey
                        SortOrder = [int]$r["sort_order"]
                    })
            }
            $r.Close()
            $ordered = @($siblings | Sort-Object -Property @{ Expression = "SortOrder"; Ascending = $true }, @{ Expression = "Name"; Ascending = $true })
            $finalList = New-Object System.Collections.Generic.List[PSCustomObject]
            $draggedItem = $null
            $oldIdx = -1
            $targetIdx = -1

            for ($i = 0; $i -lt $ordered.Count; $i++) {
                if ($ordered[$i].Id -eq $DraggedGroupId) {
                    $draggedItem = $ordered[$i]
                    $oldIdx = $i
                }
                if ($null -ne $insertBeforeId -and $ordered[$i].Id -eq $insertBeforeId) {
                    $targetIdx = $i
                }
            }

            if ($null -ne $draggedItem) {
                $placeAfter = ($sameParent -and $oldIdx -ge 0 -and $targetIdx -gt $oldIdx)

                foreach ($item in $ordered) {
                    if ($item.Id -eq $DraggedGroupId) { continue }
                    if ($null -ne $insertBeforeId -and $item.Id -eq $insertBeforeId -and -not $placeAfter) {
                        $finalList.Add($draggedItem)
                    }
                    $finalList.Add($item)
                    if ($null -ne $insertBeforeId -and $item.Id -eq $insertBeforeId -and $placeAfter) {
                        $finalList.Add($draggedItem)
                    }
                }
                if ($null -eq $insertBeforeId) {
                    $finalList.Add($draggedItem)
                }

                for ($i = 0; $i -lt $finalList.Count; $i++) {
                    $uCmd = $script:conn.CreateCommand()
                    $uCmd.Transaction = $tx
                    $uCmd.CommandText = "UPDATE groups SET sort_order = @so WHERE id = @id;"
                    $uCmd.Parameters.AddWithValue("@so", ($i + 1)) | Out-Null
                    $uCmd.Parameters.AddWithValue("@id", $finalList[$i].Id) | Out-Null
                    $uCmd.ExecuteNonQuery() | Out-Null
                }
            }

            $tx.Commit()
        }
        catch {
            $tx.Rollback()
            return
        }
    }

    Update-GroupTree -SelectGroupId $DraggedGroupId
    Update-Grid -Filter $txtSearch.Text

    $gName = $script:groupNameMap[$DraggedGroupId]
    if ($NestInside -and $null -ne $TargetNodeTag) {
        $statusLabel.Text = "Nested '$gName' inside '$(Get-GroupFullPath -GroupId $TargetNodeTag)'."
    }
    elseif ($null -eq $newParentId) {
        $statusLabel.Text = "Reordered '$gName' in All Groups."
    }
    else {
        $statusLabel.Text = "Reordered '$gName' under '$(Get-GroupFullPath -GroupId $newParentId)'."
    }
}

function Update-GroupTree {
    param([object]$SelectGroupId = $script:selectedGroupId)

    $script:groupNameMap.Clear()
    $script:groupParentMap.Clear()

    $groupList = @()
    if ($script:vaultMode -eq "File") {
        foreach ($g in $script:vaultStore.groups) {
            $gid = [int]$g.id
            $parentId = if ($null -eq $g.parent_id) { $null } else { [int]$g.parent_id }
            $gname = Unprotect-FieldBox -Box $g.name -Key $script:aesKey
            $script:groupNameMap[$gid] = $gname
            $script:groupParentMap[$gid] = $parentId
            $groupList += [PSCustomObject]@{
                Id        = $gid
                ParentId  = $parentId
                Name      = $gname
                SortOrder = [int]$g.sort_order
            }
        }
    }
    else {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "SELECT id, parent_id, name, name_iv, COALESCE(sort_order, id) AS sort_order FROM groups;"
        $r = $cmd.ExecuteReader()

        while ($r.Read()) {
            $gid = [int]$r["id"]
            $parentId = if ($r["parent_id"] -is [DBNull]) { $null } else { [int]$r["parent_id"] }
            $gname = Unprotect-Secret -Cipher ([byte[]]$r["name"]) -IV ([byte[]]$r["name_iv"]) -Key $script:aesKey
            $script:groupNameMap[$gid] = $gname
            $script:groupParentMap[$gid] = $parentId
            $groupList += [PSCustomObject]@{
                Id        = $gid
                ParentId  = $parentId
                Name      = $gname
                SortOrder = [int]$r["sort_order"]
            }
        }
        $r.Close()
    }

    $treeGroups.BeginUpdate()
    $treeGroups.Nodes.Clear()

    $pinnedNode = New-Object System.Windows.Forms.TreeNode("★ Favorite")
    $pinnedNode.Tag = -2
    $pinnedNode.ImageIndex = 2
    $pinnedNode.SelectedImageIndex = 2
    [void]$treeGroups.Nodes.Add($pinnedNode)

    $rootNode = New-Object System.Windows.Forms.TreeNode("All Groups")
    $rootNode.Tag = $null
    $rootNode.ImageIndex = 0
    $rootNode.SelectedImageIndex = 1
    [void]$treeGroups.Nodes.Add($rootNode)

    $orderedGroups = $groupList | Sort-Object -Property @{ Expression = "SortOrder"; Ascending = $true }, @{ Expression = "Name"; Ascending = $true }

    $nodeMap = @{}
    foreach ($g in $orderedGroups) {
        $n = New-Object System.Windows.Forms.TreeNode($g.Name)
        $n.Tag = $g.Id
        $n.ImageIndex = 0
        $n.SelectedImageIndex = 1
        $nodeMap[$g.Id] = $n
    }

    foreach ($g in $orderedGroups) {
        $n = $nodeMap[$g.Id]
        if ($null -ne $g.ParentId -and $nodeMap.ContainsKey($g.ParentId)) {
            [void]$nodeMap[$g.ParentId].Nodes.Add($n)
        }
        else {
            [void]$rootNode.Nodes.Add($n)
        }
    }

    $rootNode.ExpandAll()

    $smartParentNode = New-Object System.Windows.Forms.TreeNode("🔍 Smart Filters")
    $smartParentNode.Tag = -9
    $smartParentNode.ImageIndex = 2
    $smartParentNode.SelectedImageIndex = 2
    [void]$treeGroups.Nodes.Add($smartParentNode)

    $twoFaNode = New-Object System.Windows.Forms.TreeNode("🔐 2FA Enabled")
    $twoFaNode.Tag = -4
    $twoFaNode.ImageIndex = 2
    $twoFaNode.SelectedImageIndex = 2
    [void]$smartParentNode.Nodes.Add($twoFaNode)

    $weakNode = New-Object System.Windows.Forms.TreeNode("⚠ Weak / Reused")
    $weakNode.Tag = -5
    $weakNode.ImageIndex = 2
    $weakNode.SelectedImageIndex = 2
    [void]$smartParentNode.Nodes.Add($weakNode)

    $oldNode = New-Object System.Windows.Forms.TreeNode("⏳ Old Passwords (>${PasswordExpiryDays}d)")
    $oldNode.Tag = -6
    $oldNode.ImageIndex = 2
    $oldNode.SelectedImageIndex = 2
    [void]$smartParentNode.Nodes.Add($oldNode)

    $unassignedNode = New-Object System.Windows.Forms.TreeNode("📂 Unassigned")
    $unassignedNode.Tag = -8
    $unassignedNode.ImageIndex = 2
    $unassignedNode.SelectedImageIndex = 2
    [void]$smartParentNode.Nodes.Add($unassignedNode)

    $smartParentNode.Expand()

    $trashNode = New-Object System.Windows.Forms.TreeNode("🗑 Recycle Bin")
    $trashNode.Tag = -3
    $trashNode.ImageIndex = 2
    $trashNode.SelectedImageIndex = 2
    [void]$treeGroups.Nodes.Add($trashNode)

    $virtualNodes = @{
        -2 = $pinnedNode
        -3 = $trashNode
        -4 = $twoFaNode
        -5 = $weakNode
        -6 = $oldNode
        -8 = $unassignedNode
        -9 = $smartParentNode
    }

    if ($null -ne $SelectGroupId -and $virtualNodes.ContainsKey([int]$SelectGroupId)) {
        $treeGroups.SelectedNode = $virtualNodes[[int]$SelectGroupId]
        $script:selectedGroupId = [int]$SelectGroupId
    }
    elseif ($null -ne $SelectGroupId -and $nodeMap.ContainsKey([int]$SelectGroupId)) {
        $treeGroups.SelectedNode = $nodeMap[[int]$SelectGroupId]
        $script:selectedGroupId = [int]$SelectGroupId
    }
    else {
        $treeGroups.SelectedNode = $rootNode
        $script:selectedGroupId = $null
    }

    $treeGroups.EndUpdate()
}

$script:showExpiredOnly = $false

function Update-Grid {
    param([string]$Filter = $txtSearch.Text)
    if ($null -eq $script:aesKey) { return }

    $dt = New-Object System.Data.DataTable
    [void]$dt.Columns.Add("Pin", [string])
    [void]$dt.Columns.Add("ID", [int])
    [void]$dt.Columns.Add("Group", [string])
    [void]$dt.Columns.Add("Title", [string])
    [void]$dt.Columns.Add("Username", [string])
	[void]$dt.Columns.Add("UPN", [string])
    [void]$dt.Columns.Add("URL", [string])
    [void]$dt.Columns.Add("2FA", [string])
    [void]$dt.Columns.Add("Age", [string])
    [void]$dt.Columns.Add("Notes", [string])
    [void]$dt.Columns.Add("Updated", [string])

    $selId = if ($null -eq $script:selectedGroupId) { 0 } else { [int]$script:selectedGroupId }
    $isSearching = -not [string]::IsNullOrWhiteSpace($Filter)
    $isPinnedView = ($selId -eq -2)
    $isTrashView = ($selId -eq -3)
    $is2FaView = ($selId -eq -4)
    $isWeakReusedView = ($selId -eq -5)
    $isOldView = ($selId -eq -6)
    $isUnassignedView = ($selId -eq -8)
    $isAnySmartView = ($selId -lt 0)

    $allowedGroupIds = $null
    if (-not $isSearching -and -not $script:showExpiredOnly -and -not $isAnySmartView -and $null -ne $script:selectedGroupId) {
        $allowedGroupIds = Get-DescendantGroupIds -RootGroupId $selId
    }

    $nowUtc = [DateTime]::UtcNow
    $rawItems = New-Object System.Collections.Generic.List[PSCustomObject]
    $passCounts = @{}

    if ($script:vaultMode -eq "File") {
        foreach ($ent in $script:vaultStore.entries) {
            $isDeleted = -not [string]::IsNullOrWhiteSpace([string]$ent.deleted_at)
            if ($isTrashView) { if (-not $isDeleted) { continue } } else { if ($isDeleted) { continue } }

            $entryGroupId = if ($null -eq $ent.group_id) { $null } else { [int]$ent.group_id }
            $pinnedVal = [int]$ent.is_pinned

            if (-not $isSearching -and -not $script:showExpiredOnly -and -not $isAnySmartView -and $null -ne $allowedGroupIds) {
                if ($null -eq $entryGroupId -or -not $allowedGroupIds.Contains($entryGroupId)) { continue }
            }

            $updStr = [string]$ent.updated_at
            $parsedDate = [DateTime]::MinValue
            $ageDays = 0
            if ([DateTime]::TryParse($updStr, [ref]$parsedDate)) {
                $ageDays = [Math]::Max(0, [int][Math]::Floor(($nowUtc - $parsedDate.ToUniversalTime()).TotalDays))
            }
            $isExpired = ($PasswordExpiryDays -gt 0 -and $ageDays -ge $PasswordExpiryDays)
            $ageLabel = if ($isExpired) { "${ageDays}d (Old)" } else { "${ageDays}d" }

            $decPass = ""
            if ($isWeakReusedView) {
                $decPass = Unprotect-FieldBox -Box $ent.password -Key $script:aesKey
                if (-not [string]::IsNullOrEmpty($decPass)) {
                    if ($passCounts.ContainsKey($decPass)) { $passCounts[$decPass]++ } else { $passCounts[$decPass] = 1 }
                }
            }

            $decTitle = Unprotect-FieldBox -Box $ent.title -Key $script:aesKey
            $decUser = Unprotect-FieldBox -Box $ent.username -Key $script:aesKey
			$decUpn  = Unprotect-FieldBox -Box $ent.upn -Key $script:aesKey
            $decUrl = Unprotect-FieldBox -Box $ent.url -Key $script:aesKey
            $decTotp = Unprotect-FieldBox -Box $ent.totp -Key $script:aesKey
            $decNotes = Unprotect-FieldBox -Box $ent.notes -Key $script:aesKey
            $gridNotes = ($decNotes -replace '(\r\n|\r|\n)+', ' • ').Trim()
            $grpPath = Get-GroupFullPath -GroupId $entryGroupId
            $has2Fa = if ([string]::IsNullOrWhiteSpace($decTotp)) { "" } else { "Enabled" }

            $rawItems.Add([PSCustomObject]@{
                    PinSort   = $pinnedVal
                    Pin       = if ($pinnedVal -gt 0) { "★" } else { "" }
                    ID        = [int]$ent.id
                    GroupId   = $entryGroupId
                    Group     = $grpPath
                    Title     = $decTitle
					UPN       = $decUpn
                    User      = $decUser
                    PlainPass = $decPass
                    URL       = $decUrl
                    TwoFA     = $has2Fa
                    Age       = $ageLabel
                    IsExpired = $isExpired
                    Notes     = $gridNotes
                    Updated   = $updStr
                })
        }
    }
    else {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "SELECT id, group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv, updated_at, COALESCE(is_pinned, 0) AS is_pinned, deleted_at FROM entries;"
        $r = $cmd.ExecuteReader()

        while ($r.Read()) {
            $isDeleted = -not ($r["deleted_at"] -is [DBNull] -or [string]::IsNullOrWhiteSpace([string]$r["deleted_at"]))
            if ($isTrashView) {
                if (-not $isDeleted) { continue }
            }
            else {
                if ($isDeleted) { continue }
            }
            $entryGroupId = if ($r["group_id"] -is [DBNull]) { $null } else { [int]$r["group_id"] }
            $pinnedVal = [int]$r["is_pinned"]
            if (-not $isSearching -and -not $script:showExpiredOnly -and -not $isAnySmartView -and $null -ne $allowedGroupIds) {
                if ($null -eq $entryGroupId -or -not $allowedGroupIds.Contains($entryGroupId)) {
                    continue
                }
            }
            $updStr = [string]$r["updated_at"]
            $parsedDate = [DateTime]::MinValue
            $ageDays = 0
            if ([DateTime]::TryParse($updStr, [ref]$parsedDate)) {
                $ageDays = [Math]::Max(0, [int][Math]::Floor(($nowUtc - $parsedDate.ToUniversalTime()).TotalDays))
            }
            $isExpired = ($PasswordExpiryDays -gt 0 -and $ageDays -ge $PasswordExpiryDays)
            $ageLabel = if ($isExpired) { "${ageDays}d (Old)" } else { "${ageDays}d" }
            $decPass = ""
            if ($isWeakReusedView) {
                $decPass = Unprotect-Secret -Cipher ([byte[]]$r["encrypted_password"]) -IV ([byte[]]$r["iv"]) -Key $script:aesKey
                if (-not [string]::IsNullOrEmpty($decPass)) {
                    if ($passCounts.ContainsKey($decPass)) { $passCounts[$decPass]++ } else { $passCounts[$decPass] = 1 }
                }
            }
            $decTitle = Unprotect-Secret -Cipher ([byte[]]$r["title"]) -IV ([byte[]]$r["title_iv"]) -Key $script:aesKey
            $decUser = Unprotect-Secret -Cipher ([byte[]]$r["username"]) -IV ([byte[]]$r["user_iv"]) -Key $script:aesKey
			$decUpn = if ($r["upn"] -is [DBNull] -or $r["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["upn"]) -IV ([byte[]]$r["upn_iv"]) -Key $script:aesKey }
            $decUrl = if ($r["url"] -is [DBNull] -or $r["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["url"]) -IV ([byte[]]$r["url_iv"]) -Key $script:aesKey }
            $decTotp = if ($r["totp_secret"] -is [DBNull] -or $r["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["totp_secret"]) -IV ([byte[]]$r["totp_iv"]) -Key $script:aesKey }
            $decNotes = Unprotect-Secret -Cipher ([byte[]]$r["notes"]) -IV ([byte[]]$r["notes_iv"]) -Key $script:aesKey
            $gridNotes = ($decNotes -replace '(\r\n|\r|\n)+', ' • ').Trim()
            $grpPath = Get-GroupFullPath -GroupId $entryGroupId
            $has2Fa = if ([string]::IsNullOrWhiteSpace($decTotp)) { "" } else { "Enabled" }
            $rawItems.Add([PSCustomObject]@{
                    PinSort   = $pinnedVal
                    Pin       = if ($pinnedVal -gt 0) { "★" } else { "" }
                    ID        = [int]$r["id"]
                    GroupId   = $entryGroupId
                    Group     = $grpPath
                    Title     = $decTitle
                    User      = $decUser
					UPN       = $decUpn
                    PlainPass = $decPass
                    URL       = $decUrl
                    TwoFA     = $has2Fa
                    Age       = $ageLabel
                    IsExpired = $isExpired
                    Notes     = $gridNotes
                    Updated   = $updStr
                })
        }
        $r.Close()
    }
    $rows = @()
    foreach ($item in $rawItems) {
        if ($isPinnedView -and $item.PinSort -le 0) { continue }
        if ($is2FaView -and [string]::IsNullOrWhiteSpace($item.TwoFA)) { continue }
        if ($isUnassignedView -and $null -ne $item.GroupId) { continue }
        if (($isOldView -or $script:showExpiredOnly) -and -not $item.IsExpired) { continue }
        if ($isWeakReusedView) {
            $st = Get-PasswordStrength -Password $item.PlainPass
            $isReused = (-not [string]::IsNullOrEmpty($item.PlainPass) -and $passCounts[$item.PlainPass] -gt 1)
            $isWeak = ($st.Entropy -lt 55)
            $item.PlainPass = $null
            if (-not ($isReused -or $isWeak)) { continue }
        }
        if (-not $isSearching -or
			$item.Title -like "*$Filter*" -or
			$item.User -like "*$Filter*" -or
			$item.UPN -like "*$Filter*" -or
			$item.URL -like "*$Filter*" -or
			$item.Notes -like "*$Filter*" -or
			$item.Group -like "*$Filter*") {
			$rows += $item
		}
    }
    $sortedRows = $rows | Sort-Object -Property @{ Expression = "PinSort"; Descending = $true }, @{ Expression = "Title"; Descending = $false }
    $showOldCols = ($isOldView -or $script:showExpiredOnly)
    foreach ($item in $sortedRows) {
        [void]$dt.Rows.Add($item.Pin, $item.ID, $item.Group, $item.Title, $item.User, $item.UPN, $item.URL, $item.TwoFA, $item.Age, $item.Notes, $item.Updated)
    }
    $grid.DataSource = $dt
    if ($grid.Columns["ID"]) {
        $grid.Columns["ID"].Visible = $false
    }
    if ($grid.Columns["Age"]) {
        $grid.Columns["Age"].Visible = $showOldCols
    }
    if ($grid.Columns["Updated"]) {
        $grid.Columns["Updated"].Visible = $showOldCols
    }
    if ($grid.Columns["Group"]) {
        $grid.Columns["Group"].Visible = ($isTrashView -or $isPinnedView -or $is2FaView -or $isWeakReusedView -or $isOldView)
    }
    if ($grid.IsHandleCreated -and $grid.Columns["Pin"]) {
        $grid.Columns["Pin"].HeaderText = "★"
        $grid.Columns["Pin"].AutoSizeMode = [System.Windows.Forms.DataGridViewAutoSizeColumnMode]::None
        $grid.Columns["Pin"].Width = 38
        $grid.Columns["Pin"].DefaultCellStyle.Padding = New-Object System.Windows.Forms.Padding(0)
        $grid.Columns["Pin"].DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleCenter
    }
    if ($grid.IsHandleCreated -and $grid.Columns["ID"]) {
        $grid.Columns["ID"].AutoSizeMode = [System.Windows.Forms.DataGridViewAutoSizeColumnMode]::None
        $grid.Columns["ID"].Width = 45
    }
    if ($grid.IsHandleCreated -and $grid.Columns["2FA"]) {
        $grid.Columns["2FA"].AutoSizeMode = [System.Windows.Forms.DataGridViewAutoSizeColumnMode]::None
        $grid.Columns["2FA"].Width = 65
    }
    if ($grid.IsHandleCreated -and $grid.Columns["Age"]) {
        $grid.Columns["Age"].AutoSizeMode = [System.Windows.Forms.DataGridViewAutoSizeColumnMode]::None
        $grid.Columns["Age"].Width = 80
    }
    $t = Get-Theme
    foreach ($row in $grid.Rows) {
        if ([string]$row.Cells["Pin"].Value -eq "★") {
            $row.Cells["Pin"].Style.ForeColor = $t.AccentText
        }
        $ageText = [string]$row.Cells["Age"].Value
        if ($ageText -like "*(Old)*") {
            $row.Cells["Age"].Style.ForeColor = [System.Drawing.Color]::Crimson
            $row.Cells["Age"].Style.BackColor = [System.Drawing.Color]::FromArgb(255, 240, 240)
        }
    }
	
	foreach ($hc in $script:hiddenGridCols) { if ($grid.Columns[$hc]) { $grid.Columns[$hc].Visible = $false } }
}

function Show-PasswordHistoryDialog {
    param(
        [int]$EntryId,
        [string]$EntryTitle,
        [System.Windows.Forms.TextBox]$TargetPasswordBox
    )

    $t = Get-Theme

    $histForm = New-Object System.Windows.Forms.Form
    $histForm.Text = "Password History - $EntryTitle"
    $histForm.Size = New-Object System.Drawing.Size(500, 355)
    $histForm.StartPosition = "CenterParent"
    $histForm.FormBorderStyle = "FixedDialog"
    $histForm.MaximizeBox = $false
    $histForm.MinimizeBox = $false
    $histForm.Font = $uiFont
    $histForm.BackColor = $t.Bg
    $histForm.ForeColor = $t.Text

    $histHeader = New-Object System.Windows.Forms.Panel
    $histHeader.Location = "0,0"
    $histHeader.Size = "500,40"
    $histHeader.BackColor = $t.HeaderBg
    $histHeader.Add_Paint({
            param($s, $e)
            $pen = New-Object System.Drawing.Pen($t.Border, 1)
            $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
            $pen.Dispose()
        })
    $histForm.Controls.Add($histHeader)

    $lblHistHdr = New-Object System.Windows.Forms.Label
    $lblHistHdr.Text = "Previous Passwords for '$EntryTitle'"
    $lblHistHdr.Font = $uiFontBold
    $lblHistHdr.ForeColor = $t.Text
    $lblHistHdr.Location = "16,10"
    $lblHistHdr.Size = "450,20"
    $histHeader.Controls.Add($lblHistHdr)

    $lvWrap = New-Object System.Windows.Forms.Panel
    $lvWrap.Location = "16,52"
    $lvWrap.Size = "452,205"
    $lvWrap.Padding = New-Object System.Windows.Forms.Padding(1)
    $lvWrap.BackColor = $t.Border

    $lv = New-Object System.Windows.Forms.ListView
    $lv.Dock = "Fill"
    $lv.View = "Details"
    $lv.FullRowSelect = $true
    $lv.GridLines = $false
    $lv.BorderStyle = "None"
    $lv.BackColor = $t.Surface
    $lv.ForeColor = $t.Text
    $lv.Font = $uiFont
    [void]$lv.Columns.Add("Changed At (UTC)", 175)
    [void]$lv.Columns.Add("Previous Password", 268)
    $lvWrap.Controls.Add($lv)

    if ($script:vaultMode -eq "File") {
        $matchEnt = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $EntryId } | Select-Object -First 1
        if ($null -ne $matchEnt -and $null -ne $matchEnt.history) {
            for ($i = $matchEnt.history.Count - 1; $i -ge 0; $i--) {
                $hObj = $matchEnt.history[$i]
                $oldPass = Unprotect-FieldBox -Box $hObj.password -Key $script:aesKey
                $item = New-Object System.Windows.Forms.ListViewItem([string]$hObj.changed_at)
                [void]$item.SubItems.Add($oldPass)
                $item.Tag = $oldPass
                [void]$lv.Items.Add($item)
            }
        }
    }
    else {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "SELECT id, encrypted_password, iv, changed_at FROM password_history WHERE entry_id = @eid ORDER BY id DESC;"
        $cmd.Parameters.AddWithValue("@eid", $EntryId) | Out-Null
        $r = $cmd.ExecuteReader()
        while ($r.Read()) {
            $oldPass = Unprotect-Secret -Cipher ([byte[]]$r["encrypted_password"]) -IV ([byte[]]$r["iv"]) -Key $script:aesKey
            $item = New-Object System.Windows.Forms.ListViewItem([string]$r["changed_at"])
            [void]$item.SubItems.Add($oldPass)
            $item.Tag = $oldPass
            [void]$lv.Items.Add($item)
        }
        $r.Close()
    }

    $btnCopyOld = New-Object System.Windows.Forms.Button; $btnCopyOld.Text = "Copy Selected"; $btnCopyOld.Location = "16,272"; $btnCopyOld.Size = "112,32"
    Style-DialogButton -Btn $btnCopyOld -Role "Subtle"

    $btnRestoreOld = New-Object System.Windows.Forms.Button; $btnRestoreOld.Text = "Restore to Entry"; $btnRestoreOld.Location = "136,272"; $btnRestoreOld.Size = "122,32"
    Style-DialogButton -Btn $btnRestoreOld -Role "Primary"

    $btnCloseHist = New-Object System.Windows.Forms.Button; $btnCloseHist.Text = "Close"; $btnCloseHist.Location = "388,272"; $btnCloseHist.Size = "80,32"; $btnCloseHist.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCloseHist -Role "Default"

    $btnCopyOld.Add_Click({
            if ($lv.SelectedItems.Count -eq 0) { return }
            $chosenPass = [string]$lv.SelectedItems[0].Tag
            [System.Windows.Forms.Clipboard]::SetText($chosenPass)
            Start-ClipboardCountdown -MessagePrefix "Copied historical password for '$EntryTitle'"
        })

    $btnRestoreOld.Add_Click({
            if ($lv.SelectedItems.Count -eq 0) { return }
            $TargetPasswordBox.Text = [string]$lv.SelectedItems[0].Tag
            $histForm.Close()
        })

    $histForm.Controls.AddRange(@($lvWrap, $btnCopyOld, $btnRestoreOld, $btnCloseHist))
    $histForm.CancelButton = $btnCloseHist
    $histForm.Add_FormClosing({
            foreach ($li in $lv.Items) {
                $li.Tag = $null
                if ($li.SubItems.Count -gt 1) { $li.SubItems[1].Text = "" }
            }
            $lv.Items.Clear()
        })
    try {
        [void]$histForm.ShowDialog()
    }
    finally {
        $histForm.Dispose()
        [System.GC]::Collect()
    }
}

$script:dragEntryIds = @()

$grid.Add_MouseDown({
        param($sender, $e)
        $script:lastActivity = [DateTime]::UtcNow
        $hit = $grid.HitTest($e.X, $e.Y)

        if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
            if ($hit.RowIndex -ge 0) {
                $clickedRow = $grid.Rows.Item($hit.RowIndex)
                if (-not $clickedRow.Selected) {
                    $grid.ClearSelection()
                    $clickedRow.Selected = $true
                    $grid.CurrentCell = $clickedRow.Cells["Title"]
                }
            }
            else {
                $grid.ClearSelection()
            }
            return
        }

        if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
            if ($hit.RowIndex -ge 0) {
                $script:dragStartPoint = New-Object System.Drawing.Point($e.X, $e.Y)
                $clickedRow = $grid.Rows.Item($hit.RowIndex)
                if ($clickedRow.Selected -and $grid.SelectedRows.Count -gt 1) {
                    $script:dragEntryIds = @(& $getSelectedEntryIds)
                }
                else {
                    $script:dragEntryIds = @([int]$clickedRow.Cells["ID"].Value)
                }
            }
            else {
                $script:dragStartPoint = [System.Drawing.Point]::Empty
                $script:dragEntryIds = @()
            }
        }
    })

$grid.Add_MouseMove({
        param($sender, $e)
        if (($e.Button -band [System.Windows.Forms.MouseButtons]::Left) -eq [System.Windows.Forms.MouseButtons]::Left -and $script:dragEntryIds.Count -gt 0) {
            $dx = [Math]::Abs($e.X - $script:dragStartPoint.X)
            $dy = [Math]::Abs($e.Y - $script:dragStartPoint.Y)
            if ($dx -ge 6 -or $dy -ge 6) {
                $payload = "ENTRIES:" + ($script:dragEntryIds -join ",")
                $script:dragEntryIds = @()
                [void]$grid.DoDragDrop($payload, [System.Windows.Forms.DragDropEffects]::Move)
            }
        }
    })
$treeGroups.Add_ItemDrag({
        param($sender, $e)
        $node = $e.Item -as [System.Windows.Forms.TreeNode]
        if ($null -eq $node -or $null -eq $node.Tag) { return }
        $gid = [int]$node.Tag
        if ($gid -lt 0) { return }
        [void]$treeGroups.DoDragDrop("GROUP:$gid", [System.Windows.Forms.DragDropEffects]::Move)
    })

$treeGroups.Add_DragEnter({
        param($sender, $e)
        if ($e.Data.GetDataPresent([System.Windows.Forms.DataFormats]::Text)) {
            $e.Effect = [System.Windows.Forms.DragDropEffects]::Move
        }
        else {
            $e.Effect = [System.Windows.Forms.DragDropEffects]::None
        }
    })

$treeGroups.Add_DragOver({
        param($sender, $e)
        if (-not $e.Data.GetDataPresent([System.Windows.Forms.DataFormats]::Text)) {
            $e.Effect = [System.Windows.Forms.DragDropEffects]::None
            return
        }

        $rawData = [string]$e.Data.GetData([System.Windows.Forms.DataFormats]::Text)
        $pt = $treeGroups.PointToClient((New-Object System.Drawing.Point($e.X, $e.Y)))
        $targetNode = $treeGroups.GetNodeAt($pt)

        if ($rawData.StartsWith("GROUP:")) {
            if ($null -ne $targetNode -and ($null -eq $targetNode.Tag -or [int]$targetNode.Tag -gt 0)) {
                $e.Effect = [System.Windows.Forms.DragDropEffects]::Move
                $treeGroups.SelectedNode = $targetNode
                $ctrlHeld = (($e.KeyState -band 8) -eq 8)
                if ($null -eq $targetNode.Tag) {
                    $statusLabel.Text = "Drop to move group to top level (All Groups)."
                }
                elseif ($ctrlHeld) {
                    $statusLabel.Text = "Drop to NEST inside '$($targetNode.Text)' (Ctrl held)."
                }
                else {
                    $statusLabel.Text = "Drop to REORDER next to '$($targetNode.Text)' (hold Ctrl to nest inside)."
                }
            }
            else {
                $e.Effect = [System.Windows.Forms.DragDropEffects]::None
            }
            return
        }

        $dragCount = if ($rawData.StartsWith("ENTRIES:")) {
            @($rawData.Substring(8) -split ',' | Where-Object { -not [string]::IsNullOrWhiteSpace($PSItem) }).Count
        }
        else {
            1
        }
        $itemLabel = if ($dragCount -eq 1) { "1 entry" } else { "$dragCount entries" }

        if ($null -eq $targetNode) {
            $e.Effect = [System.Windows.Forms.DragDropEffects]::None
            $statusLabel.Text = "Drag $itemLabel onto a group, Favorites, or Recycle Bin..."
            return
        }

        $tId = if ($null -eq $targetNode.Tag) { 0 } else { [int]$targetNode.Tag }
        if ($tId -lt 0 -and $tId -notin @(-2, -3, -8)) {
            $e.Effect = [System.Windows.Forms.DragDropEffects]::None
            $statusLabel.Text = "Cannot drop $itemLabel onto '$($targetNode.Text)'."
            return
        }

        $e.Effect = [System.Windows.Forms.DragDropEffects]::Move
        $treeGroups.SelectedNode = $targetNode

        if ($tId -eq -2) {
            $statusLabel.Text = "Drop to add $itemLabel to ★ Favorites."
        }
        elseif ($tId -eq -3) {
            $statusLabel.Text = "Drop to move $itemLabel to 🗑 Recycle Bin."
        }
        elseif ($tId -eq -8) {
            $statusLabel.Text = "Drop to unassign $itemLabel to 📂 Unassigned."
        }
        else {
            $statusLabel.Text = "Drop to move $itemLabel to '$($targetNode.Text)'."
        }
    })

$treeGroups.Add_DragDrop({
        param($sender, $e)
        if (-not $e.Data.GetDataPresent([System.Windows.Forms.DataFormats]::Text)) { return }
        $rawData = [string]$e.Data.GetData([System.Windows.Forms.DataFormats]::Text)
        $pt = $treeGroups.PointToClient((New-Object System.Drawing.Point($e.X, $e.Y)))
        $targetNode = $treeGroups.GetNodeAt($pt)
        if ($null -eq $targetNode) { return }

        if ($rawData.StartsWith("GROUP:")) {
            $dragGid = 0
            if ([int]::TryParse($rawData.Substring(6), [ref]$dragGid)) {
                $nestInside = (($e.KeyState -band 8) -eq 8)
                Move-GroupToTarget -DraggedGroupId $dragGid -TargetNodeTag $targetNode.Tag -NestInside $nestInside
            }
            return
        }

        $movedIds = New-Object System.Collections.Generic.List[int]
        $idTokens = if ($rawData.StartsWith("ENTRIES:")) { $rawData.Substring(8) -split ',' } else { @($rawData) }
        foreach ($tok in $idTokens) {
            $parsedId = 0
            if ([int]::TryParse($tok, [ref]$parsedId)) { [void]$movedIds.Add($parsedId) }
        }
        if ($movedIds.Count -eq 0) { return }

        $targetGroupId = $targetNode.Tag
        $countLabel = if ($movedIds.Count -eq 1) { "entry #$($movedIds[0])" } else { "$($movedIds.Count) entries" }

        if ($script:vaultMode -eq "File") {
            $nowIso = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss")

            if ($null -ne $targetGroupId) {
                $tId = [int]$targetGroupId
                if ($tId -eq -2) {
                    foreach ($entObj in $script:vaultStore.entries) {
                        if ($movedIds.Contains([int]$entObj.id)) { $entObj.is_pinned = 1; $entObj.deleted_at = $null }
                    }
                    Save-EncryptedVaultFile
                    $script:selectedGroupId = -2
                    Update-Grid -Filter $txtSearch.Text
                    $statusLabel.Text = "Added $countLabel to Favorites."
                    return
                }
                if ($tId -eq -3) {
                    foreach ($entObj in $script:vaultStore.entries) {
                        if ($movedIds.Contains([int]$entObj.id)) { $entObj.deleted_at = $nowIso }
                    }
                    Save-EncryptedVaultFile
                    $script:selectedGroupId = -3
                    Update-Grid -Filter $txtSearch.Text
                    $statusLabel.Text = "Moved $countLabel to Recycle Bin."
                    return
                }
                if ($tId -eq -8) {
                    foreach ($entObj in $script:vaultStore.entries) {
                        if ($movedIds.Contains([int]$entObj.id)) { $entObj.group_id = $null; $entObj.deleted_at = $null; $entObj.updated_at = $nowIso }
                    }
                    Save-EncryptedVaultFile
                    $script:selectedGroupId = -8
                    Update-Grid -Filter $txtSearch.Text
                    $statusLabel.Text = "Moved $countLabel to '📂 Unassigned'."
                    return
                }
                if ($tId -lt 0) {
                    $statusLabel.Text = "Smart filter folders cannot receive dragged entries directly."
                    return
                }
            }

            $destGid = if ($null -eq $targetGroupId) { $null } else { [int]$targetGroupId }
            foreach ($entObj in $script:vaultStore.entries) {
                if ($movedIds.Contains([int]$entObj.id)) {
                    $entObj.group_id = $destGid
                    $entObj.deleted_at = $null
                    $entObj.updated_at = $nowIso
                }
            }
            Save-EncryptedVaultFile
            $script:selectedGroupId = $targetGroupId
            Update-Grid -Filter $txtSearch.Text
            $statusLabel.Text = "Moved $countLabel to '$(Get-GroupFullPath -GroupId $targetGroupId)'."
            return
        }

        if ($null -ne $targetGroupId) {
            $tId = [int]$targetGroupId
            if ($tId -eq -2) {
                foreach ($eid in $movedIds) {
                    $pCmd = $script:conn.CreateCommand()
                    $pCmd.CommandText = "UPDATE entries SET is_pinned = 1, deleted_at = NULL WHERE id = @id;"
                    $pCmd.Parameters.AddWithValue("@id", $eid) | Out-Null
                    $pCmd.ExecuteNonQuery() | Out-Null
                }
                $script:selectedGroupId = -2
                Update-Grid -Filter $txtSearch.Text
                $statusLabel.Text = "Added $countLabel to Favorites."
                return
            }
            if ($tId -eq -3) {
                foreach ($eid in $movedIds) {
                    $tCmd = $script:conn.CreateCommand()
                    $tCmd.CommandText = "UPDATE entries SET deleted_at = CURRENT_TIMESTAMP WHERE id = @id;"
                    $tCmd.Parameters.AddWithValue("@id", $eid) | Out-Null
                    $tCmd.ExecuteNonQuery() | Out-Null
                }
                $script:selectedGroupId = -3
                Update-Grid -Filter $txtSearch.Text
                $statusLabel.Text = "Moved $countLabel to Recycle Bin."
                return
            }
            if ($tId -eq -8) {
                foreach ($eid in $movedIds) {
                    $uCmd = $script:conn.CreateCommand()
                    $uCmd.CommandText = "UPDATE entries SET group_id = NULL, deleted_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = @id;"
                    $uCmd.Parameters.AddWithValue("@id", $eid) | Out-Null
                    $uCmd.ExecuteNonQuery() | Out-Null
                }
                $script:selectedGroupId = -8
                Update-Grid -Filter $txtSearch.Text
                $statusLabel.Text = "Moved $countLabel to '📂 Unassigned'."
                return
            }
            if ($tId -lt 0) {
                $statusLabel.Text = "Smart filter folders cannot receive dragged entries directly."
                return
            }
        }

        $gidParam = if ($null -eq $targetGroupId) { [DBNull]::Value } else { [int]$targetGroupId }
        foreach ($eid in $movedIds) {
            $uCmd = $script:conn.CreateCommand()
            $uCmd.CommandText = "UPDATE entries SET group_id = @gid, deleted_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = @id;"
            $uCmd.Parameters.AddWithValue("@gid", $gidParam) | Out-Null
            $uCmd.Parameters.AddWithValue("@id", $eid) | Out-Null
            $uCmd.ExecuteNonQuery() | Out-Null
        }
        $script:selectedGroupId = $targetGroupId
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Moved $countLabel to '$(Get-GroupFullPath -GroupId $targetGroupId)'."
    })

function Format-ByteSize {
    param([int]$Bytes)
    if ($Bytes -lt 1024) { return "$Bytes B" }
    return "$([Math]::Round($Bytes / 1024.0, 1)) KB"
}

function Show-AttachmentPreviewDialog {
    param(
        [string]$FileName,
        [byte[]]$FileBytes
    )

    $t = Get-Theme
    $ext = [System.IO.Path]::GetExtension($FileName).ToLowerInvariant()
    $imageExts = @(".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico")
    $textExts = @(".txt", ".json", ".xml", ".csv", ".pem", ".key", ".pub", ".ini", ".conf", ".log", ".md", ".yaml", ".yml")

    $isImage = $imageExts -contains $ext
    $isText = $textExts -contains $ext

    if (-not $isImage -and -not $isText) {
        [System.Windows.Forms.MessageBox]::Show(
            "In-app preview is supported for images (.png, .jpg, .gif, .bmp) and text/key files (.txt, .pem, .key, .json, .csv).`n`nUse 'Save As...' to export '$FileName'.",
            "Preview Not Available",
            "OK",
            "Information"
        ) | Out-Null
        return
    }

    $prevForm = New-Object System.Windows.Forms.Form
    $prevForm.Text = "Preview - $FileName ($(Format-ByteSize $FileBytes.Length))"
    $prevForm.Size = New-Object System.Drawing.Size(560, 480)
    $prevForm.StartPosition = "CenterParent"
    $prevForm.FormBorderStyle = "Sizable"
    $prevForm.MinimumSize = New-Object System.Drawing.Size(400, 320)
    $prevForm.Font = $uiFont
    $prevForm.BackColor = $t.Bg
    $prevForm.ForeColor = $t.Text

    $cw = $prevForm.ClientSize.Width
    $ch = $prevForm.ClientSize.Height

    $memStream = $null
    $imgObj = $null
    $picBox = $null
    $txtPrev = $null

    if ($isImage) {
        try {
            $memStream = New-Object System.IO.MemoryStream(, $FileBytes)
            $imgObj = [System.Drawing.Image]::FromStream($memStream)

            $picBox = New-Object System.Windows.Forms.PictureBox
            $picBox.Location = New-Object System.Drawing.Point(14, 14)
            $picBox.Size = New-Object System.Drawing.Size(($cw - 28), ($ch - 64))
            $picBox.Anchor = "Top, Bottom, Left, Right"
            $picBox.SizeMode = [System.Windows.Forms.PictureBoxSizeMode]::Zoom
            $picBox.BackColor = $t.Surface
            $picBox.Image = $imgObj
            $prevForm.Controls.Add($picBox)
        }
        catch {
            if ($memStream) { $memStream.Dispose() }
            $prevForm.Dispose()
            [System.Windows.Forms.MessageBox]::Show("Unable to render image '$FileName'.", "Preview Error", "OK", "Warning") | Out-Null
            return
        }
    }
    else {
        $txtPrev = New-Object System.Windows.Forms.TextBox
        $txtPrev.Location = New-Object System.Drawing.Point(14, 14)
        $txtPrev.Size = New-Object System.Drawing.Size(($cw - 28), ($ch - 64))
        $txtPrev.Anchor = "Top, Bottom, Left, Right"
        $txtPrev.Multiline = $true
        $txtPrev.ReadOnly = $true
        $txtPrev.ScrollBars = "Both"
        $txtPrev.WordWrap = $false
        $txtPrev.Font = New-Object System.Drawing.Font("Consolas", 9.5)
        $txtPrev.BackColor = $t.Surface
        $txtPrev.ForeColor = $t.Text
        $txtPrev.Text = [System.Text.Encoding]::UTF8.GetString($FileBytes)
        $prevForm.Controls.Add($txtPrev)

        $btnCopyPrev = New-Object System.Windows.Forms.Button
        $btnCopyPrev.Text = "Copy Text"
        $btnCopyPrev.Location = New-Object System.Drawing.Point(14, ($ch - 40))
        $btnCopyPrev.Size = New-Object System.Drawing.Size(96, 30)
        $btnCopyPrev.Anchor = "Bottom, Left"
        Style-DialogButton -Btn $btnCopyPrev -Role "Subtle"
        $btnCopyPrev.Add_Click({
                if (-not [string]::IsNullOrEmpty($txtPrev.Text)) {
                    [System.Windows.Forms.Clipboard]::SetText($txtPrev.Text)
                    Start-ClipboardCountdown -MessagePrefix "Copied text from '$FileName'"
                }
            })
        $prevForm.Controls.Add($btnCopyPrev)
    }

    $btnSavePrev = New-Object System.Windows.Forms.Button
    $btnSavePrev.Text = "Save As..."
    $btnSavePrev.Location = New-Object System.Drawing.Point(($cw - 186), ($ch - 40))
    $btnSavePrev.Size = New-Object System.Drawing.Size(88, 30)
    $btnSavePrev.Anchor = "Bottom, Right"
    Style-DialogButton -Btn $btnSavePrev -Role "Primary"
    $btnSavePrev.Add_Click({
            $sfd = New-Object System.Windows.Forms.SaveFileDialog
            $sfd.Title = "Save Attachment"
            $sfd.FileName = $FileName
            $sfd.Filter = "All Files (*.*)|*.*"
            if ($sfd.ShowDialog() -eq "OK") {
                [System.IO.File]::WriteAllBytes($sfd.FileName, $FileBytes)
                $statusLabel.Text = "Saved attachment '$FileName'."
            }
        })
    $btnClosePrev = New-Object System.Windows.Forms.Button
    $btnClosePrev.Text = "Close"
    $btnClosePrev.Location = New-Object System.Drawing.Point(($cw - 90), ($ch - 40))
    $btnClosePrev.Size = New-Object System.Drawing.Size(76, 30)
    $btnClosePrev.Anchor = "Bottom, Right"
    $btnClosePrev.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnClosePrev -Role "Default"
    $prevForm.Controls.AddRange(@($btnSavePrev, $btnClosePrev))
    $prevForm.CancelButton = $btnClosePrev
    $prevForm.Add_FormClosing({
            if ($null -ne $txtPrev) {
                $txtPrev.Clear()
            }
            if ($null -ne $picBox) {
                $picBox.Image = $null
            }
            if ($null -ne $imgObj) {
                $imgObj.Dispose()
                $imgObj = $null
            }
            if ($null -ne $memStream) {
                $memStream.Dispose()
                $memStream = $null
            }
        })
    try {
        [void]$prevForm.ShowDialog()
    }
    finally {
        $prevForm.Dispose()
        [System.GC]::Collect()
    }
}
function Show-FieldPairDialog {
    param(
        [string]$DialogTitle = "Extra Field",
        [string]$InitialName = "",
        [string]$InitialValue = ""
    )

    $t = Get-Theme

    $fDlg = New-Object System.Windows.Forms.Form
    $fDlg.Text = $DialogTitle
    $fDlg.Size = New-Object System.Drawing.Size(430, 215)
    $fDlg.StartPosition = "CenterParent"
    $fDlg.FormBorderStyle = "FixedDialog"
    $fDlg.MaximizeBox = $false
    $fDlg.MinimizeBox = $false
    $fDlg.Font = $uiFont
    $fDlg.BackColor = $t.Bg
    $fDlg.ForeColor = $t.Text

    $lblFn = New-Object System.Windows.Forms.Label
    $lblFn.Text = "Field Name:"
    $lblFn.Location = "18,22"
    $lblFn.Size = "85,20"
    $lblFn.ForeColor = $t.Muted

    $txtFn = New-Object System.Windows.Forms.TextBox
    $txtFn.Text = $InitialName
    $txtFn.Location = "108,19"
    $txtFn.Size = "288,24"
    $txtFn.BorderStyle = "FixedSingle"
    $txtFn.BackColor = $t.Surface
    $txtFn.ForeColor = $t.Text

    $lblFv = New-Object System.Windows.Forms.Label
    $lblFv.Text = "Field Value:"
    $lblFv.Location = "18,62"
    $lblFv.Size = "85,20"
    $lblFv.ForeColor = $t.Muted

    $txtFv = New-Object System.Windows.Forms.TextBox
    $txtFv.Text = $InitialValue
    $txtFv.Location = "108,59"
    $txtFv.Size = "228,24"
    $txtFv.BorderStyle = "FixedSingle"
    $txtFv.BackColor = $t.Surface
    $txtFv.ForeColor = $t.Text

    $btnToggleFv = New-Object System.Windows.Forms.Button
    $btnToggleFv.Text = "Mask"
    $btnToggleFv.Location = "342,58"
    $btnToggleFv.Size = "54,26"
    Style-DialogButton -Btn $btnToggleFv -Role "Default"
    $btnToggleFv.Add_Click({
            $txtFv.UseSystemPasswordChar = -not $txtFv.UseSystemPasswordChar
            $btnToggleFv.Text = if ($txtFv.UseSystemPasswordChar) { "Show" } else { "Mask" }
        })

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text = "OK"
    $btnOk.Location = "232,115"
    $btnOk.Size = "78,32"
    $btnOk.DialogResult = "OK"
    Style-DialogButton -Btn $btnOk -Role "Primary"

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Cancel"
    $btnCancel.Location = "318,115"
    $btnCancel.Size = "78,32"
    $btnCancel.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCancel -Role "Default"

    $fDlg.Controls.AddRange(@($lblFn, $txtFn, $lblFv, $txtFv, $btnToggleFv, $btnOk, $btnCancel))
    $fDlg.AcceptButton = $btnOk
    $fDlg.CancelButton = $btnCancel

    Register-UnsavedCloseGuard -Form $fDlg -SaveButton $btnOk `
        -PromptTitle "Uncommitted Field Changes" `
        -PromptMessage "You have uncommitted changes to this extra field.`n`nApply changes before closing?" `
        -IsDirtyScript { ($txtFn.Text -cne $InitialName) -or ($txtFv.Text -cne $InitialValue) } `
        -ValidateScript {
        if ([string]::IsNullOrWhiteSpace($txtFn.Text)) {
            [System.Windows.Forms.MessageBox]::Show("Field Name cannot be empty.", "Missing Field Name", "OK", "Warning") | Out-Null
            $txtFn.Focus()
            return $false
        }
        return $true
    }
    try {
        if ($fDlg.ShowDialog() -eq "OK") {
            return [PSCustomObject]@{
                Name  = $txtFn.Text.Trim()
                Value = $txtFv.Text
            }
        }
        return $null
    }
    finally {
        $txtFn.Clear()
        $txtFv.Clear()
        $fDlg.Dispose()
    }
}

function Show-EntryDialog {
    param(
        [object]$EntryId = $null,
        [object]$DefaultGroupId = $script:selectedGroupId,
        [string]$InitialPassword = ""
    )

    $t = Get-Theme
    $isEdit = ($null -ne $EntryId)
    $initGroupId = if ($null -ne $DefaultGroupId -and [int]$DefaultGroupId -lt 0) { $null } else { $DefaultGroupId }
    $initTitle = ""; $initUser = ""; $initUpn = ""; $initPass = $InitialPassword; $initUrl = ""; $initTotp = ""; $initNotes = ""
    $initFields = New-Object System.Collections.Generic.List[PSCustomObject]
    $initAtts = New-Object System.Collections.Generic.List[PSCustomObject]

    if ($isEdit) {
        if ($script:vaultMode -eq "File") {
            $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq [int]$EntryId } | Select-Object -First 1
            if ($null -ne $ent) {
                $initGroupId = if ($null -eq $ent.group_id) { $null } else { [int]$ent.group_id }
                $initTitle = Unprotect-FieldBox -Box $ent.title -Key $script:aesKey
                $initUser  = Unprotect-FieldBox -Box $ent.username -Key $script:aesKey
                $initUpn   = Unprotect-FieldBox -Box $ent.upn -Key $script:aesKey
                $initPass  = Unprotect-FieldBox -Box $ent.password -Key $script:aesKey
                $initUrl   = Unprotect-FieldBox -Box $ent.url -Key $script:aesKey
                $initTotp  = Unprotect-FieldBox -Box $ent.totp -Key $script:aesKey
                $initNotes = Unprotect-FieldBox -Box $ent.notes -Key $script:aesKey
                foreach ($cf in $ent.extra_fields) {
                    $initFields.Add([PSCustomObject]@{ Name = (Unprotect-FieldBox -Box $cf.name -Key $script:aesKey); Value = (Unprotect-FieldBox -Box $cf.value -Key $script:aesKey) })
                }
                foreach ($att in $ent.attachments) {
                    $initAtts.Add([PSCustomObject]@{ Name = (Unprotect-FieldBox -Box $att.name -Key $script:aesKey); Bytes = (Unprotect-BytesBox -Box $att.data -Key $script:aesKey) })
                }
            }
        }
        else {
            $cmd = $script:conn.CreateCommand()
            $cmd.CommandText = "SELECT group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv FROM entries WHERE id = @id;"
            $cmd.Parameters.AddWithValue("@id", [int]$EntryId) | Out-Null
            $r = $cmd.ExecuteReader()
            if ($r.Read()) {
                $initGroupId = if ($r["group_id"] -is [DBNull]) { $null } else { [int]$r["group_id"] }
                $initTitle = Unprotect-Secret -Cipher ([byte[]]$r["title"]) -IV ([byte[]]$r["title_iv"]) -Key $script:aesKey
                $initUser  = Unprotect-Secret -Cipher ([byte[]]$r["username"]) -IV ([byte[]]$r["user_iv"]) -Key $script:aesKey
                $initUpn   = if ($r["upn"] -is [DBNull] -or $r["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["upn"]) -IV ([byte[]]$r["upn_iv"]) -Key $script:aesKey }
                $initPass  = Unprotect-Secret -Cipher ([byte[]]$r["encrypted_password"]) -IV ([byte[]]$r["iv"]) -Key $script:aesKey
                $initUrl   = if ($r["url"] -is [DBNull] -or $r["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["url"]) -IV ([byte[]]$r["url_iv"]) -Key $script:aesKey }
                $initTotp  = if ($r["totp_secret"] -is [DBNull] -or $r["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["totp_secret"]) -IV ([byte[]]$r["totp_iv"]) -Key $script:aesKey }
                $initNotes = Unprotect-Secret -Cipher ([byte[]]$r["notes"]) -IV ([byte[]]$r["notes_iv"]) -Key $script:aesKey
            }
            $r.Close()

            $fCmd = $script:conn.CreateCommand()
            $fCmd.CommandText = "SELECT field_name, name_iv, field_value, val_iv FROM entry_fields WHERE entry_id = @eid ORDER BY id ASC;"
            $fCmd.Parameters.AddWithValue("@eid", [int]$EntryId) | Out-Null
            $fr = $fCmd.ExecuteReader()
            while ($fr.Read()) {
                $initFields.Add([PSCustomObject]@{ Name = (Unprotect-Secret -Cipher ([byte[]]$fr["field_name"]) -IV ([byte[]]$fr["name_iv"]) -Key $script:aesKey); Value = (Unprotect-Secret -Cipher ([byte[]]$fr["field_value"]) -IV ([byte[]]$fr["val_iv"]) -Key $script:aesKey) })
            }
            $fr.Close()

            $aCmd = $script:conn.CreateCommand()
            $aCmd.CommandText = "SELECT file_name, name_iv, file_data, data_iv FROM entry_attachments WHERE entry_id = @eid ORDER BY id ASC;"
            $aCmd.Parameters.AddWithValue("@eid", [int]$EntryId) | Out-Null
            $ar = $aCmd.ExecuteReader()
            while ($ar.Read()) {
                $initAtts.Add([PSCustomObject]@{ Name = (Unprotect-Secret -Cipher ([byte[]]$ar["file_name"]) -IV ([byte[]]$ar["name_iv"]) -Key $script:aesKey); Bytes = (Unprotect-Bytes -Cipher ([byte[]]$ar["file_data"]) -IV ([byte[]]$ar["data_iv"]) -Key $script:aesKey) })
            }
            $ar.Close()
        }
    }

    $script:entryDirty = $false
    $markEntryDirty = { $script:entryDirty = $true }

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = if ($isEdit) { "Edit Entry" } else { "Add Entry" }
    $dlg.Size = New-Object System.Drawing.Size(540, 537)
    $dlg.StartPosition = "CenterParent"; $dlg.FormBorderStyle = "FixedDialog"; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.Font = $uiFont; $dlg.BackColor = $t.Bg; $dlg.ForeColor = $t.Text

    $entryHeader = New-Object System.Windows.Forms.Panel
    $entryHeader.Location = "0,0"; $entryHeader.Size = "540,38"; $entryHeader.BackColor = $t.HeaderBg
    $entryHeader.Add_Paint({ param($s, $e); $pen = New-Object System.Drawing.Pen($t.Border, 1); $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1)); $pen.Dispose() })
    $dlg.Controls.Add($entryHeader)

    $lblEntryHdr = New-Object System.Windows.Forms.Label
    $lblEntryHdr.Text = if ($isEdit) { "Edit Password Entry" } else { "Create New Password Entry" }
    $lblEntryHdr.Font = $uiFontBold; $lblEntryHdr.ForeColor = $t.Text; $lblEntryHdr.Location = "16,9"; $lblEntryHdr.Size = "380,20"
    $entryHeader.Controls.Add($lblEntryHdr)

    $entryTabs = New-Object System.Windows.Forms.TabControl
    $entryTabs.Location = "12,46"; $entryTabs.Size = "500,398"; $entryTabs.Font = $uiFont
    $tabMain = New-Object System.Windows.Forms.TabPage("General"); $tabMain.BackColor = $t.Bg; $tabMain.ForeColor = $t.Text
    $tabExtra = New-Object System.Windows.Forms.TabPage("Extra Fields ($($initFields.Count)) & Attachments ($($initAtts.Count))"); $tabExtra.BackColor = $t.Bg; $tabExtra.ForeColor = $t.Text
    [void]$entryTabs.TabPages.Add($tabMain); [void]$entryTabs.TabPages.Add($tabExtra)
    $dlg.Controls.Add($entryTabs)
        $lblG = New-Object System.Windows.Forms.Label; $lblG.Text = "Group:"; $lblG.Location = "10,14"; $lblG.Size = "78,20"; $lblG.ForeColor = $t.Muted
    $cmbG = New-Object System.Windows.Forms.ComboBox
    $cmbG.Location = "92,11"; $cmbG.Size = "390,25"; $cmbG.DropDownStyle = "DropDownList"; $cmbG.FlatStyle = "Flat"; $cmbG.BackColor = $t.Surface; $cmbG.ForeColor = $t.Text

    $groupOptions = New-Object System.Collections.Generic.List[object]
    $groupOptions.Add([PSCustomObject]@{ Id = $null; Label = "All Groups (Unassigned)" })
    foreach ($gid in $script:groupNameMap.Keys) {
        $groupOptions.Add([PSCustomObject]@{ Id = [int]$gid; Label = (Get-GroupFullPath -GroupId $gid) })
    }
    $sortedGroupOptions = $groupOptions | Sort-Object -Property @{ Expression = { if ($null -eq $PSItem.Id) { "" } else { $PSItem.Label } } }
    foreach ($opt in $sortedGroupOptions) { [void]$cmbG.Items.Add($opt) }
    $cmbG.DisplayMember = "Label"
    $cmbG.SelectedIndex = 0
    for ($i = 0; $i -lt $cmbG.Items.Count; $i++) {
        $item = $cmbG.Items[$i]
        if ($null -ne $initGroupId -and $null -ne $item.Id -and [int]$item.Id -eq [int]$initGroupId) {
            $cmbG.SelectedIndex = $i; break
        }
    }

    $lblT = New-Object System.Windows.Forms.Label; $lblT.Text = "Title:"; $lblT.Location = "10,46"; $lblT.Size = "78,20"; $lblT.ForeColor = $t.Muted
    $txtT = New-Object System.Windows.Forms.TextBox; $txtT.Location = "92,43"; $txtT.Size = "390,24"; $txtT.Text = $initTitle; $txtT.BorderStyle = "FixedSingle"; $txtT.BackColor = $t.Surface; $txtT.ForeColor = $t.Text

    $lblU = New-Object System.Windows.Forms.Label; $lblU.Text = "Username:"; $lblU.Location = "10,78"; $lblU.Size = "78,20"; $lblU.ForeColor = $t.Muted
    $txtU = New-Object System.Windows.Forms.TextBox; $txtU.Location = "92,75"; $txtU.Size = "390,24"; $txtU.Text = $initUser; $txtU.BorderStyle = "FixedSingle"; $txtU.BackColor = $t.Surface; $txtU.ForeColor = $t.Text

    $lblUpn = New-Object System.Windows.Forms.Label; $lblUpn.Text = "UPN:"; $lblUpn.Location = "10,110"; $lblUpn.Size = "78,20"; $lblUpn.ForeColor = $t.Muted
    $txtUpn = New-Object System.Windows.Forms.TextBox; $txtUpn.Location = "92,107"; $txtUpn.Size = "390,24"; $txtUpn.Text = $initUpn; $txtUpn.BorderStyle = "FixedSingle"; $txtUpn.BackColor = $t.Surface; $txtUpn.ForeColor = $t.Text

    $lblP = New-Object System.Windows.Forms.Label; $lblP.Text = "Password:"; $lblP.Location = "10,142"; $lblP.Size = "78,20"; $lblP.ForeColor = $t.Muted
    $txtP = New-Object System.Windows.Forms.TextBox; $txtP.Location = "92,139"; $txtP.Size = "250,24"; $txtP.Text = $initPass; $txtP.BorderStyle = "FixedSingle"; $txtP.BackColor = $t.Surface; $txtP.ForeColor = $t.Text
    $txtP.UseSystemPasswordChar = $true

    $btnShow = New-Object System.Windows.Forms.Button; $btnShow.Text = "Show"; $btnShow.Location = "348,138"; $btnShow.Size = "54,26"
    Style-DialogButton -Btn $btnShow -Role "Default"
    $btnShow.Add_Click({
        $txtP.UseSystemPasswordChar = -not $txtP.UseSystemPasswordChar
        $btnShow.Text = if ($txtP.UseSystemPasswordChar) { "Show" } else { "Hide" }
    })
    $btnGen = New-Object System.Windows.Forms.Button; $btnGen.Text = "Generate"; $btnGen.Location = "407,138"; $btnGen.Size = "75,26"
    Style-DialogButton -Btn $btnGen -Role "Subtle"

    $lblStrengthTitle = New-Object System.Windows.Forms.Label; $lblStrengthTitle.Text = "Strength:"; $lblStrengthTitle.Location = "10,169"; $lblStrengthTitle.Size = "78,18"; $lblStrengthTitle.ForeColor = $t.Muted
    $pnlStrengthBg = New-Object System.Windows.Forms.Panel; $pnlStrengthBg.Location = "92,172"; $pnlStrengthBg.Size = "250,10"; $pnlStrengthBg.BackColor = $t.Border
    Set-RoundedRegion -Ctrl $pnlStrengthBg -Radius 5
    $pnlStrengthFill = New-Object System.Windows.Forms.Panel; $pnlStrengthFill.Location = "0,0"; $pnlStrengthFill.Size = "0,10"; $pnlStrengthFill.BackColor = $t.Muted
    $pnlStrengthBg.Controls.Add($pnlStrengthFill)
    $lblStrengthVal = New-Object System.Windows.Forms.Label; $lblStrengthVal.Location = "348,168"; $lblStrengthVal.Size = "138,18"; $lblStrengthVal.Font = $uiSmallFont; $lblStrengthVal.Text = "Empty"

    $updateStrengthMeter = {
        $st = Get-PasswordStrength -Password $txtP.Text
        $pnlStrengthFill.Width = [int]([Math]::Round(($st.Score / 100.0) * $pnlStrengthBg.Width))
        $pnlStrengthFill.BackColor = $st.Color
        $lblStrengthVal.Text = $st.Label
        $lblStrengthVal.ForeColor = $st.Color
    }
    $txtP.Add_TextChanged($updateStrengthMeter)
    & $updateStrengthMeter

    $lblLen = New-Object System.Windows.Forms.Label; $lblLen.Text = "Len:"; $lblLen.Location = "92,194"; $lblLen.Size = "30,20"; $lblLen.ForeColor = $t.Muted
    $numLen = New-Object System.Windows.Forms.NumericUpDown; $numLen.Location = "124,192"; $numLen.Size = "48,24"; $numLen.Minimum = 6; $numLen.Maximum = 64
    $numLen.Value = [Math]::Max(6, [Math]::Min(64, $DefaultPasswordLength)); $numLen.BackColor = $t.Surface; $numLen.ForeColor = $t.Text

    $chkUpper = New-Object System.Windows.Forms.CheckBox; $chkUpper.Text = "A-Z"; $chkUpper.Location = "178,192"; $chkUpper.Size = "48,22"; $chkUpper.Checked = $true; $chkUpper.ForeColor = $t.Text
    $chkLower = New-Object System.Windows.Forms.CheckBox; $chkLower.Text = "a-z"; $chkLower.Location = "228,192"; $chkLower.Size = "45,22"; $chkLower.Checked = $true; $chkLower.ForeColor = $t.Text
    $chkNum = New-Object System.Windows.Forms.CheckBox; $chkNum.Text = "0-9"; $chkNum.Location = "275,192"; $chkNum.Size = "45,22"; $chkNum.Checked = $true; $chkNum.ForeColor = $t.Text
    $chkSym = New-Object System.Windows.Forms.CheckBox; $chkSym.Text = "!@#"; $chkSym.Location = "322,192"; $chkSym.Size = "48,22"; $chkSym.Checked = $true; $chkSym.ForeColor = $t.Text
    $chkEasy = New-Object System.Windows.Forms.CheckBox; $chkEasy.Text = "Easy"; $chkEasy.Location = "372,192"; $chkEasy.Size = "58,22"; $chkEasy.Checked = $false; $chkEasy.ForeColor = $t.AccentText

    $lblCharset = New-Object System.Windows.Forms.Label; $lblCharset.Text = "Charset:"; $lblCharset.Location = "10,222"; $lblCharset.Size = "78,20"; $lblCharset.ForeColor = $t.Muted
    $txtCharset = New-Object System.Windows.Forms.TextBox; $txtCharset.Location = "92,219"; $txtCharset.Size = "390,24"; $txtCharset.BorderStyle = "FixedSingle"; $txtCharset.BackColor = $t.Surface; $txtCharset.ForeColor = $t.Text; $txtCharset.Font = New-Object System.Drawing.Font("Consolas", 9)

    $updateEntryCharset = {
        if ($chkEasy.Checked) { $txtCharset.Enabled = $false; $txtCharset.Text = "(Easy passphrase mode uses wordlist)"; return }
        $txtCharset.Enabled = $true; $s = ""
        if ($chkUpper.Checked) { $s += "ABCDEFGHJKLMNPQRSTUVWXYZ" }
        if ($chkLower.Checked) { $s += "abcdefghijkmnopqrstuvwxyz" }
        if ($chkNum.Checked) { $s += "23456789" }
        if ($chkSym.Checked) { $s += '!@#$%^&*_-+=~?.,:;<>()[]{}|/' }
        $txtCharset.Text = $s
    }
    foreach ($cb in @($chkUpper, $chkLower, $chkNum, $chkSym, $chkEasy)) { $cb.Add_CheckedChanged($updateEntryCharset) }
    & $updateEntryCharset

    $btnGen.Add_Click({
        $genPass = if ($chkEasy.Checked) { New-EasyPassword -Length ([int]$numLen.Value) -UseUpper $chkUpper.Checked -UseLower $chkLower.Checked -UseDigits $chkNum.Checked -UseSymbols $chkSym.Checked }
                   else { New-RandomPassword -Length ([int]$numLen.Value) -UseUpper $chkUpper.Checked -UseLower $chkLower.Checked -UseDigits $chkNum.Checked -UseSymbols $chkSym.Checked -CustomCharset $txtCharset.Text }
        if ([string]::IsNullOrEmpty($genPass)) { [System.Windows.Forms.MessageBox]::Show("Charset cannot be empty.", "Generator Options", "OK", "Warning") | Out-Null; return }
        $txtP.Text = $genPass
    })

    $lblUrl = New-Object System.Windows.Forms.Label; $lblUrl.Text = "URL:"; $lblUrl.Location = "10,254"; $lblUrl.Size = "78,20"; $lblUrl.ForeColor = $t.Muted
    $txtUrl = New-Object System.Windows.Forms.TextBox; $txtUrl.Location = "92,251"; $txtUrl.Size = "390,24"; $txtUrl.Text = $initUrl; $txtUrl.BorderStyle = "FixedSingle"; $txtUrl.BackColor = $t.Surface; $txtUrl.ForeColor = $t.Text

    $lblTotp = New-Object System.Windows.Forms.Label; $lblTotp.Text = "2FA Secret:"; $lblTotp.Location = "10,286"; $lblTotp.Size = "78,20"; $lblTotp.ForeColor = $t.Muted
    $txtTotp = New-Object System.Windows.Forms.TextBox; $txtTotp.Location = "92,283"; $txtTotp.Size = "224,24"; $txtTotp.Text = $initTotp; $txtTotp.BorderStyle = "FixedSingle"; $txtTotp.BackColor = $t.Surface; $txtTotp.ForeColor = $t.Text
    $txtTotp.UseSystemPasswordChar = $true

    $btnScanTotp = New-Object System.Windows.Forms.Button; $btnScanTotp.Text = "Scan"; $btnScanTotp.Location = "322,282"; $btnScanTotp.Size = "50,26"
    Style-DialogButton -Btn $btnScanTotp -Role "Subtle"
    $btnScanTotp.Add_Click({
            $dlg.Hide()
            Start-Sleep -Milliseconds 200
            try {
                $captured = [MiniPass.ScreenCaptureOverlay]::CaptureRegion()
                if ($null -ne $captured) {
                    $decoded = [MiniPass.PureQrDecoder]::Decode($captured)
                    $captured.Dispose()
                    if ([string]::IsNullOrWhiteSpace($decoded)) {
                        [System.Windows.Forms.MessageBox]::Show("QR Decode Failed:`n$([MiniPass.PureQrDecoder]::LastError)", "Scan QR", "OK", "Warning") | Out-Null
                    }
                    else {
                        $txtTotp.Text = $decoded
                    }
                }
            }
            finally {
                $dlg.Show()
                $dlg.Activate()
            }
        })

    $btnQrTotp = New-Object System.Windows.Forms.Button; $btnQrTotp.Text = "QR"; $btnQrTotp.Location = "378,282"; $btnQrTotp.Size = "44,26"
    Style-DialogButton -Btn $btnQrTotp -Role "Subtle"
    $btnQrTotp.Add_Click({
            if ([string]::IsNullOrWhiteSpace($txtTotp.Text)) {
                [System.Windows.Forms.MessageBox]::Show("Enter a 2FA secret or otpauth:// URI first.", "No 2FA Secret", "OK", "Information") | Out-Null
                return
            }
            $qrAcct = if ($txtUpn.Text.Trim()) { $txtUpn.Text.Trim() } else { $txtU.Text.Trim() }
            Show-TotpQrDialog -Title $txtT.Text.Trim() -Account $qrAcct -RawSecret $txtTotp.Text
        })

    $btnShowTotp = New-Object System.Windows.Forms.Button; $btnShowTotp.Text = "Show"; $btnShowTotp.Location = "428,282"; $btnShowTotp.Size = "54,26"
    Style-DialogButton -Btn $btnShowTotp -Role "Default"
    $btnShowTotp.Add_Click({
            $txtTotp.UseSystemPasswordChar = -not $txtTotp.UseSystemPasswordChar
            $btnShowTotp.Text = if ($txtTotp.UseSystemPasswordChar) { "Show" } else { "Hide" }
        })
	$txtTotp.AllowDrop = $true
    $tabMain.AllowDrop = $true

        $qrDragEnter = {
        param($sender, $e)
        $formats = $e.Data.GetFormats()
        if ($formats -contains "FileDrop" -or
            $formats -contains "Bitmap" -or
            $formats -contains "DeviceIndependentBitmap" -or
            $formats -contains "HTML Format" -or
            $formats -contains "UniformResourceLocatorW" -or
            $formats -contains "UniformResourceLocator" -or
            $formats -contains "Text") {
            $e.Effect = [System.Windows.Forms.DragDropEffects]::Copy
        }
        else {
            $e.Effect = [System.Windows.Forms.DragDropEffects]::None
        }
    }

    $qrDragDrop = {
        param($sender, $e)
        $bmp = $null
        try {
            $formats = $e.Data.GetFormats()
            if ($formats -contains "FileDrop") {
                $files = [string[]]$e.Data.GetData("FileDrop")
                if ($null -ne $files -and $files.Count -gt 0 -and (Test-Path -LiteralPath $files[0])) {
                    $bmp = New-Object System.Drawing.Bitmap($files[0])
                }
            }
            elseif ($formats -contains "Bitmap") {
                $rawImg = $e.Data.GetData("Bitmap")
                if ($null -ne $rawImg) { $bmp = New-Object System.Drawing.Bitmap($rawImg) }
            }
            elseif ($formats -contains "DeviceIndependentBitmap") {
                $dibStream = $e.Data.GetData("DeviceIndependentBitmap") -as [System.IO.MemoryStream]
                if ($null -ne $dibStream) {
                    $dibBytes = $dibStream.ToArray()
                    $headerSize = [BitConverter]::ToInt32($dibBytes, 0)
                    $width = [BitConverter]::ToInt32($dibBytes, 4)
                    $height = [BitConverter]::ToInt32($dibBytes, 8)
                    $bpp = [BitConverter]::ToInt16($dibBytes, 14)
                    if ($width -gt 0 -and $height -ne 0 -and ($bpp -eq 24 -or $bpp -eq 32)) {
                        $bmpFileSize = 14 + $dibBytes.Length
                        $fullBmp = New-Object byte[] $bmpFileSize
                        $fullBmp[0] = 0x42; $fullBmp[1] = 0x4D
                        [BitConverter]::GetBytes($bmpFileSize).CopyTo($fullBmp, 2)
                        [BitConverter]::GetBytes(14 + $headerSize).CopyTo($fullBmp, 10)
                        [Buffer]::BlockCopy($dibBytes, 0, $fullBmp, 14, $dibBytes.Length)
                        $ms = New-Object System.IO.MemoryStream(, $fullBmp)
						$tmpBmp = New-Object System.Drawing.Bitmap($ms)
						$bmp = New-Object System.Drawing.Bitmap($tmpBmp)
						$tmpBmp.Dispose()
						$ms.Dispose()
                    }
                }
            }

            # Handle browser drags (HTML <img src="data:image/...;base64,..."> or URL)
            if ($null -eq $bmp) {
                $imgSrc = $null
                if ($formats -contains "HTML Format") {
                    $html = [string]$e.Data.GetData("HTML Format")
                    if ($html -match '<img[^>]+src=["'']([^"'']+)["'']') {
                        $imgSrc = $Matches[1]
                    }
                }
                if ([string]::IsNullOrWhiteSpace($imgSrc) -and ($formats -contains "UniformResourceLocatorW")) {
                    $uStream = $e.Data.GetData("UniformResourceLocatorW") -as [System.IO.MemoryStream]
                    if ($null -ne $uStream) {
                        $imgSrc = ([System.Text.Encoding]::Unicode.GetString($uStream.ToArray())).Trim([char]0)
                    }
                }
                if ([string]::IsNullOrWhiteSpace($imgSrc) -and ($formats -contains "Text")) {
                    $imgSrc = ([string]$e.Data.GetData("Text")).Trim()
                }

                if (-not [string]::IsNullOrWhiteSpace($imgSrc)) {
                    if ($imgSrc -match '^data:image/[^;]+;base64,(.+)$') {
                        [byte[]]$imgBytes = [Convert]::FromBase64String($Matches[1])
                        $ms = New-Object System.IO.MemoryStream(, $imgBytes)
                        $bmp = New-Object System.Drawing.Bitmap($ms)
                        $ms.Dispose()
                    }
                    elseif ($imgSrc -match '^https?://') {
                        $wc = New-Object System.Net.WebClient
                        [byte[]]$imgBytes = $wc.DownloadData($imgSrc)
                        $wc.Dispose()
                        $ms = New-Object System.IO.MemoryStream(, $imgBytes)
                        $bmp = New-Object System.Drawing.Bitmap($ms)
                        $ms.Dispose()
                    }
                }
            }

            if ($null -ne $bmp) {
                $decoded = [MiniPass.PureQrDecoder]::Decode($bmp)
                if ([string]::IsNullOrWhiteSpace($decoded)) {
                    [System.Windows.Forms.MessageBox]::Show("QR Decode Failed:`n$([MiniPass.PureQrDecoder]::LastError)", "QR Image Drop", "OK", "Warning") | Out-Null
                }
                else {
                    $txtTotp.Text = $decoded
                }
            }
            else {
                [System.Windows.Forms.MessageBox]::Show("Could not read an image from the dropped item. If the site uses an SVG/Canvas QR code, click the 'Scan' button instead.", "QR Drop", "OK", "Information") | Out-Null
            }
        }
        catch {
            [System.Windows.Forms.MessageBox]::Show("Failed to read dropped QR image:`n$($PSItem.Exception.Message)", "QR Image Drop Error", "OK", "Error") | Out-Null
        }
        finally {
            if ($null -ne $bmp) { $bmp.Dispose() }
        }
    }


    $enableDropRecursive = {
        param([System.Windows.Forms.Control]$Ctrl)
        try {
            $Ctrl.AllowDrop = $true
            $Ctrl.Add_DragEnter($qrDragEnter)
            $Ctrl.Add_DragOver($qrDragEnter)
            $Ctrl.Add_DragDrop($qrDragDrop)
        }
        catch { }
        foreach ($child in $Ctrl.Controls) {
            & $enableDropRecursive $child
        }
    }
    & $enableDropRecursive $dlg

    $lblN = New-Object System.Windows.Forms.Label; $lblN.Text = "Notes:"; $lblN.Location = "10,318"; $lblN.Size = "78,20"; $lblN.ForeColor = $t.Muted
    $txtN = New-Object System.Windows.Forms.TextBox; $txtN.Location = "92,315"; $txtN.Size = "390,46"; $txtN.Multiline = $true; $txtN.AcceptsReturn = $true; $txtN.ScrollBars = "Vertical"; $txtN.Text = $initNotes; $txtN.BorderStyle = "FixedSingle"; $txtN.BackColor = $t.Surface; $txtN.ForeColor = $t.Text
    $tabMain.Controls.AddRange(@(
            $lblG, $cmbG, $lblT, $txtT, $lblU, $txtU, $lblUpn, $txtUpn, $lblP, $txtP, $btnShow, $btnGen,
            $lblStrengthTitle, $pnlStrengthBg, $lblStrengthVal, $lblLen, $numLen, $chkUpper, $chkLower, $chkNum, $chkSym, $chkEasy,
            $lblCharset, $txtCharset, $lblUrl, $txtUrl, $lblTotp, $txtTotp, $btnScanTotp, $btnQrTotp, $btnShowTotp, $lblN, $txtN
        ))
    $updateExtraTabTitle = {
        $tabExtra.Text = "Extra Fields ($($lvFields.Items.Count)) & Attachments ($($lvAtts.Items.Count))"
    }
    $lblCustomFields = New-Object System.Windows.Forms.Label; $lblCustomFields.Text = "Extra Fields:"; $lblCustomFields.Location = "10,12"; $lblCustomFields.Size = "82,20"; $lblCustomFields.ForeColor = $t.Muted
    $lvFieldsWrap = New-Object System.Windows.Forms.Panel; $lvFieldsWrap.Location = "96,10"; $lvFieldsWrap.Size = "386,112"; $lvFieldsWrap.Padding = New-Object System.Windows.Forms.Padding(1); $lvFieldsWrap.BackColor = $t.Border
    $lvFields = New-Object System.Windows.Forms.ListView
    $lvFields.Dock = "Fill"; $lvFields.View = "Details"; $lvFields.FullRowSelect = $true; $lvFields.GridLines = $false; $lvFields.BorderStyle = "None"; $lvFields.BackColor = $t.Surface; $lvFields.ForeColor = $t.Text; $lvFields.Font = $uiFont
    [void]$lvFields.Columns.Add("Field Name", 145)
    [void]$lvFields.Columns.Add("Value", 230)
    $lvFieldsWrap.Controls.Add($lvFields)
    foreach ($cf in $initFields) {
        $li = New-Object System.Windows.Forms.ListViewItem($cf.Name)
        [void]$li.SubItems.Add($cf.Value)
        [void]$lvFields.Items.Add($li)
    }
    $btnAddField = New-Object System.Windows.Forms.Button; $btnAddField.Text = "+ Field"; $btnAddField.Location = "96,128"; $btnAddField.Size = "68,26"; Style-DialogButton -Btn $btnAddField -Role "Subtle"
    $btnEditField = New-Object System.Windows.Forms.Button; $btnEditField.Text = "Edit Field"; $btnEditField.Location = "170,128"; $btnEditField.Size = "76,26"; Style-DialogButton -Btn $btnEditField -Role "Default"
    $btnCopyField = New-Object System.Windows.Forms.Button; $btnCopyField.Text = "Copy Value"; $btnCopyField.Location = "252,128"; $btnCopyField.Size = "84,26"; Style-DialogButton -Btn $btnCopyField -Role "Default"
    $btnDelField = New-Object System.Windows.Forms.Button; $btnDelField.Text = "Remove"; $btnDelField.Location = "342,128"; $btnDelField.Size = "68,26"; Style-DialogButton -Btn $btnDelField -Role "Default"
    $btnAddField.Add_Click({
            $pair = Show-FieldPairDialog -DialogTitle "Add Extra Field"
            if ($null -eq $pair) { return }
            $li = New-Object System.Windows.Forms.ListViewItem($pair.Name)
            [void]$li.SubItems.Add($pair.Value)
            [void]$lvFields.Items.Add($li)
            & $updateExtraTabTitle
            & $markEntryDirty
        })
    $btnEditField.Add_Click({
            if ($lvFields.SelectedItems.Count -eq 0) { return }
            $sel = $lvFields.SelectedItems[0]
            $pair = Show-FieldPairDialog -DialogTitle "Edit Extra Field" -InitialName $sel.Text -InitialValue $sel.SubItems[1].Text
            if ($null -eq $pair) { return }
            $sel.Text = $pair.Name
            $sel.SubItems[1].Text = $pair.Value
            & $markEntryDirty
        })
    $btnCopyField.Add_Click({
            if ($lvFields.SelectedItems.Count -eq 0) { return }
            $sel = $lvFields.SelectedItems[0]
            $valToCopy = $sel.SubItems[1].Text
            if (-not [string]::IsNullOrEmpty($valToCopy)) {
                [System.Windows.Forms.Clipboard]::SetText($valToCopy)
                Start-ClipboardCountdown -MessagePrefix "Copied field '$($sel.Text)'"
            }
        })
    $btnDelField.Add_Click({
            if ($lvFields.SelectedItems.Count -eq 0) { return }
            $lvFields.Items.Remove($lvFields.SelectedItems[0])
            & $updateExtraTabTitle
            & $markEntryDirty
        })
    $lblAtts = New-Object System.Windows.Forms.Label; $lblAtts.Text = "Attachments:"; $lblAtts.Location = "10,170"; $lblAtts.Size = "82,20"; $lblAtts.ForeColor = $t.Muted
    $lvAttsWrap = New-Object System.Windows.Forms.Panel; $lvAttsWrap.Location = "96,168"; $lvAttsWrap.Size = "386,112"; $lvAttsWrap.Padding = New-Object System.Windows.Forms.Padding(1); $lvAttsWrap.BackColor = $t.Border
    $lvAtts = New-Object System.Windows.Forms.ListView
    $lvAtts.Dock = "Fill"; $lvAtts.View = "Details"; $lvAtts.FullRowSelect = $true; $lvAtts.GridLines = $false; $lvAtts.BorderStyle = "None"; $lvAtts.BackColor = $t.Surface; $lvAtts.ForeColor = $t.Text; $lvAtts.Font = $uiFont
    [void]$lvAtts.Columns.Add("File Name (<= 100 KB)", 280)
    [void]$lvAtts.Columns.Add("Size", 96)
    $lvAttsWrap.Controls.Add($lvAtts)
    foreach ($att in $initAtts) {
        $ali = New-Object System.Windows.Forms.ListViewItem($att.Name)
        [void]$ali.SubItems.Add((Format-ByteSize $att.Bytes.Length))
        $ali.Tag = $att.Bytes
        [void]$lvAtts.Items.Add($ali)
    }
    $lvAtts.Add_DoubleClick({
            if ($lvAtts.SelectedItems.Count -eq 0) { return }
            $sel = $lvAtts.SelectedItems[0]
            Show-AttachmentPreviewDialog -FileName $sel.Text -FileBytes ([byte[]]$sel.Tag)
        })
    $btnAddAtt = New-Object System.Windows.Forms.Button; $btnAddAtt.Text = "+ File"; $btnAddAtt.Location = "96,286"; $btnAddAtt.Size = "68,26"; Style-DialogButton -Btn $btnAddAtt -Role "Subtle"
    $btnPrevAtt = New-Object System.Windows.Forms.Button; $btnPrevAtt.Text = "Preview"; $btnPrevAtt.Location = "170,286"; $btnPrevAtt.Size = "72,26"; Style-DialogButton -Btn $btnPrevAtt -Role "Default"
    $btnSaveAtt = New-Object System.Windows.Forms.Button; $btnSaveAtt.Text = "Save As..."; $btnSaveAtt.Location = "248,286"; $btnSaveAtt.Size = "78,26"; Style-DialogButton -Btn $btnSaveAtt -Role "Default"
    $btnDelAtt = New-Object System.Windows.Forms.Button; $btnDelAtt.Text = "Remove"; $btnDelAtt.Location = "332,286"; $btnDelAtt.Size = "68,26"; Style-DialogButton -Btn $btnDelAtt -Role "Default"
    $btnAddAtt.Add_Click({
            $ofd = New-Object System.Windows.Forms.OpenFileDialog
            $ofd.Title = "Attach File (Max 100 KB)"
            $ofd.Filter = "All Files (*.*)|*.*"
            $ofd.Multiselect = $true
            if ($ofd.ShowDialog() -ne "OK") { return }
            $maxBytes = 102400
            foreach ($filePath in $ofd.FileNames) {
                $fi = Get-Item -LiteralPath $filePath
                if ($fi.Length -gt $maxBytes) {
                    [System.Windows.Forms.MessageBox]::Show(
                        "'$($fi.Name)' is $(Format-ByteSize ([int]$fi.Length)), which exceeds the 100 KB limit per attachment.",
                        "Attachment Too Large", "OK", "Warning"
                    ) | Out-Null
                    continue
                }
                [byte[]]$rawBytes = [System.IO.File]::ReadAllBytes($filePath)
                $ali = New-Object System.Windows.Forms.ListViewItem($fi.Name)
                [void]$ali.SubItems.Add((Format-ByteSize $rawBytes.Length))
                $ali.Tag = $rawBytes
                [void]$lvAtts.Items.Add($ali)
                & $updateExtraTabTitle
                & $markEntryDirty
            }
        })
    $btnPrevAtt.Add_Click({
            if ($lvAtts.SelectedItems.Count -eq 0) { return }
            $sel = $lvAtts.SelectedItems[0]
            Show-AttachmentPreviewDialog -FileName $sel.Text -FileBytes ([byte[]]$sel.Tag)
        })
    $btnSaveAtt.Add_Click({
            if ($lvAtts.SelectedItems.Count -eq 0) { return }
            $sel = $lvAtts.SelectedItems[0]
            $sfd = New-Object System.Windows.Forms.SaveFileDialog
            $sfd.Title = "Save Attachment"
            $sfd.FileName = $sel.Text
            $sfd.Filter = "All Files (*.*)|*.*"
            if ($sfd.ShowDialog() -eq "OK") {
                [System.IO.File]::WriteAllBytes($sfd.FileName, [byte[]]$sel.Tag)
                $statusLabel.Text = "Saved attachment '$($sel.Text)'."
            }
        })
    $btnDelAtt.Add_Click({
            if ($lvAtts.SelectedItems.Count -eq 0) { return }
            $lvAtts.Items.Remove($lvAtts.SelectedItems[0])
            & $updateExtraTabTitle
            & $markEntryDirty
        })
    $tabExtra.Controls.AddRange(@(
            $lblCustomFields, $lvFieldsWrap, $btnAddField, $btnEditField, $btnCopyField, $btnDelField,
            $lblAtts, $lvAttsWrap, $btnAddAtt, $btnPrevAtt, $btnSaveAtt, $btnDelAtt
        ))
    $cmbG.Add_SelectedIndexChanged($markEntryDirty)
    $txtT.Add_TextChanged($markEntryDirty)
    $txtU.Add_TextChanged($markEntryDirty)
    $txtUpn.Add_TextChanged($markEntryDirty)
    $txtP.Add_TextChanged($markEntryDirty)
    $txtUrl.Add_TextChanged($markEntryDirty)
    $txtTotp.Add_TextChanged($markEntryDirty)
    $txtN.Add_TextChanged($markEntryDirty)

    $btnHistory = New-Object System.Windows.Forms.Button; $btnHistory.Text = "History"; $btnHistory.Location = "12,454"; $btnHistory.Size = "80,32"; $btnHistory.Visible = $isEdit
    Style-DialogButton -Btn $btnHistory -Role "Subtle"
    $btnHistory.Add_Click({
        Show-PasswordHistoryDialog -EntryId ([int]$EntryId) -EntryTitle $txtT.Text.Trim() -TargetPasswordBox $txtP
    })
    $btnSave = New-Object System.Windows.Forms.Button; $btnSave.Text = "Save"; $btnSave.Location = "340,454"; $btnSave.Size = "82,32"; $btnSave.DialogResult = "OK"
    Style-DialogButton -Btn $btnSave -Role "Primary"
    $btnCan = New-Object System.Windows.Forms.Button; $btnCan.Text = "Cancel"; $btnCan.Location = "430,454"; $btnCan.Size = "82,32"; $btnCan.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCan -Role "Default"
    $dlg.Controls.AddRange(@($btnHistory, $btnSave, $btnCan))
    $dlg.AcceptButton = $btnSave
    $dlg.CancelButton = $btnCan

    Register-UnsavedCloseGuard -Form $dlg -SaveButton $btnSave -PromptTitle "Unsaved Entry" -PromptMessage "You have unsaved changes to this entry.`n`nSave changes before closing?" -IsDirtyScript { $script:entryDirty } -ValidateScript {
        if ([string]::IsNullOrWhiteSpace($txtT.Text) -or [string]::IsNullOrWhiteSpace($txtP.Text)) {
            [System.Windows.Forms.MessageBox]::Show("Title and Password are required.", "Missing Fields", "OK", "Warning") | Out-Null
            return $false
        }
        return $true
    }

    if ($dlg.ShowDialog() -eq "OK") {
        $chosenGroup = $cmbG.SelectedItem
        $gidRaw = if ($null -eq $chosenGroup -or $null -eq $chosenGroup.Id) { $null } else { [int]$chosenGroup.Id }
        if ($script:vaultMode -eq "File") {
            $nowIso = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss")
            $newFields = @()
            foreach ($li in $lvFields.Items) {
                $newFields += [PSCustomObject]@{ name = (Protect-FieldBox -PlainText $li.Text -Key $script:aesKey); value = (Protect-FieldBox -PlainText $li.SubItems[1].Text -Key $script:aesKey) }
            }
            $newAtts = @()
            foreach ($ali in $lvAtts.Items) {
                $newAtts += [PSCustomObject]@{ name = (Protect-FieldBox -PlainText $ali.Text -Key $script:aesKey); data = (Protect-BytesBox -PlainBytes ([byte[]]$ali.Tag) -Key $script:aesKey) }
            }
            if ($isEdit) {
                $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq [int]$EntryId } | Select-Object -First 1
                if ($null -ne $ent) {
                    $histArr = @($ent.history)
                    if ($MaxHistoryPerEntry -gt 0 -and $txtP.Text -cne $initPass -and -not [string]::IsNullOrEmpty($initPass)) {
                        $histArr += [PSCustomObject]@{ password = (Protect-FieldBox -PlainText $initPass -Key $script:aesKey); changed_at = $nowIso }
                        if ($histArr.Count -gt $MaxHistoryPerEntry) { $histArr = @($histArr | Select-Object -Last $MaxHistoryPerEntry) }
                    }
                    $ent.group_id = $gidRaw
                    $ent.title = (Protect-FieldBox -PlainText $txtT.Text.Trim() -Key $script:aesKey)
                    $ent.username = (Protect-FieldBox -PlainText $txtU.Text.Trim() -Key $script:aesKey)
                    $ent | Add-Member -NotePropertyName upn -NotePropertyValue (Protect-FieldBox -PlainText $txtUpn.Text.Trim() -Key $script:aesKey) -Force
                    $ent.password = (Protect-FieldBox -PlainText $txtP.Text -Key $script:aesKey)
                    $ent.url = (Protect-FieldBox -PlainText $txtUrl.Text.Trim() -Key $script:aesKey)
                    $ent.totp = (Protect-FieldBox -PlainText $txtTotp.Text.Trim() -Key $script:aesKey)
                    $ent.notes = (Protect-FieldBox -PlainText $txtN.Text.Trim() -Key $script:aesKey)
                    $ent.updated_at = $nowIso
                    $ent.history = $histArr
                    $ent.extra_fields = $newFields
                    $ent.attachments = $newAtts
                }
            }
            else {
                $newId = [int]$script:vaultStore.nextEntryId
                $script:vaultStore.nextEntryId = $newId + 1
                $script:vaultStore.entries.Add([PSCustomObject]@{
                        id = $newId; group_id = $gidRaw; title = (Protect-FieldBox -PlainText $txtT.Text.Trim() -Key $script:aesKey)
                        username = (Protect-FieldBox -PlainText $txtU.Text.Trim() -Key $script:aesKey); upn = (Protect-FieldBox -PlainText $txtUpn.Text.Trim() -Key $script:aesKey)
                        password = (Protect-FieldBox -PlainText $txtP.Text -Key $script:aesKey); url = (Protect-FieldBox -PlainText $txtUrl.Text.Trim() -Key $script:aesKey)
                        totp = (Protect-FieldBox -PlainText $txtTotp.Text.Trim() -Key $script:aesKey); notes = (Protect-FieldBox -PlainText $txtN.Text.Trim() -Key $script:aesKey)
                        updated_at = $nowIso; is_pinned = 0; deleted_at = $null; history = @(); extra_fields = $newFields; attachments = $newAtts
                })
            }
            Save-EncryptedVaultFile
        }
		else {
            $gidVal = if ($null -eq $gidRaw) { [DBNull]::Value } else { $gidRaw }
            $encT = Protect-Secret -PlainText $txtT.Text.Trim() -Key $script:aesKey
            $encU = Protect-Secret -PlainText $txtU.Text.Trim() -Key $script:aesKey
            $encUpn = Protect-Secret -PlainText $txtUpn.Text.Trim() -Key $script:aesKey
            $encP = Protect-Secret -PlainText $txtP.Text -Key $script:aesKey
            $encUrl = Protect-Secret -PlainText $txtUrl.Text.Trim() -Key $script:aesKey
            $encTotp = Protect-Secret -PlainText $txtTotp.Text.Trim() -Key $script:aesKey
            $encN = Protect-Secret -PlainText $txtN.Text.Trim() -Key $script:aesKey
            $savedEntryId = 0
            $cmd = $script:conn.CreateCommand()
            if ($isEdit) {
                if ($MaxHistoryPerEntry -gt 0 -and $txtP.Text -cne $initPass -and -not [string]::IsNullOrEmpty($initPass)) {
                    $encOldP = Protect-Secret -PlainText $initPass -Key $script:aesKey
                    $hCmd = $script:conn.CreateCommand()
                    $hCmd.CommandText = "INSERT INTO password_history (entry_id, encrypted_password, iv) VALUES (@eid, @p, @piv);"
                    $hCmd.Parameters.AddWithValue("@eid", [int]$EntryId) | Out-Null
                    $hCmd.Parameters.AddWithValue("@p", $encOldP.Cipher) | Out-Null
                    $hCmd.Parameters.AddWithValue("@piv", $encOldP.IV) | Out-Null
                    $hCmd.ExecuteNonQuery() | Out-Null
                    $trimCmd = $script:conn.CreateCommand()
                    $trimCmd.CommandText = "DELETE FROM password_history WHERE entry_id = @eid AND id NOT IN (SELECT id FROM password_history WHERE entry_id = @eid ORDER BY id DESC LIMIT $MaxHistoryPerEntry);"
                    $trimCmd.Parameters.AddWithValue("@eid", [int]$EntryId) | Out-Null
                    $trimCmd.ExecuteNonQuery() | Out-Null
                }
                $cmd.CommandText = "UPDATE entries SET group_id=@gid, title=@t, title_iv=@tiv, username=@u, user_iv=@uiv, upn=@upn, upn_iv=@upniv, encrypted_password=@p, iv=@piv, url=@url, url_iv=@urliv, totp_secret=@totp, totp_iv=@totpiv, notes=@n, notes_iv=@niv, updated_at=CURRENT_TIMESTAMP WHERE id=@id;"
                $cmd.Parameters.AddWithValue("@id", [int]$EntryId) | Out-Null
            }
            else {
                $cmd.CommandText = "INSERT INTO entries (group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv) VALUES (@gid, @t, @tiv, @u, @uiv, @upn, @upniv, @p, @piv, @url, @urliv, @totp, @totpiv, @n, @niv); SELECT last_insert_rowid();"
            }
            $cmd.Parameters.AddWithValue("@gid", $gidVal) | Out-Null
            $cmd.Parameters.AddWithValue("@t", $encT.Cipher) | Out-Null; $cmd.Parameters.AddWithValue("@tiv", $encT.IV) | Out-Null
            $cmd.Parameters.AddWithValue("@u", $encU.Cipher) | Out-Null; $cmd.Parameters.AddWithValue("@uiv", $encU.IV) | Out-Null
            $cmd.Parameters.AddWithValue("@upn", $encUpn.Cipher) | Out-Null; $cmd.Parameters.AddWithValue("@upniv", $encUpn.IV) | Out-Null
            $cmd.Parameters.AddWithValue("@p", $encP.Cipher) | Out-Null; $cmd.Parameters.AddWithValue("@piv", $encP.IV) | Out-Null
            $cmd.Parameters.AddWithValue("@url", $encUrl.Cipher) | Out-Null; $cmd.Parameters.AddWithValue("@urliv", $encUrl.IV) | Out-Null
            $cmd.Parameters.AddWithValue("@totp", $encTotp.Cipher) | Out-Null; $cmd.Parameters.AddWithValue("@totpiv", $encTotp.IV) | Out-Null
            $cmd.Parameters.AddWithValue("@n", $encN.Cipher) | Out-Null; $cmd.Parameters.AddWithValue("@niv", $encN.IV) | Out-Null
            if ($isEdit) { $cmd.ExecuteNonQuery() | Out-Null; $savedEntryId = [int]$EntryId } else { $savedEntryId = [int]$cmd.ExecuteScalar() }

            $delFieldsCmd = $script:conn.CreateCommand()
            $delFieldsCmd.CommandText = "DELETE FROM entry_fields WHERE entry_id = @eid;"
            $delFieldsCmd.Parameters.AddWithValue("@eid", $savedEntryId) | Out-Null
            $delFieldsCmd.ExecuteNonQuery() | Out-Null
            foreach ($li in $lvFields.Items) {
                $encFn = Protect-Secret -PlainText $li.Text -Key $script:aesKey
                $encFv = Protect-Secret -PlainText $li.SubItems[1].Text -Key $script:aesKey
                $insFCmd = $script:conn.CreateCommand()
                $insFCmd.CommandText = "INSERT INTO entry_fields (entry_id, field_name, name_iv, field_value, val_iv) VALUES (@eid, @fn, @niv, @fv, @viv);"
                $insFCmd.Parameters.AddWithValue("@eid", $savedEntryId) | Out-Null
                $insFCmd.Parameters.AddWithValue("@fn", $encFn.Cipher) | Out-Null; $insFCmd.Parameters.AddWithValue("@niv", $encFn.IV) | Out-Null
                $insFCmd.Parameters.AddWithValue("@fv", $encFv.Cipher) | Out-Null; $insFCmd.Parameters.AddWithValue("@viv", $encFv.IV) | Out-Null
                $insFCmd.ExecuteNonQuery() | Out-Null
            }

            $delAttsCmd = $script:conn.CreateCommand()
            $delAttsCmd.CommandText = "DELETE FROM entry_attachments WHERE entry_id = @eid;"
            $delAttsCmd.Parameters.AddWithValue("@eid", $savedEntryId) | Out-Null
            $delAttsCmd.ExecuteNonQuery() | Out-Null
            foreach ($ali in $lvAtts.Items) {
                [byte[]]$rawAttBytes = [byte[]]$ali.Tag
                $encAn = Protect-Secret -PlainText $ali.Text -Key $script:aesKey
                $encAd = Protect-Bytes -PlainBytes $rawAttBytes -Key $script:aesKey
                $insACmd = $script:conn.CreateCommand()
                $insACmd.CommandText = "INSERT INTO entry_attachments (entry_id, file_name, name_iv, file_data, data_iv, file_size) VALUES (@eid, @fn, @niv, @fd, @div, @fsz);"
                $insACmd.Parameters.AddWithValue("@eid", $savedEntryId) | Out-Null
                $insACmd.Parameters.AddWithValue("@fn", $encAn.Cipher) | Out-Null; $insACmd.Parameters.AddWithValue("@niv", $encAn.IV) | Out-Null
                $insACmd.Parameters.AddWithValue("@fd", $encAd.Cipher) | Out-Null; $insACmd.Parameters.AddWithValue("@div", $encAd.IV) | Out-Null
                $insACmd.Parameters.AddWithValue("@fsz", $rawAttBytes.Length) | Out-Null
                $insACmd.ExecuteNonQuery() | Out-Null
            }
        }
        Update-Grid -Filter $txtSearch.Text
        $verb = if ($isEdit) { "Updated" } else { "Added" }
        $statusLabel.Text = "$verb '$($txtT.Text.Trim())' ($($lvFields.Items.Count) extra fields, $($lvAtts.Items.Count) attachments)."
    }

    $txtP.Clear(); $txtTotp.Clear(); $txtU.Clear(); $txtUpn.Clear(); $txtN.Clear()
    foreach ($li in $lvFields.Items) { if ($li.SubItems.Count -gt 1) { $li.SubItems[1].Text = "" } }
    $lvFields.Items.Clear()
    foreach ($ali in $lvAtts.Items) { if ($ali.Tag -is [byte[]]) { [byte[]]$b = $ali.Tag; if ($b.Length -gt 0) { [Array]::Clear($b, 0, $b.Length) } }; $ali.Tag = $null }
    $lvAtts.Items.Clear()
    foreach ($att in $initAtts) { if ($att.Bytes -is [byte[]] -and $att.Bytes.Length -gt 0) { [Array]::Clear($att.Bytes, 0, $att.Bytes.Length) }; $att.Bytes = $null }
    $initAtts.Clear(); $initFields.Clear(); $initPass = $null; $initTotp = $null; $initUser = $null; $initUpn = $null; $initNotes = $null
    $dlg.Dispose(); [System.GC]::Collect()
}
$editSelectedEntryAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $id = $grid.SelectedRows.Item(0).Cells["ID"].Value
    Show-EntryDialog -EntryId $id
}

function Show-QuickViewDialog {
    param([int]$EntryId)

    $t = Get-Theme
    $gid = $null; $title = ""; $user = ""; $upn = ""; $pass = ""; $url = ""; $totpSec = ""; $notes = ""; $updAt = ""; $isPinned = $false
    $extraFields = New-Object System.Collections.Generic.List[PSCustomObject]
    $attachments = New-Object System.Collections.Generic.List[PSCustomObject]

    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $EntryId } | Select-Object -First 1
        if ($null -eq $ent) { return }
        $gid = if ($null -eq $ent.group_id) { $null } else { [int]$ent.group_id }
        $title = Unprotect-FieldBox -Box $ent.title -Key $script:aesKey
        $user  = Unprotect-FieldBox -Box $ent.username -Key $script:aesKey
        $upn   = Unprotect-FieldBox -Box $ent.upn -Key $script:aesKey
        $pass  = Unprotect-FieldBox -Box $ent.password -Key $script:aesKey
        $url   = Unprotect-FieldBox -Box $ent.url -Key $script:aesKey
        $totpSec = Unprotect-FieldBox -Box $ent.totp -Key $script:aesKey
        $notes = Unprotect-FieldBox -Box $ent.notes -Key $script:aesKey
        $updAt = [string]$ent.updated_at
        $isPinned = ([int]$ent.is_pinned -gt 0)
        foreach ($ef in $ent.extra_fields) {
            $extraFields.Add([PSCustomObject]@{ Name = (Unprotect-FieldBox -Box $ef.name -Key $script:aesKey); Value = (Unprotect-FieldBox -Box $ef.value -Key $script:aesKey) })
        }
        foreach ($att in $ent.attachments) {
            $attachments.Add([PSCustomObject]@{ Name = (Unprotect-FieldBox -Box $att.name -Key $script:aesKey); Bytes = (Unprotect-BytesBox -Box $att.data -Key $script:aesKey) })
        }
    }
    else {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "SELECT group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv, updated_at, COALESCE(is_pinned, 0) AS is_pinned FROM entries WHERE id = @id;"
        $cmd.Parameters.AddWithValue("@id", $EntryId) | Out-Null
        $r = $cmd.ExecuteReader()
        if (-not $r.Read()) { $r.Close(); return }

        $gid = if ($r["group_id"] -is [DBNull]) { $null } else { [int]$r["group_id"] }
        $title = Unprotect-Secret -Cipher ([byte[]]$r["title"]) -IV ([byte[]]$r["title_iv"]) -Key $script:aesKey
        $user  = Unprotect-Secret -Cipher ([byte[]]$r["username"]) -IV ([byte[]]$r["user_iv"]) -Key $script:aesKey
        $upn   = if ($r["upn"] -is [DBNull] -or $r["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["upn"]) -IV ([byte[]]$r["upn_iv"]) -Key $script:aesKey }
        $pass  = Unprotect-Secret -Cipher ([byte[]]$r["encrypted_password"]) -IV ([byte[]]$r["iv"]) -Key $script:aesKey
        $url   = if ($r["url"] -is [DBNull] -or $r["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["url"]) -IV ([byte[]]$r["url_iv"]) -Key $script:aesKey }
        $totpSec = if ($r["totp_secret"] -is [DBNull] -or $r["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["totp_secret"]) -IV ([byte[]]$r["totp_iv"]) -Key $script:aesKey }
        $notes = Unprotect-Secret -Cipher ([byte[]]$r["notes"]) -IV ([byte[]]$r["notes_iv"]) -Key $script:aesKey
        $updAt = [string]$r["updated_at"]
        $isPinned = ([int]$r["is_pinned"] -gt 0)
        $r.Close()

        $fCmd = $script:conn.CreateCommand()
        $fCmd.CommandText = "SELECT field_name, name_iv, field_value, val_iv FROM entry_fields WHERE entry_id = @eid ORDER BY id ASC;"
        $fCmd.Parameters.AddWithValue("@eid", $EntryId) | Out-Null
        $fr = $fCmd.ExecuteReader()
        while ($fr.Read()) {
            $extraFields.Add([PSCustomObject]@{ Name = (Unprotect-Secret -Cipher ([byte[]]$fr["field_name"]) -IV ([byte[]]$fr["name_iv"]) -Key $script:aesKey); Value = (Unprotect-Secret -Cipher ([byte[]]$fr["field_value"]) -IV ([byte[]]$fr["val_iv"]) -Key $script:aesKey) })
        }
        $fr.Close()

        $aCmd = $script:conn.CreateCommand()
        $aCmd.CommandText = "SELECT file_name, name_iv, file_data, data_iv FROM entry_attachments WHERE entry_id = @eid ORDER BY id ASC;"
        $aCmd.Parameters.AddWithValue("@eid", $EntryId) | Out-Null
        $ar = $aCmd.ExecuteReader()
        while ($ar.Read()) {
            $attachments.Add([PSCustomObject]@{ Name = (Unprotect-Secret -Cipher ([byte[]]$ar["file_name"]) -IV ([byte[]]$ar["name_iv"]) -Key $script:aesKey); Bytes = (Unprotect-Bytes -Cipher ([byte[]]$ar["file_data"]) -IV ([byte[]]$ar["data_iv"]) -Key $script:aesKey) })
        }
        $ar.Close()
    }

    $grpPath = Get-GroupFullPath -GroupId $gid
	$qvForm = New-Object System.Windows.Forms.Form
    $qvForm.Text = "Quick View - $title"
    $qvForm.Size = New-Object System.Drawing.Size(520, 746)
    $qvForm.StartPosition = "CenterParent"; $qvForm.FormBorderStyle = "FixedDialog"; $qvForm.MaximizeBox = $false; $qvForm.MinimizeBox = $false
    $qvForm.Font = $uiFont; $qvForm.BackColor = $t.Bg; $qvForm.ForeColor = $t.Text

    $qvHeader = New-Object System.Windows.Forms.Panel
    $qvHeader.Location = "0,0"; $qvHeader.Size = "520,52"; $qvHeader.BackColor = $t.HeaderBg
    $qvHeader.Add_Paint({ param($s, $e); $pen = New-Object System.Drawing.Pen($t.Border, 1); $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1)); $pen.Dispose() })
    $qvForm.Controls.Add($qvHeader)

    $starPrefix = if ($isPinned) { "★ " } else { "" }
    $lblQvTitle = New-Object System.Windows.Forms.Label; $lblQvTitle.Text = "$starPrefix$title"; $lblQvTitle.Font = $uiTitleFont; $lblQvTitle.ForeColor = $t.Text; $lblQvTitle.Location = "18,7"; $lblQvTitle.Size = "470,22"
    $qvHeader.Controls.Add($lblQvTitle)

    $lblQvMeta = New-Object System.Windows.Forms.Label; $lblQvMeta.Text = "Group: $grpPath   •   Updated: $updAt"; $lblQvMeta.Font = $uiSmallFont; $lblQvMeta.ForeColor = $t.AccentText; $lblQvMeta.Location = "18,30"; $lblQvMeta.Size = "470,16"
    $qvHeader.Controls.Add($lblQvMeta)

    $copyValHelper = {
        param([string]$Val, [string]$LabelName)
        if (-not [string]::IsNullOrEmpty($Val)) { Set-VaultClipboard -SecretText $Val -MessagePrefix "Copied $LabelName for '$title'" }
    }

    $lblQvU = New-Object System.Windows.Forms.Label; $lblQvU.Text = "Username:"; $lblQvU.Location = "18,68"; $lblQvU.Size = "85,20"; $lblQvU.ForeColor = $t.Muted
    $txtQvU = New-Object System.Windows.Forms.TextBox; $txtQvU.Location = "108,65"; $txtQvU.Size = "315,24"; $txtQvU.Text = $user; $txtQvU.ReadOnly = $true; $txtQvU.BorderStyle = "FixedSingle"; $txtQvU.BackColor = $t.Surface; $txtQvU.ForeColor = $t.Text
    $btnQvCopyU = New-Object System.Windows.Forms.Button; $btnQvCopyU.Text = "Copy"; $btnQvCopyU.Location = "429,64"; $btnQvCopyU.Size = "60,26"; Style-DialogButton -Btn $btnQvCopyU -Role "Default"
    $btnQvCopyU.Add_Click({ & $copyValHelper $user "USERNAME" })

    $lblQvUpn = New-Object System.Windows.Forms.Label; $lblQvUpn.Text = "UPN:"; $lblQvUpn.Location = "18,104"; $lblQvUpn.Size = "85,20"; $lblQvUpn.ForeColor = $t.Muted
    $txtQvUpn = New-Object System.Windows.Forms.TextBox; $txtQvUpn.Location = "108,101"; $txtQvUpn.Size = "315,24"; $txtQvUpn.Text = $upn; $txtQvUpn.ReadOnly = $true; $txtQvUpn.BorderStyle = "FixedSingle"; $txtQvUpn.BackColor = $t.Surface; $txtQvUpn.ForeColor = $t.Text
    $btnQvCopyUpn = New-Object System.Windows.Forms.Button; $btnQvCopyUpn.Text = "Copy"; $btnQvCopyUpn.Location = "429,100"; $btnQvCopyUpn.Size = "60,26"; Style-DialogButton -Btn $btnQvCopyUpn -Role "Default"
    $btnQvCopyUpn.Add_Click({ & $copyValHelper $upn "UPN" })

    $lblQvP = New-Object System.Windows.Forms.Label; $lblQvP.Text = "Password:"; $lblQvP.Location = "18,140"; $lblQvP.Size = "85,20"; $lblQvP.ForeColor = $t.Muted
    $txtQvP = New-Object System.Windows.Forms.TextBox; $txtQvP.Location = "108,137"; $txtQvP.Size = "255,24"; $txtQvP.Text = $pass; $txtQvP.ReadOnly = $true; $txtQvP.UseSystemPasswordChar = $true; $txtQvP.BorderStyle = "FixedSingle"; $txtQvP.BackColor = $t.Surface; $txtQvP.ForeColor = $t.Text
    $btnQvShowP = New-Object System.Windows.Forms.Button; $btnQvShowP.Text = "Show"; $btnQvShowP.Location = "369,136"; $btnQvShowP.Size = "54,26"; Style-DialogButton -Btn $btnQvShowP -Role "Default"
    $btnQvShowP.Add_Click({ $txtQvP.UseSystemPasswordChar = -not $txtQvP.UseSystemPasswordChar; $btnQvShowP.Text = if ($txtQvP.UseSystemPasswordChar) { "Show" } else { "Hide" } })
    $btnQvCopyP = New-Object System.Windows.Forms.Button; $btnQvCopyP.Text = "Copy"; $btnQvCopyP.Location = "429,136"; $btnQvCopyP.Size = "60,26"; Style-DialogButton -Btn $btnQvCopyP -Role "Primary"
    $btnQvCopyP.Add_Click({ & $copyValHelper $pass "PASSWORD" })

    $lblQvUrl = New-Object System.Windows.Forms.Label; $lblQvUrl.Text = "URL:"; $lblQvUrl.Location = "18,176"; $lblQvUrl.Size = "85,20"; $lblQvUrl.ForeColor = $t.Muted
    $txtQvUrl = New-Object System.Windows.Forms.TextBox; $txtQvUrl.Location = "108,173"; $txtQvUrl.Size = "255,24"; $txtQvUrl.Text = $url; $txtQvUrl.ReadOnly = $true; $txtQvUrl.BorderStyle = "FixedSingle"; $txtQvUrl.BackColor = $t.Surface; $txtQvUrl.ForeColor = $t.Text
    $btnQvOpenUrl = New-Object System.Windows.Forms.Button; $btnQvOpenUrl.Text = "Open"; $btnQvOpenUrl.Location = "369,172"; $btnQvOpenUrl.Size = "54,26"; Style-DialogButton -Btn $btnQvOpenUrl -Role "Default"
    $btnQvOpenUrl.Add_Click({ & $openUrlAction })
    $btnQvCopyUrl = New-Object System.Windows.Forms.Button; $btnQvCopyUrl.Text = "Copy"; $btnQvCopyUrl.Location = "429,172"; $btnQvCopyUrl.Size = "60,26"; Style-DialogButton -Btn $btnQvCopyUrl -Role "Default"
    $btnQvCopyUrl.Add_Click({ & $copyValHelper $url "URL" })

    $lblQvTotpTitle = New-Object System.Windows.Forms.Label; $lblQvTotpTitle.Text = "Live 2FA:"; $lblQvTotpTitle.Location = "18,212"; $lblQvTotpTitle.Size = "85,22"; $lblQvTotpTitle.ForeColor = $t.Muted
    $lblQvTotpVal = New-Object System.Windows.Forms.Label; $lblQvTotpVal.Location = "108,209"; $lblQvTotpVal.Size = "255,26"; $lblQvTotpVal.Font = New-Object System.Drawing.Font("Consolas", 14, [System.Drawing.FontStyle]::Bold); $lblQvTotpVal.ForeColor = $t.AccentText
    $btnQvCopyTotp = New-Object System.Windows.Forms.Button; $btnQvCopyTotp.Text = "Copy"; $btnQvCopyTotp.Location = "429,208"; $btnQvCopyTotp.Size = "60,26"; Style-DialogButton -Btn $btnQvCopyTotp -Role "Subtle"
    $btnQvQr = New-Object System.Windows.Forms.Button; $btnQvQr.Text = "QR"; $btnQvQr.Location = "369,208"; $btnQvQr.Size = "54,26"; Style-DialogButton -Btn $btnQvQr -Role "Default"
    $btnQvQr.Enabled = (-not [string]::IsNullOrWhiteSpace($totpSec))
    $btnQvQr.Add_Click({ $qrAcct = if ($upn) { $upn } else { $user }; Show-TotpQrDialog -Title $title -Account $qrAcct -RawSecret $totpSec })
    $qvForm.Controls.Add($btnQvQr)
    $btnQvCopyTotp.Enabled = (-not [string]::IsNullOrWhiteSpace($totpSec))
    $script:qvCurrentCode = ""
    $updateQvTotp = {
        if ([string]::IsNullOrWhiteSpace($totpSec)) { $lblQvTotpVal.Text = "Not configured"; $lblQvTotpVal.Font = $uiFont; $lblQvTotpVal.ForeColor = $t.Muted }
        else { $res = Get-TotpCode -Base32Secret $totpSec; if ($null -ne $res) { $script:qvCurrentCode = $res.Code; $lblQvTotpVal.Text = "$($res.Code)   ($($res.Remaining)s)" } else { $lblQvTotpVal.Text = "Invalid 2FA secret" } }
    }
    & $updateQvTotp
    $btnQvCopyTotp.Add_Click({ & $copyValHelper $script:qvCurrentCode "2FA CODE" })
    $qvTimer = New-Object System.Windows.Forms.Timer; $qvTimer.Interval = 1000; $qvTimer.Add_Tick({ & $updateQvTotp })
    if (-not [string]::IsNullOrWhiteSpace($totpSec)) { $qvTimer.Start() }
	    $lblQvNotes = New-Object System.Windows.Forms.Label; $lblQvNotes.Text = "Notes:"; $lblQvNotes.Location = "18,248"; $lblQvNotes.Size = "85,20"; $lblQvNotes.ForeColor = $t.Muted
    $txtQvNotes = New-Object System.Windows.Forms.TextBox; $txtQvNotes.Location = "108,246"; $txtQvNotes.Size = "381,82"; $txtQvNotes.Multiline = $true; $txtQvNotes.ReadOnly = $true; $txtQvNotes.Text = $notes; $txtQvNotes.BorderStyle = "FixedSingle"; $txtQvNotes.BackColor = $t.Surface; $txtQvNotes.ForeColor = $t.Text

    $lblQvFields = New-Object System.Windows.Forms.Label; $lblQvFields.Text = "Extra Fields:"; $lblQvFields.Location = "18,340"; $lblQvFields.Size = "85,20"; $lblQvFields.ForeColor = $t.Muted
    $lvQvWrap = New-Object System.Windows.Forms.Panel; $lvQvWrap.Location = "108,338"; $lvQvWrap.Size = "381,106"; $lvQvWrap.Padding = New-Object System.Windows.Forms.Padding(1); $lvQvWrap.BackColor = $t.Border
    $lvQv = New-Object System.Windows.Forms.ListView; $lvQv.Dock = "Fill"; $lvQv.View = "Details"; $lvQv.FullRowSelect = $true; $lvQv.GridLines = $false; $lvQv.BorderStyle = "None"; $lvQv.BackColor = $t.Surface; $lvQv.ForeColor = $t.Text; $lvQv.Font = $uiFont
    [void]$lvQv.Columns.Add("Field Name", 140); [void]$lvQv.Columns.Add("Value (Double-click to Copy)", 230)
    foreach ($ef in $extraFields) { $li = New-Object System.Windows.Forms.ListViewItem($ef.Name); [void]$li.SubItems.Add($ef.Value); [void]$lvQv.Items.Add($li) }
    $lvQv.Add_DoubleClick({ if ($lvQv.SelectedItems.Count -gt 0) { $sel = $lvQv.SelectedItems[0]; & $copyValHelper $sel.SubItems[1].Text "FIELD '$($sel.Text)'" } })
    $lvQvWrap.Controls.Add($lvQv)

    $btnQvCopyField = New-Object System.Windows.Forms.Button; $btnQvCopyField.Text = "Copy Selected Field"; $btnQvCopyField.Location = "108,450"; $btnQvCopyField.Size = "138,26"; Style-DialogButton -Btn $btnQvCopyField -Role "Subtle"
    $btnQvCopyField.Enabled = ($extraFields.Count -gt 0)
    $btnQvCopyField.Add_Click({ if ($lvQv.SelectedItems.Count -gt 0) { $sel = $lvQv.SelectedItems[0]; & $copyValHelper $sel.SubItems[1].Text "FIELD '$($sel.Text)'" } })

    $lblQvAtts = New-Object System.Windows.Forms.Label; $lblQvAtts.Text = "Attachments:"; $lblQvAtts.Location = "18,488"; $lblQvAtts.Size = "85,20"; $lblQvAtts.ForeColor = $t.Muted
    $lvQvAttWrap = New-Object System.Windows.Forms.Panel; $lvQvAttWrap.Location = "108,486"; $lvQvAttWrap.Size = "381,106"; $lvQvAttWrap.Padding = New-Object System.Windows.Forms.Padding(1); $lvQvAttWrap.BackColor = $t.Border
    $lvQvAtt = New-Object System.Windows.Forms.ListView; $lvQvAtt.Dock = "Fill"; $lvQvAtt.View = "Details"; $lvQvAtt.FullRowSelect = $true; $lvQvAtt.GridLines = $false; $lvQvAtt.BorderStyle = "None"; $lvQvAtt.BackColor = $t.Surface; $lvQvAtt.ForeColor = $t.Text; $lvQvAtt.Font = $uiFont
    [void]$lvQvAtt.Columns.Add("File Name (Double-click to Preview)", 275); [void]$lvQvAtt.Columns.Add("Size", 96)
    foreach ($att in $attachments) { $ali = New-Object System.Windows.Forms.ListViewItem($att.Name); [void]$ali.SubItems.Add((Format-ByteSize $att.Bytes.Length)); $ali.Tag = $att.Bytes; [void]$lvQvAtt.Items.Add($ali) }
    $lvQvAtt.Add_DoubleClick({ if ($lvQvAtt.SelectedItems.Count -gt 0) { $sel = $lvQvAtt.SelectedItems[0]; Show-AttachmentPreviewDialog -FileName $sel.Text -FileBytes ([byte[]]$sel.Tag) } })
    $lvQvAttWrap.Controls.Add($lvQvAtt)

    $btnQvPrevAtt = New-Object System.Windows.Forms.Button; $btnQvPrevAtt.Text = "Preview"; $btnQvPrevAtt.Location = "108,598"; $btnQvPrevAtt.Size = "76,26"; Style-DialogButton -Btn $btnQvPrevAtt -Role "Subtle"; $btnQvPrevAtt.Enabled = ($attachments.Count -gt 0)
    $btnQvPrevAtt.Add_Click({ if ($lvQvAtt.SelectedItems.Count -gt 0) { $sel = $lvQvAtt.SelectedItems[0]; Show-AttachmentPreviewDialog -FileName $sel.Text -FileBytes ([byte[]]$sel.Tag) } })
    $btnQvSaveAtt = New-Object System.Windows.Forms.Button; $btnQvSaveAtt.Text = "Save As..."; $btnQvSaveAtt.Location = "190,598"; $btnQvSaveAtt.Size = "82,26"; Style-DialogButton -Btn $btnQvSaveAtt -Role "Default"; $btnQvSaveAtt.Enabled = ($attachments.Count -gt 0)
    $btnQvSaveAtt.Add_Click({ if ($lvQvAtt.SelectedItems.Count -gt 0) { $sel = $lvQvAtt.SelectedItems[0]; $sfd = New-Object System.Windows.Forms.SaveFileDialog; $sfd.Title = "Save Attachment"; $sfd.FileName = $sel.Text; $sfd.Filter = "All Files (*.*)|*.*"; if ($sfd.ShowDialog() -eq "OK") { [System.IO.File]::WriteAllBytes($sfd.FileName, [byte[]]$sel.Tag); $statusLabel.Text = "Saved attachment '$($sel.Text)'." } } })

    $btnQvEdit = New-Object System.Windows.Forms.Button; $btnQvEdit.Text = "Edit Entry"; $btnQvEdit.Location = "312,652"; $btnQvEdit.Size = "90,32"; Style-DialogButton -Btn $btnQvEdit -Role "Primary"
    $btnQvEdit.Add_Click({ $qvForm.Close(); Show-EntryDialog -EntryId $EntryId })
    $btnQvClose = New-Object System.Windows.Forms.Button; $btnQvClose.Text = "Close"; $btnQvClose.Location = "409,652"; $btnQvClose.Size = "80,32"; $btnQvClose.DialogResult = "Cancel"; Style-DialogButton -Btn $btnQvClose -Role "Default"

    $qvForm.Controls.AddRange(@(
            $lblQvU, $txtQvU, $btnQvCopyU, $lblQvUpn, $txtQvUpn, $btnQvCopyUpn, $lblQvP, $txtQvP, $btnQvShowP, $btnQvCopyP,
            $lblQvUrl, $txtQvUrl, $btnQvOpenUrl, $btnQvCopyUrl, $lblQvTotpTitle, $lblQvTotpVal, $btnQvCopyTotp,
            $lblQvNotes, $txtQvNotes, $lblQvFields, $lvQvWrap, $btnQvCopyField, $lblQvAtts, $lvQvAttWrap, $btnQvPrevAtt, $btnQvSaveAtt, $btnQvEdit, $btnQvClose
        ))
    $qvForm.CancelButton = $btnQvClose
    $qvForm.Add_FormClosing({
            $qvTimer.Stop(); $qvTimer.Dispose(); $txtQvP.Clear(); $txtQvU.Clear(); $txtQvUpn.Clear(); $txtQvNotes.Clear()
            foreach ($li in $lvQv.Items) { if ($li.SubItems.Count -gt 1) { $li.SubItems[1].Text = "" } }; $lvQv.Items.Clear()
            foreach ($ali in $lvQvAtt.Items) { if ($ali.Tag -is [byte[]]) { [byte[]]$b = $ali.Tag; if ($b.Length -gt 0) { [Array]::Clear($b, 0, $b.Length) } }; $ali.Tag = $null }; $lvQvAtt.Items.Clear()
            foreach ($att in $attachments) { if ($att.Bytes -is [byte[]] -and $att.Bytes.Length -gt 0) { [Array]::Clear($att.Bytes, 0, $att.Bytes.Length) }; $att.Bytes = $null }
            $attachments.Clear(); $extraFields.Clear(); $pass = $null; $user = $null; $upn = $null; $notes = $null; $totpSec = $null; $script:qvCurrentCode = $null
        })
    try { [void]$qvForm.ShowDialog() } finally { $qvForm.Dispose(); [System.GC]::Collect() }
}

$quickViewAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $id = [int]$grid.SelectedRows.Item(0).Cells["ID"].Value
    Show-QuickViewDialog -EntryId $id
}
$togglePinAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $row = $grid.SelectedRows.Item(0)
    $id = [int]$row.Cells["ID"].Value
    $title = [string]$row.Cells["Title"].Value
    $currentlyPinned = ([string]$row.Cells["Pin"].Value -eq "★")
    $newPinState = if ($currentlyPinned) { 0 } else { 1 }
    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        if ($null -ne $ent) {
            $ent.is_pinned = $newPinState
            Save-EncryptedVaultFile
        }
    }
    else {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "UPDATE entries SET is_pinned = @pin WHERE id = @id;"
        $cmd.Parameters.AddWithValue("@pin", $newPinState) | Out-Null
        $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
        $cmd.ExecuteNonQuery() | Out-Null
    }
    Update-Grid -Filter $txtSearch.Text
    $statusLabel.Text = if ($newPinState -eq 1) { "Added '$title' to Favorites." } else { "Removed '$title' from Favorites." }
}
$duplicateEntryAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $srcId = [int]$grid.SelectedRows.Item(0).Cells["ID"].Value

    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $srcId } | Select-Object -First 1
        if ($null -eq $ent) { return }
        $origTit = Unprotect-FieldBox -Box $ent.title -Key $script:aesKey
        $copyTitle = "$origTit (Copy)"
        $nowIso = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss")

        $clonedFields = @()
        foreach ($cf in $ent.extra_fields) {
            $fn = Unprotect-FieldBox -Box $cf.name -Key $script:aesKey
            $fv = Unprotect-FieldBox -Box $cf.value -Key $script:aesKey
            $clonedFields += [PSCustomObject]@{ name = (Protect-FieldBox -PlainText $fn -Key $script:aesKey); value = (Protect-FieldBox -PlainText $fv -Key $script:aesKey) }
            $fv = $null
        }
        $clonedAtts = @()
        foreach ($att in $ent.attachments) {
            $an = Unprotect-FieldBox -Box $att.name -Key $script:aesKey
            [byte[]]$ab = Unprotect-BytesBox -Box $att.data -Key $script:aesKey
            try { $clonedAtts += [PSCustomObject]@{ name = (Protect-FieldBox -PlainText $an -Key $script:aesKey); data = (Protect-BytesBox -PlainBytes $ab -Key $script:aesKey) } }
            finally { if ($ab.Length -gt 0) { [Array]::Clear($ab, 0, $ab.Length) } }
        }

        $pUsr = Unprotect-FieldBox -Box $ent.username -Key $script:aesKey
        $pUpn = Unprotect-FieldBox -Box $ent.upn -Key $script:aesKey
        $pPwd = Unprotect-FieldBox -Box $ent.password -Key $script:aesKey
        $pUrl = Unprotect-FieldBox -Box $ent.url -Key $script:aesKey
        $pOtp = Unprotect-FieldBox -Box $ent.totp -Key $script:aesKey
        $pNot = Unprotect-FieldBox -Box $ent.notes -Key $script:aesKey

        $newId = [int]$script:vaultStore.nextEntryId
        $script:vaultStore.nextEntryId = $newId + 1
        $script:vaultStore.entries.Add([PSCustomObject]@{
                id = $newId; group_id = $ent.group_id; title = (Protect-FieldBox -PlainText $copyTitle -Key $script:aesKey)
                username = (Protect-FieldBox -PlainText $pUsr -Key $script:aesKey); upn = (Protect-FieldBox -PlainText $pUpn -Key $script:aesKey)
                password = (Protect-FieldBox -PlainText $pPwd -Key $script:aesKey); url = (Protect-FieldBox -PlainText $pUrl -Key $script:aesKey)
                totp = (Protect-FieldBox -PlainText $pOtp -Key $script:aesKey); notes = (Protect-FieldBox -PlainText $pNot -Key $script:aesKey)
                updated_at = $nowIso; is_pinned = [int]$ent.is_pinned; deleted_at = $null
                history = @(); extra_fields = $clonedFields; attachments = $clonedAtts
            })
        $pUsr = $null; $pUpn = $null; $pPwd = $null; $pOtp = $null; $pNot = $null
        Save-EncryptedVaultFile
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Duplicated entry as '$copyTitle' ($($clonedFields.Count) extra fields)."
        return
    }
	    $activeReader = $null
    $srcFields = New-Object System.Collections.Generic.List[PSCustomObject]
    $srcAtts = New-Object System.Collections.Generic.List[PSCustomObject]
    $origUsr = $null; $origUpn = $null; $origPass = $null; $origTotp = $null; $origNote = $null
    try {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "SELECT group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv, COALESCE(is_pinned, 0) AS is_pinned FROM entries WHERE id = @id;"
        $cmd.Parameters.AddWithValue("@id", $srcId) | Out-Null
        $activeReader = $cmd.ExecuteReader()
        if (-not $activeReader.Read()) { return }

        $gidVal = if ($activeReader["group_id"] -is [DBNull]) { [DBNull]::Value } else { [int]$activeReader["group_id"] }
        $origTit = Unprotect-Secret -Cipher ([byte[]]$activeReader["title"]) -IV ([byte[]]$activeReader["title_iv"]) -Key $script:aesKey
        $origUsr = Unprotect-Secret -Cipher ([byte[]]$activeReader["username"]) -IV ([byte[]]$activeReader["user_iv"]) -Key $script:aesKey
        $origUpn = if ($activeReader["upn"] -is [DBNull] -or $activeReader["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["upn"]) -IV ([byte[]]$activeReader["upn_iv"]) -Key $script:aesKey }
        $origPass = Unprotect-Secret -Cipher ([byte[]]$activeReader["encrypted_password"]) -IV ([byte[]]$activeReader["iv"]) -Key $script:aesKey
        $origUrl = if ($activeReader["url"] -is [DBNull] -or $activeReader["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["url"]) -IV ([byte[]]$activeReader["url_iv"]) -Key $script:aesKey }
        $origTotp = if ($activeReader["totp_secret"] -is [DBNull] -or $activeReader["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["totp_secret"]) -IV ([byte[]]$activeReader["totp_iv"]) -Key $script:aesKey }
        $origNote = Unprotect-Secret -Cipher ([byte[]]$activeReader["notes"]) -IV ([byte[]]$activeReader["notes_iv"]) -Key $script:aesKey
        $origPin = [int]$activeReader["is_pinned"]
        $activeReader.Close(); $activeReader = $null

        $fCmd = $script:conn.CreateCommand(); $fCmd.CommandText = "SELECT field_name, name_iv, field_value, val_iv FROM entry_fields WHERE entry_id = @eid ORDER BY id ASC;"; $fCmd.Parameters.AddWithValue("@eid", $srcId) | Out-Null
        $activeReader = $fCmd.ExecuteReader()
        while ($activeReader.Read()) { $srcFields.Add([PSCustomObject]@{ Name = (Unprotect-Secret -Cipher ([byte[]]$activeReader["field_name"]) -IV ([byte[]]$activeReader["name_iv"]) -Key $script:aesKey); Value = (Unprotect-Secret -Cipher ([byte[]]$activeReader["field_value"]) -IV ([byte[]]$activeReader["val_iv"]) -Key $script:aesKey) }) }
        $activeReader.Close(); $activeReader = $null

        $aCmd = $script:conn.CreateCommand(); $aCmd.CommandText = "SELECT file_name, name_iv, file_data, data_iv FROM entry_attachments WHERE entry_id = @eid ORDER BY id ASC;"; $aCmd.Parameters.AddWithValue("@eid", $srcId) | Out-Null
        $activeReader = $aCmd.ExecuteReader()
        while ($activeReader.Read()) { $srcAtts.Add([PSCustomObject]@{ Name = (Unprotect-Secret -Cipher ([byte[]]$activeReader["file_name"]) -IV ([byte[]]$activeReader["name_iv"]) -Key $script:aesKey); Bytes = (Unprotect-Bytes -Cipher ([byte[]]$activeReader["file_data"]) -IV ([byte[]]$activeReader["data_iv"]) -Key $script:aesKey) }) }
        $activeReader.Close(); $activeReader = $null

        $copyTitle = "$origTit (Copy)"
        $encT = Protect-Secret -PlainText $copyTitle -Key $script:aesKey; $encU = Protect-Secret -PlainText $origUsr -Key $script:aesKey
        $encUpn = Protect-Secret -PlainText $origUpn -Key $script:aesKey; $encP = Protect-Secret -PlainText $origPass -Key $script:aesKey
        $encUrl = Protect-Secret -PlainText $origUrl -Key $script:aesKey; $encTotp = Protect-Secret -PlainText $origTotp -Key $script:aesKey; $encN = Protect-Secret -PlainText $origNote -Key $script:aesKey

        $insCmd = $script:conn.CreateCommand()
        $insCmd.CommandText = "INSERT INTO entries (group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv, is_pinned) VALUES (@gid, @t, @tiv, @u, @uiv, @upn, @upniv, @p, @piv, @url, @urliv, @totp, @totpiv, @n, @niv, @pin); SELECT last_insert_rowid();"
        $insCmd.Parameters.AddWithValue("@gid", $gidVal) | Out-Null; $insCmd.Parameters.AddWithValue("@t", $encT.Cipher) | Out-Null; $insCmd.Parameters.AddWithValue("@tiv", $encT.IV) | Out-Null
        $insCmd.Parameters.AddWithValue("@u", $encU.Cipher) | Out-Null; $insCmd.Parameters.AddWithValue("@uiv", $encU.IV) | Out-Null; $insCmd.Parameters.AddWithValue("@upn", $encUpn.Cipher) | Out-Null; $insCmd.Parameters.AddWithValue("@upniv", $encUpn.IV) | Out-Null
        $insCmd.Parameters.AddWithValue("@p", $encP.Cipher) | Out-Null; $insCmd.Parameters.AddWithValue("@piv", $encP.IV) | Out-Null; $insCmd.Parameters.AddWithValue("@url", $encUrl.Cipher) | Out-Null; $insCmd.Parameters.AddWithValue("@urliv", $encUrl.IV) | Out-Null
        $insCmd.Parameters.AddWithValue("@totp", $encTotp.Cipher) | Out-Null; $insCmd.Parameters.AddWithValue("@totpiv", $encTotp.IV) | Out-Null; $insCmd.Parameters.AddWithValue("@n", $encN.Cipher) | Out-Null; $insCmd.Parameters.AddWithValue("@niv", $encN.IV) | Out-Null; $insCmd.Parameters.AddWithValue("@pin", $origPin) | Out-Null
        $newEntryId = [int]$insCmd.ExecuteScalar()

        foreach ($cf in $srcFields) {
            $encFn = Protect-Secret -PlainText $cf.Name -Key $script:aesKey; $encFv = Protect-Secret -PlainText $cf.Value -Key $script:aesKey
            $insFCmd = $script:conn.CreateCommand(); $insFCmd.CommandText = "INSERT INTO entry_fields (entry_id, field_name, name_iv, field_value, val_iv) VALUES (@eid, @fn, @niv, @fv, @viv);"
            $insFCmd.Parameters.AddWithValue("@eid", $newEntryId) | Out-Null; $insFCmd.Parameters.AddWithValue("@fn", $encFn.Cipher) | Out-Null; $insFCmd.Parameters.AddWithValue("@niv", $encFn.IV) | Out-Null; $insFCmd.Parameters.AddWithValue("@fv", $encFv.Cipher) | Out-Null; $insFCmd.Parameters.AddWithValue("@viv", $encFv.IV) | Out-Null; $insFCmd.ExecuteNonQuery() | Out-Null
        }
        foreach ($att in $srcAtts) {
            $encAn = Protect-Secret -PlainText $att.Name -Key $script:aesKey; $encAd = Protect-Bytes -PlainBytes $att.Bytes -Key $script:aesKey
            $insACmd = $script:conn.CreateCommand(); $insACmd.CommandText = "INSERT INTO entry_attachments (entry_id, file_name, name_iv, file_data, data_iv, file_size) VALUES (@eid, @fn, @niv, @fd, @div, @fsz);"
            $insACmd.Parameters.AddWithValue("@eid", $newEntryId) | Out-Null; $insACmd.Parameters.AddWithValue("@fn", $encAn.Cipher) | Out-Null; $insACmd.Parameters.AddWithValue("@niv", $encAn.IV) | Out-Null; $insACmd.Parameters.AddWithValue("@fd", $encAd.Cipher) | Out-Null; $insACmd.Parameters.AddWithValue("@div", $encAd.IV) | Out-Null; $insACmd.Parameters.AddWithValue("@fsz", $att.Bytes.Length) | Out-Null; $insACmd.ExecuteNonQuery() | Out-Null
        }
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Duplicated entry as '$copyTitle' ($($srcFields.Count) extra fields)."
    }
    finally {
        if ($null -ne $activeReader) { try { $activeReader.Close() } catch { } }
        $origUsr = $null; $origUpn = $null; $origPass = $null; $origTotp = $null; $origNote = $null
        foreach ($cf in $srcFields) { $cf.Value = $null }; $srcFields.Clear()
        foreach ($att in $srcAtts) { if ($att.Bytes -is [byte[]] -and $att.Bytes.Length -gt 0) { [Array]::Clear($att.Bytes, 0, $att.Bytes.Length) }; $att.Bytes = $null }; $srcAtts.Clear()
        [System.GC]::Collect()
    }
}
$script:skipTrayOnNextMinimize = $false
$invokePostCopyMinimize = {
    if ($MinimizeAfterCopy) {
        $script:skipTrayOnNextMinimize = $true
        $mainForm.WindowState = [System.Windows.Forms.FormWindowState]::Minimized
    }
}

$copyPasswordAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = $selectedRow.Cells["Title"].Value

    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        if ($null -ne $ent) {
            $plain = Unprotect-FieldBox -Box $ent.password -Key $script:aesKey
            try { Set-VaultClipboard -SecretText $plain -MessagePrefix "Copied PASSWORD for '$title'" } finally { $plain = $null }
            & $invokePostCopyMinimize
        }
        return
    }

    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "SELECT encrypted_password, iv FROM entries WHERE id = @id;"
    $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
    $r = $cmd.ExecuteReader()
    try {
        if ($r.Read()) {
            $plain = Unprotect-Secret -Cipher ([byte[]]$r["encrypted_password"]) -IV ([byte[]]$r["iv"]) -Key $script:aesKey
            try { Set-VaultClipboard -SecretText $plain -MessagePrefix "Copied PASSWORD for '$title'" } finally { $plain = $null }
            & $invokePostCopyMinimize
        }
    }
    finally { $r.Close() }
}

$copyUsernameAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = $selectedRow.Cells["Title"].Value

    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        if ($null -ne $ent) {
            $username = Unprotect-FieldBox -Box $ent.username -Key $script:aesKey
            try {
                if ([string]::IsNullOrEmpty($username)) { $statusLabel.Text = "No username stored for '$title'." }
                else { Set-VaultClipboard -SecretText $username -MessagePrefix "Copied USERNAME for '$title'"; & $invokePostCopyMinimize }
            }
            finally { $username = $null }
        }
        return
    }

    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "SELECT username, user_iv FROM entries WHERE id = @id;"
    $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
    $r = $cmd.ExecuteReader()
    try {
        if ($r.Read()) {
            $username = Unprotect-Secret -Cipher ([byte[]]$r["username"]) -IV ([byte[]]$r["user_iv"]) -Key $script:aesKey
            try {
                if ([string]::IsNullOrEmpty($username)) { $statusLabel.Text = "No username stored for '$title'." }
                else { Set-VaultClipboard -SecretText $username -MessagePrefix "Copied USERNAME for '$title'"; & $invokePostCopyMinimize }
            }
            finally { $username = $null }
        }
    }
    finally { $r.Close() }
}

$copyUpnAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = $selectedRow.Cells["Title"].Value

    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        if ($null -ne $ent) {
            $upnVal = Unprotect-FieldBox -Box $ent.upn -Key $script:aesKey
            try {
                if ([string]::IsNullOrEmpty($upnVal)) { $statusLabel.Text = "No UPN stored for '$title'." }
                else { Set-VaultClipboard -SecretText $upnVal -MessagePrefix "Copied UPN for '$title'"; & $invokePostCopyMinimize }
            }
            finally { $upnVal = $null }
        }
        return
    }

    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "SELECT upn, upn_iv FROM entries WHERE id = @id;"
    $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
    $r = $cmd.ExecuteReader()
    try {
        if ($r.Read()) {
            $upnVal = if ($r["upn"] -is [DBNull] -or $r["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["upn"]) -IV ([byte[]]$r["upn_iv"]) -Key $script:aesKey }
            try {
                if ([string]::IsNullOrEmpty($upnVal)) { $statusLabel.Text = "No UPN stored for '$title'." }
                else { Set-VaultClipboard -SecretText $upnVal -MessagePrefix "Copied UPN for '$title'"; & $invokePostCopyMinimize }
            }
            finally { $upnVal = $null }
        }
    }
    finally { $r.Close() }
}

$copyTotpAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = $selectedRow.Cells["Title"].Value

    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        $secretVal = if ($null -ne $ent) { Unprotect-FieldBox -Box $ent.totp -Key $script:aesKey } else { "" }
        try {
            if ([string]::IsNullOrWhiteSpace($secretVal)) { $statusLabel.Text = "No 2FA secret configured for '$title'." }
            else {
                $totpRes = Get-TotpCode -Base32Secret $secretVal
                if ($null -eq $totpRes) { $statusLabel.Text = "Invalid 2FA secret for '$title'." }
                else { Set-VaultClipboard -SecretText $totpRes.Code -MessagePrefix "Copied 2FA code $($totpRes.Code) for '$title' ($($totpRes.Remaining)s left)"; & $invokePostCopyMinimize }
            }
        }
        finally { $secretVal = $null }
        return
    }

    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "SELECT totp_secret, totp_iv FROM entries WHERE id = @id;"
    $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
    $r = $cmd.ExecuteReader()
    try {
        if ($r.Read()) {
            $secretVal = if ($r["totp_secret"] -is [DBNull] -or $r["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["totp_secret"]) -IV ([byte[]]$r["totp_iv"]) -Key $script:aesKey }
            try {
                if ([string]::IsNullOrWhiteSpace($secretVal)) { $statusLabel.Text = "No 2FA secret configured for '$title'." }
                else {
                    $totpRes = Get-TotpCode -Base32Secret $secretVal
                    if ($null -eq $totpRes) { $statusLabel.Text = "Invalid 2FA secret for '$title'." }
                    else { Set-VaultClipboard -SecretText $totpRes.Code -MessagePrefix "Copied 2FA code $($totpRes.Code) for '$title' ($($totpRes.Remaining)s left)"; & $invokePostCopyMinimize }
                }
            }
            finally { $secretVal = $null }
        }
    }
    finally { $r.Close() }
}

function Show-TotpPopup {
    param(
        [string]$EntryTitle,
        [string]$Base32Secret
    )

    $t = Get-Theme
    $initial = Get-TotpCode -Base32Secret $Base32Secret
    if ($null -eq $initial) {
        [System.Windows.Forms.MessageBox]::Show("Invalid 2FA secret for '$EntryTitle'.", "2FA Error", "OK", "Warning") | Out-Null
        return
    }

    $totpForm = New-Object System.Windows.Forms.Form
    $totpForm.Text = "2FA Authenticator - $EntryTitle"
    $totpForm.Size = New-Object System.Drawing.Size(360, 240)
    $totpForm.StartPosition = "CenterParent"
    $totpForm.FormBorderStyle = "FixedDialog"
    $totpForm.MaximizeBox = $false
    $totpForm.MinimizeBox = $false
    $totpForm.TopMost = $true
    $totpForm.Font = $uiFont
    $totpForm.BackColor = $t.Bg
    $totpForm.ForeColor = $t.Text

    $lblEntry = New-Object System.Windows.Forms.Label
    $lblEntry.Text = $EntryTitle
    $lblEntry.Font = $uiFontBold
    $lblEntry.Location = New-Object System.Drawing.Point(18, 14)
    $lblEntry.Size = New-Object System.Drawing.Size(310, 22)
    $lblEntry.TextAlign = "MiddleCenter"
    $lblEntry.ForeColor = $t.Muted

    $codeCard = New-Object System.Windows.Forms.Panel
    $codeCard.Location = New-Object System.Drawing.Point(24, 42)
    $codeCard.Size = New-Object System.Drawing.Size(298, 62)
    $codeCard.BackColor = $t.Surface
    Set-RoundedRegion -Ctrl $codeCard -Radius 12

    $lblCode = New-Object System.Windows.Forms.Label
    $lblCode.Font = New-Object System.Drawing.Font("Consolas", 28, [System.Drawing.FontStyle]::Bold)
    $lblCode.Location = New-Object System.Drawing.Point(6, 6)
    $lblCode.Size = New-Object System.Drawing.Size(286, 50)
    $lblCode.TextAlign = "MiddleCenter"
    $lblCode.BackColor = $t.Surface
    $codeCard.Controls.Add($lblCode)

    $prgBg = New-Object System.Windows.Forms.Panel
    $prgBg.Location = New-Object System.Drawing.Point(24, 114)
    $prgBg.Size = New-Object System.Drawing.Size(298, 8)
    $prgBg.BackColor = $t.Border
    Set-RoundedRegion -Ctrl $prgBg -Radius 4

    $prgFill = New-Object System.Windows.Forms.Panel
    $prgFill.Location = New-Object System.Drawing.Point(0, 0)
    $prgFill.Size = New-Object System.Drawing.Size(298, 8)
    $prgFill.BackColor = $t.Primary
    $prgBg.Controls.Add($prgFill)

    $lblTimer = New-Object System.Windows.Forms.Label
    $lblTimer.Font = $uiSmallFont
    $lblTimer.Location = New-Object System.Drawing.Point(18, 128)
    $lblTimer.Size = New-Object System.Drawing.Size(310, 18)
    $lblTimer.TextAlign = "MiddleCenter"
    $lblTimer.ForeColor = $t.Muted

    $btnCopyNow = New-Object System.Windows.Forms.Button
    $btnCopyNow.Text = "Copy Code"
    $btnCopyNow.Location = New-Object System.Drawing.Point(68, 156)
    $btnCopyNow.Size = New-Object System.Drawing.Size(102, 32)
    Style-DialogButton -Btn $btnCopyNow -Role "Primary"
    $btnCloseTotp = New-Object System.Windows.Forms.Button
    $btnCloseTotp.Text = "Close"
    $btnCloseTotp.Location = New-Object System.Drawing.Point(178, 156)
    $btnCloseTotp.Size = New-Object System.Drawing.Size(96, 32)
    $btnCloseTotp.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCloseTotp -Role "Default"

    $totpForm.Controls.AddRange(@($lblEntry, $codeCard, $prgBg, $lblTimer, $btnCopyNow, $btnCloseTotp))
    $totpForm.AcceptButton = $btnCopyNow
    $totpForm.CancelButton = $btnCloseTotp

    $script:liveRawCode = $initial.Code

    $refreshTotpUi = {
        $res = Get-TotpCode -Base32Secret $Base32Secret
        if ($null -ne $res) {
            $script:liveRawCode = $res.Code
            $half = [int]([Math]::Floor($res.Code.Length / 2))
            $lblCode.Text = "$($res.Code.Substring(0, $half)) $($res.Code.Substring($half))"
            $rem = [int]$res.Remaining
            $per = [Math]::Max(1, [int]$res.Period)
            $pct = [Math]::Max(0.0, [Math]::Min(1.0, ($rem / $per)))
            $prgFill.Width = [int]([Math]::Round($pct * $prgBg.Width))
            $lblTimer.Text = "Refreshes in ${rem}s"
            if ($rem -le 5) {
                $lblCode.ForeColor = [System.Drawing.Color]::FromArgb(248, 113, 113)
                $prgFill.BackColor = [System.Drawing.Color]::FromArgb(239, 68, 68)
            }
            else {
                $lblCode.ForeColor = $t.AccentText
                $prgFill.BackColor = $t.Primary
            }
        }
    }
    & $refreshTotpUi
    $btnCopyNow.Add_Click({
            if (-not [string]::IsNullOrEmpty($script:liveRawCode)) {
                [System.Windows.Forms.Clipboard]::SetText($script:liveRawCode)
                Start-ClipboardCountdown -MessagePrefix "Copied 2FA code $($script:liveRawCode) for '$EntryTitle'"
                $btnCopyNow.Text = "Copied!"
            }
        })
    $liveTimer = New-Object System.Windows.Forms.Timer
    $liveTimer.Interval = 1000
    $liveTimer.Add_Tick({
            $script:lastActivity = [DateTime]::UtcNow
            & $refreshTotpUi
            if ($btnCopyNow.Text -eq "Copied!" -and $prgFill.Width -ge ($prgBg.Width - 5)) {
                $btnCopyNow.Text = "Copy Code"
            }
        })
    $totpForm.Add_FormClosing({
            $liveTimer.Stop()
            $liveTimer.Dispose()
            $script:liveRawCode = $null
        })
    $liveTimer.Start()
    [void]$totpForm.ShowDialog()
    $totpForm.Dispose()
}
if (-not ('MiniPass.QrEncoder' -as [type])) {
    Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Text;

namespace MiniPass {
    public static class QrEncoder {
        private static readonly int[] Cap = { 0, 17, 32, 53, 78, 106, 134 };
        private static readonly int[] TotalCodewords = { 0, 26, 44, 70, 100, 134, 172 };
        private static readonly int[] EccCodewords = { 0, 7, 10, 15, 20, 26, 36 };
        private static readonly int[][] AlignPos = {
            new int[0], new int[0], new int[]{6,18}, new int[]{6,22}, new int[]{6,26}, new int[]{6,30}, new int[]{6,34}
        };

        public static Bitmap Render(string text, int scale) {
        byte[] data = Encoding.UTF8.GetBytes(text);
        int ver = 1;
        while (ver <= 6 && data.Length > Cap[ver]) ver++;
        if (ver > 6) throw new ArgumentException("2FA URI exceeds offline QR capacity.");

        int size = 17 + ver * 4;
        bool[,] mod = new bool[size, size];
        bool[,] isFunc = new bool[size, size];

        DrawFinder(mod, isFunc, 0, 0);
        DrawFinder(mod, isFunc, size - 7, 0);
        DrawFinder(mod, isFunc, 0, size - 7);

        int[] ap = AlignPos[ver];
        foreach (int r in ap) foreach (int c in ap) {
            if ((r == 6 && c == 6) || (r == 6 && c == size - 7) || (r == size - 7 && c == 6)) continue;
            DrawAlign(mod, isFunc, c, r);
        }

        for (int i = 8; i < size - 8; i++) {
            mod[6, i] = mod[i, 6] = (i % 2 == 0);
            isFunc[6, i] = isFunc[i, 6] = true;
        }
        mod[size - 8, 8] = true; isFunc[size - 8, 8] = true;
        for (int i = 0; i < 9; i++) { isFunc[8, i] = isFunc[i, 8] = true; }
        for (int i = 0; i < 8; i++) { isFunc[8, size - 1 - i] = isFunc[size - 1 - i, 8] = true; }

        int dataCap = TotalCodewords[ver] - EccCodewords[ver];
        List<int> bits = new List<int>();
        AddBits(bits, 0x4, 4);
        AddBits(bits, data.Length, 8);
        foreach (byte b in data) AddBits(bits, b, 8);
        AddBits(bits, 0, Math.Min(4, dataCap * 8 - bits.Count));
        while (bits.Count % 8 != 0) bits.Add(0);

        byte[] cw = new byte[dataCap];
        for (int i = 0; i < bits.Count / 8; i++) {
            int v = 0;
            for (int b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
            cw[i] = (byte)v;
        }
        byte[] pad = { 0xEC, 0x11 };
        for (int i = bits.Count / 8, p = 0; i < dataCap; i++, p++) cw[i] = pad[p % 2];

        byte[] ecc = ComputeRs(cw, EccCodewords[ver]);
        List<byte> allCw = new List<byte>(cw);
        allCw.AddRange(ecc);

        int bitIdx = 0;
        bool up = true;
        for (int right = size - 1; right >= 1; right -= 2) {
            if (right == 6) right = 5;
            for (int vert = 0; vert < size; vert++) {
                int y = up ? size - 1 - vert : vert;
                for (int j = 0; j < 2; j++) {
                    int x = right - j;
                    if (!isFunc[y, x]) {
                        bool bit = false;
                        if (bitIdx < allCw.Count * 8)
                            bit = ((allCw[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) != 0;
                        bitIdx++;
                        mod[y, x] = bit ^ (((x + y) % 2) == 0);
                    }
                }
            }
            up = !up;
        }

        // Format info for ECC Level L (01), Mask 0 (000) -> 0x77C4
        int fmt = 0x77C4;
        for (int i = 0; i <= 5; i++) mod[8, i] = ((fmt >> i) & 1) != 0;
        mod[8, 7] = ((fmt >> 6) & 1) != 0;
        mod[8, 8] = ((fmt >> 7) & 1) != 0;
        mod[7, 8] = ((fmt >> 8) & 1) != 0;
        for (int i = 9; i < 15; i++) mod[14 - i, 8] = ((fmt >> i) & 1) != 0;
        for (int i = 0; i < 8; i++) mod[size - 1 - i, 8] = ((fmt >> i) & 1) != 0;
        for (int i = 8; i < 15; i++) mod[8, size - 15 + i] = ((fmt >> i) & 1) != 0;

        int quiet = 4;
        int px = (size + quiet * 2) * scale;
        Bitmap bmp = new Bitmap(px, px);
        using (Graphics g = Graphics.FromImage(bmp)) {
            g.Clear(Color.White);
            for (int y = 0; y < size; y++)
                for (int x = 0; x < size; x++)
                    if (mod[y, x])
                        g.FillRectangle(Brushes.Black, (x + quiet) * scale, (y + quiet) * scale, scale, scale);
        }
        return bmp;
    }

    private static void DrawFinder(bool[,] m, bool[,] f, int x, int y) {
        for (int dy = -1; dy <= 7; dy++) for (int dx = -1; dx <= 7; dx++) {
            int xx = x + dx, yy = y + dy;
            if (xx < 0 || yy < 0 || xx >= m.GetLength(0) || yy >= m.GetLength(0)) continue;
            f[yy, xx] = true;
            m[yy, xx] = (dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6) &&
                        (dx == 0 || dx == 6 || dy == 0 || dy == 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4));
        }
    }
    private static void DrawAlign(bool[,] m, bool[,] f, int cx, int cy) {
        for (int dy = -2; dy <= 2; dy++) for (int dx = -2; dx <= 2; dx++) {
            f[cy + dy, cx + dx] = true;
            m[cy + dy, cx + dx] = Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1;
        }
    }
    private static void AddBits(List<int> list, int val, int len) {
        for (int i = len - 1; i >= 0; i--) list.Add((val >> i) & 1);
    }
    private static byte[] ComputeRs(byte[] data, int degree) {
        byte[] poly = new byte[degree]; poly[degree - 1] = 1;
        byte root = 1;
        for (int i = 0; i < degree; i++) {
            for (int j = 0; j < degree; j++) {
                poly[j] = Mul(poly[j], root);
                if (j + 1 < degree) poly[j] ^= poly[j + 1];
            }
            root = Mul(root, 0x02);
        }
        byte[] rem = new byte[degree];
        foreach (byte b in data) {
            byte factor = (byte)(b ^ rem[0]);
            Array.Copy(rem, 1, rem, 0, degree - 1);
            rem[degree - 1] = 0;
            for (int i = 0; i < degree; i++) rem[i] ^= Mul(poly[i], factor);
        }
        return rem;
    }
    private static byte Mul(byte x, byte y) {
        int z = 0;
        for (int i = 7; i >= 0; i--) {
            z = (z << 1) ^ ((z >> 7) * 0x11D);
            z ^= ((y >> i) & 1) * x;
        }
        return (byte)z;
    }
}
}
'@
}

if (-not ('MiniPass.PureQrDecoder' -as [type])) {
    Add-Type -ReferencedAssemblies System.Drawing, System.Windows.Forms -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace MiniPass {
    public static class PureQrDecoder {
        public static string LastError = "";

        private static readonly int[][] AlignCoords = new int[][] {
            null, new int[0], new int[] { 6, 18 }, new int[] { 6, 22 }, new int[] { 6, 26 },
            new int[] { 6, 30 }, new int[] { 6, 34 }, new int[] { 6, 22, 38 },
            new int[] { 6, 24, 42 }, new int[] { 6, 26, 46 }, new int[] { 6, 28, 50 }
        };

        private static readonly int[][] DataCodewordsTable = new int[][] {
            null,
            new int[] { 16, 19, 9, 13 }, new int[] { 28, 34, 16, 22 }, new int[] { 44, 55, 26, 34 },
            new int[] { 64, 80, 36, 48 }, new int[] { 86, 108, 46, 62 }, new int[] { 108, 136, 60, 76 },
            new int[] { 124, 156, 66, 88 }, new int[] { 154, 194, 86, 110 }, new int[] { 182, 232, 100, 132 },
            new int[] { 216, 274, 122, 154 }
        };

        private static readonly int[][] BlockCountTable = new int[][] {
            null,
            new int[] { 1, 1, 1, 1 }, new int[] { 1, 1, 1, 1 }, new int[] { 1, 1, 2, 2 },
            new int[] { 2, 1, 4, 2 }, new int[] { 2, 1, 4, 4 }, new int[] { 4, 2, 4, 4 },
            new int[] { 4, 2, 5, 6 }, new int[] { 4, 2, 6, 6 }, new int[] { 5, 2, 8, 8 },
            new int[] { 5, 4, 8, 8 }
        };

        public static string Decode(Bitmap bmp) {
            LastError = "";
            int w = bmp.Width, h = bmp.Height;
            bool[,] dark = Binarize(bmp, w, h);

            string res = TryDecodePolarity(dark, w, h);
            if (!string.IsNullOrEmpty(res)) return res;

            bool[,] inv = new bool[w, h];
            for (int y = 0; y < h; y++)
                for (int x = 0; x < w; x++)
                    inv[x, y] = !dark[x, y];

            res = TryDecodePolarity(inv, w, h);
            if (!string.IsNullOrEmpty(res)) return res;

            if (string.IsNullOrEmpty(LastError))
                LastError = "Could not decode QR code from captured region (" + w + "x" + h + ").";
            return null;
        }
        private static string TryDecodePolarity(bool[,] dark, int w, int h) {
            PointF tl, tr, bl;
            float modSize;
            if (!LocateFinderPatterns(dark, w, h, out tl, out tr, out bl, out modSize))
                return null;

            float spanPx = (Distance(tl, tr) + Distance(tl, bl)) / 2f;
            int estDim = (int)Math.Round(spanPx / modSize) + 7;
            int estVer = (int)Math.Round((estDim - 17) / 4.0);

            for (int vOffset = 0; vOffset <= 2; vOffset++) {
                int version = estVer + (vOffset == 0 ? 0 : (vOffset == 1 ? -1 : 1));
                if (version < 1 || version > 10) continue;
                int dim = 17 + 4 * version;

                float stepX = (tr.X - tl.X) / (dim - 7f);
                float stepY = (bl.Y - tl.Y) / (dim - 7f);
                float originX = tl.X - 3f * stepX;
                float originY = tl.Y - 3f * stepY;

                bool[,] grid = new bool[dim, dim];
                for (int r = 0; r < dim; r++) {
                    int py = Math.Min(h - 1, Math.Max(0, (int)Math.Round(originY + r * stepY)));
                    for (int c = 0; c < dim; c++) {
                        int px = Math.Min(w - 1, Math.Max(0, (int)Math.Round(originX + c * stepX)));
                        grid[r, c] = dark[px, py];
                    }
                }

                int formatInfo = ReadFormatInfo(grid, dim);
                int ecBits = (formatInfo >> 3) & 0x03;
                int mask = formatInfo & 0x07;

                bool[,] isFunc = BuildFunctionMask(version, dim);
                int[] maskOrder = new int[] { mask, 0, 1, 2, 3, 4, 5, 6, 7 };
                int[] ecOrder = new int[] { ecBits, 0, 1, 3, 2 };

                foreach (int m in maskOrder) {
                    byte[] rawCodewords = ReadCodewords(grid, isFunc, dim, m);
                    foreach (int ec in ecOrder) {
                        byte[] dataBytes = Deinterleave(rawCodewords, version, ec);
                        string text = ParseBitStream(dataBytes, version);
                        if (!string.IsNullOrEmpty(text) &&
                            (text.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase) ||
                             (text.Length >= 8 && IsPrintableAscii(text) && !IsAllDigits(text)))) {
                            return text;
                        }
                    }
                }
            }
            return null;
        }

        private static bool IsPrintableAscii(string s) {
            if (s.Length < 4) return false;
            foreach (char c in s) if (c < 32 || c > 126) return false;
            return true;
        }

        private static bool IsAllDigits(string s) {
            foreach (char c in s) if (c < '0' || c > '9') return false;
            return true;
        }

        private static bool[,] Binarize(Bitmap bmp, int w, int h) {
            bool[,] dark = new bool[w, h];
            byte[,] gray = new byte[w, h];
            int minG = 255, maxG = 0;

            BitmapData bd = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            try {
                int stride = bd.Stride;
                byte[] buf = new byte[stride * h];
                Marshal.Copy(bd.Scan0, buf, 0, buf.Length);
                for (int y = 0; y < h; y++) {
                    int row = y * stride;
                    for (int x = 0; x < w; x++) {
                        int i = row + x * 4;
                        byte g = (byte)((buf[i + 2] * 77 + buf[i + 1] * 150 + buf[i] * 29) >> 8);
                        gray[x, y] = g;
                        if (g < minG) minG = g;
                        if (g > maxG) maxG = g;
                    }
                }
            }
            finally { bmp.UnlockBits(bd); }

            byte thresh = (byte)((minG + maxG) / 2);
            for (int y = 0; y < h; y++)
                for (int x = 0; x < w; x++)
                    dark[x, y] = gray[x, y] < thresh;

            return dark;
        }
        private static bool LocateFinderPatterns(bool[,] dark, int w, int h,
            out PointF tl, out PointF tr, out PointF bl, out float modSize) {
            tl = tr = bl = PointF.Empty;
            modSize = 0;
            var clusters = new List<float[]>();

            for (int y = 0; y < h; y++) {
                int[] state = new int[5];
                int idx = 0;
                for (int x = 0; x < w; x++) {
                    bool isDark = dark[x, y];
                    if (isDark == (idx % 2 == 0)) {
                        state[idx]++;
                    }
                    else {
                        if (idx == 4) {
                            if (CheckRatio(state)) {
                                float total = state[0] + state[1] + state[2] + state[3] + state[4];
                                float cx = x - state[4] - state[3] - state[2] / 2f;
                                float cy;
                                if (VerifyVertical(dark, w, h, (int)cx, y, out cy)) {
                                    AddCandidate(clusters, new PointF(cx, cy), total / 7f);
                                }
                            }
                            state[0] = state[2]; state[1] = state[3]; state[2] = state[4];
                            state[3] = 1; state[4] = 0; idx = 3;
                        }
                        else {
                            idx++;
                            state[idx] = 1;
                        }
                    }
                }
            }

            if (clusters.Count < 3) return false;

            clusters.Sort((a, b) => b[3].CompareTo(a[3]));
            int limit = Math.Min(20, clusters.Count);
            var pts = new PointF[limit];
            var mods = new float[limit];
            for (int i = 0; i < limit; i++) {
                float cnt = clusters[i][3];
                pts[i] = new PointF(clusters[i][0] / cnt, clusters[i][1] / cnt);
                mods[i] = clusters[i][2] / cnt;
            }

            float bestErr = float.MaxValue;
            int bestTl = -1, bestTr = -1, bestBl = -1;

            for (int i = 0; i < limit; i++) {
                for (int j = 0; j < limit; j++) {
                    if (j == i) continue;
                    for (int k = 0; k < limit; k++) {
                        if (k == i || k == j) continue;

                        float vxX = pts[j].X - pts[i].X;
                        float vxY = pts[j].Y - pts[i].Y;
                        float vyX = pts[k].X - pts[i].X;
                        float vyY = pts[k].Y - pts[i].Y;

                        float lenX = (float)Math.Sqrt(vxX * vxX + vxY * vxY);
                        float lenY = (float)Math.Sqrt(vyX * vyX + vyY * vyY);
                        if (lenX < mods[i] * 10f || lenY < mods[i] * 10f) continue;
                        if (vxX <= Math.Abs(vxY) || vyY <= Math.Abs(vyX)) continue;

                        float lenDiff = Math.Abs(lenX - lenY) / Math.Max(lenX, lenY);
                        float cosAngle = Math.Abs((vxX * vyX + vxY * vyY) / (lenX * lenY));
                        if (lenDiff > 0.15f || cosAngle > 0.15f) continue;

                        float err = lenDiff + cosAngle;
                        if (err < bestErr) {
                            bestErr = err; bestTl = i; bestTr = j; bestBl = k;
                        }
                    }
                }
            }

            if (bestTl < 0) return false;

            tl = RefineFinderCenter(dark, w, h, pts[bestTl]);
            tr = RefineFinderCenter(dark, w, h, pts[bestTr]);
            bl = RefineFinderCenter(dark, w, h, pts[bestBl]);
            modSize = (mods[bestTl] + mods[bestTr] + mods[bestBl]) / 3f;
            return true;
        }

        private static bool CheckRatio(int[] s) {
            int total = s[0] + s[1] + s[2] + s[3] + s[4];
            if (total < 7) return false;
            float unit = total / 7f;
            float tol = unit * 0.6f;
            return Math.Abs(s[0] - unit) < tol &&
                   Math.Abs(s[1] - unit) < tol &&
                   Math.Abs(s[2] - 3 * unit) < 3 * tol &&
                   Math.Abs(s[3] - unit) < tol &&
                   Math.Abs(s[4] - unit) < tol;
        }

        private static bool VerifyVertical(bool[,] dark, int w, int h, int cx, int startY, out float cy) {
            cy = 0;
            if (cx < 0 || cx >= w) return false;
            int[] s = new int[5];
            int y = startY;
            while (y >= 0 && dark[cx, y]) { s[2]++; y--; }
            if (y < 0) return false;
            while (y >= 0 && !dark[cx, y]) { s[1]++; y--; }
            if (y < 0) return false;
            while (y >= 0 && dark[cx, y]) { s[0]++; y--; }

            y = startY + 1;
            while (y < h && dark[cx, y]) { s[2]++; y++; }
            if (y >= h) return false;
            while (y < h && !dark[cx, y]) { s[3]++; y++; }
            if (y >= h) return false;
            while (y < h && dark[cx, y]) { s[4]++; y++; }

            if (!CheckRatio(s)) return false;
            cy = y - s[4] - s[3] - s[2] / 2f;
            return true;
        }

        private static void AddCandidate(List<float[]> clusters, PointF pt, float mod) {
            for (int i = 0; i < clusters.Count; i++) {
                float cnt = clusters[i][3];
                PointF center = new PointF(clusters[i][0] / cnt, clusters[i][1] / cnt);
                float avgMod = clusters[i][2] / cnt;
                if (Distance(center, pt) < Math.Max(avgMod, mod) * 2f) {
                    clusters[i][0] += pt.X; clusters[i][1] += pt.Y;
                    clusters[i][2] += mod; clusters[i][3] += 1f;
                    return;
                }
            }
            clusters.Add(new float[] { pt.X, pt.Y, mod, 1f });
        }
        private static int ReadFormatInfo(bool[,] grid, int dim) {
            int bits1 = 0;
            int[] cols = new int[] { 0, 1, 2, 3, 4, 5, 7, 8 };
            for (int i = 0; i < 8; i++) bits1 = (bits1 << 1) | (grid[8, cols[i]] ? 1 : 0);
            int[] rows = new int[] { 7, 5, 4, 3, 2, 1, 0 };
            for (int i = 0; i < 7; i++) bits1 = (bits1 << 1) | (grid[rows[i], 8] ? 1 : 0);

            int bits2 = 0;
            for (int i = 0; i < 7; i++) bits2 = (bits2 << 1) | (grid[dim - 1 - i, 8] ? 1 : 0);
            for (int i = 8; i >= 1; i--) bits2 = (bits2 << 1) | (grid[8, dim - i] ? 1 : 0);

            int bestFmt = 0, bestDist = 16;
            foreach (int rawBits in new int[] { bits1, bits2 }) {
                int unmasked = rawBits ^ 0x5412;
                for (int fmt = 0; fmt < 32; fmt++) {
                    int bch = fmt << 10;
                    for (int i = 4; i >= 0; i--)
                        if (((bch >> (i + 10)) & 1) != 0) bch ^= (0x537 << i);
                    int code = (fmt << 10) | bch;
                    int dist = PopCount(code ^ unmasked);
                    if (dist < bestDist) { bestDist = dist; bestFmt = fmt; }
                }
            }
            return bestFmt;
        }

        private static bool[,] BuildFunctionMask(int version, int dim) {
            bool[,] func = new bool[dim, dim];
            Action<int, int, int, int> mark = (r0, c0, h, w) => {
                for (int r = Math.Max(0, r0); r < Math.Min(dim, r0 + h); r++)
                    for (int c = Math.Max(0, c0); c < Math.Min(dim, c0 + w); c++)
                        func[r, c] = true;
            };
            mark(0, 0, 9, 9); mark(0, dim - 8, 9, 8); mark(dim - 8, 0, 8, 9);
            for (int i = 0; i < dim; i++) { func[6, i] = true; func[i, 6] = true; }

            int[] ac = AlignCoords[version];
            foreach (int r in ac) {
                foreach (int c in ac) {
                    if ((r == 6 && c == 6) || (r == 6 && c == dim - 7) || (r == dim - 7 && c == 6)) continue;
                    mark(r - 2, c - 2, 5, 5);
                }
            }
            if (version >= 7) { mark(0, dim - 11, 6, 3); mark(dim - 11, 0, 3, 6); }
            return func;
        }

        private static byte[] ReadCodewords(bool[,] grid, bool[,] isFunc, int dim, int mask) {
            var bytes = new List<byte>();
            int curByte = 0, bitIdx = 0;
            bool upward = true;

            for (int right = dim - 1; right >= 1; right -= 2) {
                if (right == 6) right = 5;
                for (int vert = 0; vert < dim; vert++) {
                    int r = upward ? (dim - 1 - vert) : vert;
                    for (int j = 0; j < 2; j++) {
                        int c = right - j;
                        if (isFunc[r, c]) continue;
                        bool bit = grid[r, c] ^ IsMasked(mask, r, c);
                        curByte = (curByte << 1) | (bit ? 1 : 0);
                        bitIdx++;
                        if (bitIdx == 8) { bytes.Add((byte)curByte); curByte = 0; bitIdx = 0; }
                    }
                }
                upward = !upward;
            }
            return bytes.ToArray();
        }

        private static bool IsMasked(int mask, int r, int c) {
            switch (mask) {
                case 0: return (r + c) % 2 == 0;
                case 1: return r % 2 == 0;
                case 2: return c % 3 == 0;
                case 3: return (r + c) % 3 == 0;
                case 4: return ((r / 2) + (c / 3)) % 2 == 0;
                case 5: return ((r * c) % 2) + ((r * c) % 3) == 0;
                case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0;
                case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0;
                default: return false;
            }
        }

        private static byte[] Deinterleave(byte[] raw, int version, int ecBits) {
            int totalData = DataCodewordsTable[version][ecBits];
            int blocks = BlockCountTable[version][ecBits];
            if (blocks == 1) {
                byte[] single = new byte[Math.Min(totalData, raw.Length)];
                Array.Copy(raw, single, single.Length);
                return single;
            }
            int shortBlockData = totalData / blocks;
            int longBlocks = totalData % blocks;
            int shortBlocks = blocks - longBlocks;

            byte[] result = new byte[totalData];
            int rawIdx = 0;

            for (int i = 0; i < shortBlockData; i++) {
                for (int b = 0; b < blocks; b++) {
                    int destIdx = b < shortBlocks
                        ? b * shortBlockData + i
                        : shortBlocks * shortBlockData + (b - shortBlocks) * (shortBlockData + 1) + i;
                    if (rawIdx < raw.Length) result[destIdx] = raw[rawIdx++];
                }
            }
            for (int b = shortBlocks; b < blocks; b++) {
                int destIdx = shortBlocks * shortBlockData + (b - shortBlocks) * (shortBlockData + 1) + shortBlockData;
                if (rawIdx < raw.Length) result[destIdx] = raw[rawIdx++];
            }
            return result;
        }
        private static string ParseBitStream(byte[] data, int version) {
            int bitPos = 0;
            int totalBits = data.Length * 8;
            Func<int, int> readBits = (count) => {
                if (bitPos + count > totalBits) return -1;
                int val = 0;
                for (int i = 0; i < count; i++) {
                    int byteIdx = bitPos >> 3;
                    int bit = (data[byteIdx] >> (7 - (bitPos & 7))) & 1;
                    val = (val << 1) | bit;
                    bitPos++;
                }
                return val;
            };

            var sb = new StringBuilder();
            while (bitPos + 4 <= totalBits) {
                int mode = readBits(4);
                if (mode == 0) break;
                if (mode == 7) {
                    int first = readBits(8);
                    if (first < 0) return null;
                    if ((first & 0x80) == 0) { }
                    else if ((first & 0xC0) == 0x80) { if (readBits(8) < 0) return null; }
                    else { if (readBits(16) < 0) return null; }
                }
                else if (mode == 4) {
                    int lenBits = version <= 9 ? 8 : 16;
                    int len = readBits(lenBits);
                    if (len <= 0 || bitPos + len * 8 > totalBits) return null;
                    byte[] bytes = new byte[len];
                    for (int i = 0; i < len; i++) {
                        int b = readBits(8);
                        if (b < 0) return null;
                        bytes[i] = (byte)b;
                    }
                    sb.Append(Encoding.UTF8.GetString(bytes));
                    string current = sb.ToString();
                    if (current.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)) return current;
                }
                else if (mode == 2) {
                    const string alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
                    int lenBits = version <= 9 ? 9 : 11;
                    int len = readBits(lenBits);
                    if (len <= 0) return null;
                    while (len >= 2) {
                        int pair = readBits(11);
                        if (pair < 0 || pair >= 45 * 45) return null;
                        sb.Append(alpha[pair / 45]); sb.Append(alpha[pair % 45]);
                        len -= 2;
                    }
                    if (len == 1) {
                        int single = readBits(6);
                        if (single < 0 || single >= 45) return null;
                        sb.Append(alpha[single]);
                    }
                }
                else if (mode == 1) {
                    int lenBits = version <= 9 ? 10 : 12;
                    int len = readBits(lenBits);
                    if (len <= 0) return null;
                    while (len >= 3) {
                        int v = readBits(10);
                        if (v < 0 || v >= 1000) return null;
                        sb.Append(v.ToString("D3"));
                        len -= 3;
                    }
                    if (len == 2) {
                        int v = readBits(7);
                        if (v < 0 || v >= 100) return null;
                        sb.Append(v.ToString("D2"));
                    }
                    else if (len == 1) {
                        int v = readBits(4);
                        if (v < 0 || v >= 10) return null;
                        sb.Append(v.ToString("D1"));
                    }
                }
                else { return null; }
            }
            return sb.Length > 0 ? sb.ToString() : null;
        }

        private static float Distance(PointF a, PointF b) {
            float dx = a.X - b.X, dy = a.Y - b.Y;
            return (float)Math.Sqrt(dx * dx + dy * dy);
        }

        private static int PopCount(int v) {
            int c = 0;
            while (v != 0) { c += v & 1; v >>= 1; }
            return c;
        }

        private static PointF RefineFinderCenter(bool[,] dark, int w, int h, PointF approx) {
            int cx = Math.Max(0, Math.Min(w - 1, (int)Math.Round(approx.X)));
            int cy = Math.Max(0, Math.Min(h - 1, (int)Math.Round(approx.Y)));
            if (!dark[cx, cy]) return approx;

            int left = cx, right = cx, top = cy, bottom = cy;
            while (left > 0 && dark[left - 1, cy]) left--;
            while (right < w - 1 && dark[right + 1, cy]) right++;
            while (top > 0 && dark[cx, top - 1]) top--;
            while (bottom < h - 1 && dark[cx, bottom + 1]) bottom++;
            return new PointF((left + right) / 2f, (top + bottom) / 2f);
        }
    }
    public sealed class ScreenCaptureOverlay : Form {
        private readonly Bitmap m_screenBmp;
        private Point m_start;
        private Rectangle m_selection;
        private bool m_dragging;

        private ScreenCaptureOverlay(Bitmap screenBmp, Rectangle virtualBounds) {
            m_screenBmp = screenBmp;
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            Bounds = virtualBounds;
            TopMost = true;
            DoubleBuffered = true;
            Cursor = Cursors.Cross;
            KeyPreview = true;
        }

        [DllImport("gdi32.dll")]
        private static extern int GetDeviceCaps(IntPtr hdc, int nIndex);

        public static Bitmap CaptureRegion() {
            Rectangle logicalBounds = SystemInformation.VirtualScreen;
            float scaleX = 1f, scaleY = 1f;
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) {
                IntPtr hdc = g.GetHdc();
                int physW = GetDeviceCaps(hdc, 118);
                int logW = GetDeviceCaps(hdc, 8);
                int physH = GetDeviceCaps(hdc, 117);
                int logH = GetDeviceCaps(hdc, 10);
                g.ReleaseHdc(hdc);
                if (logW > 0 && physW > 0) scaleX = (float)physW / logW;
                if (logH > 0 && physH > 0) scaleY = (float)physH / logH;
            }

            int fullW = (int)Math.Round(logicalBounds.Width * scaleX);
            int fullH = (int)Math.Round(logicalBounds.Height * scaleY);
            int fullX = (int)Math.Round(logicalBounds.X * scaleX);
            int fullY = (int)Math.Round(logicalBounds.Y * scaleY);

            Bitmap fullScreen = new Bitmap(fullW, fullH);
            using (Graphics g = Graphics.FromImage(fullScreen)) {
                g.CopyFromScreen(fullX, fullY, 0, 0, new Size(fullW, fullH));
            }

            using (var overlay = new ScreenCaptureOverlay(fullScreen, logicalBounds)) {
                if (overlay.ShowDialog() == DialogResult.OK) {
                    Rectangle sel = overlay.m_selection;
                    if (sel.Width > 5 && sel.Height > 5) {
                        Rectangle physSel = new Rectangle(
                            (int)Math.Round(sel.X * scaleX),
                            (int)Math.Round(sel.Y * scaleY),
                            (int)Math.Round(sel.Width * scaleX),
                            (int)Math.Round(sel.Height * scaleY));

                        Bitmap cropped = new Bitmap(physSel.Width, physSel.Height);
                        using (Graphics g = Graphics.FromImage(cropped)) {
                            g.DrawImage(fullScreen,
                                new Rectangle(0, 0, cropped.Width, cropped.Height),
                                physSel, GraphicsUnit.Pixel);
                        }
                        fullScreen.Dispose();
                        return cropped;
                    }
                }
            }

            fullScreen.Dispose();
            return null;
        }

        protected override void OnKeyDown(KeyEventArgs e) {
            if (e.KeyCode == Keys.Escape) { DialogResult = DialogResult.Cancel; Close(); }
            base.OnKeyDown(e);
        }

        protected override void OnMouseDown(MouseEventArgs e) {
            if (e.Button == MouseButtons.Left) {
                m_dragging = true;
                m_start = e.Location;
                m_selection = new Rectangle(e.Location, Size.Empty);
            }
            base.OnMouseDown(e);
        }

        protected override void OnMouseMove(MouseEventArgs e) {
            if (m_dragging) {
                int x = Math.Min(m_start.X, e.X);
                int y = Math.Min(m_start.Y, e.Y);
                int w = Math.Abs(m_start.X - e.X);
                int h = Math.Abs(m_start.Y - e.Y);
                m_selection = new Rectangle(x, y, w, h);
                Invalidate();
            }
            base.OnMouseMove(e);
        }

        protected override void OnMouseUp(MouseEventArgs e) {
            if (m_dragging) { m_dragging = false; DialogResult = DialogResult.OK; Close(); }
            base.OnMouseUp(e);
        }

        protected override void OnPaint(PaintEventArgs e) {
            e.Graphics.DrawImage(m_screenBmp, ClientRectangle);
            using (Brush dim = new SolidBrush(Color.FromArgb(110, 0, 0, 0))) {
                e.Graphics.FillRectangle(dim, ClientRectangle);
            }
            if (m_selection.Width > 0 && m_selection.Height > 0) {
                float sx = (float)m_screenBmp.Width / ClientSize.Width;
                float sy = (float)m_screenBmp.Height / ClientSize.Height;
                Rectangle srcRect = new Rectangle(
                    (int)Math.Round(m_selection.X * sx),
                    (int)Math.Round(m_selection.Y * sy),
                    (int)Math.Round(m_selection.Width * sx),
                    (int)Math.Round(m_selection.Height * sy));

                e.Graphics.DrawImage(m_screenBmp, m_selection, srcRect, GraphicsUnit.Pixel);
                using (Pen border = new Pen(Color.LimeGreen, 2)) {
                    e.Graphics.DrawRectangle(border, m_selection);
                }
            }
        }
    }
}
'@
}

function Invoke-VaultRekey {
    param(
        [Parameter(Mandatory)] [string]$CurrentPassword,
        [Parameter(Mandatory)] [string]$NewPassword
    )

    if ($script:vaultMode -eq "File") {
        [byte[]]$verifyKey = Get-DerivedKey -Password $CurrentPassword -Salt $script:vaultSalt
        $diff = 0
        for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($script:aesKey[$i] -bxor $verifyKey[$i]) }
        [Array]::Clear($verifyKey, 0, $verifyKey.Length)
        if ($diff -ne 0) { return $false }

        $newSalt = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($newSalt)
        $rng.Dispose()
        [byte[]]$newKey = Get-DerivedKey -Password $NewPassword -Salt $newSalt

        foreach ($g in $script:vaultStore.groups) {
            $g.name = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $g.name -Key $script:aesKey) -Key $newKey)
        }
        foreach ($e in $script:vaultStore.entries) {
            $e.title = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $e.title -Key $script:aesKey) -Key $newKey)
            $e.username = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $e.username -Key $script:aesKey) -Key $newKey)
			$e | Add-Member -NotePropertyName upn -NotePropertyValue (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $e.upn -Key $script:aesKey) -Key $newKey) -Force
            $e.password = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $e.password -Key $script:aesKey) -Key $newKey)
            $e.url = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $e.url -Key $script:aesKey) -Key $newKey)
            $e.totp = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $e.totp -Key $script:aesKey) -Key $newKey)
            $e.notes = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $e.notes -Key $script:aesKey) -Key $newKey)
            foreach ($h in $e.history) {
                $h.password = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $h.password -Key $script:aesKey) -Key $newKey)
            }
            foreach ($ef in $e.extra_fields) {
                $ef.name = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $ef.name -Key $script:aesKey) -Key $newKey)
                $ef.value = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $ef.value -Key $script:aesKey) -Key $newKey)
            }
            foreach ($att in $e.attachments) {
                $att.name = (Protect-FieldBox -PlainText (Unprotect-FieldBox -Box $att.name -Key $script:aesKey) -Key $newKey)
                [byte[]]$rawB = Unprotect-BytesBox -Box $att.data -Key $script:aesKey
                $att.data = (Protect-BytesBox -PlainBytes $rawB -Key $newKey)
                if ($rawB.Length -gt 0) { [Array]::Clear($rawB, 0, $rawB.Length) }
            }
        }

        Save-EncryptedBase64PfxFile -Cert $script:vaultCert -Password $NewPassword -AesKey $newKey -OutFile $CertPath
        [Array]::Clear($script:aesKey, 0, $script:aesKey.Length)
        $script:aesKey = $newKey
        $script:vaultSalt = $newSalt
        Save-EncryptedVaultFile

        if ($script:EnableWhfb -and (Test-WindowsHelloAvailable)) {
            Save-WhfbWrappedKey -AesKey $script:aesKey -MasterPassword $NewPassword -OutPath $script:WhfbKeyPath
        }
        else {
            Remove-WhfbWrappedKey -InPath $script:WhfbKeyPath
        }
        return $true
    }
	    # SQLite mode
    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "SELECT salt, verifier, ver_iv FROM meta WHERE id = 1;"
    $r = $cmd.ExecuteReader()
    if (-not $r.Read()) { $r.Close(); return $false }
    [byte[]]$curSalt = $r["salt"]; [byte[]]$curVer = $r["verifier"]; [byte[]]$curIv = $r["ver_iv"]
    $r.Close()

    [byte[]]$verifyKey = Get-DerivedKey -Password $CurrentPassword -Salt $curSalt
    $verified = $false
    try { if ((Unprotect-Secret -Cipher $curVer -IV $curIv -Key $verifyKey) -eq "VAULT_OK") { $verified = $true } } catch { }
    [Array]::Clear($verifyKey, 0, $verifyKey.Length)
    if (-not $verified) { return $false }

    $newSalt = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($newSalt)
    $rng.Dispose()
    [byte[]]$newKey = Get-DerivedKey -Password $NewPassword -Salt $newSalt
    $newVerEnc = Protect-Secret -PlainText "VAULT_OK" -Key $newKey

    $allEntries = @()
    $readCmd = $script:conn.CreateCommand()
    $readCmd.CommandText = "SELECT id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv FROM entries;"
    $er = $readCmd.ExecuteReader()
    while ($er.Read()) {
        $allEntries += [PSCustomObject]@{
            Id        = $er["id"]
            PlainTit  = Unprotect-Secret -Cipher ([byte[]]$er["title"]) -IV ([byte[]]$er["title_iv"]) -Key $script:aesKey
            PlainUsr  = Unprotect-Secret -Cipher ([byte[]]$er["username"]) -IV ([byte[]]$er["user_iv"]) -Key $script:aesKey
            PlainUpn  = if ($er["upn"] -is [DBNull] -or $er["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$er["upn"]) -IV ([byte[]]$er["upn_iv"]) -Key $script:aesKey }
            PlainPass = Unprotect-Secret -Cipher ([byte[]]$er["encrypted_password"]) -IV ([byte[]]$er["iv"]) -Key $script:aesKey
            PlainUrl  = if ($er["url"] -is [DBNull] -or $er["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$er["url"]) -IV ([byte[]]$er["url_iv"]) -Key $script:aesKey }
            PlainTotp = if ($er["totp_secret"] -is [DBNull] -or $er["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$er["totp_secret"]) -IV ([byte[]]$er["totp_iv"]) -Key $script:aesKey }
            PlainNote = Unprotect-Secret -Cipher ([byte[]]$er["notes"]) -IV ([byte[]]$er["notes_iv"]) -Key $script:aesKey
        }
    }
    $er.Close()

    $allGroups = @()
    $grpReadCmd = $script:conn.CreateCommand(); $grpReadCmd.CommandText = "SELECT id, name, name_iv FROM groups;"
    $gr = $grpReadCmd.ExecuteReader()
    while ($gr.Read()) { $allGroups += [PSCustomObject]@{ Id = $gr["id"]; PlainName = Unprotect-Secret -Cipher ([byte[]]$gr["name"]) -IV ([byte[]]$gr["name_iv"]) -Key $script:aesKey } }
    $gr.Close()

    $allHist = @()
    $histReadCmd = $script:conn.CreateCommand(); $histReadCmd.CommandText = "SELECT id, encrypted_password, iv FROM password_history;"
    $hr = $histReadCmd.ExecuteReader()
    while ($hr.Read()) { $allHist += [PSCustomObject]@{ Id = $hr["id"]; PlainPass = Unprotect-Secret -Cipher ([byte[]]$hr["encrypted_password"]) -IV ([byte[]]$hr["iv"]) -Key $script:aesKey } }
    $hr.Close()

    $allFields = @()
    $fldReadCmd = $script:conn.CreateCommand(); $fldReadCmd.CommandText = "SELECT id, field_name, name_iv, field_value, val_iv FROM entry_fields;"
    $fr = $fldReadCmd.ExecuteReader()
    while ($fr.Read()) { $allFields += [PSCustomObject]@{ Id = $fr["id"]; PlainName = Unprotect-Secret -Cipher ([byte[]]$fr["field_name"]) -IV ([byte[]]$fr["name_iv"]) -Key $script:aesKey; PlainVal = Unprotect-Secret -Cipher ([byte[]]$fr["field_value"]) -IV ([byte[]]$fr["val_iv"]) -Key $script:aesKey } }
    $fr.Close()

    $allAtts = @()
    $attReadCmd = $script:conn.CreateCommand(); $attReadCmd.CommandText = "SELECT id, file_name, name_iv, file_data, data_iv FROM entry_attachments;"
    $ar = $attReadCmd.ExecuteReader()
    while ($ar.Read()) { $allAtts += [PSCustomObject]@{ Id = $ar["id"]; PlainName = Unprotect-Secret -Cipher ([byte[]]$ar["file_name"]) -IV ([byte[]]$ar["name_iv"]) -Key $script:aesKey; PlainData = Unprotect-Bytes -Cipher ([byte[]]$ar["file_data"]) -IV ([byte[]]$ar["data_iv"]) -Key $script:aesKey } }
    $ar.Close()

    $tx = $script:conn.BeginTransaction()
    try {
        foreach ($item in $allEntries) {
            $encT = Protect-Secret -PlainText $item.PlainTit -Key $newKey; $encU = Protect-Secret -PlainText $item.PlainUsr -Key $newKey
            $encUpn = Protect-Secret -PlainText $item.PlainUpn -Key $newKey; $encP = Protect-Secret -PlainText $item.PlainPass -Key $newKey
            $encUrl = Protect-Secret -PlainText $item.PlainUrl -Key $newKey; $encTotp = Protect-Secret -PlainText $item.PlainTotp -Key $newKey; $encN = Protect-Secret -PlainText $item.PlainNote -Key $newKey
            $item.PlainTit = $null; $item.PlainUsr = $null; $item.PlainUpn = $null; $item.PlainPass = $null; $item.PlainUrl = $null; $item.PlainTotp = $null; $item.PlainNote = $null
            $updCmd = $script:conn.CreateCommand(); $updCmd.Transaction = $tx
            $updCmd.CommandText = "UPDATE entries SET title=@t, title_iv=@tiv, username=@u, user_iv=@uiv, upn=@upn, upn_iv=@upniv, encrypted_password=@p, iv=@piv, url=@url, url_iv=@urliv, totp_secret=@totp, totp_iv=@totpiv, notes=@n, notes_iv=@niv WHERE id=@id;"
            $updCmd.Parameters.AddWithValue("@t", $encT.Cipher) | Out-Null; $updCmd.Parameters.AddWithValue("@tiv", $encT.IV) | Out-Null
            $updCmd.Parameters.AddWithValue("@u", $encU.Cipher) | Out-Null; $updCmd.Parameters.AddWithValue("@uiv", $encU.IV) | Out-Null
            $updCmd.Parameters.AddWithValue("@upn", $encUpn.Cipher) | Out-Null; $updCmd.Parameters.AddWithValue("@upniv", $encUpn.IV) | Out-Null
            $updCmd.Parameters.AddWithValue("@p", $encP.Cipher) | Out-Null; $updCmd.Parameters.AddWithValue("@piv", $encP.IV) | Out-Null
            $updCmd.Parameters.AddWithValue("@url", $encUrl.Cipher) | Out-Null; $updCmd.Parameters.AddWithValue("@urliv", $encUrl.IV) | Out-Null
            $updCmd.Parameters.AddWithValue("@totp", $encTotp.Cipher) | Out-Null; $updCmd.Parameters.AddWithValue("@totpiv", $encTotp.IV) | Out-Null
            $updCmd.Parameters.AddWithValue("@n", $encN.Cipher) | Out-Null; $updCmd.Parameters.AddWithValue("@niv", $encN.IV) | Out-Null
            $updCmd.Parameters.AddWithValue("@id", $item.Id) | Out-Null
            $updCmd.ExecuteNonQuery() | Out-Null
        }
        foreach ($gItem in $allGroups) {
            $encG = Protect-Secret -PlainText $gItem.PlainName -Key $newKey; $gItem.PlainName = $null
            $gUpdCmd = $script:conn.CreateCommand(); $gUpdCmd.Transaction = $tx
            $gUpdCmd.CommandText = "UPDATE groups SET name=@n, name_iv=@niv WHERE id=@id;"
            $gUpdCmd.Parameters.AddWithValue("@n", $encG.Cipher) | Out-Null; $gUpdCmd.Parameters.AddWithValue("@niv", $encG.IV) | Out-Null; $gUpdCmd.Parameters.AddWithValue("@id", $gItem.Id) | Out-Null
            $gUpdCmd.ExecuteNonQuery() | Out-Null
        }
        foreach ($hItem in $allHist) {
            $encH = Protect-Secret -PlainText $hItem.PlainPass -Key $newKey; $hItem.PlainPass = $null
            $hUpdCmd = $script:conn.CreateCommand(); $hUpdCmd.Transaction = $tx
            $hUpdCmd.CommandText = "UPDATE password_history SET encrypted_password=@p, iv=@iv WHERE id=@id;"
            $hUpdCmd.Parameters.AddWithValue("@p", $encH.Cipher) | Out-Null; $hUpdCmd.Parameters.AddWithValue("@iv", $encH.IV) | Out-Null; $hUpdCmd.Parameters.AddWithValue("@id", $hItem.Id) | Out-Null
            $hUpdCmd.ExecuteNonQuery() | Out-Null
        }
        foreach ($fItem in $allFields) {
            $encFn = Protect-Secret -PlainText $fItem.PlainName -Key $newKey; $encFv = Protect-Secret -PlainText $fItem.PlainVal -Key $newKey
            $fItem.PlainName = $null; $fItem.PlainVal = $null
            $fUpdCmd = $script:conn.CreateCommand(); $fUpdCmd.Transaction = $tx
            $fUpdCmd.CommandText = "UPDATE entry_fields SET field_name=@fn, name_iv=@niv, field_value=@fv, val_iv=@viv WHERE id=@id;"
            $fUpdCmd.Parameters.AddWithValue("@fn", $encFn.Cipher) | Out-Null; $fUpdCmd.Parameters.AddWithValue("@niv", $encFn.IV) | Out-Null
            $fUpdCmd.Parameters.AddWithValue("@fv", $encFv.Cipher) | Out-Null; $fUpdCmd.Parameters.AddWithValue("@viv", $encFv.IV) | Out-Null; $fUpdCmd.Parameters.AddWithValue("@id", $fItem.Id) | Out-Null
            $fUpdCmd.ExecuteNonQuery() | Out-Null
        }
        foreach ($aItem in $allAtts) {
            $encAn = Protect-Secret -PlainText $aItem.PlainName -Key $newKey; $encAd = Protect-Bytes -PlainBytes $aItem.PlainData -Key $newKey
            $aItem.PlainName = $null; if ($null -ne $aItem.PlainData) { [Array]::Clear($aItem.PlainData, 0, $aItem.PlainData.Length); $aItem.PlainData = $null }
            $aUpdCmd = $script:conn.CreateCommand(); $aUpdCmd.Transaction = $tx
            $aUpdCmd.CommandText = "UPDATE entry_attachments SET file_name=@fn, name_iv=@niv, file_data=@fd, data_iv=@div WHERE id=@id;"
            $aUpdCmd.Parameters.AddWithValue("@fn", $encAn.Cipher) | Out-Null; $aUpdCmd.Parameters.AddWithValue("@niv", $encAn.IV) | Out-Null
            $aUpdCmd.Parameters.AddWithValue("@fd", $encAd.Cipher) | Out-Null; $aUpdCmd.Parameters.AddWithValue("@div", $encAd.IV) | Out-Null; $aUpdCmd.Parameters.AddWithValue("@id", $aItem.Id) | Out-Null
            $aUpdCmd.ExecuteNonQuery() | Out-Null
        }

        $metaCmd = $script:conn.CreateCommand(); $metaCmd.Transaction = $tx
        $metaCmd.CommandText = "UPDATE meta SET salt=@salt, verifier=@ver, ver_iv=@iv WHERE id=1;"
        $metaCmd.Parameters.AddWithValue("@salt", $newSalt) | Out-Null; $metaCmd.Parameters.AddWithValue("@ver", $newVerEnc.Cipher) | Out-Null; $metaCmd.Parameters.AddWithValue("@iv", $newVerEnc.IV) | Out-Null
        $metaCmd.ExecuteNonQuery() | Out-Null

        Save-EncryptedBase64PfxFile -Cert $script:vaultCert -Password $NewPassword -AesKey $newKey -OutFile $CertPath
        $tx.Commit()

        [Array]::Clear($script:aesKey, 0, $script:aesKey.Length)
        $script:aesKey = $newKey

        if ($script:EnableWhfb -and (Test-WindowsHelloAvailable)) {
            Save-WhfbWrappedKey -AesKey $script:aesKey -MasterPassword $NewPassword -OutPath $script:WhfbKeyPath
        }
		else {
			Remove-WhfbWrappedKey -InPath $script:WhfbKeyPath
		}
			$vacCmd = $script:conn.CreateCommand(); $vacCmd.CommandText = "VACUUM;"; $vacCmd.ExecuteNonQuery() | Out-Null
			return $true
		}
	catch {
		$tx.Rollback()
		[Array]::Clear($newKey, 0, $newKey.Length)
		throw
	}
}

function Show-TotpQrDialog {
    param([string]$Title, [string]$Account, [string]$RawSecret)
    if ([string]::IsNullOrWhiteSpace($RawSecret)) { return }

    $uri = if ($RawSecret.Trim() -match '^otpauth://') {
        $RawSecret.Trim()
    }
    else {
        $cleanSec = ($RawSecret.ToUpper() -replace '[^A-Z2-7]', '')
        $lbl = [Uri]::EscapeDataString($(if ($Account) { $Account } else { $Title }))
        $iss = [Uri]::EscapeDataString($(if ($Title) { $Title } else { "MiniPass" }))
        "otpauth://totp/${iss}:${lbl}?secret=${cleanSec}&issuer=${iss}"
    }

    try { $qrBmp = [MiniPass.QrEncoder]::Render($uri, 6) }
    catch {
        [System.Windows.Forms.MessageBox]::Show("Unable to render QR code: $($PSItem.Exception.Message)", "2FA QR Error", "OK", "Warning") | Out-Null
        return
    }

    $t = Get-Theme
    $qf = New-Object System.Windows.Forms.Form
    $qf.Text = "2FA Setup QR Code - $Title"
    $qf.Size = New-Object System.Drawing.Size(340, 395)
    $qf.StartPosition = "CenterParent"
    $qf.FormBorderStyle = "FixedDialog"
    $qf.MaximizeBox = $false; $qf.MinimizeBox = $false
    $qf.BackColor = $t.Bg; $qf.ForeColor = $t.Text; $qf.Font = $uiFont

    $pic = New-Object System.Windows.Forms.PictureBox
    $pic.Location = "35,20"; $pic.Size = "254,254"
    $pic.SizeMode = "Zoom"; $pic.Image = $qrBmp
    $qf.Controls.Add($pic)

    $lblHint = New-Object System.Windows.Forms.Label
    $lblHint.Text = "Scan with Google / Microsoft Authenticator`n(Generated 100% offline in memory)"
    $lblHint.Location = "16,282"; $lblHint.Size = "292,34"
    $lblHint.TextAlign = "MiddleCenter"; $lblHint.Font = $uiSmallFont; $lblHint.ForeColor = $t.Muted
    $qf.Controls.Add($lblHint)

    $btnClose = New-Object System.Windows.Forms.Button
    $btnClose.Text = "Close"; $btnClose.Location = "120,322"; $btnClose.Size = "84,30"; $btnClose.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnClose -Role "Primary"
    $qf.Controls.Add($btnClose); $qf.CancelButton = $btnClose

    [void]$qf.ShowDialog()
    $qrBmp.Dispose()
    $qf.Dispose()
}

$showTotpPopupAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = $selectedRow.Cells["Title"].Value
    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        $secretVal = if ($null -ne $ent) { Unprotect-FieldBox -Box $ent.totp -Key $script:aesKey } else { "" }
        if ([string]::IsNullOrWhiteSpace($secretVal)) {
            $statusLabel.Text = "No 2FA secret configured for '$title'."
        }
        else {
            Show-TotpPopup -EntryTitle $title -Base32Secret $secretVal
        }
        $secretVal = $null
        return
    }
    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "SELECT totp_secret, totp_iv FROM entries WHERE id = @id;"
    $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
    $r = $cmd.ExecuteReader()
    if ($r.Read()) {
        $secretVal = if ($r["totp_secret"] -is [DBNull] -or $r["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["totp_secret"]) -IV ([byte[]]$r["totp_iv"]) -Key $script:aesKey }
        $r.Close()
        if ([string]::IsNullOrWhiteSpace($secretVal)) {
            $statusLabel.Text = "No 2FA secret configured for '$title'."
        }
        else {
            Show-TotpPopup -EntryTitle $title -Base32Secret $secretVal
        }
        $secretVal = $null
    }
    else {
        $r.Close()
    }
}
$copyUrlAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = $selectedRow.Cells["Title"].Value
    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        $urlVal = if ($null -ne $ent) { Unprotect-FieldBox -Box $ent.url -Key $script:aesKey } else { "" }
        if ([string]::IsNullOrEmpty($urlVal)) {
            $statusLabel.Text = "No URL stored for '$title'."
        }
        else {
            [System.Windows.Forms.Clipboard]::SetText($urlVal)
            Start-ClipboardCountdown -MessagePrefix "Copied URL for '$title'"
        }
        $urlVal = $null
        return
    }
    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "SELECT url, url_iv FROM entries WHERE id = @id;"
    $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
    $r = $cmd.ExecuteReader()
    if ($r.Read()) {
        $urlVal = if ($r["url"] -is [DBNull] -or $r["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["url"]) -IV ([byte[]]$r["url_iv"]) -Key $script:aesKey }
        if ([string]::IsNullOrEmpty($urlVal)) {
            $statusLabel.Text = "No URL stored for '$title'."
        }
        else {
            [System.Windows.Forms.Clipboard]::SetText($urlVal)
            Start-ClipboardCountdown -MessagePrefix "Copied URL for '$title'"
        }
        $urlVal = $null
    }
    $r.Close()
}
$openUrlAction = {
    if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = $selectedRow.Cells["Title"].Value
    $urlVal = ""
    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        if ($null -ne $ent) { $urlVal = Unprotect-FieldBox -Box $ent.url -Key $script:aesKey }
    }
    else {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "SELECT url, url_iv FROM entries WHERE id = @id;"
        $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
        $r = $cmd.ExecuteReader()
        if ($r.Read()) {
            $urlVal = if ($r["url"] -is [DBNull] -or $r["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["url"]) -IV ([byte[]]$r["url_iv"]) -Key $script:aesKey }
        }
        $r.Close()
    }
    if ([string]::IsNullOrWhiteSpace($urlVal)) {
        $statusLabel.Text = "No URL stored for '$title'."
        return
    }
    $targetUrl = $urlVal.Trim()
    if ($targetUrl -notmatch '^[a-zA-Z][a-zA-Z0-9+-.]*://') {
        $targetUrl = "https://$targetUrl"
    }
    $uriObj = $null
    if ([Uri]::TryCreate($targetUrl, [UriKind]::Absolute, [ref]$uriObj) -and ($uriObj.Scheme -eq "http" -or $uriObj.Scheme -eq "https")) {
        Start-Process $uriObj.AbsoluteUri
        $statusLabel.Text = "Opened $($uriObj.AbsoluteUri) in default browser."
    }
    else {
        [System.Windows.Forms.MessageBox]::Show("Invalid URL format: $urlVal", "Invalid URL", "OK", "Warning") | Out-Null
    }
}
$permanentlyDeleteEntryById = {
    param([int]$EntryId)
    if ($script:vaultMode -eq "File") {
        for ($i = $script:vaultStore.entries.Count - 1; $i -ge 0; $i--) {
            if ([int]$script:vaultStore.entries[$i].id -eq $EntryId) {
                $script:vaultStore.entries.RemoveAt($i)
                break
            }
        }
        Save-EncryptedVaultFile
        return
    }

    $cmd = $script:conn.CreateCommand()
    $cmd.CommandText = "DELETE FROM entries WHERE id = @id;"
    $cmd.Parameters.AddWithValue("@id", $EntryId) | Out-Null
    $cmd.ExecuteNonQuery() | Out-Null

    $delHistCmd = $script:conn.CreateCommand()
    $delHistCmd.CommandText = "DELETE FROM password_history WHERE entry_id = @id;"
    $delHistCmd.Parameters.AddWithValue("@id", $EntryId) | Out-Null
    $delHistCmd.ExecuteNonQuery() | Out-Null

    $delFieldsCmd = $script:conn.CreateCommand()
    $delFieldsCmd.CommandText = "DELETE FROM entry_fields WHERE entry_id = @id;"
    $delFieldsCmd.Parameters.AddWithValue("@id", $EntryId) | Out-Null
    $delFieldsCmd.ExecuteNonQuery() | Out-Null

    $delAttCmd = $script:conn.CreateCommand()
    $delAttCmd.CommandText = "DELETE FROM entry_attachments WHERE entry_id = @id;"
    $delAttCmd.Parameters.AddWithValue("@id", $EntryId) | Out-Null
    $delAttCmd.ExecuteNonQuery() | Out-Null
}

$deleteEntryAction = {
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = [string]$selectedRow.Cells["Title"].Value
    $inTrash = ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3)

    if ($inTrash) {
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Permanently delete '$title'?`nThis cannot be undone.",
            "Confirm Permanent Delete",
            "YesNo",
            "Warning"
        )
        if ($confirm -eq "Yes") {
            & $permanentlyDeleteEntryById $id
            Update-Grid -Filter $txtSearch.Text
            $statusLabel.Text = "Permanently deleted '$title'."
        }
    }
    else {
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Move '$title' to the Recycle Bin?",
            "Move to Recycle Bin",
            "YesNo",
            "Question"
        )
        if ($confirm -eq "Yes") {
            if ($script:vaultMode -eq "File") {
                $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
                if ($null -ne $ent) {
                    $ent.deleted_at = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss")
                    Save-EncryptedVaultFile
                }
            }
            else {
                $cmd = $script:conn.CreateCommand()
                $cmd.CommandText = "UPDATE entries SET deleted_at = CURRENT_TIMESTAMP WHERE id = @id;"
                $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
                $cmd.ExecuteNonQuery() | Out-Null
            }
            Update-Grid -Filter $txtSearch.Text
            $statusLabel.Text = "Moved '$title' to Recycle Bin."
        }
    }
}

$restoreEntryAction = {
    if ($grid.SelectedRows.Count -eq 0) { return }
    $selectedRow = $grid.SelectedRows.Item(0)
    $id = [int]$selectedRow.Cells["ID"].Value
    $title = [string]$selectedRow.Cells["Title"].Value

    if ($script:vaultMode -eq "File") {
        $ent = $script:vaultStore.entries | Where-Object { [int]$PSItem.id -eq $id } | Select-Object -First 1
        if ($null -ne $ent) {
            $ent.deleted_at = $null
            Save-EncryptedVaultFile
        }
    }
    else {
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "UPDATE entries SET deleted_at = NULL WHERE id = @id;"
        $cmd.Parameters.AddWithValue("@id", $id) | Out-Null
        $cmd.ExecuteNonQuery() | Out-Null
    }

    Update-Grid -Filter $txtSearch.Text
    $statusLabel.Text = "Restored '$title' from Recycle Bin."
}
$emptyRecycleBinAction = {
    $trashIds = New-Object System.Collections.Generic.List[int]
    if ($script:vaultMode -eq "File") {
        foreach ($ent in $script:vaultStore.entries) {
            if (-not [string]::IsNullOrWhiteSpace([string]$ent.deleted_at)) {
                $trashIds.Add([int]$ent.id)
            }
        }
    }
    else {
        $cntCmd = $script:conn.CreateCommand()
        $cntCmd.CommandText = "SELECT id FROM entries WHERE deleted_at IS NOT NULL AND deleted_at <> '';"
        $r = $cntCmd.ExecuteReader()
        while ($r.Read()) { $trashIds.Add([int]$r["id"]) }
        $r.Close()
    }

    if ($trashIds.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("The Recycle Bin is already empty.", "Recycle Bin", "OK", "Information") | Out-Null
        return
    }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Permanently delete all $($trashIds.Count) entries in the Recycle Bin?`nThis cannot be undone.",
        "Empty Recycle Bin",
        "YesNo",
        "Warning"
    )
    if ($confirm -ne "Yes") { return }

    if ($script:vaultMode -eq "File") {
        for ($i = $script:vaultStore.entries.Count - 1; $i -ge 0; $i--) {
            if (-not [string]::IsNullOrWhiteSpace([string]$script:vaultStore.entries[$i].deleted_at)) {
                $script:vaultStore.entries.RemoveAt($i)
            }
        }
        Save-EncryptedVaultFile
    }
    else {
        foreach ($tid in $trashIds) {
            & $permanentlyDeleteEntryById $tid
        }
    }

    Update-Grid -Filter $txtSearch.Text
    $statusLabel.Text = "Emptied Recycle Bin ($($trashIds.Count) entries permanently deleted)."
}

$switchVaultAction = {
    $picked = Select-VaultFileDialog
    if ([string]::IsNullOrWhiteSpace($picked) -or $picked -eq $VaultPath) { return }
    $prevVault = $VaultPath
    $prevCert = $CertPath
    $prevKey = $script:aesKey
    $prevVcert = $script:vaultCert
    $prevMode = $script:vaultMode
    $prevStore = $script:vaultStore
    $prevSalt = $script:vaultSalt

    $script:VaultPath = $picked
    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($picked)
    $parentDir = Split-Path -Path $picked -Parent
    $script:CertPath = Join-Path (Join-Path $parentDir "certs") "${baseName}_cert.pfx.b64"
	$script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($script:CertPath, ".whfb")
    $newIsNew = Initialize-VaultDatabase -TargetVaultPath $VaultPath
    $script:aesKey = $null
    $script:vaultCert = $null
    $null = Show-VaultUnlockDialog -CreatingNew $newIsNew -AllowSwitch $false
    if ($null -ne $script:aesKey) {
        if ($prevVcert) { $prevVcert.Dispose() }
        if ($prevKey) { [Array]::Clear($prevKey, 0, $prevKey.Length) }
        Save-AppConfig
        $mainForm.Text = "MiniPass Vault - $VaultPath"
        $lblVaultBadge.Text = "$(Split-Path $VaultPath -Leaf)"
        Update-GroupTree -SelectGroupId $null
        $null = Invoke-AutoPurgeTrash
        Update-Grid -Filter $txtSearch.Text
        & $updateInspector
        $statusLabel.Text = "Switched to vault: $VaultPath"
    }
    else {
        $script:VaultPath = $prevVault
        $script:CertPath = $prevCert
		$script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($script:CertPath, ".whfb")
        $script:vaultMode = $prevMode
        if ($prevMode -eq "SQLite") {
            $null = Initialize-VaultDatabase -TargetVaultPath $VaultPath
        }
        else {
            $script:vaultStore = $prevStore
            $script:vaultSalt = $prevSalt
        }
        $script:aesKey = $prevKey
        $script:vaultCert = $prevVcert
        $statusLabel.Text = "Vault switch cancelled."
    }
}

$migrateS3dbToVaultAction = {
    Ensure-SqliteLoaded
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = "Select Source SQLite Vault (.s3db) to Migrate"
    $ofd.Filter = "SQLite Vault (*.s3db)|*.s3db"
    if ($ofd.ShowDialog() -ne "OK") { return }

    $srcPass = Show-TextPromptDialog -Title "Source Vault Password" -LabelText "Enter Master Password for '$(Split-Path $ofd.FileName -Leaf)':" -IsPassword $true
    if ([string]::IsNullOrWhiteSpace($srcPass)) { return }

    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Title = "Save Migrated Encrypted File Vault (.vault)"
    $sfd.Filter = "Encrypted File Vault (*.vault)|*.vault"
    $sfd.FileName = "$([System.IO.Path]::GetFileNameWithoutExtension($ofd.FileName)).vault"
    if ($sfd.ShowDialog() -ne "OK") { $srcPass = $null; return }

    $srcConn = New-Object System.Data.SQLite.SQLiteConnection("Data Source=$($ofd.FileName);Version=3;Pooling=False;")
    [byte[]]$srcKey = $null
    [byte[]]$newKey = $null
    $activeReader = $null

    try {
        $srcConn.Open()
        $mCmd = $srcConn.CreateCommand()
        $mCmd.CommandText = "SELECT salt, verifier, ver_iv FROM meta WHERE id = 1;"
        $activeReader = $mCmd.ExecuteReader()
        if (-not $activeReader.Read()) { throw "Invalid SQLite vault metadata." }
        [byte[]]$srcSalt = $activeReader["salt"]
        [byte[]]$srcVer = $activeReader["verifier"]
        [byte[]]$srcIv = $activeReader["ver_iv"]
        $activeReader.Close(); $activeReader = $null

        $srcKey = Get-DerivedKey -Password $srcPass -Salt $srcSalt
        if ((Unprotect-Secret -Cipher $srcVer -IV $srcIv -Key $srcKey) -ne "VAULT_OK") {
            throw "Incorrect Master Password for source .s3db vault."
        }

        $newSalt = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($newSalt); $rng.Dispose()
        $newKey = Get-DerivedKey -Password $srcPass -Salt $newSalt

        $grpList = New-Object System.Collections.Generic.List[object]
        $maxGid = 0
        $gCmd = $srcConn.CreateCommand()
        $gCmd.CommandText = "SELECT id, parent_id, name, name_iv, COALESCE(sort_order, id) AS sort_order FROM groups;"
        $activeReader = $gCmd.ExecuteReader()
        while ($activeReader.Read()) {
            $gid = [int]$activeReader["id"]
            if ($gid -gt $maxGid) { $maxGid = $gid }
            $plainName = Unprotect-Secret -Cipher ([byte[]]$activeReader["name"]) -IV ([byte[]]$activeReader["name_iv"]) -Key $srcKey
            $grpList.Add([PSCustomObject]@{
                    id         = $gid
                    parent_id  = if ($activeReader["parent_id"] -is [DBNull]) { $null } else { [int]$activeReader["parent_id"] }
                    name       = (Protect-FieldBox -PlainText $plainName -Key $newKey)
                    sort_order = [int]$activeReader["sort_order"]
                })
        }
        $activeReader.Close(); $activeReader = $null
        $histMap = @{}; $fldMap = @{}; $attMap = @{}
        $hCmd = $srcConn.CreateCommand(); $hCmd.CommandText = "SELECT entry_id, encrypted_password, iv, changed_at FROM password_history ORDER BY id ASC;"
        $activeReader = $hCmd.ExecuteReader()
        while ($activeReader.Read()) {
            $eid = [int]$activeReader["entry_id"]
            if (-not $histMap.ContainsKey($eid)) { $histMap[$eid] = New-Object System.Collections.Generic.List[object] }
            $pOld = Unprotect-Secret -Cipher ([byte[]]$activeReader["encrypted_password"]) -IV ([byte[]]$activeReader["iv"]) -Key $srcKey
            $histMap[$eid].Add([PSCustomObject]@{ password = (Protect-FieldBox -PlainText $pOld -Key $newKey); changed_at = [string]$activeReader["changed_at"] })
            $pOld = $null
        }
        $activeReader.Close(); $activeReader = $null

        $fCmd = $srcConn.CreateCommand(); $fCmd.CommandText = "SELECT entry_id, field_name, name_iv, field_value, val_iv FROM entry_fields ORDER BY id ASC;"
        $activeReader = $fCmd.ExecuteReader()
        while ($activeReader.Read()) {
            $eid = [int]$activeReader["entry_id"]
            if (-not $fldMap.ContainsKey($eid)) { $fldMap[$eid] = New-Object System.Collections.Generic.List[object] }
            $fn = Unprotect-Secret -Cipher ([byte[]]$activeReader["field_name"]) -IV ([byte[]]$activeReader["name_iv"]) -Key $srcKey
            $fv = Unprotect-Secret -Cipher ([byte[]]$activeReader["field_value"]) -IV ([byte[]]$activeReader["val_iv"]) -Key $srcKey
            $fldMap[$eid].Add([PSCustomObject]@{ name = (Protect-FieldBox -PlainText $fn -Key $newKey); value = (Protect-FieldBox -PlainText $fv -Key $newKey) })
            $fv = $null
        }
        $activeReader.Close(); $activeReader = $null

        $aCmd = $srcConn.CreateCommand(); $aCmd.CommandText = "SELECT entry_id, file_name, name_iv, file_data, data_iv FROM entry_attachments ORDER BY id ASC;"
        $activeReader = $aCmd.ExecuteReader()
        while ($activeReader.Read()) {
            $eid = [int]$activeReader["entry_id"]
            if (-not $attMap.ContainsKey($eid)) { $attMap[$eid] = New-Object System.Collections.Generic.List[object] }
            $an = Unprotect-Secret -Cipher ([byte[]]$activeReader["file_name"]) -IV ([byte[]]$activeReader["name_iv"]) -Key $srcKey
            [byte[]]$ab = Unprotect-Bytes -Cipher ([byte[]]$activeReader["file_data"]) -IV ([byte[]]$activeReader["data_iv"]) -Key $srcKey
            try {
                $attMap[$eid].Add([PSCustomObject]@{ name = (Protect-FieldBox -PlainText $an -Key $newKey); data = (Protect-BytesBox -PlainBytes $ab -Key $newKey) })
            }
            finally {
                if ($ab.Length -gt 0) { [Array]::Clear($ab, 0, $ab.Length) }
            }
        }
        $activeReader.Close(); $activeReader = $null

        $colChk = $srcConn.CreateCommand(); $colChk.CommandText = "PRAGMA table_info(entries);"
        $cr = $colChk.ExecuteReader(); $hasUpnCol = $false
        while ($cr.Read()) { if ([string]$cr["name"] -eq "upn") { $hasUpnCol = $true } }
        $cr.Close()

        $upnSelect = if ($hasUpnCol) { "upn, upn_iv," } else { "" }
        $entList = New-Object System.Collections.Generic.List[object]
        $maxEid = 0
        $eCmd = $srcConn.CreateCommand()
        $eCmd.CommandText = "SELECT id, group_id, title, title_iv, username, user_iv, $upnSelect encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv, updated_at, COALESCE(is_pinned, 0) AS is_pinned, deleted_at FROM entries;"
        $activeReader = $eCmd.ExecuteReader()
        while ($activeReader.Read()) {
            $eid = [int]$activeReader["id"]
            if ($eid -gt $maxEid) { $maxEid = $eid }
            $pTit = Unprotect-Secret -Cipher ([byte[]]$activeReader["title"]) -IV ([byte[]]$activeReader["title_iv"]) -Key $srcKey
            $pUsr = Unprotect-Secret -Cipher ([byte[]]$activeReader["username"]) -IV ([byte[]]$activeReader["user_iv"]) -Key $srcKey
            $pUpn = if (-not $hasUpnCol -or $activeReader["upn"] -is [DBNull] -or $activeReader["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["upn"]) -IV ([byte[]]$activeReader["upn_iv"]) -Key $srcKey }
            $pPwd = Unprotect-Secret -Cipher ([byte[]]$activeReader["encrypted_password"]) -IV ([byte[]]$activeReader["iv"]) -Key $srcKey
            $pUrl = if ($activeReader["url"] -is [DBNull] -or $activeReader["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["url"]) -IV ([byte[]]$activeReader["url_iv"]) -Key $srcKey }
            $pOtp = if ($activeReader["totp_secret"] -is [DBNull] -or $activeReader["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["totp_secret"]) -IV ([byte[]]$activeReader["totp_iv"]) -Key $srcKey }
            $pNot = Unprotect-Secret -Cipher ([byte[]]$activeReader["notes"]) -IV ([byte[]]$activeReader["notes_iv"]) -Key $srcKey
            $entList.Add([PSCustomObject]@{
                    id           = $eid
                    group_id     = if ($activeReader["group_id"] -is [DBNull]) { $null } else { [int]$activeReader["group_id"] }
                    title        = (Protect-FieldBox -PlainText $pTit -Key $newKey)
                    username     = (Protect-FieldBox -PlainText $pUsr -Key $newKey)
                    upn          = (Protect-FieldBox -PlainText $pUpn -Key $newKey)
                    password     = (Protect-FieldBox -PlainText $pPwd -Key $newKey)
                    url          = (Protect-FieldBox -PlainText $pUrl -Key $newKey)
                    totp         = (Protect-FieldBox -PlainText $pOtp -Key $newKey)
                    notes        = (Protect-FieldBox -PlainText $pNot -Key $newKey)
                    updated_at   = [string]$activeReader["updated_at"]
                    is_pinned    = [int]$activeReader["is_pinned"]
                    deleted_at   = if ($activeReader["deleted_at"] -is [DBNull]) { $null } else { [string]$activeReader["deleted_at"] }
                    history      = if ($histMap.ContainsKey($eid)) { @($histMap[$eid]) } else { @() }
                    extra_fields = if ($fldMap.ContainsKey($eid)) { @($fldMap[$eid]) } else { @() }
                    attachments  = if ($attMap.ContainsKey($eid)) { @($attMap[$eid]) } else { @() }
                })
            $pUsr = $null; $pUpn = $null; $pPwd = $null; $pOtp = $null; $pNot = $null
        }
        $activeReader.Close(); $activeReader = $null

        $migratedStore = [PSCustomObject]@{
            nextGroupId = ($maxGid + 1)
            nextEntryId = ($maxEid + 1)
            groups      = $grpList
            entries     = $entList
        }
        Write-DualEncryptedVaultFile -TargetPath $sfd.FileName -StoreObj $migratedStore -Key $newKey -Salt $newSalt

        $openNow = [System.Windows.Forms.MessageBox]::Show(
            "Migrated $($entList.Count) entries and $($grpList.Count) groups to:`n$($sfd.FileName)`n`nSwitch to the new .vault file now?",
            "Migration Complete",
            "YesNo",
            "Information"
        )
        if ($openNow -eq "Yes") {
            $script:VaultPath = $sfd.FileName
            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($sfd.FileName)
            $parentDir = Split-Path -Path $sfd.FileName -Parent
            $script:CertPath = Join-Path (Join-Path $parentDir "certs") "${baseName}_cert.pfx.b64"
            $script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($script:CertPath, ".whfb")
            $null = Initialize-VaultDatabase -TargetVaultPath $VaultPath
            $null = Open-EncryptedVaultFile -TargetPath $VaultPath -Password $srcPass
            $script:vaultCert = New-AndSaveEncryptedPfx -Password $srcPass -AesKey $script:aesKey -OutFile $CertPath
            if ($script:EnableWhfb -and (Test-WindowsHelloAvailable)) {
                Save-WhfbWrappedKey -AesKey $script:aesKey -MasterPassword $srcPass -OutPath $script:WhfbKeyPath
            }
            Save-AppConfig
            $mainForm.Text = "MiniPass Vault - $VaultPath"
            $lblVaultBadge.Text = "$(Split-Path $VaultPath -Leaf)"
            Update-GroupTree -SelectGroupId $null
            Update-Grid -Filter $txtSearch.Text
            & $updateInspector
            $statusLabel.Text = "Migrated and switched to vault: $VaultPath"
        }
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show("Migration failed: $($PSItem.Exception.Message)", "Migration Error", "OK", "Error") | Out-Null
    }
    finally {
        $srcPass = $null
        if ($null -ne $srcKey) { [Array]::Clear($srcKey, 0, $srcKey.Length); $srcKey = $null }
        if ($null -ne $newKey) { [Array]::Clear($newKey, 0, $newKey.Length); $newKey = $null }
        if ($null -ne $activeReader) { try { $activeReader.Close() } catch { } }
        if ($srcConn) { try { $srcConn.Close(); $srcConn.Dispose() } catch { } }
        if ($script:sqliteLoaded) { [System.Data.SQLite.SQLiteConnection]::ClearAllPools() }
        [System.GC]::Collect()
    }
}

$gridMenu.Add_Opening({
        param($sender, $e)
        $inTrash = ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3)
        $selCount = $grid.SelectedRows.Count

        foreach ($item in $gridMenu.Items) {
            $item.Visible = $false
        }

        if ($selCount -eq 0) {
            if ($inTrash) {
                $e.Cancel = $true
                return
            }
            $miGridAdd.Visible = $true
            $gridMenu.PerformLayout()
            return
        }

        if ($selCount -gt 1) {
            $miGridAdd.Visible         = (-not $inTrash)
            $miGridBulkStar.Visible    = (-not $inTrash)
            $miGridBulkUnstar.Visible  = (-not $inTrash)
            $miGridBulkRestore.Visible = $inTrash
            $miGridBulkRestore.Text    = "Bulk Restore ($selCount Selected)"
            $miGridBulkMove.Visible    = $true
            $miGridBulkDel.Visible     = $true
            $miGridBulkDel.Text        = if ($inTrash) { "Delete Permanently ($selCount Selected)" } else { "Move to Recycle Bin ($selCount Selected)" }
            $gridMenu.PerformLayout()
            return
        }

        if ($inTrash) {
            $miGridRestore.Visible = $true
            $miGridSep2.Visible    = $true
            $miGridDelete.Visible  = $true
            $miGridDelete.Text     = "Delete Permanently"
            $gridMenu.PerformLayout()
            return
        }

        $miGridAdd.Visible      = $true
        $miGridView.Visible     = $true
        $miGridEdit.Visible     = $true
        $miGridPin.Visible      = $true
        $miGridDup.Visible      = $true
        $miGridSep1.Visible     = $true
        $miGridCopyUser.Visible = $true
		$miGridCopyUpn.Visible  = $true
        $miGridCopyPass.Visible = $true
        $miGridCopyTotp.Visible = $true
        $miGridShowTotp.Visible = $true
        $miGridCopyUrl.Visible  = $true
        $miGridOpenUrl.Visible  = $true
        $miGridSep2.Visible     = $true
        $miGridDelete.Visible   = $true
        $miGridDelete.Text      = "Move to Recycle Bin"
        $gridMenu.PerformLayout()
    })


$miGridEdit.Add_Click($editSelectedEntryAction)
$miGridDup.Add_Click($duplicateEntryAction)
$miGridCopyUser.Add_Click($copyUsernameAction)
$miGridCopyUpn.Add_Click($copyUpnAction)
$miGridCopyPass.Add_Click($copyPasswordAction)
$miGridCopyTotp.Add_Click($copyTotpAction)
$miGridShowTotp.Add_Click($showTotpPopupAction)
$miGridCopyUrl.Add_Click($copyUrlAction)
$miGridOpenUrl.Add_Click($openUrlAction)
$miGridDelete.Add_Click($deleteEntryAction)
$miEditView.Add_Click($quickViewAction)
$miEditPin.Add_Click($togglePinAction)
$miGridView.Add_Click($quickViewAction)
$miGridPin.Add_Click($togglePinAction)
$treeGroups.Add_AfterSelect({
        param($sender, $e)
        $script:selectedGroupId = $e.Node.Tag
        Update-Grid -Filter $txtSearch.Text
        $grpTitle = Get-GroupFullPath -GroupId $script:selectedGroupId
        if ([string]::IsNullOrWhiteSpace($txtSearch.Text)) {
            $statusLabel.Text = "Viewing group: $grpTitle"
        }
    })
$treeGroups.Add_NodeMouseClick({
        param($sender, $e)
        if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
            $treeGroups.SelectedNode = $e.Node
            $script:selectedGroupId = $e.Node.Tag
        }
    })
$treeMenu.Add_Opening({
        $isTrash = ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3)
        $isVirtual = ($null -eq $script:selectedGroupId -or [int]$script:selectedGroupId -lt 0)

        $miAddEntry.Visible = -not $isTrash
        $miTreeSep1.Visible = -not $isTrash
        $miAddRootGrp.Visible = -not $isTrash
        $miAddSubGrp.Visible = -not $isTrash
        $miRenameGrp.Visible = -not $isTrash
        $miDeleteGrp.Visible = -not $isTrash
        $miTreeMoveSep.Visible = -not $isTrash
        $miTreeMoveUp.Visible = -not $isTrash
        $miTreeMoveDown.Visible = -not $isTrash
        $miTreeSep2.Visible = $false

        $miAddSubGrp.Enabled = -not $isVirtual
        $miRenameGrp.Enabled = -not $isVirtual
        $miDeleteGrp.Enabled = -not $isVirtual
        $miTreeMoveUp.Enabled = -not $isVirtual
        $miTreeMoveDown.Enabled = -not $isVirtual
        $miEmptyTrash.Visible = $isTrash
    })

$miAddEntry.Add_Click({
        Show-EntryDialog -EntryId $null -DefaultGroupId $script:selectedGroupId
    })
function Test-ValidGroupName {
    param(
        [string]$GroupName,
        [object]$ParentId = $null,
        [object]$ExcludeGroupId = $null
    )

    if ([string]::IsNullOrWhiteSpace($GroupName)) {
        return $false
    }

    if ($GroupName.Length -gt 60) {
        [System.Windows.Forms.MessageBox]::Show("Group name cannot exceed 60 characters.", "Invalid Group Name", "OK", "Warning") | Out-Null
        return $false
    }

    if ($GroupName -notmatch '^[a-zA-Z0-9 _\-&\(\)]+$') {
        [System.Windows.Forms.MessageBox]::Show(
            "Group name can only contain letters, numbers, spaces, and - _ & ( ).",
            "Invalid Characters",
            "OK",
            "Warning"
        ) | Out-Null
        return $false
    }

    foreach ($gid in $script:groupNameMap.Keys) {
        if ($null -ne $ExcludeGroupId -and [int]$gid -eq [int]$ExcludeGroupId) { continue }
        $existingParent = $script:groupParentMap[$gid]
        $sameParent = (($null -eq $ParentId -and $null -eq $existingParent) -or
            ($null -ne $ParentId -and $null -ne $existingParent -and [int]$ParentId -eq [int]$existingParent))

        if ($sameParent -and $script:groupNameMap[$gid].Equals($GroupName, [System.StringComparison]::OrdinalIgnoreCase)) {
            $locLabel = if ($null -eq $ParentId) { "All Groups" } else { "'$($script:groupNameMap[[int]$ParentId])'" }
            [System.Windows.Forms.MessageBox]::Show(
                "A group named '$GroupName' already exists under $locLabel.",
                "Duplicate Group Name",
                "OK",
                "Warning"
            ) | Out-Null
            return $false
        }
    }

    return $true
}
$miAddRootGrp.Add_Click({
        $name = Show-TextPromptDialog -Title "Add Group" -LabelText "Group Name:"
        if ([string]::IsNullOrWhiteSpace($name)) { return }
        if (-not (Test-ValidGroupName -GroupName $name -ParentId $null)) { return }

        if ($script:vaultMode -eq "File") {
            $newId = [int]$script:vaultStore.nextGroupId
            $script:vaultStore.nextGroupId = $newId + 1
            $maxSo = 0
            foreach ($g in $script:vaultStore.groups) {
                if ($null -eq $g.parent_id -and [int]$g.sort_order -gt $maxSo) { $maxSo = [int]$g.sort_order }
            }
            $script:vaultStore.groups.Add([PSCustomObject]@{
                    id         = $newId
                    parent_id  = $null
                    name       = (Protect-FieldBox -PlainText $name -Key $script:aesKey)
                    sort_order = ($maxSo + 1)
                })
            Save-EncryptedVaultFile
        }
        else {
            $enc = Protect-Secret -PlainText $name -Key $script:aesKey
            $cmd = $script:conn.CreateCommand()
            $cmd.CommandText = "INSERT INTO groups (parent_id, name, name_iv, sort_order) VALUES (NULL, @n, @niv, COALESCE((SELECT MAX(sort_order) FROM groups WHERE parent_id IS NULL), 0) + 1); SELECT last_insert_rowid();"
            $cmd.Parameters.AddWithValue("@n", $enc.Cipher) | Out-Null
            $cmd.Parameters.AddWithValue("@niv", $enc.IV) | Out-Null
            $newId = [int]$cmd.ExecuteScalar()
        }

        Update-GroupTree -SelectGroupId $newId
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Created group '$name'."
    })

$miAddSubGrp.Add_Click({
        if ($null -eq $script:selectedGroupId -or [int]$script:selectedGroupId -lt 0) { return }
        $parentId = [int]$script:selectedGroupId
        $parentName = $script:groupNameMap[$parentId]
        $name = Show-TextPromptDialog -Title "Add Subgroup under '$parentName'" -LabelText "Subgroup Name:"
        if ([string]::IsNullOrWhiteSpace($name)) { return }
        if (-not (Test-ValidGroupName -GroupName $name -ParentId $parentId)) { return }

        if ($script:vaultMode -eq "File") {
            $newId = [int]$script:vaultStore.nextGroupId
            $script:vaultStore.nextGroupId = $newId + 1
            $maxSo = 0
            foreach ($g in $script:vaultStore.groups) {
                if ($null -ne $g.parent_id -and [int]$g.parent_id -eq $parentId -and [int]$g.sort_order -gt $maxSo) { $maxSo = [int]$g.sort_order }
            }
            $script:vaultStore.groups.Add([PSCustomObject]@{
                    id         = $newId
                    parent_id  = $parentId
                    name       = (Protect-FieldBox -PlainText $name -Key $script:aesKey)
                    sort_order = ($maxSo + 1)
                })
            Save-EncryptedVaultFile
        }
        else {
            $enc = Protect-Secret -PlainText $name -Key $script:aesKey
            $cmd = $script:conn.CreateCommand()
            $cmd.CommandText = "INSERT INTO groups (parent_id, name, name_iv, sort_order) VALUES (@pid, @n, @niv, COALESCE((SELECT MAX(sort_order) FROM groups WHERE parent_id = @pid), 0) + 1); SELECT last_insert_rowid();"
            $cmd.Parameters.AddWithValue("@pid", $parentId) | Out-Null
            $cmd.Parameters.AddWithValue("@n", $enc.Cipher) | Out-Null
            $cmd.Parameters.AddWithValue("@niv", $enc.IV) | Out-Null
            $newId = [int]$cmd.ExecuteScalar()
        }

        Update-GroupTree -SelectGroupId $newId
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Created subgroup '$name' under '$parentName'."
    })

$miRenameGrp.Add_Click({
        if ($null -eq $script:selectedGroupId -or [int]$script:selectedGroupId -lt 0) { return }
        $gid = [int]$script:selectedGroupId
        $oldName = $script:groupNameMap[$gid]
        $parentId = $script:groupParentMap[$gid]
        $newName = Show-TextPromptDialog -Title "Rename Group" -LabelText "New Group Name:" -DefaultValue $oldName
        if ([string]::IsNullOrWhiteSpace($newName) -or $newName -ceq $oldName) { return }
        if (-not (Test-ValidGroupName -GroupName $newName -ParentId $parentId -ExcludeGroupId $gid)) { return }

        if ($script:vaultMode -eq "File") {
            $gObj = $script:vaultStore.groups | Where-Object { [int]$PSItem.id -eq $gid } | Select-Object -First 1
            if ($null -ne $gObj) {
                $gObj.name = (Protect-FieldBox -PlainText $newName -Key $script:aesKey)
                Save-EncryptedVaultFile
            }
        }
        else {
            $enc = Protect-Secret -PlainText $newName -Key $script:aesKey
            $cmd = $script:conn.CreateCommand()
            $cmd.CommandText = "UPDATE groups SET name = @n, name_iv = @niv WHERE id = @id;"
            $cmd.Parameters.AddWithValue("@n", $enc.Cipher) | Out-Null
            $cmd.Parameters.AddWithValue("@niv", $enc.IV) | Out-Null
            $cmd.Parameters.AddWithValue("@id", $gid) | Out-Null
            $cmd.ExecuteNonQuery() | Out-Null
        }
        Update-GroupTree -SelectGroupId $gid
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Renamed group '$oldName' to '$newName'."
    })
$miDeleteGrp.Add_Click({
        if ($null -eq $script:selectedGroupId) { return }
        $gid = [int]$script:selectedGroupId
        $gname = $script:groupNameMap[$gid]
        $descIds = Get-DescendantGroupIds -RootGroupId $gid
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Delete group '$gname' (and any subgroups)?`nEntries inside will be unassigned to All Groups.",
            "Confirm Delete Group",
            "YesNo",
            "Question"
        )
        if ($confirm -ne "Yes") { return }
        if ($script:vaultMode -eq "File") {
            foreach ($ent in $script:vaultStore.entries) {
                if ($null -ne $ent.group_id -and $descIds.Contains([int]$ent.group_id)) {
                    $ent.group_id = $null
                }
            }
            for ($i = $script:vaultStore.groups.Count - 1; $i -ge 0; $i--) {
                if ($descIds.Contains([int]$script:vaultStore.groups[$i].id)) {
                    $script:vaultStore.groups.RemoveAt($i)
                }
            }
            Save-EncryptedVaultFile
        }
        else {
            foreach ($idToDel in $descIds) {
                $uCmd = $script:conn.CreateCommand()
                $uCmd.CommandText = "UPDATE entries SET group_id = NULL WHERE group_id = @gid;"
                $uCmd.Parameters.AddWithValue("@gid", $idToDel) | Out-Null
                $uCmd.ExecuteNonQuery() | Out-Null
                $dCmd = $script:conn.CreateCommand()
                $dCmd.CommandText = "DELETE FROM groups WHERE id = @gid;"
                $dCmd.Parameters.AddWithValue("@gid", $idToDel) | Out-Null
                $dCmd.ExecuteNonQuery() | Out-Null
            }
        }
        Update-GroupTree -SelectGroupId $null
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Deleted group '$gname'."
    })
$btnAdd.Add_Click({
        $addDropMenu.Show($btnAdd, (New-Object System.Drawing.Point(0, $btnAdd.Height)))
    })
$btnCopyMenu.Add_Click({
        $copyDropMenu.Show($btnCopyMenu, (New-Object System.Drawing.Point(0, $btnCopyMenu.Height)))
    })
$miDropNewEntry.Add_Click({ Show-EntryDialog -EntryId $null -DefaultGroupId $script:selectedGroupId })
$miDropNewGroup.Add_Click({ $miAddRootGrp.PerformClick() })
$miDropNewSub.Add_Click({ $miAddSubGrp.PerformClick() })
$miDropCopyPass.Add_Click($copyPasswordAction)
$miDropCopyUser.Add_Click($copyUsernameAction)
$miDropCopyUpn.Add_Click($copyUpnAction)
$miDropCopyTotp.Add_Click($copyTotpAction)
$miDropShowTotp.Add_Click($showTotpPopupAction)
$miDropCopyUrl.Add_Click($copyUrlAction)
$miDropOpenUrl.Add_Click($openUrlAction)
function Show-UserGuideDialog {
    $t = Get-Theme

    $guideForm = New-Object System.Windows.Forms.Form
    $guideForm.Text = "MiniPass Vault - User Guide & Shortcuts"
    $guideForm.Size = New-Object System.Drawing.Size(610, 505)
    $guideForm.StartPosition = "CenterParent"
    $guideForm.FormBorderStyle = "FixedDialog"
    $guideForm.MaximizeBox = $false
    $guideForm.MinimizeBox = $false
    $guideForm.Font = $uiFont
    $guideForm.BackColor = $t.Bg
    $guideForm.ForeColor = $t.Text

    $gHeader = New-Object System.Windows.Forms.Panel
    $gHeader.Location = "0,0"
    $gHeader.Size = "610,44"
    $gHeader.BackColor = $t.HeaderBg
    $gHeader.Add_Paint({
            param($s, $e)
            $pen = New-Object System.Drawing.Pen($t.Border, 1)
            $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
            $pen.Dispose()
        })
    $guideForm.Controls.Add($gHeader)

    $lblGuideHdr = New-Object System.Windows.Forms.Label
    $lblGuideHdr.Text = "MiniPass Vault - Quick Start Guide & Reference"
    $lblGuideHdr.Font = $uiFontBold
    $lblGuideHdr.ForeColor = $t.Text
    $lblGuideHdr.Location = "18,12"
    $lblGuideHdr.Size = "550,22"
    $gHeader.Controls.Add($lblGuideHdr)

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Location = "16,54"
    $tabs.Size = "562,355"
    $tabs.Font = $uiFont

    $tabKeys = New-Object System.Windows.Forms.TabPage("Keyboard Shortcuts")
    $tabKeys.BackColor = $t.Surface
    $tabKeys.ForeColor = $t.Text

    $tabFeatures = New-Object System.Windows.Forms.TabPage("Features & Workflows")
    $tabFeatures.BackColor = $t.Surface
    $tabFeatures.ForeColor = $t.Text

    $tabSecurity = New-Object System.Windows.Forms.TabPage("Security & Config")
    $tabSecurity.BackColor = $t.Surface
    $tabSecurity.ForeColor = $t.Text

    [void]$tabs.TabPages.Add($tabKeys)
    [void]$tabs.TabPages.Add($tabFeatures)
    [void]$tabs.TabPages.Add($tabSecurity)
    $guideForm.Controls.Add($tabs)

    $lvKeys = New-Object System.Windows.Forms.ListView
    $lvKeys.Dock = "Fill"
    $lvKeys.View = "Details"
    $lvKeys.FullRowSelect = $true
    $lvKeys.GridLines = $false
    $lvKeys.BorderStyle = "None"
    $lvKeys.BackColor = $t.Surface
    $lvKeys.ForeColor = $t.Text
    $lvKeys.Font = $uiFont
    [void]$lvKeys.Columns.Add("Shortcut", 155)
    [void]$lvKeys.Columns.Add("Action", 390)

    $shortcuts = @(
        @("Ctrl + N", "Create a new password entry"),
        @("Ctrl + Shift + N", "Create a brand-new encrypted vault (.vault or .s3db)"),
        @("Space / F3", "Open Quick View (read-only preview with live 2FA, QR code, extra fields & attachments)"),
        @("Ctrl + E", "Edit the selected entry"),
        @("Ctrl + D", "Duplicate the selected entry (clones extra fields, attachments & favorite state)"),
        @("Ctrl + P", "Add or remove entry from ★ Favorite (or click the ★ column)"),
        @("Ctrl + A", "Select all visible entries in the grid for bulk actions"),
        @("Ctrl + C", "Copy Password to clipboard (with live 1s countdown)"),
        @("Ctrl + B", "Copy Username to clipboard (with live 1s countdown)"),
		@("Ctrl + Shift + B", "Copy UPN (User Principal Name) to clipboard (with live 1s countdown)"),
        @("Ctrl + T", "Copy current 2FA code to clipboard (or click 2FA code at bottom)"),
        @("Ctrl + Shift + T", "Open always-on-top Live 2FA Authenticator pop-up"),
        @("Ctrl + U", "Copy URL to clipboard"),
        @("Ctrl + Shift + U", "Open URL in your default web browser"),
        @("Ctrl + G", "Open Bulk Password Generator (1 - 100 passwords)"),
        @("Alt + Up / Down", "Move selected group up or down within its parent folder"),
        @("Delete", "Move selected entry (or all selected entries) to 🗑 Recycle Bin, or delete permanently in Trash"),
        @("Ctrl + O", "Switch or open another .vault or .s3db vault"),
        @("Ctrl + L", "Lock the vault immediately"),
        @("Ctrl + M", "Minimize to System Tray & Lock immediately"),
		@("Ctrl + F", "Focus the search box and highlight existing text"),
        @("Esc (in Search)", "Clear the search filter and return focus to the entry grid"),
        @("F1", "Open this User Guide")
    )
    foreach ($sc in $shortcuts) {
        $li = New-Object System.Windows.Forms.ListViewItem($sc[0])
        [void]$li.SubItems.Add($sc[1])
        [void]$lvKeys.Items.Add($li)
    }
    $tabKeys.Controls.Add($lvKeys)

    $txtFeatures = New-Object System.Windows.Forms.TextBox
    $txtFeatures.Dock = "Fill"
    $txtFeatures.Multiline = $true
    $txtFeatures.ReadOnly = $true
    $txtFeatures.ScrollBars = "Vertical"
    $txtFeatures.BorderStyle = "None"
    $txtFeatures.BackColor = $t.Surface
    $txtFeatures.ForeColor = $t.Text
    $txtFeatures.Font = $uiFont
    $txtFeatures.Text = @"
DUAL VAULT FORMATS (.vault & .s3db)
• Encrypted File Vault (.vault): Zero-DLL standalone binary format with dual-layer encryption (each field encrypted in memory + entire file encrypted with AES-256 and HMAC-SHA256 on disk).
• SQLite Vault (.s3db): Traditional SQLite database storage with per-field AES-256 encryption.
• Use File -> New Vault or File -> Switch / Open Vault and select the format in the file type dropdown, or use File -> Migrate SQLite (.s3db) to Encrypted File (.vault).

GROUPS, FAVORITES & SMART FILTERS
• ★ Favorite: Click the ★ column or press Ctrl+P to star entries. Favorite entries float to the top of every view and appear together under '★ Favorite'.
• Smart Filters: Expand '🔍 Smart Filters' in the sidebar to audit '🔐 2FA Enabled', '⚠ Weak / Reused', '⏳ Old Passwords', and '📂 Unassigned' entries.
• Custom Group Order: Drag any group onto a sibling to reorder it, hold Ctrl + Drag to nest it inside the target group, or press Alt + Up / Down (also available in right-click menu).

MULTI-SELECT, BULK ACTIONS & CUSTOM COLUMNS
• Multi-Select & Drag-and-Drop: Use Ctrl+Click, Shift+Click, or Ctrl+A to select multiple entries, then drag the selection onto any folder, '★ Favorite', '📂 Unassigned', or '🗑 Recycle Bin' (with a live item count shown in the status bar).
• Bulk Context Menu: Right-click multiple selected rows to bulk-favorite, bulk-unfavorite, bulk-move, bulk-restore from Trash, or bulk-delete.
• Custom Columns: Use View -> Columns to toggle optional grid columns on or off (saved automatically in keepass.config.json) or click 'Reset to Default'.

OFFLINE 2FA QR GENERATOR & LIVE COUNTDOWN
• Click the 'QR' button inside Quick View or Edit Entry to generate a scannable otpauth:// QR code 100% offline in memory.
• Copying any credential displays a live 1-second auto-clear countdown in the status bar.

RECYCLE BIN, TUNEUP & AUTO-PURGE
• Deleted entries move to '🗑 Recycle Bin' with their Favorite star preserved. Entries older than TrashRetentionDays (default 30 days) are purged automatically on unlock.
• Run Tools -> Compact & Purge Vault (Tuneup) to purge expired trash, repair orphaned links or circular group loops, auto-restore a missing certificate file, compact the vault, and export a health report.
"@
    $tabFeatures.Controls.Add($txtFeatures)

    $txtSecurity = New-Object System.Windows.Forms.TextBox
    $txtSecurity.Dock = "Fill"
    $txtSecurity.Multiline = $true
    $txtSecurity.ReadOnly = $true
    $txtSecurity.ScrollBars = "Vertical"
    $txtSecurity.BorderStyle = "None"
    $txtSecurity.BackColor = $t.Surface
    $txtSecurity.ForeColor = $t.Text
    $txtSecurity.Font = $uiFont
    $txtSecurity.Text = @"
ENCRYPTION & VAULT STORAGE
• Every field (Title, Username, UPN, Password, URL, 2FA Secret, Notes, Group Names, Extra Fields, Attachments, and Password History) is encrypted individually with AES-256 and a unique random IV.
• In .vault mode, the entire serialized store is encrypted a second time as a raw binary file with HMAC-SHA256 integrity verification.
• Keys are derived from your Master Password using PBKDF2-HMAC-SHA256 (100,000 iterations) paired with an encrypted local X.509 PFX certificate.
• Run Tools -> Compact & Purge Vault (Tuneup) to VACUUM SQLite pages or rewrite a clean .vault file.

SYSTEM TRAY LOCK VS. REGULAR MINIMIZE
• Clicking 'Tray' (or pressing Ctrl+M) wipes encryption keys and decrypted data from memory, locks the vault, and hides the window to the system tray padlock icon.
• When MinimizeToTray is enabled (default), minimizing the window also locks and hides the vault to the system tray; enable MinimizeAfterCopy in Settings to minimize to the taskbar without locking after copying credentials.

PORTABLE CONFIGURATION (keepass.config.json)
• Open Tools -> Settings to customize IdleLockMinutes, ClipboardSeconds, PasswordExpiryDays, TrashRetentionDays, MaxHistoryPerEntry, DefaultPasswordLength, DoubleClickAction, MinimizeAfterCopy, IsDarkTheme, and portable relative file paths.
"@
    $tabSecurity.Controls.Add($txtSecurity)

    $btnCloseGuide = New-Object System.Windows.Forms.Button
    $btnCloseGuide.Text = "Close"
    $btnCloseGuide.Location = "496,421"
    $btnCloseGuide.Size = "82,32"
    $btnCloseGuide.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCloseGuide -Role "Primary"

    $guideForm.Controls.Add($btnCloseGuide)
    $guideForm.CancelButton = $btnCloseGuide
    [void]$guideForm.ShowDialog()
    $guideForm.Dispose()
}
function Show-AboutDialog {
    $t = Get-Theme

    $abtForm = New-Object System.Windows.Forms.Form
    $abtForm.Text = "About MiniPass Vault"
    $abtForm.Size = New-Object System.Drawing.Size(430, 285)
    $abtForm.StartPosition = "CenterParent"
    $abtForm.FormBorderStyle = "FixedDialog"
    $abtForm.MaximizeBox = $false
    $abtForm.MinimizeBox = $false
    $abtForm.Font = $uiFont
    $abtForm.BackColor = $t.Bg
    $abtForm.ForeColor = $t.Text

    $abtHeader = New-Object System.Windows.Forms.Panel
    $abtHeader.Location = "0,0"
    $abtHeader.Size = "430,54"
    $abtHeader.BackColor = $t.HeaderBg
    $abtHeader.Add_Paint({
            param($s, $e)
            $g = $e.Graphics
            $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
            $br = New-Object System.Drawing.SolidBrush($t.Primary)
            $g.FillEllipse($br, 18, 13, 28, 28)
            $br.Dispose()
            $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, 1.8)
            $g.DrawArc($pen, 26, 18, 12, 9, 180, 180)
            $g.DrawRectangle($pen, 25, 24, 14, 9)
            $pen.Dispose()

            $linePen = New-Object System.Drawing.Pen($t.Border, 1)
            $g.DrawLine($linePen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
            $linePen.Dispose()
        })
    $abtForm.Controls.Add($abtHeader)

    $lblAbtTitle = New-Object System.Windows.Forms.Label
    $lblAbtTitle.Text = "MiniPass Dual-Backend Vault  v$($script:AppVersion)"
    $lblAbtTitle.Font = $uiTitleFont
    $lblAbtTitle.ForeColor = $t.Text
    $lblAbtTitle.Location = "54,15"
    $lblAbtTitle.Size = "355,24"
    $abtHeader.Controls.Add($lblAbtTitle)

    $lblAbtBody = New-Object System.Windows.Forms.Label
    $lblAbtBody.Location = "20,66"
    $lblAbtBody.Size = "380,82"
    $lblAbtBody.ForeColor = $t.Muted
    $lblAbtBody.Text = "A portable PowerShell password manager supporting both dual-encrypted binary file vaults (.vault) and SQLite vaults (.s3db) with per-field AES-256 encryption, PBKDF2-SHA256, built-in TOTP 2FA, and system tray locking."
    $abtForm.Controls.Add($lblAbtBody)

    $lblCopyright = New-Object System.Windows.Forms.Label
    $lblCopyright.Location = "20,156"
    $lblCopyright.Size = "380,22"
    $lblCopyright.Font = $uiFontBold
    $lblCopyright.ForeColor = $t.AccentText
    $lblCopyright.Text = "Version $($script:AppVersion)  •  Copyright (c) $((Get-Date).Year) Michael Lin"
    $abtForm.Controls.Add($lblCopyright)
    $btnAbtGuide = New-Object System.Windows.Forms.Button
    $btnAbtGuide.Text = "Open User Guide"
    $btnAbtGuide.Location = "20,196"
    $btnAbtGuide.Size = "128,32"
    Style-DialogButton -Btn $btnAbtGuide -Role "Subtle"
    $btnAbtGuide.Add_Click({
            $abtForm.Close()
            Show-UserGuideDialog
        })
    $btnAbtOk = New-Object System.Windows.Forms.Button
    $btnAbtOk.Text = "Close"
    $btnAbtOk.Location = "316,196"
    $btnAbtOk.Size = "82,32"
    $btnAbtOk.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnAbtOk -Role "Primary"
    $abtForm.Controls.AddRange(@($btnAbtGuide, $btnAbtOk))
    $abtForm.CancelButton = $btnAbtOk
    [void]$abtForm.ShowDialog()
    $abtForm.Dispose()
}
function Show-PasswordGeneratorDialog {
    $t = Get-Theme
    $genForm = New-Object System.Windows.Forms.Form
    $genForm.Text = "Bulk Password Generator"
    $genForm.Size = New-Object System.Drawing.Size(580, 520)
    $genForm.MinimumSize = New-Object System.Drawing.Size(540, 420)
    $genForm.StartPosition = "CenterParent"
    $genForm.FormBorderStyle = "Sizable"
    $genForm.MaximizeBox = $false
    $genForm.MinimizeBox = $false
    $genForm.Font = $uiFont
    $genForm.BackColor = $t.Bg
    $genForm.ForeColor = $t.Text
    $cw = $genForm.ClientSize.Width
    $ch = $genForm.ClientSize.Height
    $gHeader = New-Object System.Windows.Forms.Panel
    $gHeader.Location = New-Object System.Drawing.Point(0, 0)
    $gHeader.Size = New-Object System.Drawing.Size($cw, 40)
    $gHeader.Anchor = "Top, Left, Right"
    $gHeader.BackColor = $t.HeaderBg
    $gHeader.Add_Paint({
            param($s, $e)
            $pen = New-Object System.Drawing.Pen($t.Border, 1)
            $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
            $pen.Dispose()
        })
    $genForm.Controls.Add($gHeader)
    $lblGenHdr = New-Object System.Windows.Forms.Label
    $lblGenHdr.Text = "Bulk Password Generator (1 - 100 Passwords)"
    $lblGenHdr.Font = $uiFontBold
    $lblGenHdr.ForeColor = $t.Text
    $lblGenHdr.Location = New-Object System.Drawing.Point(10, 10)
    $lblGenHdr.Size = New-Object System.Drawing.Size(($cw - 20), 20)
    $gHeader.Controls.Add($lblGenHdr)
    $lblCount = New-Object System.Windows.Forms.Label; $lblCount.Text = "Count:"; $lblCount.Location = "10,52"; $lblCount.Size = "44,20"; $lblCount.ForeColor = $t.Muted
    $numCount = New-Object System.Windows.Forms.NumericUpDown
    $numCount.Location = "56,49"
    $numCount.Size = "56,24"
    $numCount.Minimum = 1
    $numCount.Maximum = 100
    $numCount.Value = 20
    $numCount.BackColor = $t.Surface
    $numCount.ForeColor = $t.Text
    $lblLen = New-Object System.Windows.Forms.Label; $lblLen.Text = "Length:"; $lblLen.Location = "122,52"; $lblLen.Size = "48,20"; $lblLen.ForeColor = $t.Muted
    $numLen = New-Object System.Windows.Forms.NumericUpDown
    $numLen.Location = "172,49"
    $numLen.Size = "56,24"
    $numLen.Minimum = 6
    $numLen.Maximum = 64
    $numLen.Value = [Math]::Max(6, [Math]::Min(64, $DefaultPasswordLength))
    $numLen.BackColor = $t.Surface
    $numLen.ForeColor = $t.Text
    $btnRunGen = New-Object System.Windows.Forms.Button
    $btnRunGen.Text = "Generate"
    $btnRunGen.Location = New-Object System.Drawing.Point(($cw - 102), 47)
    $btnRunGen.Size = New-Object System.Drawing.Size(92, 28)
    $btnRunGen.Anchor = "Top, Right"
    Style-DialogButton -Btn $btnRunGen -Role "Primary"
    $chkUpper = New-Object System.Windows.Forms.CheckBox; $chkUpper.Text = "A-Z"; $chkUpper.Location = "10,82"; $chkUpper.Size = "52,22"; $chkUpper.Checked = $true; $chkUpper.ForeColor = $t.Text
    $chkLower = New-Object System.Windows.Forms.CheckBox; $chkLower.Text = "a-z"; $chkLower.Location = "68,82"; $chkLower.Size = "50,22"; $chkLower.Checked = $true; $chkLower.ForeColor = $t.Text
    $chkNum = New-Object System.Windows.Forms.CheckBox; $chkNum.Text = "0-9"; $chkNum.Location = "124,82"; $chkNum.Size = "50,22"; $chkNum.Checked = $true; $chkNum.ForeColor = $t.Text
    $chkSym = New-Object System.Windows.Forms.CheckBox; $chkSym.Text = "!@#"; $chkSym.Location = "180,82"; $chkSym.Size = "52,22"; $chkSym.Checked = $true; $chkSym.ForeColor = $t.Text
    $chkEasy = New-Object System.Windows.Forms.CheckBox; $chkEasy.Text = "Easy Passphrase"; $chkEasy.Location = "242,82"; $chkEasy.Size = "135,22"; $chkEasy.Checked = $false; $chkEasy.ForeColor = $t.AccentText
    $lblCharset = New-Object System.Windows.Forms.Label; $lblCharset.Text = "Charset:"; $lblCharset.Location = "10,112"; $lblCharset.Size = "56,20"; $lblCharset.ForeColor = $t.Muted
    $txtCharset = New-Object System.Windows.Forms.TextBox; $txtCharset.Location = New-Object System.Drawing.Point(68, 109); $txtCharset.Size = New-Object System.Drawing.Size(($cw - 78), 24); $txtCharset.Anchor = "Top, Left, Right"; $txtCharset.BorderStyle = "FixedSingle"; $txtCharset.BackColor = $t.Surface; $txtCharset.ForeColor = $t.Text; $txtCharset.Font = New-Object System.Drawing.Font("Consolas", 9)
    $updateBulkCharset = {
        if ($chkEasy.Checked) {
            $txtCharset.Enabled = $false
            $txtCharset.Text = "(Easy passphrase mode uses wordlist)"
            return
        }
        $txtCharset.Enabled = $true
        $s = ""
        if ($chkUpper.Checked) { $s += "ABCDEFGHJKLMNPQRSTUVWXYZ" }
        if ($chkLower.Checked) { $s += "abcdefghijkmnopqrstuvwxyz" }
        if ($chkNum.Checked) { $s += "23456789" }
        if ($chkSym.Checked) { $s += '!@#$%^&*_-+=~?.,:;<>()[]{}|/' }
        $txtCharset.Text = $s
    }
    foreach ($cb in @($chkUpper, $chkLower, $chkNum, $chkSym, $chkEasy)) {
        $cb.Add_CheckedChanged($updateBulkCharset)
    }
    & $updateBulkCharset
    $lvWrap = New-Object System.Windows.Forms.Panel
    $lvWrap.Location = New-Object System.Drawing.Point(10, 142)
    $lvWrap.Size = New-Object System.Drawing.Size(($cw - 20), ($ch - 192))
    $lvWrap.Anchor = "Top, Bottom, Left, Right"
    $lvWrap.Padding = New-Object System.Windows.Forms.Padding(1)
    $lvWrap.BackColor = $t.Border
    $lvGen = New-Object System.Windows.Forms.ListView
    $lvGen.Dock = "Fill"
    $lvGen.View = "Details"
    $lvGen.FullRowSelect = $true
    $lvGen.MultiSelect = $false
    $lvGen.GridLines = $false
    $lvGen.BorderStyle = "None"
    $lvGen.BackColor = $t.Surface
    $lvGen.ForeColor = $t.Text
    $lvGen.Font = New-Object System.Drawing.Font("Consolas", 9.5)
    [void]$lvGen.Columns.Add("#", 42)
    [void]$lvGen.Columns.Add("Generated Password (Double-click to Copy)", 340)
    [void]$lvGen.Columns.Add("Strength", 145)
    $lvWrap.Controls.Add($lvGen)
    $genMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $genMenu.Font = $uiFont
    $miGenSaveEntry = $genMenu.Items.Add("Save as New Entry...")
    $genMenu.Items.Add("-") | Out-Null
    $miGenCopyPass = $genMenu.Items.Add("Copy Password")
    Set-PurePsMenuTheme -Strip $genMenu -Theme $t
    $lvGen.ContextMenuStrip = $genMenu
    $lvGen.Add_MouseDown({
            param($sender, $e)
            if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
                $hit = $lvGen.HitTest($e.X, $e.Y)
                if ($null -ne $hit.Item) {
                    $lvGen.SelectedItems.Clear()
                    $hit.Item.Selected = $true
                    $hit.Item.Focused = $true
                }
            }
        })
    $genMenu.Add_Opening({
            param($sender, $e)
            if ($lvGen.SelectedItems.Count -eq 0) {
                $e.Cancel = $true
            }
        })
    $generateBatch = {
        if ($chkEasy.Checked) {
            if (-not ($chkUpper.Checked -or $chkLower.Checked -or $chkNum.Checked -or $chkSym.Checked)) {
                [System.Windows.Forms.MessageBox]::Show("Select at least one character type (A-Z, a-z, 0-9, or !@#).", "Generator Options", "OK", "Warning") | Out-Null
                return
            }
        }
        elseif ([string]::IsNullOrEmpty($txtCharset.Text)) {
            [System.Windows.Forms.MessageBox]::Show("Charset cannot be empty. Select a character type or enter characters in Charset.", "Generator Options", "OK", "Warning") | Out-Null
            return
        }
        $cnt = [int]$numCount.Value
        $len = [int]$numLen.Value
        $lvGen.BeginUpdate()
        $lvGen.Items.Clear()
        for ($i = 1; $i -le $cnt; $i++) {
            $pw = if ($chkEasy.Checked) {
                New-EasyPassword -Length $len -UseUpper $chkUpper.Checked -UseLower $chkLower.Checked -UseDigits $chkNum.Checked -UseSymbols $chkSym.Checked
            }
            else {
                New-RandomPassword -Length $len -UseUpper $chkUpper.Checked -UseLower $chkLower.Checked -UseDigits $chkNum.Checked -UseSymbols $chkSym.Checked -CustomCharset $txtCharset.Text
            }
            $st = Get-PasswordStrength -Password $pw
            $item = New-Object System.Windows.Forms.ListViewItem("$i")
            [void]$item.SubItems.Add($pw)
            [void]$item.SubItems.Add($st.Label)
            [void]$lvGen.Items.Add($item)
        }
        $lvGen.EndUpdate()
    }
    $copySingleAction = {
        if ($lvGen.SelectedItems.Count -eq 0) { return }
        $selItem = $lvGen.SelectedItems.Item(0)
        $pw = $selItem.SubItems.Item(1).Text
        [System.Windows.Forms.Clipboard]::SetText($pw)
        Start-ClipboardCountdown -MessagePrefix "Copied generated password #$($selItem.Text)"
    }
    $saveAsEntryAction = {
        if ($lvGen.SelectedItems.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show("Select a generated password from the list first.", "No Password Selected", "OK", "Information") | Out-Null
            return
        }
        $chosenPw = $lvGen.SelectedItems.Item(0).SubItems.Item(1).Text
        $genForm.Close()
        try {
            Show-EntryDialog -EntryId $null -DefaultGroupId $script:selectedGroupId -InitialPassword $chosenPw
        }
        finally {
            $chosenPw = $null
        }
    }
    $btnRunGen.Add_Click($generateBatch)
    $lvGen.Add_DoubleClick($copySingleAction)
    $miGenCopyPass.Add_Click($copySingleAction)
    $miGenSaveEntry.Add_Click($saveAsEntryAction)
    $btnY = $ch - 40
    $btnCopySel = New-Object System.Windows.Forms.Button; $btnCopySel.Text = "Copy Selected"; $btnCopySel.Location = New-Object System.Drawing.Point(10, $btnY); $btnCopySel.Size = New-Object System.Drawing.Size(110, 30); $btnCopySel.Anchor = "Bottom, Left"
    Style-DialogButton -Btn $btnCopySel -Role "Subtle"
    $btnCopySel.Add_Click($copySingleAction)
    $btnCopyAll = New-Object System.Windows.Forms.Button; $btnCopyAll.Text = "Copy All"; $btnCopyAll.Location = New-Object System.Drawing.Point(126, $btnY); $btnCopyAll.Size = New-Object System.Drawing.Size(84, 30); $btnCopyAll.Anchor = "Bottom, Left"
    Style-DialogButton -Btn $btnCopyAll -Role "Default"
    $btnCopyAll.Add_Click({
            if ($lvGen.Items.Count -eq 0) { return }
            $allPw = @($lvGen.Items | ForEach-Object { $PSItem.SubItems.Item(1).Text }) -join "`r`n"
            [System.Windows.Forms.Clipboard]::SetText($allPw)
            Start-ClipboardCountdown -MessagePrefix "Copied all $($lvGen.Items.Count) generated passwords"
        })
    $btnSaveAsEntry = New-Object System.Windows.Forms.Button
    $btnSaveAsEntry.Text = "Save as New Entry"
    $btnSaveAsEntry.Location = New-Object System.Drawing.Point(216, $btnY)
    $btnSaveAsEntry.Size = New-Object System.Drawing.Size(136, 30)
    $btnSaveAsEntry.Anchor = "Bottom, Left"
    Style-DialogButton -Btn $btnSaveAsEntry -Role "Primary"
    $btnSaveAsEntry.Add_Click($saveAsEntryAction)
    $btnCloseGen = New-Object System.Windows.Forms.Button; $btnCloseGen.Text = "Close"; $btnCloseGen.Location = New-Object System.Drawing.Point(($cw - 90), $btnY); $btnCloseGen.Size = New-Object System.Drawing.Size(80, 30); $btnCloseGen.Anchor = "Bottom, Right"; $btnCloseGen.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCloseGen -Role "Default"
    $genForm.Controls.AddRange(@(
            $lblCount, $numCount, $lblLen, $numLen, $btnRunGen,
            $chkUpper, $chkLower, $chkNum, $chkSym, $chkEasy,
            $lblCharset, $txtCharset,
            $lvWrap, $btnCopySel, $btnCopyAll, $btnSaveAsEntry, $btnCloseGen
        ))
    $genForm.AcceptButton = $btnRunGen
    $genForm.CancelButton = $btnCloseGen
    $genForm.Add_FormClosing({
            foreach ($li in $lvGen.Items) {
                if ($li.SubItems.Count -gt 1) { $li.SubItems[1].Text = "" }
            }
            $lvGen.Items.Clear()
        })
    & $generateBatch
    try {
        [void]$genForm.ShowDialog()
    }
    finally {
        $genForm.Dispose()
        [System.GC]::Collect()
    }
}
$openSettingsAction = {
    $t = Get-Theme
    $script:cfgDirty = $false
    $markCfgDirty = { $script:cfgDirty = $true }

    $lblTrashRet = New-Object System.Windows.Forms.Label; $lblTrashRet.Text = "TrashRetentionDays:"; $lblTrashRet.Location = "280,90"; $lblTrashRet.Size = "130,20"; $lblTrashRet.ForeColor = $t.Muted
    $numTrashRet = New-Object System.Windows.Forms.NumericUpDown; $numTrashRet.Location = "415,87"; $numTrashRet.Size = "70,24"; $numTrashRet.Minimum = 0; $numTrashRet.Maximum = 3650; $numTrashRet.Value = [Math]::Max(0, [Math]::Min(3650, $TrashRetentionDays)); $numTrashRet.BackColor = $t.Bg; $numTrashRet.ForeColor = $t.Text

    $cfgForm = New-Object System.Windows.Forms.Form
    $cfgForm.Text = "Settings - keepass.config.json"
    $cfgForm.Size = New-Object System.Drawing.Size(560, 526)
    $cfgForm.StartPosition = "CenterParent"
    $cfgForm.FormBorderStyle = "FixedDialog"
    $cfgForm.MaximizeBox = $false
    $cfgForm.MinimizeBox = $false
    $cfgForm.Font = $uiFont
    $cfgForm.BackColor = $t.Bg
    $cfgForm.ForeColor = $t.Text

    $cfgHeader = New-Object System.Windows.Forms.Panel
    $cfgHeader.Location = "0,0"
    $cfgHeader.Size = "560,40"
    $cfgHeader.BackColor = $t.HeaderBg
    $cfgHeader.Add_Paint({
            param($s, $e)
            $pen = New-Object System.Drawing.Pen($t.Border, 1)
            $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
            $pen.Dispose()
        })
    $cfgForm.Controls.Add($cfgHeader)

    $lblCfgHdr = New-Object System.Windows.Forms.Label
    $lblCfgHdr.Text = "Configure keepass.config.json"
    $lblCfgHdr.Font = $uiFontBold
    $lblCfgHdr.ForeColor = $t.Text
    $lblCfgHdr.Location = "18,10"
    $lblCfgHdr.Size = "480,20"
    $cfgHeader.Controls.Add($lblCfgHdr)

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Location = "16,50"
    $tabs.Size = New-Object System.Drawing.Size(514, 376)
    $tabs.Font = $uiFont

    $tabSecurity = New-Object System.Windows.Forms.TabPage("Security, Generator & UI")
    $tabSecurity.BackColor = $t.Surface
    $tabSecurity.ForeColor = $t.Text

    $tabPaths = New-Object System.Windows.Forms.TabPage("Paths & Files")
    $tabPaths.BackColor = $t.Surface
    $tabPaths.ForeColor = $t.Text

    [void]$tabs.TabPages.Add($tabSecurity)
    [void]$tabs.TabPages.Add($tabPaths)
    $cfgForm.Controls.Add($tabs)

    $lblIdle = New-Object System.Windows.Forms.Label; $lblIdle.Text = "IdleLockMinutes (0 = off):"; $lblIdle.Location = "16,18"; $lblIdle.Size = "175,20"; $lblIdle.ForeColor = $t.Muted
    $numIdle = New-Object System.Windows.Forms.NumericUpDown; $numIdle.Location = "195,15"; $numIdle.Size = "70,24"; $numIdle.Minimum = 0; $numIdle.Maximum = 240; $numIdle.Value = [Math]::Max(0, [Math]::Min(240, $IdleLockMinutes)); $numIdle.BackColor = $t.Bg; $numIdle.ForeColor = $t.Text

    $lblClip = New-Object System.Windows.Forms.Label; $lblClip.Text = "ClipboardSeconds:"; $lblClip.Location = "280,18"; $lblClip.Size = "130,20"; $lblClip.ForeColor = $t.Muted
    $numClip = New-Object System.Windows.Forms.NumericUpDown; $numClip.Location = "415,15"; $numClip.Size = "70,24"; $numClip.Minimum = 3; $numClip.Maximum = 300; $numClip.Value = [Math]::Max(3, [Math]::Min(300, $ClipboardSecs)); $numClip.BackColor = $t.Bg; $numClip.ForeColor = $t.Text

    $lblExp = New-Object System.Windows.Forms.Label; $lblExp.Text = "PasswordExpiryDays:"; $lblExp.Location = "16,54"; $lblExp.Size = "175,20"; $lblExp.ForeColor = $t.Muted
    $numExp = New-Object System.Windows.Forms.NumericUpDown; $numExp.Location = "195,51"; $numExp.Size = "70,24"; $numExp.Minimum = 0; $numExp.Maximum = 3650; $numExp.Value = [Math]::Max(0, [Math]::Min(3650, $PasswordExpiryDays)); $numExp.BackColor = $t.Bg; $numExp.ForeColor = $t.Text

    $lblHist = New-Object System.Windows.Forms.Label; $lblHist.Text = "MaxHistoryPerEntry:"; $lblHist.Location = "280,54"; $lblHist.Size = "130,20"; $lblHist.ForeColor = $t.Muted
    $numHist = New-Object System.Windows.Forms.NumericUpDown; $numHist.Location = "415,51"; $numHist.Size = "70,24"; $numHist.Minimum = 0; $numHist.Maximum = 100; $numHist.Value = [Math]::Max(0, [Math]::Min(100, $MaxHistoryPerEntry)); $numHist.BackColor = $t.Bg; $numHist.ForeColor = $t.Text

    $lblDefLen = New-Object System.Windows.Forms.Label; $lblDefLen.Text = "DefaultPasswordLength:"; $lblDefLen.Location = "16,90"; $lblDefLen.Size = "175,20"; $lblDefLen.ForeColor = $t.Muted
    $numDefLen = New-Object System.Windows.Forms.NumericUpDown; $numDefLen.Location = "195,87"; $numDefLen.Size = "70,24"; $numDefLen.Minimum = 6; $numDefLen.Maximum = 64; $numDefLen.Value = [Math]::Max(6, [Math]::Min(64, $DefaultPasswordLength)); $numDefLen.BackColor = $t.Bg; $numDefLen.ForeColor = $t.Text

    $lblDbl = New-Object System.Windows.Forms.Label; $lblDbl.Text = "DoubleClickAction:"; $lblDbl.Location = "16,128"; $lblDbl.Size = "175,20"; $lblDbl.ForeColor = $t.Muted
    $cmbDbl = New-Object System.Windows.Forms.ComboBox; $cmbDbl.Location = "195,125"; $cmbDbl.Size = "145,24"; $cmbDbl.DropDownStyle = "DropDownList"; $cmbDbl.FlatStyle = "Flat"; $cmbDbl.BackColor = $t.Bg; $cmbDbl.ForeColor = $t.Text
    [void]$cmbDbl.Items.AddRange(@("CopyPass", "QuickView", "CopyUser", "CopyUpn", "OpenUrl", "Edit"))
    $dblIdx = $cmbDbl.Items.IndexOf($DoubleClickAction)
    $cmbDbl.SelectedIndex = if ($dblIdx -ge 0) { $dblIdx } else { 0 }

    $lblThm = New-Object System.Windows.Forms.Label; $lblThm.Text = "IsDarkTheme:"; $lblThm.Location = "16,164"; $lblThm.Size = "175,20"; $lblThm.ForeColor = $t.Muted
    $cmbThm = New-Object System.Windows.Forms.ComboBox; $cmbThm.Location = "195,161"; $cmbThm.Size = "145,24"; $cmbThm.DropDownStyle = "DropDownList"; $cmbThm.FlatStyle = "Flat"; $cmbThm.BackColor = $t.Bg; $cmbThm.ForeColor = $t.Text
    [void]$cmbThm.Items.AddRange(@("Dark (true)", "Light (false)"))
    $cmbThm.SelectedIndex = if ($script:isDarkTheme) { 0 } else { 1 }

    $chkLockMin = New-Object System.Windows.Forms.CheckBox; $chkLockMin.Text = "LockOnMinimize (lock vault when minimized)"; $chkLockMin.Location = "16,198"; $chkLockMin.Size = "440,22"; $chkLockMin.Checked = $LockOnMinimize; $chkLockMin.ForeColor = $t.Text
    $chkTrayMin = New-Object System.Windows.Forms.CheckBox; $chkTrayMin.Text = "MinimizeToTray (hide window to system tray icon when minimized)"; $chkTrayMin.Location = "16,226"; $chkTrayMin.Size = "460,22"; $chkTrayMin.Checked = $MinimizeToTray; $chkTrayMin.ForeColor = $t.Text
    $chkMinAfterCopy = New-Object System.Windows.Forms.CheckBox; $chkMinAfterCopy.Text = "MinimizeAfterCopy (minimize to taskbar after copying User, Pass, or 2FA)"; $chkMinAfterCopy.Location = "16,254"; $chkMinAfterCopy.Size = "475,22"; $chkMinAfterCopy.Checked = $MinimizeAfterCopy; $chkMinAfterCopy.ForeColor = $t.Text
	
	$whfbSupported = Test-WindowsHelloAvailable
    $chkWhfb = New-Object System.Windows.Forms.CheckBox
    $chkWhfb.Text = if ($whfbSupported) {
        "EnableWhfb (unlock with Windows Hello PIN / fingerprint / face)"
    }
    else {
        "EnableWhfb (Windows Hello not configured on this device)"
    }
    $chkWhfb.Location = "16,282"
    $chkWhfb.Size = "475,22"
    $chkWhfb.Checked = ($script:EnableWhfb -and $whfbSupported)
    $chkWhfb.Enabled = $whfbSupported
    $chkWhfb.ForeColor = $t.Text
    $chkWhfb.Add_CheckedChanged($markCfgDirty)
	$btnResetWhfb = New-Object System.Windows.Forms.Button
    $btnResetWhfb.Text = "Reset / Re-link Windows Hello"
    $btnResetWhfb.Location = "36,308"
    $btnResetWhfb.Size = "198,26"
    $btnResetWhfb.Enabled = $whfbSupported
    Style-DialogButton -Btn $btnResetWhfb -Role "Subtle"

    $lblWhfbStatus = New-Object System.Windows.Forms.Label
    $lblWhfbStatus.Location = "242,312"
    $lblWhfbStatus.Size = "250,20"
    $lblWhfbStatus.Font = $uiSmallFont
    $lblWhfbStatus.ForeColor = $t.Muted
    $lblWhfbStatus.Text = if (Test-Path -LiteralPath $script:WhfbKeyPath) {
        "Status: Linked (.whfb cache active)"
    }
    else {
        "Status: Not linked"
    }

    $btnResetWhfb.Add_Click({
            $btnResetWhfb.Enabled = $false
            $pw = $null
            try {
                $targetCert = Resolve-VaultConfigPath -RawPath $txtCPath.Text.Trim()
                if ([string]::IsNullOrWhiteSpace($targetCert)) { $targetCert = $script:CertPath }
                $targetWhfbPath = [System.IO.Path]::ChangeExtension($targetCert, ".whfb")

                if (Test-Path -LiteralPath $targetWhfbPath) {
                    Remove-WhfbWrappedKey -InPath $targetWhfbPath
                }

                if ($null -eq $script:aesKey) {
                    $lblWhfbStatus.Text = "Status: Cache cleared (unlock to re-link)"
                    [System.Windows.Forms.MessageBox]::Show("Windows Hello cache cleared. Unlock the vault with your Master Password to re-link.", "Windows Hello Reset", "OK", "Information") | Out-Null
                    return
                }

                $pw = Show-TextPromptDialog -Title "Re-link Windows Hello" -LabelText "Enter your current Master Password to re-link Windows Hello:" -IsPassword $true -Owner $cfgForm
                if ([string]::IsNullOrWhiteSpace($pw)) {
                    $lblWhfbStatus.Text = "Status: Not linked"
                    return
                }

                $validPw = $false
                if ($script:vaultMode -eq "File") {
                    [byte[]]$testKey = Get-DerivedKey -Password $pw -Salt $script:vaultSalt
                    $diff = 0
                    for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($script:aesKey[$i] -bxor $testKey[$i]) }
                    [Array]::Clear($testKey, 0, $testKey.Length)
                    $validPw = ($diff -eq 0)
                }
                else {
                    $mCmd = $script:conn.CreateCommand()
                    $mCmd.CommandText = "SELECT salt, verifier, ver_iv FROM meta WHERE id = 1;"
                    $mr = $mCmd.ExecuteReader()
                    if ($mr.Read()) {
                        [byte[]]$testKey = Get-DerivedKey -Password $pw -Salt ([byte[]]$mr["salt"])
                        try {
                            $validPw = ((Unprotect-Secret -Cipher ([byte[]]$mr["verifier"]) -IV ([byte[]]$mr["ver_iv"]) -Key $testKey) -eq "VAULT_OK")
                        }
                        catch { }
                        [Array]::Clear($testKey, 0, $testKey.Length)
                    }
                    $mr.Close()
                }

                if (-not $validPw) {
                    $lblWhfbStatus.Text = "Status: Not linked (wrong password)"
                    [System.Windows.Forms.MessageBox]::Show("Incorrect Master Password. Windows Hello cache was cleared and not re-linked.", "Verification Failed", "OK", "Error") | Out-Null
                    return
                }

                if (-not (Request-WindowsHelloVerification -Message "Verify identity to re-link Windows Hello" -OwnerHandle $cfgForm.Handle)) {
                    $lblWhfbStatus.Text = "Status: Not linked (verification cancelled)"
                    return
                }

                $whfbDir = Split-Path -Path $targetWhfbPath -Parent
                if ($whfbDir -and -not (Test-Path -LiteralPath $whfbDir)) {
                    New-Item -ItemType Directory -Path $whfbDir -Force | Out-Null
                }

                Save-WhfbWrappedKey -AesKey $script:aesKey -MasterPassword $pw -OutPath $targetWhfbPath

                $chkWhfb.Checked = $true
                $script:EnableWhfb = $true
                $script:WhfbKeyPath = $targetWhfbPath
                Save-AppConfig
                $script:cfgDirty = $false

                $lblWhfbStatus.Text = "Status: Linked (.whfb cache active)"
                [System.Windows.Forms.MessageBox]::Show("Windows Hello has been reset and re-linked to your current Windows session.", "Windows Hello Linked", "OK", "Information") | Out-Null
            }
            finally {
                $pw = $null
                $btnResetWhfb.Enabled = $whfbSupported
                $cfgForm.Enabled = $true
                $cfgForm.Activate()
                $cfgForm.BringToFront()
            }
        })

    $tabSecurity.Controls.AddRange(@(
            $lblIdle, $numIdle, $lblClip, $numClip,
            $lblExp, $numExp, $lblHist, $numHist,
            $lblDefLen, $numDefLen, $lblTrashRet, $numTrashRet,
            $lblDbl, $cmbDbl, $lblThm, $cmbThm,
            $chkLockMin, $chkTrayMin, $chkMinAfterCopy, $chkWhfb,
            $btnResetWhfb, $lblWhfbStatus
        ))

    $lblVPath = New-Object System.Windows.Forms.Label; $lblVPath.Text = "VaultPath:"; $lblVPath.Location = "16,22"; $lblVPath.Size = "95,20"; $lblVPath.ForeColor = $t.Muted
    $txtVPath = New-Object System.Windows.Forms.TextBox; $txtVPath.Location = "115,19"; $txtVPath.Size = "300,24"; $txtVPath.BorderStyle = "FixedSingle"; $txtVPath.BackColor = $t.Bg; $txtVPath.ForeColor = $t.Text; $txtVPath.Text = (ConvertTo-PortableConfigPath -FullPath $VaultPath)
    $btnBrowseVault = New-Object System.Windows.Forms.Button; $btnBrowseVault.Text = "Browse"; $btnBrowseVault.Location = "421,18"; $btnBrowseVault.Size = "70,26"; Style-DialogButton -Btn $btnBrowseVault -Role "Default"

    $lblDPath = New-Object System.Windows.Forms.Label; $lblDPath.Text = "DllPath:"; $lblDPath.Location = "16,62"; $lblDPath.Size = "95,20"; $lblDPath.ForeColor = $t.Muted
    $txtDPath = New-Object System.Windows.Forms.TextBox; $txtDPath.Location = "115,59"; $txtDPath.Size = "300,24"; $txtDPath.BorderStyle = "FixedSingle"; $txtDPath.BackColor = $t.Bg; $txtDPath.ForeColor = $t.Text; $txtDPath.Text = (ConvertTo-PortableConfigPath -FullPath $dllPath)
    $btnBrowseDll = New-Object System.Windows.Forms.Button; $btnBrowseDll.Text = "Browse"; $btnBrowseDll.Location = "421,58"; $btnBrowseDll.Size = "70,26"; Style-DialogButton -Btn $btnBrowseDll -Role "Default"

    $lblCPath = New-Object System.Windows.Forms.Label; $lblCPath.Text = "CertPath:"; $lblCPath.Location = "16,102"; $lblCPath.Size = "95,20"; $lblCPath.ForeColor = $t.Muted
    $txtCPath = New-Object System.Windows.Forms.TextBox; $txtCPath.Location = "115,99"; $txtCPath.Size = "300,24"; $txtCPath.BorderStyle = "FixedSingle"; $txtCPath.BackColor = $t.Bg; $txtCPath.ForeColor = $t.Text; $txtCPath.Text = (ConvertTo-PortableConfigPath -FullPath $CertPath)
    $btnBrowseCert = New-Object System.Windows.Forms.Button; $btnBrowseCert.Text = "Browse"; $btnBrowseCert.Location = "421,98"; $btnBrowseCert.Size = "70,26"; Style-DialogButton -Btn $btnBrowseCert -Role "Default"

    $lblWPath = New-Object System.Windows.Forms.Label; $lblWPath.Text = "WordListPath:"; $lblWPath.Location = "16,142"; $lblWPath.Size = "95,20"; $lblWPath.ForeColor = $t.Muted
    $txtWPath = New-Object System.Windows.Forms.TextBox; $txtWPath.Location = "115,139"; $txtWPath.Size = "300,24"; $txtWPath.BorderStyle = "FixedSingle"; $txtWPath.BackColor = $t.Bg; $txtWPath.ForeColor = $t.Text; $txtWPath.Text = (ConvertTo-PortableConfigPath -FullPath $WordListPath)
    $btnBrowseWords = New-Object System.Windows.Forms.Button; $btnBrowseWords.Text = "Browse"; $btnBrowseWords.Location = "421,138"; $btnBrowseWords.Size = "70,26"; Style-DialogButton -Btn $btnBrowseWords -Role "Default"
    $lblFileLoc = New-Object System.Windows.Forms.Label; $lblFileLoc.Text = "Config File: $ConfigPath"; $lblFileLoc.Font = $uiSmallFont; $lblFileLoc.Location = "16,184"; $lblFileLoc.Size = "475,32"; $lblFileLoc.ForeColor = $t.Muted

    $btnBrowseVault.Add_Click({
            $sfd = New-Object System.Windows.Forms.SaveFileDialog; $sfd.Title = "Select Vault (.vault / .s3db)"; 
            $sfd.Filter = if ($script:sqliteAvailable) {
                "Encrypted File Vault (*.vault)|*.vault|SQLite Vault (*.s3db)|*.s3db|All Files (*.*)|*.*"
            } else {
                "Encrypted File Vault (*.vault)|*.vault|All Files (*.*)|*.*"
            }
            $sfd.OverwritePrompt = $false; $sfd.CheckFileExists = $false
            if ($sfd.ShowDialog() -eq "OK") { $txtVPath.Text = ConvertTo-PortableConfigPath -FullPath $sfd.FileName }
        })
    $btnBrowseDll.Add_Click({
            $ofd = New-Object System.Windows.Forms.OpenFileDialog; $ofd.Title = "Select System.Data.SQLite.dll"; $ofd.Filter = "DLL Files (*.dll)|*.dll|All Files (*.*)|*.*"
            if ($ofd.ShowDialog() -eq "OK") { $txtDPath.Text = ConvertTo-PortableConfigPath -FullPath $ofd.FileName }
        })
    $btnBrowseCert.Add_Click({
            $sfd = New-Object System.Windows.Forms.SaveFileDialog; $sfd.Title = "Select Certificate File (.pfx.b64)"; $sfd.Filter = "Base64 PFX (*.b64)|*.b64|All Files (*.*)|*.*"; $sfd.OverwritePrompt = $false; $sfd.CheckFileExists = $false
            if ($sfd.ShowDialog() -eq "OK") { $txtCPath.Text = ConvertTo-PortableConfigPath -FullPath $sfd.FileName }
        })
    $btnBrowseWords.Add_Click({
            $ofd = New-Object System.Windows.Forms.OpenFileDialog; $ofd.Title = "Select Wordlist File (.txt)"; $ofd.Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*"
            if ($ofd.ShowDialog() -eq "OK") { $txtWPath.Text = ConvertTo-PortableConfigPath -FullPath $ofd.FileName }
        })
    $tabPaths.Controls.AddRange(@(
            $lblVPath, $txtVPath, $btnBrowseVault,
            $lblDPath, $txtDPath, $btnBrowseDll,
            $lblCPath, $txtCPath, $btnBrowseCert,
            $lblWPath, $txtWPath, $btnBrowseWords,
            $lblFileLoc
        ))
    foreach ($numCtrl in @($numIdle, $numClip, $numExp, $numHist, $numDefLen, $numTrashRet)) {
        $numCtrl.Add_ValueChanged($markCfgDirty)
    }
    $cmbDbl.Add_SelectedIndexChanged($markCfgDirty)
    $cmbThm.Add_SelectedIndexChanged($markCfgDirty)
    $chkLockMin.Add_CheckedChanged($markCfgDirty)
    $chkTrayMin.Add_CheckedChanged($markCfgDirty)
    $chkMinAfterCopy.Add_CheckedChanged($markCfgDirty)
    foreach ($txtCtrl in @($txtVPath, $txtDPath, $txtCPath, $txtWPath)) {
        $txtCtrl.Add_TextChanged($markCfgDirty)
    }
    $btnSaveCfg = New-Object System.Windows.Forms.Button; $btnSaveCfg.Text = "Save Config"; $btnSaveCfg.Location = "348,434"; $btnSaveCfg.Size = "98,32"; $btnSaveCfg.DialogResult = "OK"
    Style-DialogButton -Btn $btnSaveCfg -Role "Primary"
    $btnCanCfg = New-Object System.Windows.Forms.Button; $btnCanCfg.Text = "Cancel"; $btnCanCfg.Location = "452,434"; $btnCanCfg.Size = "78,32"; $btnCanCfg.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCanCfg -Role "Default"
    $cfgForm.Controls.AddRange(@($btnSaveCfg, $btnCanCfg))
    $cfgForm.AcceptButton = $btnSaveCfg
    $cfgForm.CancelButton = $btnCanCfg
    Register-UnsavedCloseGuard -Form $cfgForm -SaveButton $btnSaveCfg -PromptTitle "Unsaved Settings" -PromptMessage "You have unsaved configuration changes.`n`nSave changes before closing?" -IsDirtyScript { $script:cfgDirty } -ValidateScript {
        if ([string]::IsNullOrWhiteSpace($txtVPath.Text) -or [string]::IsNullOrWhiteSpace($txtDPath.Text) -or [string]::IsNullOrWhiteSpace($txtCPath.Text)) {
            [System.Windows.Forms.MessageBox]::Show("VaultPath, DllPath, and CertPath cannot be empty.", "Invalid Configuration", "OK", "Warning") | Out-Null
            return $false
        }
        return $true
    }
    $btnSaveCfg.Add_Click({
            $cfgForm.DialogResult = [System.Windows.Forms.DialogResult]::OK
            $cfgForm.BeginInvoke([Action] { $cfgForm.Close() })
        })
    $btnCanCfg.Add_Click({
            $cfgForm.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
            $cfgForm.BeginInvoke([Action] { $cfgForm.Close() })
        })

    if ($cfgForm.ShowDialog() -eq "OK") {
        $script:TrashRetentionDays = [int]$numTrashRet.Value
        $newVaultFull = Resolve-VaultConfigPath -RawPath $txtVPath.Text.Trim()
        $newDllFull = Resolve-VaultConfigPath -RawPath $txtDPath.Text.Trim()
        $newCertFull = Resolve-VaultConfigPath -RawPath $txtCPath.Text.Trim()
        $newWordsFull = Resolve-VaultConfigPath -RawPath $txtWPath.Text.Trim()
        $corePathsChanged = ($newVaultFull -ne $VaultPath) -or ($newDllFull -ne $dllPath) -or ($newCertFull -ne $CertPath)
        if ($newWordsFull -ne $WordListPath) { $script:customWordList = $null }
		$script:VaultPath = $newVaultFull
        $script:dllPath = $newDllFull
        $script:CertPath = $newCertFull
        $script:WordListPath = $newWordsFull
        $script:EnableWhfb = $chkWhfb.Checked
        $script:WhfbKeyPath = [System.IO.Path]::ChangeExtension($script:CertPath, ".whfb")
        if (-not $script:EnableWhfb) {
            Remove-WhfbWrappedKey -InPath $script:WhfbKeyPath
        }
        elseif ($script:EnableWhfb -and $whfbSupported -and $null -ne $script:aesKey -and -not (Test-Path -LiteralPath $script:WhfbKeyPath)) {
            $pwForCache = Show-TextPromptDialog -Title "Link Windows Hello" -LabelText "Enter your current Master Password to enable Windows Hello:" -IsPassword $true
            if (-not [string]::IsNullOrWhiteSpace($pwForCache)) {
                try {
                    Save-WhfbWrappedKey -AesKey $script:aesKey -MasterPassword $pwForCache -OutPath $script:WhfbKeyPath
                }
                finally {
                    $pwForCache = $null
                }
            }
        }
        $script:IdleLockMinutes = [int]$numIdle.Value
        $script:ClipboardSecs = [int]$numClip.Value
        $script:PasswordExpiryDays = [int]$numExp.Value
        $script:MaxHistoryPerEntry = [int]$numHist.Value
        $script:DefaultPasswordLength = [int]$numDefLen.Value
        $script:LockOnMinimize = $chkLockMin.Checked
        $script:MinimizeToTray = $chkTrayMin.Checked
        $script:MinimizeAfterCopy = $chkMinAfterCopy.Checked
        $script:isDarkTheme = ($cmbThm.SelectedIndex -eq 0)
        $script:DoubleClickAction = [string]$cmbDbl.SelectedItem
        Save-AppConfig
        Apply-AppTheme
        $miViewExpired.Text = "Filter: Old Passwords (>${PasswordExpiryDays}d)"
        $script:lastActivity = [DateTime]::UtcNow
        if ($IdleLockMinutes -gt 0) { $idleTimer.Start() } else { $idleTimer.Stop() }
        $purgedCount = Invoke-AutoPurgeTrash
        Update-GroupTree -SelectGroupId $script:selectedGroupId
        Update-Grid -Filter $txtSearch.Text
        if ($corePathsChanged) {
            $statusLabel.Text = "Saved keepass.config.json. Restart keepass.ps1 to apply updated database/DLL paths."
            [System.Windows.Forms.MessageBox]::Show("Saved changes to keepass.config.json.`n`nRestart keepass.ps1 to apply updated VaultPath, DllPath, or CertPath.", "Restart Recommended", "OK", "Information") | Out-Null
        }
        else {
            $statusLabel.Text = "Saved keepass.config.json."
        }
    }
    $cfgForm.Dispose()
}
$backupVaultAction = {
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Title = "Export Encrypted JSON Backup"
    $sfd.Filter = "Encrypted Backup (*.bak)|*.bak|All Files (*.*)|*.*"
    $sfd.FileName = "vault_backup_$(Get-Date -Format 'yyyyMMdd_HHmmss').bak"
    if ($sfd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $bakPass = Show-TextPromptDialog -Title "Backup Encryption Password" -LabelText "Enter a password to encrypt this backup file:" -IsPassword $true
    if ([string]::IsNullOrWhiteSpace($bakPass)) { return }

    $groupsOut = New-Object System.Collections.Generic.List[object]
    $entriesOut = New-Object System.Collections.Generic.List[object]
    $fieldsByEntry = @{}
    $attsByEntry = @{}
    $jsonText = $null
    $activeReader = $null

    try {
        if ($script:vaultMode -eq "File") {
            foreach ($g in $script:vaultStore.groups) {
                $groupsOut.Add([ordered]@{
                    id         = [int]$g.id
                    parent_id  = if ($null -eq $g.parent_id) { $null } else { [int]$g.parent_id }
                    name       = Unprotect-FieldBox -Box $g.name -Key $script:aesKey
                    sort_order = [int]$g.sort_order
                })
            }
            foreach ($e in $script:vaultStore.entries) {
                $efList = @()
                foreach ($ef in $e.extra_fields) {
                    $efList += [ordered]@{ name = (Unprotect-FieldBox -Box $ef.name -Key $script:aesKey); value = (Unprotect-FieldBox -Box $ef.value -Key $script:aesKey) }
                }
                $attList = @()
                foreach ($att in $e.attachments) {
                    [byte[]]$rawBytes = Unprotect-BytesBox -Box $att.data -Key $script:aesKey
                    try {
                        $attList += [ordered]@{ name = (Unprotect-FieldBox -Box $att.name -Key $script:aesKey); data_base64 = [Convert]::ToBase64String($rawBytes) }
                    }
                    finally {
                        if ($rawBytes.Length -gt 0) { [Array]::Clear($rawBytes, 0, $rawBytes.Length) }
                    }
                }
                $entriesOut.Add([ordered]@{
                    group_id     = if ($null -eq $e.group_id) { $null } else { [int]$e.group_id }
                    title        = Unprotect-FieldBox -Box $e.title -Key $script:aesKey
                    username     = Unprotect-FieldBox -Box $e.username -Key $script:aesKey
                    upn          = Unprotect-FieldBox -Box $e.upn -Key $script:aesKey
                    password     = Unprotect-FieldBox -Box $e.password -Key $script:aesKey
                    url          = Unprotect-FieldBox -Box $e.url -Key $script:aesKey
                    totp         = Unprotect-FieldBox -Box $e.totp -Key $script:aesKey
                    notes        = Unprotect-FieldBox -Box $e.notes -Key $script:aesKey
                    updated_at   = [string]$e.updated_at
                    is_pinned    = [int]$e.is_pinned
                    deleted_at   = $e.deleted_at
                    extra_fields = $efList
                    attachments  = $attList
                })
            }
        }
        else {
            $gCmd = $script:conn.CreateCommand()
            $gCmd.CommandText = "SELECT id, parent_id, name, name_iv, COALESCE(sort_order, id) AS sort_order FROM groups;"
            $activeReader = $gCmd.ExecuteReader()
            while ($activeReader.Read()) {
                $groupsOut.Add([ordered]@{
                    id         = [int]$activeReader["id"]
                    parent_id  = if ($activeReader["parent_id"] -is [DBNull]) { $null } else { [int]$activeReader["parent_id"] }
                    name       = Unprotect-Secret -Cipher ([byte[]]$activeReader["name"]) -IV ([byte[]]$activeReader["name_iv"]) -Key $script:aesKey
                    sort_order = [int]$activeReader["sort_order"]
                })
            }
            $activeReader.Close(); $activeReader = $null

            $fCmd = $script:conn.CreateCommand()
            $fCmd.CommandText = "SELECT entry_id, field_name, name_iv, field_value, val_iv FROM entry_fields ORDER BY id ASC;"
            $activeReader = $fCmd.ExecuteReader()
            while ($activeReader.Read()) {
                $eid = [int]$activeReader["entry_id"]
                if (-not $fieldsByEntry.ContainsKey($eid)) { $fieldsByEntry[$eid] = New-Object System.Collections.Generic.List[object] }
                $fieldsByEntry[$eid].Add([ordered]@{
                        name  = Unprotect-Secret -Cipher ([byte[]]$activeReader["field_name"]) -IV ([byte[]]$activeReader["name_iv"]) -Key $script:aesKey
                        value = Unprotect-Secret -Cipher ([byte[]]$activeReader["field_value"]) -IV ([byte[]]$activeReader["val_iv"]) -Key $script:aesKey
                    })
            }
            $activeReader.Close(); $activeReader = $null

            $aCmd = $script:conn.CreateCommand()
            $aCmd.CommandText = "SELECT entry_id, file_name, name_iv, file_data, data_iv FROM entry_attachments ORDER BY id ASC;"
            $activeReader = $aCmd.ExecuteReader()
            while ($activeReader.Read()) {
                $eid = [int]$activeReader["entry_id"]
                if (-not $attsByEntry.ContainsKey($eid)) { $attsByEntry[$eid] = New-Object System.Collections.Generic.List[object] }
                [byte[]]$rawBytes = Unprotect-Bytes -Cipher ([byte[]]$activeReader["file_data"]) -IV ([byte[]]$activeReader["data_iv"]) -Key $script:aesKey
                try {
                    $attsByEntry[$eid].Add([ordered]@{
                            name        = Unprotect-Secret -Cipher ([byte[]]$activeReader["file_name"]) -IV ([byte[]]$activeReader["name_iv"]) -Key $script:aesKey
                            data_base64 = [Convert]::ToBase64String($rawBytes)
                        })
                }
                finally {
                    if ($rawBytes.Length -gt 0) { [Array]::Clear($rawBytes, 0, $rawBytes.Length) }
                }
            }
            $activeReader.Close(); $activeReader = $null

            $eCmd = $script:conn.CreateCommand()
            $eCmd.CommandText = "SELECT id, group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv, updated_at, COALESCE(is_pinned, 0) AS is_pinned, deleted_at FROM entries;"
            $activeReader = $eCmd.ExecuteReader()
            while ($activeReader.Read()) {
                $eid = [int]$activeReader["id"]
                $efList = if ($fieldsByEntry.ContainsKey($eid)) { @($fieldsByEntry[$eid]) } else { @() }
                $attList = if ($attsByEntry.ContainsKey($eid)) { @($attsByEntry[$eid]) } else { @() }
                $entriesOut.Add([ordered]@{
                    group_id     = if ($activeReader["group_id"] -is [DBNull]) { $null } else { [int]$activeReader["group_id"] }
                    title        = Unprotect-Secret -Cipher ([byte[]]$activeReader["title"]) -IV ([byte[]]$activeReader["title_iv"]) -Key $script:aesKey
                    username     = Unprotect-Secret -Cipher ([byte[]]$activeReader["username"]) -IV ([byte[]]$activeReader["user_iv"]) -Key $script:aesKey
                    upn          = if ($activeReader["upn"] -is [DBNull] -or $activeReader["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["upn"]) -IV ([byte[]]$activeReader["upn_iv"]) -Key $script:aesKey }
                    password     = Unprotect-Secret -Cipher ([byte[]]$activeReader["encrypted_password"]) -IV ([byte[]]$activeReader["iv"]) -Key $script:aesKey
                    url          = if ($activeReader["url"] -is [DBNull] -or $activeReader["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["url"]) -IV ([byte[]]$activeReader["url_iv"]) -Key $script:aesKey }
                    totp         = if ($activeReader["totp_secret"] -is [DBNull] -or $activeReader["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$activeReader["totp_secret"]) -IV ([byte[]]$activeReader["totp_iv"]) -Key $script:aesKey }
                    notes        = Unprotect-Secret -Cipher ([byte[]]$activeReader["notes"]) -IV ([byte[]]$activeReader["notes_iv"]) -Key $script:aesKey
                    updated_at   = [string]$activeReader["updated_at"]
                    is_pinned    = [int]$activeReader["is_pinned"]
                    deleted_at   = if ($activeReader["deleted_at"] -is [DBNull]) { $null } else { [string]$activeReader["deleted_at"] }
                    extra_fields = $efList
                    attachments  = $attList
                })
            }
            $activeReader.Close(); $activeReader = $null
        }

        $payloadObj = [ordered]@{
            exported_at = [DateTime]::UtcNow.ToString("o")
            groups      = @($groupsOut)
            entries     = @($entriesOut)
        }
        $jsonText = $payloadObj | ConvertTo-Json -Depth 6 -Compress
        $bakSalt = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($bakSalt); $rng.Dispose()
        [byte[]]$bakKey = Get-DerivedKey -Password $bakPass -Salt $bakSalt
        try {
            $bakEnc = Protect-Secret -PlainText $jsonText -Key $bakKey
            $envelope = [ordered]@{
                version = 2
                salt    = [Convert]::ToBase64String($bakSalt)
                iv      = [Convert]::ToBase64String($bakEnc.IV)
                cipher  = [Convert]::ToBase64String($bakEnc.Cipher)
            }
            $envelope | ConvertTo-Json -Depth 2 | Set-Content -Path $sfd.FileName -Encoding UTF8
            $statusLabel.Text = "Exported $($entriesOut.Count) entries and $($groupsOut.Count) groups to encrypted backup."
        }
        finally {
            [Array]::Clear($bakKey, 0, $bakKey.Length)
        }
    }
    finally {
        if ($null -ne $activeReader) { try { $activeReader.Close() } catch { } }
        $bakPass = $null; $jsonText = $null; $payloadObj = $null
        foreach ($ent in $entriesOut) {
            $ent.password = $null; $ent.totp = $null; $ent.username = $null; $ent.notes = $null
            foreach ($ef in $ent.extra_fields) { $ef.value = $null }
            foreach ($att in $ent.attachments) { $att.data_base64 = $null }
        }
        $entriesOut.Clear(); $groupsOut.Clear(); $fieldsByEntry.Clear(); $attsByEntry.Clear()
        [System.GC]::Collect()
    }
}

$restoreVaultAction = {
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = "Restore Encrypted JSON Backup"
    $ofd.Filter = "Encrypted Backup (*.bak)|*.bak|All Files (*.*)|*.*"
    if ($ofd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }

    $bakPass = Show-TextPromptDialog -Title "Decrypt Backup File" -LabelText "Enter the password used to encrypt this backup:" -IsPassword $true
    if ([string]::IsNullOrWhiteSpace($bakPass)) { return }

    $data = $null
    $jsonText = $null
    try {
        try {
            $envelope = Get-Content -Path $ofd.FileName -Raw | ConvertFrom-Json
            [byte[]]$bakSalt = [Convert]::FromBase64String($envelope.salt)
            [byte[]]$bakIv = [Convert]::FromBase64String($envelope.iv)
            [byte[]]$bakCipher = [Convert]::FromBase64String($envelope.cipher)

            [byte[]]$bakKey = Get-DerivedKey -Password $bakPass -Salt $bakSalt
            try {
                $jsonText = Unprotect-Secret -Cipher $bakCipher -IV $bakIv -Key $bakKey
            }
            finally {
                [Array]::Clear($bakKey, 0, $bakKey.Length)
                $bakPass = $null
            }

            $data = $jsonText | ConvertFrom-Json
            $jsonText = $null
        }
        catch {
            [System.Windows.Forms.MessageBox]::Show("Failed to decrypt backup. Check the backup password or file integrity.", "Restore Failed", "OK", "Error") | Out-Null
            return
        }

        $modeChoice = [System.Windows.Forms.MessageBox]::Show(
            "Found $($data.entries.Count) entries and $($data.groups.Count) groups.`n`nClick YES to MERGE into your current vault.`nClick NO to REPLACE all current groups and entries.",
            "Restore Mode",
            "YesNoCancel",
            "Question"
        )
        if ($modeChoice -eq [System.Windows.Forms.DialogResult]::Cancel) { return }

        if ($script:vaultMode -eq "File") {
            if ($modeChoice -eq [System.Windows.Forms.DialogResult]::No) {
                $script:vaultStore.groups.Clear()
                $script:vaultStore.entries.Clear()
                $script:vaultStore.nextGroupId = 1
                $script:vaultStore.nextEntryId = 1
            }

            $oldToNewGroupId = @{}
            $remainingGroups = New-Object System.Collections.Generic.List[object]
            foreach ($g in $data.groups) { $remainingGroups.Add($g) }
            $progressMade = $true
            while ($remainingGroups.Count -gt 0 -and $progressMade) {
                $progressMade = $false
                for ($i = $remainingGroups.Count - 1; $i -ge 0; $i--) {
                    $g = $remainingGroups[$i]
                    $canInsert = ($null -eq $g.parent_id) -or ($oldToNewGroupId.ContainsKey([int]$g.parent_id))
                    if ($canInsert) {
                        $newParentId = if ($null -eq $g.parent_id) { $null } else { [int]$oldToNewGroupId[[int]$g.parent_id] }
                        $soVal = if ($null -ne $g.sort_order) { [int]$g.sort_order } else { [int]$g.id }
                        $createdId = [int]$script:vaultStore.nextGroupId
                        $script:vaultStore.nextGroupId = $createdId + 1
                        $script:vaultStore.groups.Add([PSCustomObject]@{
                                id         = $createdId
                                parent_id  = $newParentId
                                name       = (Protect-FieldBox -PlainText ([string]$g.name) -Key $script:aesKey)
                                sort_order = $soVal
                            })
                        $oldToNewGroupId[[int]$g.id] = $createdId
                        $remainingGroups.RemoveAt($i)
                        $progressMade = $true
                    }
                }
            }
            foreach ($g in $remainingGroups) {
                $soVal = if ($null -ne $g.sort_order) { [int]$g.sort_order } else { [int]$g.id }
                $createdId = [int]$script:vaultStore.nextGroupId
                $script:vaultStore.nextGroupId = $createdId + 1
                $script:vaultStore.groups.Add([PSCustomObject]@{
                        id         = $createdId
                        parent_id  = $null
                        name       = (Protect-FieldBox -PlainText ([string]$g.name) -Key $script:aesKey)
                        sort_order = $soVal
                    })
                $oldToNewGroupId[[int]$g.id] = $createdId
            }

            foreach ($e in $data.entries) {
                $mappedGid = if ($null -ne $e.group_id -and $oldToNewGroupId.ContainsKey([int]$e.group_id)) { [int]$oldToNewGroupId[[int]$e.group_id] } else { $null }
                $efArr = @()
                if ($null -ne $e.extra_fields) {
                    foreach ($ef in $e.extra_fields) {
                        $efArr += [PSCustomObject]@{ name = (Protect-FieldBox -PlainText ([string]$ef.name) -Key $script:aesKey); value = (Protect-FieldBox -PlainText ([string]$ef.value) -Key $script:aesKey) }
                        $ef.value = $null
                    }
                }
                $attArr = @()
                if ($null -ne $e.attachments) {
                    foreach ($att in $e.attachments) {
                        [byte[]]$rawBytes = [Convert]::FromBase64String([string]$att.data_base64)
                        try {
                            $attArr += [PSCustomObject]@{ name = (Protect-FieldBox -PlainText ([string]$att.name) -Key $script:aesKey); data = (Protect-BytesBox -PlainBytes $rawBytes -Key $script:aesKey) }
                        }
                        finally {
                            if ($rawBytes.Length -gt 0) { [Array]::Clear($rawBytes, 0, $rawBytes.Length) }
                            $att.data_base64 = $null
                        }
                    }
                }
				$rawUpn = if ($null -ne $e.upn) { [string]$e.upn } else { "" }
                $newEid = [int]$script:vaultStore.nextEntryId
                $script:vaultStore.nextEntryId = $newEid + 1
                $script:vaultStore.entries.Add([PSCustomObject]@{
                        id           = $newEid
                        group_id     = $mappedGid
                        title        = (Protect-FieldBox -PlainText ([string]$e.title) -Key $script:aesKey)
                        username     = (Protect-FieldBox -PlainText ([string]$e.username) -Key $script:aesKey)
                        upn          = (Protect-FieldBox -PlainText $rawUpn -Key $script:aesKey)
                        password     = (Protect-FieldBox -PlainText ([string]$e.password) -Key $script:aesKey)
                        url          = (Protect-FieldBox -PlainText ([string]$e.url) -Key $script:aesKey)
                        totp         = (Protect-FieldBox -PlainText ([string]$e.totp) -Key $script:aesKey)
                        notes        = (Protect-FieldBox -PlainText ([string]$e.notes) -Key $script:aesKey)
                        updated_at   = if ([string]::IsNullOrWhiteSpace([string]$e.updated_at)) { [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss") } else { [string]$e.updated_at }
                        is_pinned    = if ($null -ne $e.is_pinned) { [int]$e.is_pinned } else { 0 }
                        deleted_at   = if ([string]::IsNullOrWhiteSpace([string]$e.deleted_at)) { $null } else { [string]$e.deleted_at }
                        history      = @()
                        extra_fields = $efArr
                        attachments  = $attArr
                    })
                $e.password = $null; $e.totp = $null; $e.username = $null; $e.notes = $null
            }
            Save-EncryptedVaultFile
            Update-GroupTree -SelectGroupId $null
            Update-Grid -Filter $txtSearch.Text
            $statusLabel.Text = "Restored $($data.entries.Count) entries and $($data.groups.Count) groups from backup."
            return
        }

        $tx = $script:conn.BeginTransaction()
        try {
            if ($modeChoice -eq [System.Windows.Forms.DialogResult]::No) {
                $delA = $script:conn.CreateCommand(); $delA.Transaction = $tx; $delA.CommandText = "DELETE FROM entry_attachments;"; $delA.ExecuteNonQuery() | Out-Null
                $delF = $script:conn.CreateCommand(); $delF.Transaction = $tx; $delF.CommandText = "DELETE FROM entry_fields;"; $delF.ExecuteNonQuery() | Out-Null
                $delH = $script:conn.CreateCommand(); $delH.Transaction = $tx; $delH.CommandText = "DELETE FROM password_history;"; $delH.ExecuteNonQuery() | Out-Null
                $delE = $script:conn.CreateCommand(); $delE.Transaction = $tx; $delE.CommandText = "DELETE FROM entries;"; $delE.ExecuteNonQuery() | Out-Null
                $delG = $script:conn.CreateCommand(); $delG.Transaction = $tx; $delG.CommandText = "DELETE FROM groups;"; $delG.ExecuteNonQuery() | Out-Null
            }

            $oldToNewGroupId = @{}
            $remainingGroups = New-Object System.Collections.Generic.List[object]
            foreach ($g in $data.groups) { $remainingGroups.Add($g) }
            $progressMade = $true
            while ($remainingGroups.Count -gt 0 -and $progressMade) {
                $progressMade = $false
                for ($i = $remainingGroups.Count - 1; $i -ge 0; $i--) {
                    $g = $remainingGroups[$i]
                    $canInsert = ($null -eq $g.parent_id) -or ($oldToNewGroupId.ContainsKey([int]$g.parent_id))
                    if ($canInsert) {
                        $newParentId = if ($null -eq $g.parent_id) { [DBNull]::Value } else { [int]$oldToNewGroupId[[int]$g.parent_id] }
                        $soVal = if ($null -ne $g.sort_order) { [int]$g.sort_order } else { [int]$g.id }
                        $encG = Protect-Secret -PlainText ([string]$g.name) -Key $script:aesKey
                        $insG = $script:conn.CreateCommand(); $insG.Transaction = $tx
                        $insG.CommandText = "INSERT INTO groups (parent_id, name, name_iv, sort_order) VALUES (@pid, @n, @niv, @so); SELECT last_insert_rowid();"
                        $insG.Parameters.AddWithValue("@pid", $newParentId) | Out-Null
                        $insG.Parameters.AddWithValue("@n", $encG.Cipher) | Out-Null
                        $insG.Parameters.AddWithValue("@niv", $encG.IV) | Out-Null
                        $insG.Parameters.AddWithValue("@so", $soVal) | Out-Null
                        $createdId = [int]$insG.ExecuteScalar()
                        $oldToNewGroupId[[int]$g.id] = $createdId
                        $remainingGroups.RemoveAt($i)
                        $progressMade = $true
                    }
                }
            }
            foreach ($g in $remainingGroups) {
                $soVal = if ($null -ne $g.sort_order) { [int]$g.sort_order } else { [int]$g.id }
                $encG = Protect-Secret -PlainText ([string]$g.name) -Key $script:aesKey
                $insG = $script:conn.CreateCommand(); $insG.Transaction = $tx
                $insG.CommandText = "INSERT INTO groups (parent_id, name, name_iv, sort_order) VALUES (NULL, @n, @niv, @so); SELECT last_insert_rowid();"
                $insG.Parameters.AddWithValue("@n", $encG.Cipher) | Out-Null
                $insG.Parameters.AddWithValue("@niv", $encG.IV) | Out-Null
                $insG.Parameters.AddWithValue("@so", $soVal) | Out-Null
                $oldToNewGroupId[[int]$g.id] = [int]$insG.ExecuteScalar()
            }
            foreach ($e in $data.entries) {
                $mappedGid = if ($null -ne $e.group_id -and $oldToNewGroupId.ContainsKey([int]$e.group_id)) { [int]$oldToNewGroupId[[int]$e.group_id] } else { [DBNull]::Value }
                $rawUpn = if ($null -ne $e.upn) { [string]$e.upn } else { "" }
                $encT = Protect-Secret -PlainText ([string]$e.title) -Key $script:aesKey
                $encU = Protect-Secret -PlainText ([string]$e.username) -Key $script:aesKey
                $encUpn = Protect-Secret -PlainText $rawUpn -Key $script:aesKey
                $encP = Protect-Secret -PlainText ([string]$e.password) -Key $script:aesKey
                $encUrl = Protect-Secret -PlainText ([string]$e.url) -Key $script:aesKey
                $encTotp = Protect-Secret -PlainText ([string]$e.totp) -Key $script:aesKey
                $encN = Protect-Secret -PlainText ([string]$e.notes) -Key $script:aesKey
                $pinVal = if ($null -ne $e.is_pinned) { [int]$e.is_pinned } else { 0 }
                $delVal = if ([string]::IsNullOrWhiteSpace([string]$e.deleted_at)) { [DBNull]::Value } else { [string]$e.deleted_at }
                $insE = $script:conn.CreateCommand(); $insE.Transaction = $tx
                $insE.CommandText = "INSERT INTO entries (group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv, is_pinned, deleted_at) VALUES (@gid, @t, @tiv, @u, @uiv, @upn, @upniv, @p, @piv, @url, @urliv, @totp, @totpiv, @n, @niv, @pin, @del); SELECT last_insert_rowid();"
                $insE.Parameters.AddWithValue("@gid", $mappedGid) | Out-Null; $insE.Parameters.AddWithValue("@t", $encT.Cipher) | Out-Null; $insE.Parameters.AddWithValue("@tiv", $encT.IV) | Out-Null
                $insE.Parameters.AddWithValue("@u", $encU.Cipher) | Out-Null; $insE.Parameters.AddWithValue("@uiv", $encU.IV) | Out-Null; $insE.Parameters.AddWithValue("@upn", $encUpn.Cipher) | Out-Null; $insE.Parameters.AddWithValue("@upniv", $encUpn.IV) | Out-Null
                $insE.Parameters.AddWithValue("@p", $encP.Cipher) | Out-Null; $insE.Parameters.AddWithValue("@piv", $encP.IV) | Out-Null; $insE.Parameters.AddWithValue("@url", $encUrl.Cipher) | Out-Null; $insE.Parameters.AddWithValue("@urliv", $encUrl.IV) | Out-Null
                $insE.Parameters.AddWithValue("@totp", $encTotp.Cipher) | Out-Null; $insE.Parameters.AddWithValue("@totpiv", $encTotp.IV) | Out-Null; $insE.Parameters.AddWithValue("@n", $encN.Cipher) | Out-Null
                $insE.Parameters.AddWithValue("@niv", $encN.IV) | Out-Null; $insE.Parameters.AddWithValue("@pin", $pinVal) | Out-Null; $insE.Parameters.AddWithValue("@del", $delVal) | Out-Null
                $restoredEntryId = [int]$insE.ExecuteScalar()

                if ($null -ne $e.extra_fields) {
                    foreach ($ef in $e.extra_fields) {
                        $encFn = Protect-Secret -PlainText ([string]$ef.name) -Key $script:aesKey
                        $encFv = Protect-Secret -PlainText ([string]$ef.value) -Key $script:aesKey
                        $ef.value = $null
                        $insF = $script:conn.CreateCommand(); $insF.Transaction = $tx
                        $insF.CommandText = "INSERT INTO entry_fields (entry_id, field_name, name_iv, field_value, val_iv) VALUES (@eid, @fn, @niv, @fv, @viv);"
                        $insF.Parameters.AddWithValue("@eid", $restoredEntryId) | Out-Null; $insF.Parameters.AddWithValue("@fn", $encFn.Cipher) | Out-Null
                        $insF.Parameters.AddWithValue("@niv", $encFn.IV) | Out-Null; $insF.Parameters.AddWithValue("@fv", $encFv.Cipher) | Out-Null; $insF.Parameters.AddWithValue("@viv", $encFv.IV) | Out-Null
                        $insF.ExecuteNonQuery() | Out-Null
                    }
                }
                if ($null -ne $e.attachments) {
                    foreach ($att in $e.attachments) {
                        [byte[]]$rawBytes = [Convert]::FromBase64String([string]$att.data_base64)
                        try {
                            $encAn = Protect-Secret -PlainText ([string]$att.name) -Key $script:aesKey
                            $encAd = Protect-Bytes -PlainBytes $rawBytes -Key $script:aesKey
                            $insA = $script:conn.CreateCommand(); $insA.Transaction = $tx
                            $insA.CommandText = "INSERT INTO entry_attachments (entry_id, file_name, name_iv, file_data, data_iv, file_size) VALUES (@eid, @fn, @niv, @fd, @div, @fsz);"
                            $insA.Parameters.AddWithValue("@eid", $restoredEntryId) | Out-Null; $insA.Parameters.AddWithValue("@fn", $encAn.Cipher) | Out-Null
                            $insA.Parameters.AddWithValue("@niv", $encAn.IV) | Out-Null; $insA.Parameters.AddWithValue("@fd", $encAd.Cipher) | Out-Null
                            $insA.Parameters.AddWithValue("@div", $encAd.IV) | Out-Null; $insA.Parameters.AddWithValue("@fsz", $rawBytes.Length) | Out-Null
                            $insA.ExecuteNonQuery() | Out-Null
                        }
                        finally {
                            if ($rawBytes.Length -gt 0) { [Array]::Clear($rawBytes, 0, $rawBytes.Length) }
                            $att.data_base64 = $null
                        }
                    }
                }
                $e.password = $null; $e.totp = $null; $e.username = $null; $e.notes = $null
            }
            $tx.Commit()
            Update-GroupTree -SelectGroupId $null
            Update-Grid -Filter $txtSearch.Text
            $statusLabel.Text = "Restored $($data.entries.Count) entries and $($data.groups.Count) groups from backup."
        }
        catch {
            $tx.Rollback()
            [System.Windows.Forms.MessageBox]::Show("Database error during restore. Changes rolled back.`n$($PSItem.Exception.Message)", "Restore Error", "OK", "Error") | Out-Null
        }
    }
    finally {
        $jsonText = $null
        if ($null -ne $data) {
            if ($null -ne $data.entries) {
                foreach ($e in $data.entries) { $e.password = $null; $e.totp = $null; $e.username = $null; $e.notes = $null }
            }
            $data = $null
        }
        [System.GC]::Collect()
    }
}


$changeMasterAction = {
    $t = Get-Theme
    $cpForm = New-Object System.Windows.Forms.Form
    $cpForm.Text = "Change Master Password"
    $cpForm.Size = New-Object System.Drawing.Size(410, 275)
    $cpForm.StartPosition = "CenterParent"
    $cpForm.FormBorderStyle = "FixedDialog"
    $cpForm.MaximizeBox = $false
    $cpForm.MinimizeBox = $false
    $cpForm.Font = $uiFont
    $cpForm.BackColor = $t.Bg
    $cpForm.ForeColor = $t.Text

    $cpHeader = New-Object System.Windows.Forms.Panel
    $cpHeader.Location = "0,0"
    $cpHeader.Size = "410,40"
    $cpHeader.BackColor = $t.HeaderBg
    $cpHeader.Add_Paint({
            param($s, $e)
            $pen = New-Object System.Drawing.Pen($t.Border, 1)
            $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
            $pen.Dispose()
        })
    $cpForm.Controls.Add($cpHeader)

    $lblCpHdr = New-Object System.Windows.Forms.Label
    $lblCpHdr.Text = "Change Master Password & Re-Encrypt Vault"
    $lblCpHdr.Font = $uiFontBold
    $lblCpHdr.ForeColor = $t.Text
    $lblCpHdr.Location = "18,10"
    $lblCpHdr.Size = "360,20"
    $cpHeader.Controls.Add($lblCpHdr)

    $lblCur = New-Object System.Windows.Forms.Label; $lblCur.Text = "Current Password:"; $lblCur.Location = "18,58"; $lblCur.Size = "130,20"; $lblCur.ForeColor = $t.Muted
    $txtCur = New-Object System.Windows.Forms.TextBox; $txtCur.Location = "152,55"; $txtCur.Size = "220,24"; $txtCur.UseSystemPasswordChar = $true; $txtCur.BorderStyle = "FixedSingle"; $txtCur.BackColor = $t.Surface; $txtCur.ForeColor = $t.Text
    $lblNew = New-Object System.Windows.Forms.Label; $lblNew.Text = "New Password:"; $lblNew.Location = "18,98"; $lblNew.Size = "130,20"; $lblNew.ForeColor = $t.Muted
    $txtNew = New-Object System.Windows.Forms.TextBox; $txtNew.Location = "152,95"; $txtNew.Size = "220,24"; $txtNew.UseSystemPasswordChar = $true; $txtNew.BorderStyle = "FixedSingle"; $txtNew.BackColor = $t.Surface; $txtNew.ForeColor = $t.Text
    $lblCnf = New-Object System.Windows.Forms.Label; $lblCnf.Text = "Confirm New:"; $lblCnf.Location = "18,138"; $lblCnf.Size = "130,20"; $lblCnf.ForeColor = $t.Muted
    $txtCnf = New-Object System.Windows.Forms.TextBox; $txtCnf.Location = "152,135"; $txtCnf.Size = "220,24"; $txtCnf.UseSystemPasswordChar = $true; $txtCnf.BorderStyle = "FixedSingle"; $txtCnf.BackColor = $t.Surface; $txtCnf.ForeColor = $t.Text

    $btnOk = New-Object System.Windows.Forms.Button; $btnOk.Text = "Re-Encrypt Vault"; $btnOk.Location = "162,184"; $btnOk.Size = "122,32"; $btnOk.DialogResult = "OK"
    Style-DialogButton -Btn $btnOk -Role "Primary"
    $btnCan = New-Object System.Windows.Forms.Button; $btnCan.Text = "Cancel"; $btnCan.Location = "292,184"; $btnCan.Size = "80,32"; $btnCan.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCan -Role "Default"

    $cpForm.Controls.AddRange(@($lblCur, $txtCur, $lblNew, $txtNew, $lblCnf, $txtCnf, $btnOk, $btnCan))
    $cpForm.AcceptButton = $btnOk
    $cpForm.CancelButton = $btnCan

    Register-UnsavedCloseGuard -Form $cpForm -SaveButton $btnOk -PromptTitle "Unsaved Password Change" `
        -PromptMessage "You have entered password changes that have not been applied.`n`nRe-encrypt vault with the new password before closing?" `
        -IsDirtyScript { (-not [string]::IsNullOrEmpty($txtCur.Text) -or -not [string]::IsNullOrEmpty($txtNew.Text) -or -not [string]::IsNullOrEmpty($txtCnf.Text)) } `
        -ValidateScript {
            if ([string]::IsNullOrWhiteSpace($txtNew.Text)) {
                [System.Windows.Forms.MessageBox]::Show("New password cannot be empty.", "Invalid Input", "OK", "Warning") | Out-Null
                return $false
            }
            if ($txtNew.Text -ne $txtCnf.Text) {
                [System.Windows.Forms.MessageBox]::Show("New passwords do not match.", "Mismatch", "OK", "Warning") | Out-Null
                return $false
            }
            return $true
        }

    try {
        if ($cpForm.ShowDialog() -ne "OK") { return }

        if (Invoke-VaultRekey -CurrentPassword $txtCur.Text -NewPassword $txtNew.Text) {
            $statusLabel.Text = "Master password changed and vault re-encrypted with HMAC-SHA256."
            [System.Windows.Forms.MessageBox]::Show("Master Password, cert file, and entire vault re-encrypted successfully.", "Success", "OK", "Information") | Out-Null
        }
        else {
            [System.Windows.Forms.MessageBox]::Show("Current Master Password is incorrect.", "Access Denied", "OK", "Error") | Out-Null
        }
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show("Failed to re-encrypt vault. Changes rolled back.`n$($PSItem.Exception.Message)", "Error", "OK", "Error") | Out-Null
    }
    finally {
        $txtCur.Clear()
        $txtNew.Clear()
        $txtCnf.Clear()
        $cpForm.Dispose()
        [System.GC]::Collect()
    }
}

$tuneupVaultAction = {
    $fileInfo = Get-Item $VaultPath
    $beforeKB = [math]::Round($fileInfo.Length / 1KB, 2)
    $issues = New-Object System.Collections.Generic.List[string]
    $repairedOrphans = 0
    $repairedLoops = 0
    $trimmedHistory = 0

    $purgedTrash = Invoke-AutoPurgeTrash

    $certRestored = $false
    if ([string]::IsNullOrWhiteSpace($CertPath) -or -not (Test-Path -LiteralPath $CertPath)) {
        if ($null -ne $script:vaultCert -and -not [string]::IsNullOrWhiteSpace($CertPath)) {
            $certPass = Show-TextPromptDialog -Title "Restore Missing Certificate" `
                -LabelText "Certificate file is missing. Enter Master Password to restore it:" `
                -IsPassword $true

            if (-not [string]::IsNullOrWhiteSpace($certPass)) {
                $isValidPass = $false
                if ($script:vaultMode -eq "File") {
                    [byte[]]$testKey = Get-DerivedKey -Password $certPass -Salt $script:vaultSalt
                    $diff = 0
                    for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($script:aesKey[$i] -bxor $testKey[$i]) }
                    [Array]::Clear($testKey, 0, $testKey.Length)
                    $isValidPass = ($diff -eq 0)
                }
                else {
                    $mCmd = $script:conn.CreateCommand()
                    $mCmd.CommandText = "SELECT salt, verifier, ver_iv FROM meta WHERE id = 1;"
                    $mr = $mCmd.ExecuteReader()
                    if ($mr.Read()) {
                        [byte[]]$testKey = Get-DerivedKey -Password $certPass -Salt ([byte[]]$mr["salt"])
                        try {
                            $isValidPass = ((Unprotect-Secret -Cipher ([byte[]]$mr["verifier"]) -IV ([byte[]]$mr["ver_iv"]) -Key $testKey) -eq "VAULT_OK")
                        }
                        catch { }
                        [Array]::Clear($testKey, 0, $testKey.Length)
                    }
                    $mr.Close()
                }

                if ($isValidPass) {
                    Ensure-VaultDirectories
                    Save-EncryptedBase64PfxFile -Cert $script:vaultCert -Password $certPass -AesKey $script:aesKey -OutFile $CertPath
                    $certRestored = $true
                }
                else {
                    $issues.Add("Certificate missing at '$CertPath' (auto-restore skipped: incorrect Master Password).")
                }
                $certPass = $null
            }
            else {
                $issues.Add("Certificate missing at '$CertPath' (auto-restore cancelled by user).")
            }			
        }
        else {
            $issues.Add("Encrypted certificate file missing at: $CertPath")
        }
    }
	if (-not $script:EnableWhfb -and (Test-Path -LiteralPath $script:WhfbKeyPath)) {
		Remove-WhfbWrappedKey -InPath $script:WhfbKeyPath
		$issues.Add("Removed orphaned Windows Hello cache (.whfb) because EnableWhfb is disabled.")
	}

    $passCounts = @{}
    $weakCount = 0
    $oldCount = 0
    $nowUtc = [DateTime]::UtcNow

    if ($script:vaultMode -eq "File") {
        [byte[]]$fb = [System.IO.File]::ReadAllBytes($VaultPath)
        if ($fb.Length -ge 80) {
            $s = New-Object byte[] 16; $iv = New-Object byte[] 16; $tag = New-Object byte[] 32
            $cLen = $fb.Length - 64; $c = New-Object byte[] $cLen
            [Buffer]::BlockCopy($fb, 0, $s, 0, 16)
            [Buffer]::BlockCopy($fb, 16, $iv, 0, 16)
            [Buffer]::BlockCopy($fb, 32, $tag, 0, 32)
            [Buffer]::BlockCopy($fb, 64, $c, 0, $cLen)

            $auth = New-Object byte[] (32 + $cLen)
            [Buffer]::BlockCopy($s, 0, $auth, 0, 16)
            [Buffer]::BlockCopy($iv, 0, $auth, 16, 16)
            [Buffer]::BlockCopy($c, 0, $auth, 32, $cLen)

            $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, $script:aesKey)
            [byte[]]$calcTag = $hmac.ComputeHash($auth)
            $hmac.Dispose()

            $diff = 0
            for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($tag[$i] -bxor $calcTag[$i]) }
            if ($diff -ne 0) { $issues.Add("Disk HMAC-SHA256 mismatch detected prior to rewrite.") }
        }
        $grpById = @{}
        foreach ($g in $script:vaultStore.groups) {
            $grpById[[int]$g.id] = $g
            try {
                $null = Unprotect-FieldBox -Box $g.name -Key $script:aesKey
            }
            catch {
                $issues.Add("Group #$($g.id) failed decryption check.")
            }
        }

        foreach ($g in $script:vaultStore.groups) {
            $gid = [int]$g.id
            if ($null -ne $g.parent_id -and -not $grpById.ContainsKey([int]$g.parent_id)) {
                $g.parent_id = $null
                $repairedOrphans++
                continue
            }

            $visited = New-Object System.Collections.Generic.HashSet[int]
            [void]$visited.Add($gid)
            $curr = $g
            while ($null -ne $curr.parent_id) {
                $pidInt = [int]$curr.parent_id
                if (-not $grpById.ContainsKey($pidInt)) {
                    $curr.parent_id = $null
                    $repairedOrphans++
                    break
                }
                if (-not $visited.Add($pidInt)) {
                    $curr.parent_id = $null
                    $repairedLoops++
                    break
                }
                $curr = $grpById[$pidInt]
            }
        }

        foreach ($e in $script:vaultStore.entries) {
            if ($null -ne $e.group_id -and -not $grpById.ContainsKey([int]$e.group_id)) {
                $e.group_id = $null
                $repairedOrphans++
            }
            $histArr = @($e.history)
            if ($MaxHistoryPerEntry -ge 0 -and $histArr.Count -gt $MaxHistoryPerEntry) {
                $trimmedHistory += ($histArr.Count - $MaxHistoryPerEntry)
                $e.history = if ($MaxHistoryPerEntry -eq 0) { @() } else { @($histArr | Select-Object -Last $MaxHistoryPerEntry) }
            }
            try {
                $null = Unprotect-FieldBox -Box $e.title -Key $script:aesKey
                $plainPass = Unprotect-FieldBox -Box $e.password -Key $script:aesKey
                $isDeleted = -not [string]::IsNullOrWhiteSpace([string]$e.deleted_at)

                if (-not $isDeleted) {
                    if (-not [string]::IsNullOrEmpty($plainPass)) {
                        if ($passCounts.ContainsKey($plainPass)) { $passCounts[$plainPass]++ } else { $passCounts[$plainPass] = 1 }
                    }
                    if ((Get-PasswordStrength -Password $plainPass).Entropy -lt 55) { $weakCount++ }

                    $parsedDate = [DateTime]::MinValue
                    if ($PasswordExpiryDays -gt 0 -and [DateTime]::TryParse([string]$e.updated_at, [ref]$parsedDate)) {
                        if ([Math]::Floor(($nowUtc - $parsedDate.ToUniversalTime()).TotalDays) -ge $PasswordExpiryDays) { $oldCount++ }
                    }
                }
                $plainPass = $null
            }
            catch {
                $issues.Add("Entry #$($e.id) failed decryption check.")
            }
        }

        Save-EncryptedVaultFile
    }
    else {
        $icCmd = $script:conn.CreateCommand()
        $icCmd.CommandText = "PRAGMA integrity_check;"
        $icRes = [string]$icCmd.ExecuteScalar()
        if ($icRes -ne "ok") { $issues.Add("PRAGMA integrity_check: $icRes") }
        $fixOrphGrp = $script:conn.CreateCommand()
        $fixOrphGrp.CommandText = "UPDATE groups SET parent_id = NULL WHERE parent_id IS NOT NULL AND parent_id NOT IN (SELECT id FROM groups);"
        $repairedOrphans += [int]$fixOrphGrp.ExecuteNonQuery()

        $gRead = $script:conn.CreateCommand()
        $gRead.CommandText = "SELECT id, parent_id, name, name_iv FROM groups;"
        $gr = $gRead.ExecuteReader()
        $parentMap = @{}
        while ($gr.Read()) {
            $gid = [int]$gr["id"]
            $parentMap[$gid] = if ($gr["parent_id"] -is [DBNull]) { $null } else { [int]$gr["parent_id"] }
            try {
                $null = Unprotect-Secret -Cipher ([byte[]]$gr["name"]) -IV ([byte[]]$gr["name_iv"]) -Key $script:aesKey
            }
            catch {
                $issues.Add("Group #$gid failed decryption check.")
            }
        }
        $gr.Close()
        $brokenGroupIds = New-Object System.Collections.Generic.HashSet[int]
        foreach ($gid in @($parentMap.Keys)) {
            $visited = New-Object System.Collections.Generic.HashSet[int]
            [void]$visited.Add($gid)
            $currId = $gid
            while ($null -ne $parentMap[$currId]) {
                $pidInt = [int]$parentMap[$currId]
                if (-not $parentMap.ContainsKey($pidInt)) {
                    [void]$brokenGroupIds.Add($currId)
                    $parentMap[$currId] = $null
                    break
                }
                if (-not $visited.Add($pidInt)) {
                    [void]$brokenGroupIds.Add($currId)
                    $parentMap[$currId] = $null
                    $repairedLoops++
                    break
                }
                $currId = $pidInt
            }
        }

        foreach ($bgId in $brokenGroupIds) {
            $brkCmd = $script:conn.CreateCommand()
            $brkCmd.CommandText = "UPDATE groups SET parent_id = NULL WHERE id = @id;"
            $brkCmd.Parameters.AddWithValue("@id", $bgId) | Out-Null
            $brkCmd.ExecuteNonQuery() | Out-Null
        }
        $fixGrp = $script:conn.CreateCommand()
        $fixGrp.CommandText = "UPDATE entries SET group_id = NULL WHERE group_id IS NOT NULL AND group_id NOT IN (SELECT id FROM groups);"
        $repairedOrphans += [int]$fixGrp.ExecuteNonQuery()

        foreach ($tbl in @("password_history", "entry_fields", "entry_attachments")) {
            $delOrph = $script:conn.CreateCommand()
            $delOrph.CommandText = "DELETE FROM $tbl WHERE entry_id NOT IN (SELECT id FROM entries);"
            $repairedOrphans += [int]$delOrph.ExecuteNonQuery()
        }
        if ($MaxHistoryPerEntry -ge 0) {
            $trimCmd = $script:conn.CreateCommand()
            if ($MaxHistoryPerEntry -eq 0) {
                $trimCmd.CommandText = "DELETE FROM password_history;"
            }
            else {
                $trimCmd.CommandText = @"
DELETE FROM password_history
WHERE id NOT IN (
    SELECT h1.id FROM password_history h1
    WHERE (SELECT COUNT(*) FROM password_history h2 WHERE h2.entry_id = h1.entry_id AND h2.id >= h1.id) <= $MaxHistoryPerEntry
);
"@
            }
            $trimmedHistory += [int]$trimCmd.ExecuteNonQuery()
        }
        $legacyUnauthCount = 0
        $chkCmd = $script:conn.CreateCommand()
        $chkCmd.CommandText = "SELECT id, title, title_iv, encrypted_password, iv, updated_at, deleted_at FROM entries;"
        $r = $chkCmd.ExecuteReader()
        while ($r.Read()) {
            try {
                [byte[]]$encTitleBytes = [byte[]]$r["title"]
                if ($encTitleBytes.Length -lt 48 -or (($encTitleBytes.Length - 32) % 16 -ne 0)) {
                    $legacyUnauthCount++
                }
                $null = Unprotect-Secret -Cipher $encTitleBytes -IV ([byte[]]$r["title_iv"]) -Key $script:aesKey
                $plainPass = Unprotect-Secret -Cipher ([byte[]]$r["encrypted_password"]) -IV ([byte[]]$r["iv"]) -Key $script:aesKey
                $isDeleted = -not ($r["deleted_at"] -is [DBNull] -or [string]::IsNullOrWhiteSpace([string]$r["deleted_at"]))

                if (-not $isDeleted) {
                    if (-not [string]::IsNullOrEmpty($plainPass)) {
                        if ($passCounts.ContainsKey($plainPass)) { $passCounts[$plainPass]++ } else { $passCounts[$plainPass] = 1 }
                    }
                    if ((Get-PasswordStrength -Password $plainPass).Entropy -lt 55) { $weakCount++ }

                    $parsedDate = [DateTime]::MinValue
                    if ($PasswordExpiryDays -gt 0 -and [DateTime]::TryParse([string]$r["updated_at"], [ref]$parsedDate)) {
                        if ([Math]::Floor(($nowUtc - $parsedDate.ToUniversalTime()).TotalDays) -ge $PasswordExpiryDays) { $oldCount++ }
                    }
                }
                $plainPass = $null
            }
            catch {
                $issues.Add("Entry #$($r['id']) failed decryption check.")
            }
        }
        $r.Close()
        $cmd = $script:conn.CreateCommand()
        $cmd.CommandText = "VACUUM;"
        $cmd.ExecuteNonQuery() | Out-Null
    }
    $reusedCount = 0
    foreach ($cnt in $passCounts.Values) {
        if ($cnt -gt 1) { $reusedCount += $cnt }
    }
    $passCounts.Clear()

    if ($repairedOrphans -gt 0 -or $repairedLoops -gt 0) {
        Update-GroupTree -SelectGroupId $script:selectedGroupId
    }
    Update-Grid -Filter $txtSearch.Text
    $fileInfo.Refresh()
    $afterKB = [math]::Round($fileInfo.Length / 1KB, 2)

    $statusLabel.Text = "Tuneup complete: $beforeKB KB -> $afterKB KB | Purged: $purgedTrash | Orphans: $repairedOrphans | Loops: $repairedLoops | Issues: $($issues.Count)"
    $reportHeader = if ($issues.Count -gt 0) {
        "STATUS: WARNING - $($issues.Count) integrity issue(s) detected"
    }
    else {
        "STATUS: HEALTHY - Vault passed all integrity & decryption checks"
    }

    $reportLines = New-Object System.Collections.Generic.List[string]
    $reportLines.Add("MiniPass Vault v$($script:AppVersion) — Tuneup & Integrity Report")
    $reportLines.Add("Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $reportLines.Add("Vault: $VaultPath ($($script:vaultMode))")
    $reportLines.Add($reportHeader)
    $reportLines.Add(("-" * 58))
    $reportLines.Add("Compaction & Maintenance:")
    $reportLines.Add("  • File Size: $beforeKB KB -> $afterKB KB")
    $reportLines.Add("  • Expired Trash Purged: $purgedTrash")
    $reportLines.Add("  • Orphaned Links Cleaned: $repairedOrphans")
    $reportLines.Add("  • Circular Group Loops Broken: $repairedLoops")
    $reportLines.Add("  • Excess History Trimmed: $trimmedHistory")
    if ($certRestored) {
        $reportLines.Add("  • Missing Certificate Restored: $CertPath")
    }
	if ($legacyUnauthCount -gt 0) {
        $reportLines.Add("  • Legacy Unauthenticated Rows: $legacyUnauthCount (run Change Master Password to upgrade all rows to HMAC-SHA256)")
    }
    $reportLines.Add("")
    $reportLines.Add("Active Password Health:")
    $reportLines.Add("  • Weak Passwords (< 55 bits): $weakCount")
    $reportLines.Add("  • Reused Passwords: $reusedCount")
    $reportLines.Add("  • Expired Passwords (>${PasswordExpiryDays}d): $oldCount")

    if ($issues.Count -gt 0) {
        $reportLines.Add("")
        $reportLines.Add("Detected Integrity Issues:")
        foreach ($iss in $issues) {
            $reportLines.Add("  [!] $iss")
        }
    }

        $fullReportText = $reportLines -join "`r`n"
    $t = Get-Theme
    $repForm = New-Object System.Windows.Forms.Form
    $repForm.Text = "Vault Tuneup & Integrity Report"
    $repForm.Size = New-Object System.Drawing.Size(650, 425)
    $repForm.StartPosition = "CenterParent"
    $repForm.FormBorderStyle = "FixedDialog"
    $repForm.MaximizeBox = $false
    $repForm.MinimizeBox = $false
    $repForm.Font = $uiFont
    $repForm.BackColor = $t.Bg
    $repForm.ForeColor = $t.Text

    $repHdr = New-Object System.Windows.Forms.Panel
    $repHdr.Location = "0,0"; $repHdr.Size = "650,42"; $repHdr.BackColor = $t.HeaderBg
    $repHdr.Add_Paint({
            param($s, $e)
            $pen = New-Object System.Drawing.Pen($t.Border, 1)
            $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
            $pen.Dispose()
        })
    $repForm.Controls.Add($repHdr)

    $lblRepTitle = New-Object System.Windows.Forms.Label
    $lblRepTitle.Text = if ($issues.Count -gt 0) { "Tuneup Complete — $($issues.Count) Integrity Issue(s) Found" } else { "Tuneup Complete — Vault Integrity Verified" }
    $lblRepTitle.Font = $uiFontBold
    $lblRepTitle.ForeColor = if ($issues.Count -gt 0) { [System.Drawing.Color]::FromArgb(248, 113, 113) } else { $t.AccentText }
    $lblRepTitle.Location = "16,11"; $lblRepTitle.Size = "535,20"
    $repHdr.Controls.Add($lblRepTitle)

    $txtReport = New-Object System.Windows.Forms.TextBox
    $txtReport.Location = "16,54"; $txtReport.Size = "602,270"
    $txtReport.Multiline = $true; $txtReport.ReadOnly = $true; $txtReport.ScrollBars = "Vertical"
    $txtReport.BorderStyle = "FixedSingle"; $txtReport.BackColor = $t.Surface; $txtReport.ForeColor = $t.Text
    $txtReport.Font = New-Object System.Drawing.Font("Consolas", 9.5)
    $txtReport.Text = $fullReportText
    $txtReport.SelectionLength = 0

    $btnCopyRep = New-Object System.Windows.Forms.Button
    $btnCopyRep.Text = "Copy Report"
    $btnCopyRep.Location = "16,336"; $btnCopyRep.Size = "102,32"
    Style-DialogButton -Btn $btnCopyRep -Role $(if ($issues.Count -gt 0) { "Subtle" } else { "Default" })
    $btnCopyRep.Add_Click({
            [System.Windows.Forms.Clipboard]::SetText($fullReportText)
            $btnCopyRep.Text = "Copied!"
            $statusLabel.Text = "Copied tuneup report to clipboard."
        })

    $btnSaveRep = New-Object System.Windows.Forms.Button
    $btnSaveRep.Text = "Save Report..."
    $btnSaveRep.Location = "124,336"; $btnSaveRep.Size = "112,32"
    Style-DialogButton -Btn $btnSaveRep -Role $(if ($issues.Count -gt 0) { "Primary" } else { "Default" })
    $btnSaveRep.Add_Click({
            $sfd = New-Object System.Windows.Forms.SaveFileDialog
            $sfd.Title = "Save Vault Tuneup Report"
            $sfd.Filter = "Text Report (*.txt)|*.txt|All Files (*.*)|*.*"
            $sfd.FileName = "vault_tuneup_report_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
            if ($sfd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                Set-Content -Path $sfd.FileName -Value $fullReportText -Encoding UTF8
                $statusLabel.Text = "Saved tuneup report to $($sfd.FileName)"
            }
        })

    $btnViewWeak = New-Object System.Windows.Forms.Button
    $btnViewWeak.Text = "View Weak / Reused"
    $btnViewWeak.Location = "242,336"; $btnViewWeak.Size = "146,32"
    $btnViewWeak.Visible = (($weakCount + $reusedCount) -gt 0)
    Style-DialogButton -Btn $btnViewWeak -Role "Subtle"
    $btnViewWeak.Add_Click({
            $repForm.Close()
            $txtSearch.Clear()
            $script:showExpiredOnly = $false
            $miViewExpired.Checked = $false
            Update-GroupTree -SelectGroupId -5
            Update-Grid -Filter ""
            $statusLabel.Text = "Viewing Smart Filter: ⚠ Weak / Reused ($weakCount weak, $reusedCount reused)."
        })
	$btnUpgradeCrypto = New-Object System.Windows.Forms.Button
    $btnUpgradeCrypto.Text = "Upgrade Encryption (Re-key)"
    $btnUpgradeCrypto.Location = "394,336"; $btnUpgradeCrypto.Size = "138,32"
    $btnUpgradeCrypto.Visible = ($legacyUnauthCount -gt 0)
    Style-DialogButton -Btn $btnUpgradeCrypto -Role "Primary"
    $btnUpgradeCrypto.Add_Click({
            $pw = Show-TextPromptDialog -Title "Upgrade Vault Encryption" `
                -LabelText "Enter your current Master Password to re-key all rows with HMAC-SHA256:" `
                -IsPassword $true -Owner $repForm
            if ([string]::IsNullOrWhiteSpace($pw)) { return }

            try {
                if (Invoke-VaultRekey -CurrentPassword $pw -NewPassword $pw) {
                    $pw = $null
                    $btnUpgradeCrypto.Visible = $false
                    $txtReport.AppendText("`r`n`r`n[OK] All vault records re-keyed with a fresh salt and HMAC-SHA256 authentication.")
                    $statusLabel.Text = "Vault re-keyed and upgraded to HMAC-SHA256 authentication."
                    [System.Windows.Forms.MessageBox]::Show("All vault entries, groups, history, and attachments have been re-keyed with a fresh salt and HMAC-SHA256.", "Encryption Upgraded", "OK", "Information") | Out-Null
                }
                else {
                    $pw = $null
                    [System.Windows.Forms.MessageBox]::Show("Incorrect Master Password.", "Verification Failed", "OK", "Error") | Out-Null
                }
            }
            catch {
                $pw = $null
                [System.Windows.Forms.MessageBox]::Show("Re-key failed: $($PSItem.Exception.Message)", "Re-key Error", "OK", "Error") | Out-Null
            }
        })

    $btnCloseRep = New-Object System.Windows.Forms.Button
    $btnCloseRep.Text = "Close"
    $btnCloseRep.Location = "538,336"; $btnCloseRep.Size = "80,32"
    $btnCloseRep.DialogResult = "Cancel"
    Style-DialogButton -Btn $btnCloseRep -Role $(if ($issues.Count -gt 0) { "Default" } else { "Primary" })

    $repForm.Controls.AddRange(@($txtReport, $btnCopyRep, $btnSaveRep, $btnViewWeak, $btnUpgradeCrypto, $btnCloseRep))
    $repForm.CancelButton = $btnCloseRep
    [void]$repForm.ShowDialog()
    $repForm.Dispose()
}

$importKeePassXmlAction = {
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = "Import Passwords from KeePass XML (2.x)"
    $ofd.Filter = "KeePass XML Files (*.xml)|*.xml|All Files (*.*)|*.*"
    if ($ofd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }

    [xml]$xmlDoc = $null
    $rootGroup = $null
    $tx = $null

    try {
        try {
            $rawXml = Get-Content -Path $ofd.FileName -Raw -Encoding UTF8
            $xmlDoc = [xml]$rawXml
            $rawXml = $null
        }
        catch {
            [System.Windows.Forms.MessageBox]::Show("Failed to parse KeePass XML file.`n$($PSItem.Exception.Message)", "XML Import Error", "OK", "Error") | Out-Null
            return
        }

        $rootGroup = $xmlDoc.KeePassFile.Root.Group
        if ($null -eq $rootGroup) {
            [System.Windows.Forms.MessageBox]::Show("No <KeePassFile><Root><Group> structure found in XML.", "Invalid KeePass XML", "OK", "Warning") | Out-Null
            return
        }

        $script:xmlImportedEntries = 0
        $script:xmlImportedGroups  = 0
        $nowIso = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss")

        function Import-KeePassXmlGroupNode {
            param(
                [System.Xml.XmlElement]$GroupNode,
                [object]$ParentGroupId,
                [bool]$IsRootContainer = $false,
                [object]$Transaction = $null
            )

            $currentGroupId = $ParentGroupId
            $rawGrpName = [string]$GroupNode.Name
            if (-not $IsRootContainer -and -not [string]::IsNullOrWhiteSpace($rawGrpName)) {
                if ($rawGrpName -eq "Recycle Bin" -or $rawGrpName -eq "Backup") { return }

                $cleanName = ($rawGrpName -replace '[^a-zA-Z0-9 _\-&\(\)]', ' ' -replace '\s+', ' ').Trim()
                if ([string]::IsNullOrWhiteSpace($cleanName)) { $cleanName = "Imported Group" }
                if ($cleanName.Length -gt 60) { $cleanName = $cleanName.Substring(0, 60).Trim() }
                $existingId = $null
                foreach ($gid in $script:groupNameMap.Keys) {
                    $pMatch = (($null -eq $ParentGroupId -and $null -eq $script:groupParentMap[$gid]) -or
                               ($null -ne $ParentGroupId -and $null -ne $script:groupParentMap[$gid] -and [int]$ParentGroupId -eq [int]$script:groupParentMap[$gid]))
                    if ($pMatch -and $script:groupNameMap[$gid].Equals($cleanName, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $existingId = [int]$gid
                        break
                    }
                }

                if ($null -ne $existingId) {
                    $currentGroupId = $existingId
                }
                else {
                    if ($script:vaultMode -eq "File") {
                        $newGid = [int]$script:vaultStore.nextGroupId
                        $script:vaultStore.nextGroupId = $newGid + 1
                        $script:vaultStore.groups.Add([PSCustomObject]@{
                            id         = $newGid
                            parent_id  = $ParentGroupId
                            name       = (Protect-FieldBox -PlainText $cleanName -Key $script:aesKey)
                            sort_order = $newGid
                        })
                        $currentGroupId = $newGid
                    }
                    else {
                        $encG = Protect-Secret -PlainText $cleanName -Key $script:aesKey
                        $gCmd = $script:conn.CreateCommand()
                        if ($null -ne $Transaction) { $gCmd.Transaction = $Transaction }
                        if ($null -eq $ParentGroupId) {
                            $gCmd.CommandText = "INSERT INTO groups (parent_id, name, name_iv, sort_order) VALUES (NULL, @n, @niv, COALESCE((SELECT MAX(sort_order) FROM groups WHERE parent_id IS NULL), 0) + 1); SELECT last_insert_rowid();"
                        }
                        else {
                            $gCmd.CommandText = "INSERT INTO groups (parent_id, name, name_iv, sort_order) VALUES (@pid, @n, @niv, COALESCE((SELECT MAX(sort_order) FROM groups WHERE parent_id = @pid), 0) + 1); SELECT last_insert_rowid();"
                            $gCmd.Parameters.AddWithValue("@pid", [int]$ParentGroupId) | Out-Null
                        }
                        $gCmd.Parameters.AddWithValue("@n", $encG.Cipher) | Out-Null
                        $gCmd.Parameters.AddWithValue("@niv", $encG.IV) | Out-Null
                        $currentGroupId = [int]$gCmd.ExecuteScalar()
                    }
                    $script:groupNameMap[$currentGroupId] = $cleanName
                    $script:groupParentMap[$currentGroupId] = $ParentGroupId
                    $script:xmlImportedGroups++
                }
            }
            foreach ($entryNode in $GroupNode.SelectNodes("Entry")) {
                $fields = @{}
                $extraList = New-Object System.Collections.Generic.List[PSCustomObject]
                $pass = ""; $totp = ""; $user = ""; $notes = ""
                try {
                    foreach ($strNode in $entryNode.SelectNodes("String")) {
                        $k = [string]$strNode.Key
                        $v = if ($strNode.Value -is [System.Xml.XmlElement]) { [string]$strNode.Value.InnerText } else { [string]$strNode.Value }
                        $fields[$k] = $v
                        if ($k -notin @("Title", "UserName", "Password", "URL", "Notes", "otp", "TOTP Seed")) {
                            $extraList.Add([PSCustomObject]@{ Name = $k; Value = $v })
                        }
                    }

                    $title = if ($fields["Title"]) { $fields["Title"].Trim() } elseif ($fields["URL"]) { $fields["URL"].Trim() } else { "Imported Entry" }
                    $user  = if ($fields["UserName"]) { $fields["UserName"].Trim() } else { "" }
                    $pass  = if ($fields["Password"]) { $fields["Password"] } else { "" }
                    $url   = if ($fields["URL"]) { $fields["URL"].Trim() } else { "" }
                    $notes = if ($fields["Notes"]) { $fields["Notes"].Trim() } else { "" }
                    $totp  = if ($fields["otp"]) { $fields["otp"].Trim() } elseif ($fields["TOTP Seed"]) { $fields["TOTP Seed"].Trim() } else { "" }

                    if ([string]::IsNullOrEmpty($pass) -and [string]::IsNullOrEmpty($user)) { continue }

                    if ($script:vaultMode -eq "File") {
                        $efArr = @()
                        foreach ($ef in $extraList) {
                            $efArr += [PSCustomObject]@{
                                name  = (Protect-FieldBox -PlainText $ef.Name -Key $script:aesKey)
                                value = (Protect-FieldBox -PlainText $ef.Value -Key $script:aesKey)
                            }
                            $ef.Value = $null
                        }
                        $newEid = [int]$script:vaultStore.nextEntryId
                        $script:vaultStore.nextEntryId = $newEid + 1
                        $script:vaultStore.entries.Add([PSCustomObject]@{
                            id           = $newEid
                            group_id     = $currentGroupId
                            title        = (Protect-FieldBox -PlainText $title -Key $script:aesKey)
                            username     = (Protect-FieldBox -PlainText $user -Key $script:aesKey)
                            password     = (Protect-FieldBox -PlainText $pass -Key $script:aesKey)
                            url          = (Protect-FieldBox -PlainText $url -Key $script:aesKey)
                            totp         = (Protect-FieldBox -PlainText $totp -Key $script:aesKey)
                            notes        = (Protect-FieldBox -PlainText $notes -Key $script:aesKey)
                            updated_at   = $nowIso
                            is_pinned    = 0
                            deleted_at   = $null
                            history      = @()
                            extra_fields = $efArr
                            attachments  = @()
                        })
                    }
                    else {
                        $gidVal  = if ($null -eq $currentGroupId) { [DBNull]::Value } else { [int]$currentGroupId }
                        $encT    = Protect-Secret -PlainText $title -Key $script:aesKey
                        $encU    = Protect-Secret -PlainText $user  -Key $script:aesKey
                        $encP    = Protect-Secret -PlainText $pass  -Key $script:aesKey
                        $encUrl  = Protect-Secret -PlainText $url   -Key $script:aesKey
                        $encTotp = Protect-Secret -PlainText $totp  -Key $script:aesKey
                        $encN    = Protect-Secret -PlainText $notes -Key $script:aesKey

                        $ins = $script:conn.CreateCommand()
                        if ($null -ne $Transaction) { $ins.Transaction = $Transaction }
                        $ins.CommandText = @"
INSERT INTO entries (group_id, title, title_iv, username, user_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv)
VALUES (@gid, @t, @tiv, @u, @uiv, @p, @piv, @url, @urliv, @totp, @totpiv, @n, @niv);
SELECT last_insert_rowid();
"@
                        $ins.Parameters.AddWithValue("@gid", $gidVal)          | Out-Null
                        $ins.Parameters.AddWithValue("@t", $encT.Cipher)     | Out-Null
                        $ins.Parameters.AddWithValue("@tiv", $encT.IV)         | Out-Null
                        $ins.Parameters.AddWithValue("@u", $encU.Cipher)     | Out-Null
                        $ins.Parameters.AddWithValue("@uiv", $encU.IV)         | Out-Null
                        $ins.Parameters.AddWithValue("@p", $encP.Cipher)     | Out-Null
                        $ins.Parameters.AddWithValue("@piv", $encP.IV)         | Out-Null
                        $ins.Parameters.AddWithValue("@url", $encUrl.Cipher)   | Out-Null
                        $ins.Parameters.AddWithValue("@urliv", $encUrl.IV)       | Out-Null
                        $ins.Parameters.AddWithValue("@totp", $encTotp.Cipher)  | Out-Null
                        $ins.Parameters.AddWithValue("@totpiv", $encTotp.IV)      | Out-Null
                        $ins.Parameters.AddWithValue("@n", $encN.Cipher)     | Out-Null
                        $ins.Parameters.AddWithValue("@niv", $encN.IV)         | Out-Null
                        $newEid = [int]$ins.ExecuteScalar()

                        foreach ($ef in $extraList) {
                            $encFn = Protect-Secret -PlainText $ef.Name  -Key $script:aesKey
                            $encFv = Protect-Secret -PlainText $ef.Value -Key $script:aesKey
                            $ef.Value = $null
                            $fIns = $script:conn.CreateCommand()
                            if ($null -ne $Transaction) { $fIns.Transaction = $Transaction }
                            $fIns.CommandText = "INSERT INTO entry_fields (entry_id, field_name, name_iv, field_value, val_iv) VALUES (@eid, @fn, @niv, @fv, @viv);"
                            $fIns.Parameters.AddWithValue("@eid", $newEid)       | Out-Null
                            $fIns.Parameters.AddWithValue("@fn", $encFn.Cipher)  | Out-Null
                            $fIns.Parameters.AddWithValue("@niv", $encFn.IV)     | Out-Null
                            $fIns.Parameters.AddWithValue("@fv", $encFv.Cipher)  | Out-Null
                            $fIns.Parameters.AddWithValue("@viv", $encFv.IV)     | Out-Null
                            $fIns.ExecuteNonQuery() | Out-Null
                        }
                    }
                    $script:xmlImportedEntries++
                }
                finally {
                    $fields.Clear()
                    $extraList.Clear()
                    $pass = $null; $totp = $null; $user = $null; $notes = $null
                }
            }

            foreach ($subGrp in $GroupNode.SelectNodes("Group")) {
                Import-KeePassXmlGroupNode -GroupNode $subGrp -ParentGroupId $currentGroupId -IsRootContainer $false -Transaction $Transaction
            }
        }

        $baseParentId = if ($null -eq $script:selectedGroupId -or [int]$script:selectedGroupId -lt 0) { $null } else { [int]$script:selectedGroupId }
        if ($script:vaultMode -eq "SQLite") {
            $tx = $script:conn.BeginTransaction()
        }
        Import-KeePassXmlGroupNode -GroupNode $rootGroup -ParentGroupId $baseParentId -IsRootContainer $true -Transaction $tx
        if ($null -ne $tx) {
            $tx.Commit()
            $tx = $null
        }

        if ($script:vaultMode -eq "File") { Save-EncryptedVaultFile }
        Update-GroupTree -SelectGroupId $script:selectedGroupId
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Imported $($script:xmlImportedEntries) entries and $($script:xmlImportedGroups) groups from KeePass XML."
        [System.Windows.Forms.MessageBox]::Show("Imported $($script:xmlImportedEntries) entries across $($script:xmlImportedGroups) groups from KeePass XML.", "XML Import Complete", "OK", "Information") | Out-Null
    }
    catch {
        if ($null -ne $tx) { try { $tx.Rollback() } catch { } }
        [System.Windows.Forms.MessageBox]::Show("KeePass XML import failed.`n$($PSItem.Exception.Message)", "XML Import Error", "OK", "Error") | Out-Null
    }
    finally {
        $rootGroup = $null
        if ($null -ne $xmlDoc) {
            try { $xmlDoc.RemoveAll() } catch { }
            $xmlDoc = $null
        }
        [System.GC]::Collect()
    }
}

$importCsvAction = {
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = "Import Passwords from CSV"
    $ofd.Filter = "CSV Files (*.csv)|*.csv|All Files (*.*)|*.*"
    if ($ofd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }

    $csvRows = $null
    $tx = $null
    try {
        try {
            $csvRows = @(Import-Csv -Path $ofd.FileName -Encoding UTF8)
        }
        catch {
            [System.Windows.Forms.MessageBox]::Show("Failed to read CSV file.`n$($PSItem.Exception.Message)", "CSV Import Error", "OK", "Error") | Out-Null
            return
        }

        if ($csvRows.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show("The selected CSV file has no rows.", "Empty CSV", "OK", "Warning") | Out-Null
            return
        }

        $cols = @($csvRows[0].PSObject.Properties.Name)
        function Find-CsvCol {
            param([string[]]$Candidates)
            foreach ($cand in $Candidates) {
                foreach ($c in $cols) {
                    if ($c.Trim().ToLower() -eq $cand) { return $c }
                }
            }
            return $null
        }

        $colTitle = Find-CsvCol @("title", "name", "account", "service")
        $colUser = Find-CsvCol @("username", "login_username", "user", "email", "login")
		$colUpn  = Find-CsvCol @("upn", "userprincipalname", "user_principal_name")
        $colPass = Find-CsvCol @("password", "login_password", "pass", "secret")
        $colUrl = Find-CsvCol @("url", "login_uri", "uri", "website", "web site")
        $colNotes = Find-CsvCol @("notes", "note", "comments", "comment", "extra")
        $colTotp = Find-CsvCol @("totp", "login_totp", "otp", "2fa")
        $colGroup = Find-CsvCol @("group", "folder", "category")

        if ($null -eq $colPass) {
            [System.Windows.Forms.MessageBox]::Show("Could not find a 'password' column in the CSV header.`nDetected columns: $($cols -join ', ')", "Unsupported CSV Format", "OK", "Warning") | Out-Null
            return
        }

        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Ready to import $($csvRows.Count) rows from '$(Split-Path $ofd.FileName -Leaf)' into your vault.`n`nProceed?",
            "Confirm Bulk CSV Import",
            "YesNo",
            "Question"
        )
        if ($confirm -ne "Yes") { return }

        $groupPathToId = @{}
        foreach ($gid in $script:groupNameMap.Keys) {
            $fullPath = (Get-GroupFullPath -GroupId $gid).ToLower()
            $groupPathToId[$fullPath] = [int]$gid
        }

        if ($script:vaultMode -eq "SQLite") {
            $tx = $script:conn.BeginTransaction()
        }

        $importedCount = 0
        $nowIso = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss")

        for ($rIdx = 0; $rIdx -lt $csvRows.Count; $rIdx++) {
            $row = $csvRows[$rIdx]
            $rawPass = ""; $rawUser = ""; $rawTotp = ""; $rawNotes = ""
            try {
                $rawPass = if ($colPass) { [string]$row.$colPass } else { "" }
                if ([string]::IsNullOrWhiteSpace($rawPass)) { continue }

                $rawTitle = if ($colTitle -and -not [string]::IsNullOrWhiteSpace([string]$row.$colTitle)) {
                    ([string]$row.$colTitle).Trim()
                }
                elseif ($colUrl -and -not [string]::IsNullOrWhiteSpace([string]$row.$colUrl)) {
                    ([string]$row.$colUrl).Trim()
                }
                else {
                    "Imported Entry $($importedCount + 1)"
                }

                $rawUser = if ($colUser) { ([string]$row.$colUser).Trim() }  else { "" }
				$rawUpn  = if ($colUpn)  { ([string]$row.$colUpn).Trim() }  else { "" }
                $rawUrl = if ($colUrl) { ([string]$row.$colUrl).Trim() }   else { "" }
                $rawNotes = if ($colNotes) { ([string]$row.$colNotes).Trim() } else { "" }
                $rawTotp = if ($colTotp) { ([string]$row.$colTotp).Trim() }  else { "" }
                $rawGroup = if ($colGroup) { ([string]$row.$colGroup).Trim() } else { "" }

                $targetGid = if ($null -eq $script:selectedGroupId -or [int]$script:selectedGroupId -lt 0) {
                    if ($script:vaultMode -eq "File") { $null } else { [DBNull]::Value }
                }
                else {
                    [int]$script:selectedGroupId
                }
                if (-not [string]::IsNullOrWhiteSpace($rawGroup)) {
                    $rawParts = @($rawGroup -split '[/\\]')
                    $currParent = $null
                    $runningPath = ""
                    foreach ($rawPart in $rawParts) {
                        $cleanPart = ($rawPart -replace '[^a-zA-Z0-9 _\-&\(\)]', ' ' -replace '\s+', ' ').Trim()
                        if ([string]::IsNullOrWhiteSpace($cleanPart)) { continue }
                        if ($cleanPart.Length -gt 60) { $cleanPart = $cleanPart.Substring(0, 60).Trim() }

                        $runningPath = if ($runningPath -eq "") { $cleanPart.ToLower() } else { "$runningPath / $($cleanPart.ToLower())" }
                        if ($groupPathToId.ContainsKey($runningPath)) {
                            $currParent = $groupPathToId[$runningPath]
                        }
                        elseif ($script:vaultMode -eq "File") {
                            $newGid = [int]$script:vaultStore.nextGroupId
                            $script:vaultStore.nextGroupId = $newGid + 1
                            $maxSo = 0
                            foreach ($g in $script:vaultStore.groups) {
                                $sameP = (($null -eq $currParent -and $null -eq $g.parent_id) -or ($null -ne $currParent -and $null -ne $g.parent_id -and [int]$currParent -eq [int]$g.parent_id))
                                if ($sameP -and [int]$g.sort_order -gt $maxSo) { $maxSo = [int]$g.sort_order }
                            }
                            $script:vaultStore.groups.Add([PSCustomObject]@{
                                    id         = $newGid
                                    parent_id  = $currParent
                                    name       = (Protect-FieldBox -PlainText $cleanPart -Key $script:aesKey)
                                    sort_order = ($maxSo + 1)
                                })
                            $groupPathToId[$runningPath] = $newGid
                            $currParent = $newGid
                        }
                        else {
                            $encG = Protect-Secret -PlainText $cleanPart -Key $script:aesKey
                            $gIns = $script:conn.CreateCommand()
                            $gIns.Transaction = $tx
                            if ($null -eq $currParent) {
                                $gIns.CommandText = "INSERT INTO groups (parent_id, name, name_iv, sort_order) VALUES (NULL, @n, @niv, COALESCE((SELECT MAX(sort_order) FROM groups WHERE parent_id IS NULL), 0) + 1); SELECT last_insert_rowid();"
                            }
                            else {
                                $gIns.CommandText = "INSERT INTO groups (parent_id, name, name_iv, sort_order) VALUES (@pid, @n, @niv, COALESCE((SELECT MAX(sort_order) FROM groups WHERE parent_id = @pid), 0) + 1); SELECT last_insert_rowid();"
                                $gIns.Parameters.AddWithValue("@pid", [int]$currParent) | Out-Null
                            }
                            $gIns.Parameters.AddWithValue("@n", $encG.Cipher) | Out-Null
                            $gIns.Parameters.AddWithValue("@niv", $encG.IV) | Out-Null
                            $newGid = [int]$gIns.ExecuteScalar()
                            $groupPathToId[$runningPath] = $newGid
                            $currParent = $newGid
                        }
                    }
                    if ($null -ne $currParent) { $targetGid = [int]$currParent }
                }

                if ($script:vaultMode -eq "File") {
                    $newEid = [int]$script:vaultStore.nextEntryId
                    $script:vaultStore.nextEntryId = $newEid + 1
                    $script:vaultStore.entries.Add([PSCustomObject]@{
                            id           = $newEid
                            group_id     = $targetGid
                            title        = (Protect-FieldBox -PlainText $rawTitle -Key $script:aesKey)
                            username     = (Protect-FieldBox -PlainText $rawUser -Key $script:aesKey)
							upn      	 = (Protect-FieldBox -PlainText $rawUpn -Key $script:aesKey)
                            password     = (Protect-FieldBox -PlainText $rawPass -Key $script:aesKey)
                            url          = (Protect-FieldBox -PlainText $rawUrl -Key $script:aesKey)
                            totp         = (Protect-FieldBox -PlainText $rawTotp -Key $script:aesKey)
                            notes        = (Protect-FieldBox -PlainText $rawNotes -Key $script:aesKey)
                            updated_at   = $nowIso
                            is_pinned    = 0
                            deleted_at   = $null
                            history      = @()
                            extra_fields = @()
                            attachments  = @()
                        })
                }
                else {
                    $encT = Protect-Secret -PlainText $rawTitle -Key $script:aesKey
                    $encU = Protect-Secret -PlainText $rawUser  -Key $script:aesKey
					$encUpn = Protect-Secret -PlainText $rawUpn -Key $script:aesKey
                    $encP = Protect-Secret -PlainText $rawPass  -Key $script:aesKey
                    $encUrl = Protect-Secret -PlainText $rawUrl   -Key $script:aesKey
                    $encTotp = Protect-Secret -PlainText $rawTotp  -Key $script:aesKey
                    $encN = Protect-Secret -PlainText $rawNotes -Key $script:aesKey
                    $insCmd = $script:conn.CreateCommand()
                    $insCmd.Transaction = $tx
                    $insCmd.CommandText = "INSERT INTO entries (group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv) VALUES (@gid, @t, @tiv, @u, @uiv, @upn, @upniv, @p, @piv, @url, @urliv, @totp, @totpiv, @n, @niv);"
                    $insCmd.Parameters.AddWithValue("@gid", $targetGid)       | Out-Null
                    $insCmd.Parameters.AddWithValue("@t", $encT.Cipher)     | Out-Null
                    $insCmd.Parameters.AddWithValue("@tiv", $encT.IV)         | Out-Null
                    $insCmd.Parameters.AddWithValue("@u", $encU.Cipher)     | Out-Null
					$insCmd.Parameters.AddWithValue("@upn", $encUpn.Cipher) | Out-Null
					$insCmd.Parameters.AddWithValue("@upniv", $encUpn.IV) | Out-Null
                    $insCmd.Parameters.AddWithValue("@uiv", $encU.IV)         | Out-Null
                    $insCmd.Parameters.AddWithValue("@p", $encP.Cipher)     | Out-Null
                    $insCmd.Parameters.AddWithValue("@piv", $encP.IV)         | Out-Null
                    $insCmd.Parameters.AddWithValue("@url", $encUrl.Cipher)   | Out-Null
                    $insCmd.Parameters.AddWithValue("@urliv", $encUrl.IV)       | Out-Null
                    $insCmd.Parameters.AddWithValue("@totp", $encTotp.Cipher)  | Out-Null
                    $insCmd.Parameters.AddWithValue("@totpiv", $encTotp.IV)      | Out-Null
                    $insCmd.Parameters.AddWithValue("@n", $encN.Cipher)     | Out-Null
                    $insCmd.Parameters.AddWithValue("@niv", $encN.IV)         | Out-Null
                    $insCmd.ExecuteNonQuery() | Out-Null
                }
                $importedCount++
            }
            finally {
                if ($colPass) { $row.$colPass = $null }
                if ($colTotp) { $row.$colTotp = $null }
                if ($colUser) { $row.$colUser = $null }
				if ($colUpn) { $row.$colUpn = $null }
                if ($colNotes) { $row.$colNotes = $null }
                $csvRows[$rIdx] = $null
				$rawUpn = $null
                $rawPass = $null; $rawUser = $null; $rawTotp = $null; $rawNotes = $null
            }
        }

        if ($null -ne $tx) {
            $tx.Commit()
            $tx = $null
        }
        if ($script:vaultMode -eq "File") { Save-EncryptedVaultFile }
        Update-GroupTree -SelectGroupId $script:selectedGroupId
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = "Imported $importedCount entries from CSV."
        [System.Windows.Forms.MessageBox]::Show("Successfully imported $importedCount entries into your encrypted vault.", "Import Complete", "OK", "Information") | Out-Null
    }
    catch {
        if ($null -ne $tx) { try { $tx.Rollback() } catch { } }
        [System.Windows.Forms.MessageBox]::Show("CSV import failed. Changes rolled back.`n$($PSItem.Exception.Message)", "Import Error", "OK", "Error") | Out-Null
    }
    finally {
        $csvRows = $null
        [System.GC]::Collect()
    }
}

$exportCsvAction = {
    $warn = [System.Windows.Forms.MessageBox]::Show(
        "Warning: Exporting to CSV saves all passwords in PLAIN TEXT.`nDelete the CSV file securely after migrating.`n`nContinue?",
        "Plain-Text CSV Export Warning",
        "YesNo",
        "Warning"
    )
    if ($warn -ne "Yes") { return }
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Title = "Export Vault to CSV"
    $sfd.Filter = "CSV Files (*.csv)|*.csv"
    $sfd.FileName = "vault_export_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    if ($sfd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }

    $exportRows = New-Object System.Collections.Generic.List[PSCustomObject]
    $r = $null
    try {
        if ($script:vaultMode -eq "File") {
            foreach ($ent in $script:vaultStore.entries) {
                if (-not [string]::IsNullOrWhiteSpace([string]$ent.deleted_at)) { continue }
                $gid = if ($null -eq $ent.group_id) { $null } else { [int]$ent.group_id }
                $grpName = if ($null -eq $gid) { "" } else { Get-GroupFullPath -GroupId $gid }
                $exportRows.Add([PSCustomObject]@{
                    group    = $grpName
                    title    = Unprotect-FieldBox -Box $ent.title -Key $script:aesKey
                    username = Unprotect-FieldBox -Box $ent.username -Key $script:aesKey
					upn 	 = Unprotect-FieldBox -Box $ent.upn -Key $script:aesKey
                    password = Unprotect-FieldBox -Box $ent.password -Key $script:aesKey
                    url      = Unprotect-FieldBox -Box $ent.url -Key $script:aesKey
                    totp     = Unprotect-FieldBox -Box $ent.totp -Key $script:aesKey
                    notes    = Unprotect-FieldBox -Box $ent.notes -Key $script:aesKey
                })
            }
        }
        else {
            $cmd = $script:conn.CreateCommand()
            $cmd.CommandText = "SELECT group_id, title, title_iv, username, user_iv, upn, upn_iv, encrypted_password, iv, url, url_iv, totp_secret, totp_iv, notes, notes_iv FROM entries WHERE deleted_at IS NULL OR deleted_at = '';"
            $r = $cmd.ExecuteReader()
            while ($r.Read()) {
                $gid = if ($r["group_id"] -is [DBNull]) { $null } else { [int]$r["group_id"] }
                $grpName = if ($null -eq $gid) { "" } else { Get-GroupFullPath -GroupId $gid }
                $exportRows.Add([PSCustomObject]@{
                    group    = $grpName
                    title    = Unprotect-Secret -Cipher ([byte[]]$r["title"]) -IV ([byte[]]$r["title_iv"]) -Key $script:aesKey
                    username = Unprotect-Secret -Cipher ([byte[]]$r["username"]) -IV ([byte[]]$r["user_iv"]) -Key $script:aesKey
					upn 	 = if ($r["upn"] -is [DBNull] -or $r["upn_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["upn"]) -IV ([byte[]]$r["upn_iv"]) -Key $script:aesKey }
                    password = Unprotect-Secret -Cipher ([byte[]]$r["encrypted_password"]) -IV ([byte[]]$r["iv"]) -Key $script:aesKey
                    url      = if ($r["url"] -is [DBNull] -or $r["url_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["url"]) -IV ([byte[]]$r["url_iv"]) -Key $script:aesKey }
                    totp     = if ($r["totp_secret"] -is [DBNull] -or $r["totp_iv"] -is [DBNull]) { "" } else { Unprotect-Secret -Cipher ([byte[]]$r["totp_secret"]) -IV ([byte[]]$r["totp_iv"]) -Key $script:aesKey }
                    notes    = Unprotect-Secret -Cipher ([byte[]]$r["notes"]) -IV ([byte[]]$r["notes_iv"]) -Key $script:aesKey
                })
            }
            $r.Close()
            $r = $null
        }
        $exportRows | Export-Csv -Path $sfd.FileName -NoTypeInformation -Encoding UTF8
        $statusLabel.Text = "Exported $($exportRows.Count) entries to CSV."
    }
    finally {
        if ($null -ne $r) { try { $r.Close() } catch { } }
        foreach ($row in $exportRows) {
            $row.password = $null; $row.totp = $null; $row.username = $null; $row.notes = $null
        }
        $exportRows.Clear()
        [System.GC]::Collect()
    }
}

$miFileImportCsv.Add_Click($importCsvAction)
$miFileImportXml.Add_Click($importKeePassXmlAction)
$miFileExportCsv.Add_Click($exportCsvAction)
$miFileSwitch.Add_Click($switchVaultAction)
$miFileNewVault.Add_Click($newVaultAction)
$miFileMigrate.Add_Click($migrateS3dbToVaultAction)
$miFileBackup.Add_Click($backupVaultAction)
$miFileRestore.Add_Click($restoreVaultAction)
$miFileLock.Add_Click($lockVaultAction)
$miEditAdd.Add_Click({ Show-EntryDialog -EntryId $null -DefaultGroupId $script:selectedGroupId })
$miEditMod.Add_Click($editSelectedEntryAction)
$miEditDup.Add_Click($duplicateEntryAction)
$miEditDel.Add_Click($deleteEntryAction)
$miGrpNewRoot.Add_Click({ $miAddRootGrp.PerformClick() })
$miGrpNewSub.Add_Click({ $miAddSubGrp.PerformClick() })
$miGrpRename.Add_Click({ $miRenameGrp.PerformClick() })
$miGrpDelete.Add_Click({ $miDeleteGrp.PerformClick() })
$miToolMaster.Add_Click($changeMasterAction)
$miToolSettings.Add_Click($openSettingsAction)
$miToolTuneup.Add_Click($tuneupVaultAction)
$miToolPassGen.Add_Click({ Show-PasswordGeneratorDialog })
$miViewExpired.Add_Click({
        $script:showExpiredOnly = $miViewExpired.Checked
        Update-Grid -Filter $txtSearch.Text
        $statusLabel.Text = if ($script:showExpiredOnly) { "Showing entries older than ${PasswordExpiryDays} days." } else { "Showing all entries." }
    })
$miViewTheme.Add_Click({
        $script:isDarkTheme = -not $script:isDarkTheme
        Apply-AppTheme
        Save-AppConfig
    })
$miHelpGuide.Add_Click({ Show-UserGuideDialog })
$miHelpAbout.Add_Click({ Show-AboutDialog })
$btnInspUser.Add_Click($copyUsernameAction)
$btnInspPass.Add_Click($copyPasswordAction)
$btnInspTotp.Add_Click($copyTotpAction)
$btnInspUrl.Add_Click($openUrlAction)
$btnInspEdit.Add_Click({
        if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) {
            & $restoreEntryAction
        }
        else {
            & $editSelectedEntryAction
        }
    })
$btnInspDel.Add_Click($deleteEntryAction)
$btnLock.Add_Click($lockVaultAction)
$grid.Add_KeyDown({
        param($sender, $e)
        $script:lastActivity = [DateTime]::UtcNow
        if ($e.Control -and $e.Shift -and $e.KeyCode -eq [System.Windows.Forms.Keys]::U) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $openUrlAction
        }
        elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq [System.Windows.Forms.Keys]::T) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $showTotpPopupAction
        }
        elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq [System.Windows.Forms.Keys]::N) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $newVaultAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::C) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $copyPasswordAction
        }
		elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq [System.Windows.Forms.Keys]::B) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $copyUpnAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::B) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $copyUsernameAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::T) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $copyTotpAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::U) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $copyUrlAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::E) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $editSelectedEntryAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::D) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $duplicateEntryAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::N) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            Show-EntryDialog -EntryId $null -DefaultGroupId $script:selectedGroupId
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::O) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $switchVaultAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::L) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $lockVaultAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::M) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $minimizeToTrayAndLockAction
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::P) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $togglePinAction
        }
        elseif (($e.KeyCode -eq [System.Windows.Forms.Keys]::F3 -or $e.KeyCode -eq [System.Windows.Forms.Keys]::Space) -and -not $txtSearch.Focused) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            & $quickViewAction
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::F1) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            Show-UserGuideDialog
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::G) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            Show-PasswordGeneratorDialog
        }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::A) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            if ($grid.Rows.Count -gt 0) {
                $grid.SelectAll()
                $statusLabel.Text = "Selected all $($grid.Rows.Count) entries."
            }
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Delete) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            if ($grid.SelectedRows.Count -gt 1) {
                & $bulkDeleteAction
            }
            else {
                & $deleteEntryAction
            }
        }
		elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape -and -not [string]::IsNullOrEmpty($txtSearch.Text)) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            $txtSearch.Clear()
            $statusLabel.Text = "Search filter cleared."
        }
    })
$mainForm.Add_KeyDown({
        param($sender, $e)
        $script:lastActivity = [DateTime]::UtcNow
		if ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::F) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            $txtSearch.Focus()
            $txtSearch.SelectAll()
            $statusLabel.Text = "Search filter focused (press Esc to clear)."
            return
        }
		if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape -and -not $txtSearch.Focused -and -not [string]::IsNullOrEmpty($txtSearch.Text)) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            $txtSearch.Clear()
            if ($grid.Rows.Count -gt 0) { $grid.Focus() }
            $statusLabel.Text = "Search filter cleared."
            return
        }
        if (-not $grid.Focused) {
            if ($e.Control -and $e.Shift -and $e.KeyCode -eq [System.Windows.Forms.Keys]::U) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $openUrlAction
            }
            elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq [System.Windows.Forms.Keys]::T) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $showTotpPopupAction
            }
            elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq [System.Windows.Forms.Keys]::N) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $newVaultAction
            }
			elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq [System.Windows.Forms.Keys]::B) {
				$e.SuppressKeyPress = $true
				$e.Handled = $true
				& $copyUpnAction
			}
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::B) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $copyUsernameAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::T) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $copyTotpAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::E) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $editSelectedEntryAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::D) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $duplicateEntryAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::N) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                Show-EntryDialog -EntryId $null -DefaultGroupId $script:selectedGroupId
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::O) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $switchVaultAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::L) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $lockVaultAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::U -and -not $txtSearch.Focused) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $copyUrlAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::C -and -not $txtSearch.Focused) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $copyPasswordAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::M) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $minimizeToTrayAndLockAction
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::P) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $togglePinAction
            }
            elseif (($e.KeyCode -eq [System.Windows.Forms.Keys]::F3 -or $e.KeyCode -eq [System.Windows.Forms.Keys]::Space) -and -not $txtSearch.Focused) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                & $quickViewAction
            }
            elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::F1) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                Show-UserGuideDialog
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::G) {
                $e.SuppressKeyPress = $true
                $e.Handled = $true
                Show-PasswordGeneratorDialog
            }
        }
    })
$txtSearch.Add_TextChanged({
        $script:lastActivity = [DateTime]::UtcNow
        $btnClearSearch.Visible = (-not [string]::IsNullOrEmpty($txtSearch.Text))
        Update-Grid -Filter $txtSearch.Text
    })
$grid.Add_DoubleClick({
        $script:lastActivity = [DateTime]::UtcNow
        if ($null -ne $script:selectedGroupId -and [int]$script:selectedGroupId -eq -3) { return }
        switch ($DoubleClickAction) {
          "QuickView" { & $quickViewAction }
          "CopyUser" { & $copyUsernameAction }
          "CopyUpn" { & $copyUpnAction }
          "OpenUrl" { & $openUrlAction }
          "Edit" { & $editSelectedEntryAction }
          default { & $copyPasswordAction }
      }
    })
$txtSearch.Add_KeyDown({
        param($sender, $e)
        $script:lastActivity = [DateTime]::UtcNow
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            if (-not [string]::IsNullOrEmpty($txtSearch.Text)) {
                $txtSearch.Clear()
                $statusLabel.Text = "Search filter cleared."
            }
            if ($grid.Rows.Count -gt 0) {
                $grid.Focus()
            }
        }
        elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Down -and $grid.Rows.Count -gt 0) {
            $e.SuppressKeyPress = $true
            $e.Handled = $true
            $grid.Focus()
        }
    })

$script:forceExit = $false
$script:isTrayLocked = $false
$script:trayBmp = New-Object System.Drawing.Bitmap(16, 16)
$trayG = [System.Drawing.Graphics]::FromImage($script:trayBmp)
$trayG.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$trayBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(99, 102, 241))
$trayG.FillEllipse($trayBrush, 1, 1, 14, 14)
$trayPen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, 1.5)
$trayG.DrawArc($trayPen, 5, 3, 6, 5, 180, 180)
$trayG.DrawRectangle($trayPen, 4, 7, 8, 5)
$trayG.Dispose()
$trayBrush.Dispose()
$trayPen.Dispose()
$script:trayHicon = $script:trayBmp.GetHicon()
$trayIconGraphic = [System.Drawing.Icon]::FromHandle($script:trayHicon)
$trayMenu = New-Object System.Windows.Forms.ContextMenuStrip
$trayMenu.Font = $uiFont
$miTrayShow = $trayMenu.Items.Add("Unlock & Open MiniPass Vault")
$miTrayConsole = $trayMenu.Items.Add("Show Console Window")
$trayMenu.Items.Add("-") | Out-Null
$miTrayExit = $trayMenu.Items.Add("Exit")
$notifyIcon = New-Object System.Windows.Forms.NotifyIcon
$notifyIcon.Icon = $trayIconGraphic
$notifyIcon.Text = "MiniPass Vault"
$notifyIcon.ContextMenuStrip = $trayMenu
$notifyIcon.Visible = $true
$minimizeToTrayAndLockAction = {
    if ($script:isLocking -or $script:isTrayLocked) { return }
    $script:isTrayLocked = $true
    $clipTimer.Stop()
    [System.Windows.Forms.Clipboard]::Clear()
    if ($null -ne $script:aesKey) {
        [Array]::Clear($script:aesKey, 0, $script:aesKey.Length)
        $script:aesKey = $null
    }
    $script:vaultStore = $null
    $script:vaultSalt = $null
    if ($null -ne $script:vaultCert) {
        $script:vaultCert.Dispose()
        $script:vaultCert = $null
    }
    $grid.DataSource = $null
    $treeGroups.Nodes.Clear()
    & $updateInspector
    $statusLabel.Text = "Vault locked in system tray."
    $notifyIcon.Visible = $true
    $notifyIcon.Text = "MiniPass Vault (Locked)"
    $notifyIcon.ShowBalloonTip(1500, "MiniPass Vault", "Locked and minimized to system tray.", [System.Windows.Forms.ToolTipIcon]::Info)
    $mainForm.BeginInvoke([Action] {
            $mainForm.WindowState = [System.Windows.Forms.FormWindowState]::Normal
            $mainForm.ShowInTaskbar = $false
            $mainForm.Hide()
        })
	$script:lastCopiedSecret = $null
}

$miTrayConsole.Add_Click($toggleConsoleAction)
$trayMenu.Add_Opening({
        $miTrayConsole.Text = (& $getConsoleMenuLabel)
    })
$restoreFromTrayAction = {
    $mainForm.ShowInTaskbar = $true
    if (-not $mainForm.Visible) { $mainForm.Show() }
    $mainForm.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    $mainForm.BringToFront()
    $mainForm.Activate()
    if ($script:isTrayLocked -or $null -eq $script:aesKey) {
        $script:isLocking = $true
        $null = Show-VaultUnlockDialog -CreatingNew $false -AllowSwitch $true
        if ($null -ne $script:aesKey) {
            $script:isTrayLocked = $false
            $notifyIcon.Text = "MiniPass Vault"
            $mainForm.Text = "MiniPass Vault - $VaultPath"
            $lblVaultBadge.Text = "$(Split-Path $VaultPath -Leaf)"
            Update-GroupTree -SelectGroupId $null
            $null = Invoke-AutoPurgeTrash
            Update-Grid -Filter $txtSearch.Text
            & $updateInspector
            $statusLabel.Text = "Vault unlocked."
            $script:lastActivity = [DateTime]::UtcNow
            if ($IdleLockMinutes -gt 0) { $idleTimer.Start() }
        }
        else {
            $script:forceExit = $true
            $mainForm.Close()
        }
        $script:isLocking = $false
    }
    else {
        $script:lastActivity = [DateTime]::UtcNow
    }
}
$exitAppAction = {
    $script:forceExit = $true
    if ($mainForm.IsHandleCreated) {
        $mainForm.BeginInvoke([Action] { $mainForm.Close() })
    }
    else {
        $mainForm.Close()
    }
}
$btnTray.Add_Click($minimizeToTrayAndLockAction)
$miFileTray.Add_Click($minimizeToTrayAndLockAction)
$miFileExit.Add_Click($exitAppAction)
$miTrayShow.Add_Click($restoreFromTrayAction)
$notifyIcon.Add_DoubleClick($restoreFromTrayAction)
$miTrayExit.Add_Click($exitAppAction)
$mainForm.Add_Resize({
        if ($mainForm.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
            if ($script:skipTrayOnNextMinimize) {
                $script:skipTrayOnNextMinimize = $false
                return
            }
            if ($MinimizeToTray) {
                & $minimizeToTrayAndLockAction
            }
            elseif ($LockOnMinimize -and $null -ne $script:aesKey -and -not $script:isLocking -and -not $script:isTrayLocked) {
                & $lockVaultAction
            }
        }
    })
$mainForm.Add_FormClosing({
        param($sender, $e)
        $idleTimer.Stop(); $idleTimer.Dispose()
        $clipTimer.Stop(); $clipTimer.Dispose()
        $inspectorTotpTimer.Stop(); $inspectorTotpTimer.Dispose()
        if ($null -ne $notifyIcon) {
            $notifyIcon.Visible = $false
            $notifyIcon.Dispose()
        }
        if ($null -ne $treeIcons) {
            $treeIcons.Dispose()
        }
        if ($null -ne $script:trayBmp) {
            $script:trayBmp.Dispose()
        }
        try { [System.Windows.Forms.Clipboard]::Clear() } catch { }
        if ($script:vaultCert) {
            $script:vaultCert.Dispose()
            $script:vaultCert = $null
        }
        if ($script:aesKey) {
            [Array]::Clear($script:aesKey, 0, $script:aesKey.Length)
            $script:aesKey = $null
        }
        $script:vaultStore = $null
        $script:vaultSalt = $null
        if ($script:conn) {
            try { $script:conn.Close(); $script:conn.Dispose() } catch { }
            $script:conn = $null
        }
        if ($null -ne $script:wakeEvent) {
            $script:wakeEvent.Dispose()
            $script:wakeEvent = $null
        }
        if ($null -ne $script:instanceMutex) {
            try { $script:instanceMutex.ReleaseMutex() } catch { }
            $script:instanceMutex.Dispose()
            $script:instanceMutex = $null
        }
        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
        [System.GC]::Collect()
        if ($script:conn) {
            try { $script:conn.Close(); $script:conn.Dispose() } catch { }
            $script:conn = $null
        }
        if ($script:sqliteLoaded) { [System.Data.SQLite.SQLiteConnection]::ClearAllPools() }
        $script:lastCopiedSecret = $null
        if ($null -ne $trayIconGraphic) {
            $trayIconGraphic.Dispose()
            $trayIconGraphic = $null
        }
        if ($script:trayHicon -ne [IntPtr]::Zero) {
            try { [void][Console.Window]::DestroyIcon($script:trayHicon) } catch { }
            $script:trayHicon = [IntPtr]::Zero
        }
    })
$mainForm.Add_Shown({
        Update-GroupTree -SelectGroupId $null
        $null = Invoke-AutoPurgeTrash
        Update-Grid
        & $updateInspector
        $treeGroups.Focus()
        $script:lastActivity = [DateTime]::UtcNow
        $idleTimer.Start()
    })
$mainForm.Add_FormClosed({
        foreach ($m in @($menuStrip, $addDropMenu, $copyDropMenu, $treeMenu, $gridMenu, $trayMenu)) {
            if ($null -ne $m) { try { $m.Dispose() } catch { } }
        }
        [System.Windows.Forms.Application]::ExitThread()
    })

[System.Windows.Forms.Application]::Run($mainForm)

if ($null -ne $mainForm) {
    $mainForm.Dispose()
    $mainForm = $null
}
