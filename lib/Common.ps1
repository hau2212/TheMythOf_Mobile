# Common.ps1 - cấu hình, trạng thái, log, hiển thị lệnh, chạy lệnh ngoài, tải file.
# Viết cho Windows PowerShell 5.1 (không dùng cú pháp riêng của PowerShell 7).

$script:IsWin = ($env:OS -eq 'Windows_NT')
$script:ToolsDir = Join-Path $script:TMM 'tools'
$script:LogDir = Join-Path $script:TMM 'logs'
$script:WorkDir = Join-Path $script:TMM 'work'
$script:ProfileDir = Join-Path $script:TMM 'profiles'
$script:StateFile = Join-Path $script:TMM 'state.json'
$script:ConfigFile = Join-Path $script:TMM 'config.json'
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding $false

foreach ($d in @($script:ToolsDir, $script:LogDir, $script:WorkDir, $script:ProfileDir)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}

# ---------------------------------------------------------------- cấu hình
function Get-DefaultConfig {
    return [pscustomobject]@{
        ProxyHostFromDevice  = '10.0.2.2'   # emulator Android Studio nhìn thấy máy host qua 10.0.2.2
        BurpHost             = '127.0.0.1'  # Burp trên máy host
        ProxyPort            = 8080
        FridaVersion         = ''           # '' = bản mới nhất trên pip; hoặc ghi cố định, ví dụ '17.27.0'
        PythonWingetId       = 'Python.Python.3.12'
        BlockQuic            = $true
        BlockIPv6            = $true
        HookWaitSec          = 90
        TrafficWaitSec       = 90
        FlutterAlsoJavaHooks = $false
        Urls                 = [pscustomobject]@{
            PlatformTools   = 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip'
            RootAVD         = 'https://gitlab.com/newbit/rootAVD/-/archive/master/rootAVD-master.zip'
            FridaRelease    = 'https://github.com/frida/frida/releases/download'
            NvisoFlutter    = 'https://raw.githubusercontent.com/NVISOsecurity/disable-flutter-tls-verification/main/disable-flutter-tls.js'
            HttpToolkitBase = 'https://raw.githubusercontent.com/httptoolkit/frida-interception-and-unpinning/main/'
        }
    }
}

function Import-Config {
    $cfg = Get-DefaultConfig
    if (Test-Path $script:ConfigFile) {
        try {
            $user = Get-Content -Raw -Path $script:ConfigFile | ConvertFrom-Json
            foreach ($p in $user.PSObject.Properties) {
                if ($p.Name -eq 'Urls' -and $p.Value) {
                    foreach ($u in $p.Value.PSObject.Properties) {
                        $cfg.Urls | Add-Member -NotePropertyName $u.Name -NotePropertyValue $u.Value -Force
                    }
                } else {
                    $cfg | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force
                }
            }
        } catch {
            Write-Host "[!!] config.json lỗi cú pháp, dùng cấu hình mặc định: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
    $script:Cfg = $cfg
}

# ---------------------------------------------------------------- trạng thái (state.json)
function Import-State {
    $script:State = [pscustomobject]@{}
    if (Test-Path $script:StateFile) {
        try { $script:State = Get-Content -Raw -Path $script:StateFile | ConvertFrom-Json } catch { }
    }
}

function Get-StateValue([string]$Name) {
    $p = $script:State.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Set-StateValue([string]$Name, $Value) {
    $script:State | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
    $json = $script:State | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText($script:StateFile, $json, $script:Utf8NoBom)
}

# ---------------------------------------------------------------- log + hiển thị
$script:LogFile = Join-Path $script:LogDir ("session-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$script:CurStage = 'main'
$script:StageCmds = @{}
$script:Report = New-Object System.Collections.ArrayList

function Write-TmmLog([string]$Text) {
    try { [IO.File]::AppendAllText($script:LogFile, $Text + "`r`n", $script:Utf8NoBom) } catch { }
}

$script:Silent = $false
function Say([string]$Msg, [string]$Color = 'Gray') {
    if ($script:StatusShown) { Clear-Status }   # xoá dòng trạng thái đang vẽ dở trước khi in dòng mới
    if (-not $script:Silent) { Write-Host $Msg -ForegroundColor $Color }
    Write-TmmLog $Msg
}
function Ok([string]$m)   { Say "  [ OK ] $m" 'Green' }
function Bad([string]$m)  { Say "  [FAIL] $m" 'Red' }
function Info([string]$m) { Say "  [ .. ] $m" 'Cyan' }
function Warn([string]$m) { Say "  [ !! ] $m" 'Yellow' }
function Hint([string]$m) { Say "         -> $m" 'DarkYellow' }
function Title([string]$m) {
    Say ''
    Say ('=' * 72) 'White'
    Say "  $m" 'White'
    Say ('=' * 72) 'White'
}

# In lệnh ra màn hình (để học) và ghi lại theo giai đoạn (để xuất report).
function Show-Cmd([string]$Cmd) {
    Say "     > $Cmd" 'DarkGray'
    if (-not $script:StageCmds.ContainsKey($script:CurStage)) {
        $script:StageCmds[$script:CurStage] = New-Object System.Collections.ArrayList
    }
    [void]$script:StageCmds[$script:CurStage].Add($Cmd)
}

function Format-Arg([string]$a) {
    if ($a -match '[\s"]') { return '"' + $a + '"' }
    return $a
}

# Chạy chương trình ngoài, trả về các dòng output (string). Không ném lỗi khi exit code != 0.
function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$Arguments = @(),
        [string]$Display,
        [switch]$Quiet,
        [string]$Status   # có thì hiện dòng trạng thái (vòng quay + thời gian) trong lúc chờ lệnh chạy
    )
    if ($Status -and -not $Quiet) { return (Invoke-NativeStatus -Exe $Exe -Arguments $Arguments -Display $Display -Message $Status) }
    if (-not $Display) {
        $name = [IO.Path]::GetFileNameWithoutExtension($Exe)
        $Display = $name + ' ' + (($Arguments | ForEach-Object { Format-Arg $_ }) -join ' ')
    }
    if (-not $Quiet) { Show-Cmd $Display } else { Write-TmmLog "     (quiet) $Display" }
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = @()
    try {
        $out = @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" })
        $script:LastExit = $LASTEXITCODE
    } catch {
        $out = @("$($_.Exception.Message)")
        $script:LastExit = -1
    } finally {
        $ErrorActionPreference = $old
    }
    if ($out.Count) { Write-TmmLog (($out | Select-Object -First 200) -join "`r`n") }
    return $out
}

# ---------------------------------------------------------------- tương tác với người dùng
$script:AssumeYes = $false
$script:NonInteractive = $false
$script:ManualUsed = $false

function Confirm-Yes([string]$Question, [bool]$Default = $true) {
    if ($script:AssumeYes) { return $true }
    if ($script:NonInteractive) { return $Default }
    $suffix = '[y/N]'
    if ($Default) { $suffix = '[Y/n]' }
    $a = Read-Host "  $Question $suffix"
    if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
    return ($a.Trim().ToLower() -match '^(y|c|co|yes)')
}

# Câu hỏi về sự thật (không bị -Yes tự trả lời). NonInteractive -> giá trị mặc định.
function Ask-YesNo([string]$Question, [bool]$Default = $false) {
    if ($script:NonInteractive) { return $Default }
    $suffix = '[y/N]'
    if ($Default) { $suffix = '[Y/n]' }
    $a = Read-Host "  $Question $suffix"
    Write-TmmLog "  (user) '$a'"
    if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
    return ($a.Trim().ToLower() -match '^(y|c|co|yes)')
}

# Dừng lại chờ người dùng làm 1 việc bằng tay. Enter = đã xong; s = bỏ qua giai đoạn; q = thoát.
function Wait-User([string]$What) {
    if ($script:NonInteractive) { throw 'TMM_SKIP' }
    $script:ManualUsed = $true
    Say ''
    Say "  >>> CẦN BẠN LÀM: $What" 'Magenta'
    $a = Read-Host '  Làm xong bấm [Enter] để kiểm tra lại | s = bỏ qua bước này | q = thoát'
    Write-TmmLog "  (user) '$a'"
    $a = "$a".Trim().ToLower()
    if ($a -eq 'q') { throw 'TMM_QUIT' }
    if ($a -eq 's') { throw 'TMM_SKIP' }
}

function Read-Choice([string]$Prompt, [int]$Max, [int]$Default = 0) {
    while ($true) {
        $a = Read-Host "  $Prompt"
        if ([string]::IsNullOrWhiteSpace($a) -and $Default -gt 0) { return $Default }
        if ($a -eq 'q') { throw 'TMM_QUIT' }
        $n = 0
        if ([int]::TryParse($a, [ref]$n) -and $n -ge 1 -and $n -le $Max) { return $n }
        Warn "Nhập số từ 1 đến $Max (q = thoát)"
    }
}

# ---------------------------------------------------------------- tải file / giải nén
function Enable-Tls12 {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch { }
}

# ---------------------------------------------------------------- trạng thái đang chạy (tải / chờ / lệnh lâu)
# Mỗi việc mất hơn vài giây đều hiện 1 dòng trạng thái tự cập nhật: thanh % khi biết tổng (tải, giải nén,
# sdkmanager), còn không thì vòng quay + thời gian đã chờ. Output bị chuyển hướng (không phải console) thì
# in 1 dòng mỗi 15 giây thay vì vẽ lại dòng.
$script:SpinChars = @('|', '/', '-', '\')
$script:SpinIdx = 0
$script:StatusShown = $false
$script:StatusLastPlain = [DateTime]::MinValue

function Test-LiveConsole {
    if ($script:Silent) { return $false }
    try { return -not [Console]::IsOutputRedirected } catch { return $false }
}

function Get-ConsoleWidth {
    try { $w = [Console]::WindowWidth; if ($w -gt 20) { return $w - 1 } } catch { }
    return 100
}

function Format-Size([double]$Bytes) {
    if ($Bytes -ge 1GB) { return ('{0:0.00} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:0.0} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:0} KB' -f ($Bytes / 1KB)) }
    return ('{0:0} B' -f $Bytes)
}

function Format-Elapsed([double]$Sec) {
    $s = [int][Math]::Max(0, $Sec)
    if ($s -ge 3600) { return ('{0}:{1:00}:{2:00}' -f [int][Math]::Floor($s / 3600), [int][Math]::Floor(($s % 3600) / 60), ($s % 60)) }
    return ('{0:00}:{1:00}' -f [int][Math]::Floor($s / 60), ($s % 60))
}

function Get-Bar([double]$Pct, [int]$Width = 24) {
    $n = [int][Math]::Round([Math]::Max(0, [Math]::Min(100, $Pct)) * $Width / 100)
    return '[' + ('#' * $n) + ('.' * ($Width - $n)) + ']'
}

# Vẽ lại dòng trạng thái. $Pct < 0 = không biết tổng (dùng vòng quay).
function Write-Status([string]$Text, [double]$Pct = -1) {
    if ($Pct -ge 0) { $head = (Get-Bar $Pct) + (' {0,3:0}%' -f $Pct) }
    else { $script:SpinIdx = ($script:SpinIdx + 1) % 4; $head = '[ ' + $script:SpinChars[$script:SpinIdx] + ' ]' }
    $line = "  $head $Text"
    if (Test-LiveConsole) {
        $w = Get-ConsoleWidth
        if ($line.Length -gt $w) { $line = $line.Substring(0, $w) }
        Write-Host ("`r" + $line.PadRight($w)) -NoNewline -ForegroundColor Cyan
        $script:StatusShown = $true
    } elseif (-not $script:Silent -and ((Get-Date) - $script:StatusLastPlain).TotalSeconds -ge 15) {
        Write-Host $line -ForegroundColor Cyan
        $script:StatusLastPlain = Get-Date
    }
}

function Clear-Status {
    if ($script:StatusShown -and (Test-LiveConsole)) {
        $w = Get-ConsoleWidth
        Write-Host ("`r" + (' ' * $w) + "`r") -NoNewline
    }
    $script:StatusShown = $false
    $script:StatusLastPlain = [DateTime]::MinValue
}

# Chờ tới khi $Check trả về $true (gọi mỗi $IntervalSec giây), vòng quay cập nhật 4 lần/giây.
# Trong $Check có thể đặt $script:WaitNote = '...' để ghi rõ đang chờ gì. Trả về $true nếu xong trước hạn.
$script:WaitNote = ''
function Wait-Until {
    param([string]$Message, [scriptblock]$Check, [int]$TimeoutSec = 180, [double]$IntervalSec = 3)
    $script:WaitNote = ''
    $start = Get-Date
    $next = $start
    $done = $false
    while ($true) {
        $now = Get-Date
        $el = ($now - $start).TotalSeconds
        if ($now -ge $next) {
            if (& $Check) { $done = $true; break }
            $next = (Get-Date).AddSeconds($IntervalSec)
        }
        if ($el -ge $TimeoutSec) { break }
        $note = ''
        if ($script:WaitNote) { $note = " - $($script:WaitNote)" }
        Write-Status ("$Message$note  " + (Format-Elapsed $el) + ' / tối đa ' + (Format-Elapsed $TimeoutSec))
        Start-Sleep -Milliseconds 250
    }
    Clear-Status
    Write-TmmLog ("     ({0}: {1} sau {2})" -f $Message, $(if ($done) { 'xong' } else { 'hết giờ' }), (Format-Elapsed ((Get-Date) - $start).TotalSeconds))
    return $done
}

# Đếm ngược $Sec giây (vd đợi app mở xong).
function Wait-Countdown([string]$Message, [int]$Sec) {
    $end = (Get-Date).AddSeconds($Sec)
    while ((Get-Date) -lt $end) {
        $left = ($end - (Get-Date)).TotalSeconds
        Write-Status ("$Message  còn {0:0}s" -f [Math]::Ceiling($left)) ((1 - $left / $Sec) * 100)
        Start-Sleep -Milliseconds 250
    }
    Clear-Status
}

function ConvertTo-ArgString([string[]]$Arguments) {
    return (($Arguments | ForEach-Object {
                if ($_ -eq '') { '""' }
                elseif ($_ -match '[\s";&|<>^,=]') { '"' + ($_ -replace '"', '\"' -replace '(\\+)$', '$1$1') + '"' }
                else { $_ }
            }) -join ' ')
}

# Chạy lệnh lâu, hiện trạng thái trong lúc chờ. Output gom về (giống Invoke-Native).
# $Answer: dòng trả lời đưa vào stdin (lặp 60 lần, vd 'y' cho điều khoản). $PctRegex: bắt % từ output (vd sdkmanager).
function Invoke-NativeStatus {
    param([string]$Exe, [string[]]$Arguments = @(), [string]$Display, [string]$Message, [string]$Answer = '',
        [string]$PctRegex = '', [int]$TimeoutSec = 3600)
    if (-not $Display) { $Display = [IO.Path]::GetFileNameWithoutExtension($Exe) + ' ' + (ConvertTo-ArgString $Arguments) }
    Show-Cmd $Display
    $tmpDir = Join-Path $script:WorkDir 'run'
    if (-not (Test-Path $tmpDir)) { New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null }
    $id = [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $fo = Join-Path $tmpDir "$id.out"; $fe = Join-Path $tmpDir "$id.err"; $fi = Join-Path $tmpDir "$id.in"
    $sp = @{ FilePath = $Exe; RedirectStandardOutput = $fo; RedirectStandardError = $fe; PassThru = $true }
    if ($Arguments.Count) { $sp.ArgumentList = (ConvertTo-ArgString $Arguments) }
    if ($script:IsWin) { $sp.NoNewWindow = $true }
    $lines = @()
    if ($Answer) { $lines = @(1..60 | ForEach-Object { $Answer }) }
    [IO.File]::WriteAllText($fi, (($lines -join "`r`n") + "`r`n"))
    $sp.RedirectStandardInput = $fi
    $start = Get-Date
    try { $p = Start-Process @sp; $null = $p.Handle }
    catch { Bad "Không chạy được $Exe ($($_.Exception.Message))"; $script:LastExit = -1; return @() }
    $pct = -1.0; $what = ''
    while (-not $p.HasExited) {
        $el = ((Get-Date) - $start).TotalSeconds
        if ($el -gt $TimeoutSec) { try { $p.Kill() } catch { }; break }
        if ($PctRegex) {
            try {
                $fs = New-Object IO.FileStream($fo, 'Open', 'Read', 'ReadWrite')
                $len = $fs.Length; $take = [Math]::Min(4096, $len)
                [void]$fs.Seek($len - $take, 'Begin')
                $buf = New-Object byte[] $take; [void]$fs.Read($buf, 0, $take); $fs.Close()
                $tail = [Text.Encoding]::UTF8.GetString($buf)
                $ms = [regex]::Matches($tail, $PctRegex)
                if ($ms.Count) {
                    $m = $ms[$ms.Count - 1]
                    $pct = [double]$m.Groups[1].Value
                    if ($m.Groups.Count -gt 2) { $what = $m.Groups[2].Value.Trim() }
                }
            } catch { }
        }
        $txt = "$Message  " + (Format-Elapsed $el)
        if ($what) { $txt += "  ($what)" }
        Write-Status $txt $pct
        Start-Sleep -Milliseconds 300
    }
    $p.WaitForExit()
    Clear-Status
    $script:LastExit = $p.ExitCode
    $out = @()
    foreach ($f in @($fo, $fe)) {
        if (Test-Path $f) { $out += @(([IO.File]::ReadAllText($f)) -split "[\r\n]+" | Where-Object { $_ -ne '' }) }
    }
    Remove-Item -Force $fo, $fe, $fi -ErrorAction SilentlyContinue
    Write-TmmLog ("     ({0}: xong sau {1}, exit {2})" -f $Message, (Format-Elapsed ((Get-Date) - $start).TotalSeconds), $script:LastExit)
    if ($out.Count) { Write-TmmLog (($out | Select-Object -Last 200) -join "`r`n") }
    return $out
}

function Get-Download([string]$Url, [string]$OutFile) {
    Enable-Tls12
    Show-Cmd "Invoke-WebRequest '$Url' -OutFile '$OutFile'"
    $dir = Split-Path -Parent $OutFile
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = "$OutFile.part"
    $name = Split-Path -Leaf $OutFile
    $resp = $null; $in = $null; $fs = $null
    $start = Get-Date
    try {
        $req = [Net.HttpWebRequest]::Create($Url)
        $req.UserAgent = 'TheMythOf_Mobile'
        $req.AllowAutoRedirect = $true
        $req.Timeout = 60000; $req.ReadWriteTimeout = 120000
        $resp = $req.GetResponse()
        $total = [double]$resp.ContentLength
        $in = $resp.GetResponseStream()
        $fs = [IO.File]::Create($tmp)
        $buf = New-Object byte[] 262144
        $done = 0.0; $last = [DateTime]::MinValue
        while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
            $fs.Write($buf, 0, $n)
            $done += $n
            $now = Get-Date
            if (($now - $last).TotalMilliseconds -ge 200) {
                $last = $now
                $el = [Math]::Max(0.1, ($now - $start).TotalSeconds)
                $spd = $done / $el
                if ($total -gt 0) {
                    $eta = ($total - $done) / [Math]::Max(1, $spd)
                    Write-Status ("Tải $name  {0} / {1}  {2}/s  còn ~{3}" -f (Format-Size $done), (Format-Size $total), (Format-Size $spd), (Format-Elapsed $eta)) ($done * 100 / $total)
                } else {
                    Write-Status ("Tải $name  {0}  {1}/s" -f (Format-Size $done), (Format-Size $spd))
                }
            }
        }
        $fs.Close(); $fs = $null
        Clear-Status
        Move-Item -Force -Path $tmp -Destination $OutFile
        Ok ("Đã tải $name ({0}, {1})" -f (Format-Size $done), (Format-Elapsed ((Get-Date) - $start).TotalSeconds))
        return $true
    } catch {
        Clear-Status
        $msg = $_.Exception.Message
        if ($_.Exception.InnerException) { $msg = $_.Exception.InnerException.Message }
        Bad "Tải thất bại: $Url ($msg)"
        return $false
    } finally {
        if ($fs) { $fs.Close() }
        if ($in) { $in.Close() }
        if ($resp) { $resp.Close() }
        Remove-Item -Force -Path $tmp -ErrorAction SilentlyContinue
    }
}

function Expand-ZipTo([string]$Zip, [string]$Dest) {
    Show-Cmd "Expand-Archive '$Zip' -DestinationPath '$Dest'"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path $Dest) { Remove-Item -Recurse -Force -Path $Dest }
    New-Item -ItemType Directory -Force -Path $Dest | Out-Null
    $root = [IO.Path]::GetFullPath($Dest)
    $z = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $all = @($z.Entries); $i = 0; $last = [DateTime]::MinValue
        $name = Split-Path -Leaf $Zip
        foreach ($e in $all) {
            $i++
            $target = [IO.Path]::GetFullPath((Join-Path $root $e.FullName))
            if (-not $target.StartsWith($root)) { continue }   # chặn đường dẫn kiểu ../ trong zip
            if ($e.FullName.EndsWith('/') -or $e.FullName.EndsWith('\')) {
                if (-not (Test-Path $target)) { New-Item -ItemType Directory -Force -Path $target | Out-Null }
                continue
            }
            $d = Split-Path -Parent $target
            if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $target, $true)
            if (((Get-Date) - $last).TotalMilliseconds -ge 200) {
                $last = Get-Date
                Write-Status ("Giải nén $name  $i / $($all.Count) file") ($i * 100 / [Math]::Max(1, $all.Count))
            }
        }
    } finally { $z.Dispose(); Clear-Status }
}

function Get-ZipEntries([string]$Zip) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($Zip)
    try { return @($z.Entries | ForEach-Object { $_.FullName }) } finally { $z.Dispose() }
}

function Export-ZipEntry([string]$Zip, [string]$Entry, [string]$OutFile) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $e = $z.GetEntry($Entry)
        if (-not $e) { return $false }
        $in = $e.Open()
        $fs = [IO.File]::Create($OutFile)
        try { $in.CopyTo($fs) } finally { $fs.Dispose(); $in.Dispose() }
        return $true
    } finally { $z.Dispose() }
}

function Write-TextLF([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, ($Text -replace "`r`n", "`n"), $script:Utf8NoBom)
}

# ---------------------------------------------------------------- report
function Add-Report([string]$StageId, [string]$StageTitle, [string]$Status, [string]$Msg) {
    [void]$script:Report.Add([pscustomobject]@{ Id = $StageId; Title = $StageTitle; Status = $Status; Msg = $Msg })
}

function Write-Report([string]$Mode) {
    if ($script:Report.Count -eq 0) { return }
    Title "TÓM TẮT ($Mode)"
    foreach ($r in $script:Report) {
        $color = 'Gray'
        switch ($r.Status) { 'OK' { $color = 'Green' } 'FIXED' { $color = 'Green' } 'MANUAL' { $color = 'Green' } 'FAIL' { $color = 'Red' } 'SKIP' { $color = 'Yellow' } }
        Say ("  {0,-7} {1,-44} {2}" -f $r.Status, $r.Title, $r.Msg) $color
    }
    $file = Join-Path $script:LogDir ("report-{0}.md" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("# TheMythOf_Mobile - report $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("- Chế độ: ``$Mode``")
    [void]$sb.AppendLine("- Thiết bị: ``$($script:Serial)``  App: ``$(Get-StateValue 'Package')``")
    [void]$sb.AppendLine("- Log đầy đủ: ``$($script:LogFile)``")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('OK = đã sẵn sàng, FIXED = script tự sửa, MANUAL = bạn làm tay rồi script kiểm tra lại.')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Giai đoạn | Kết quả | Ghi chú |')
    [void]$sb.AppendLine('|---|---|---|')
    foreach ($r in $script:Report) { [void]$sb.AppendLine("| $($r.Title) | $($r.Status) | $(($r.Msg -replace '\|', '/')) |") }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Lệnh đã chạy theo từng giai đoạn (để tự làm lại bằng tay)')
    foreach ($r in $script:Report) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("### $($r.Title)")
        [void]$sb.AppendLine('```')
        if ($script:StageCmds.ContainsKey($r.Id)) { foreach ($c in $script:StageCmds[$r.Id]) { [void]$sb.AppendLine($c) } }
        [void]$sb.AppendLine('```')
    }
    [IO.File]::WriteAllText($file, $sb.ToString(), $script:Utf8NoBom)
    Info "Report: $file"
}
