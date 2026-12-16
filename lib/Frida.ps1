# Frida.ps1 - Python/venv frida trên host, frida-server trên máy ảo, script hook, chạy + theo dõi hook.

$script:VenvDir = Join-Path $script:ToolsDir 'venv'
$script:FridaVersion = $null

# ---------------------------------------------------------------- Python + venv
function Find-Python {
    if ($env:TMM_PYTHON) { return @($env:TMM_PYTHON) }
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) {
        $v = Invoke-Native -Exe $py.Source -Arguments @('-3', '--version') -Quiet
        if (($v -join ' ') -match 'Python 3') { return @($py.Source, '-3') }
    }
    foreach ($n in @('python', 'python3')) {
        $c = Get-Command $n -ErrorAction SilentlyContinue
        if ($c -and $c.Source -notmatch 'WindowsApps') {
            $v = Invoke-Native -Exe $c.Source -Arguments @('--version') -Quiet
            if (($v -join ' ') -match 'Python 3') { return @($c.Source) }
        }
    }
    return $null
}

function Get-VenvBin([string]$Name) {
    if ($script:IsWin) { return (Join-Path (Join-Path $script:VenvDir 'Scripts') "$Name.exe") }
    return (Join-Path (Join-Path $script:VenvDir 'bin') $Name)
}

function Get-FridaClientVersion {
    $f = Get-VenvBin 'frida'
    if (-not (Test-Path $f)) { return $null }
    $v = Invoke-Native -Exe $f -Arguments @('--version') -Quiet
    $last = ($v | Where-Object { $_ -match '^\d+\.\d+\.\d+' } | Select-Object -Last 1)
    if ($last) { return $last.Trim() }
    return $null
}

function Update-PathFromRegistry {
    if (-not $script:IsWin) { return }
    $m = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $u = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$m;$u"
}

function Install-Python {
    $w = Get-Command winget -ErrorAction SilentlyContinue
    if ($w -and (Confirm-Yes "Cài Python bằng winget ($($script:Cfg.PythonWingetId))?")) {
        Invoke-Native -Exe $w.Source -Arguments @('install', '-e', '--id', $script:Cfg.PythonWingetId, '--accept-source-agreements', '--accept-package-agreements') | Out-Null
        Update-PathFromRegistry
        if (Find-Python) { return }
    }
    Wait-User 'Cài Python 3 từ https://www.python.org/downloads/ (tick "Add python.exe to PATH"), rồi mở lại Start.cmd nếu vẫn không thấy'
    Update-PathFromRegistry
}

# Chẩn đoán frida trong tools\venv khi `frida --version` không ra version. Trả về Kind:
#   ok          : frida.exe chạy được
#   novenv      : chưa có tools\venv
#   brokenvenv  : python của venv không chạy (Python gốc đã gỡ / đổi bản)
#   nofrida     : venv chưa cài frida
#   importerror : có frida nhưng import lỗi (thiếu/hỏng _frida.pyd, antivirus xoá, Python quá mới...)
#   launcher    : import được nhưng frida.exe hỏng (hay gặp nhất: chép / đổi tên thư mục toolkit, frida.exe
#                 vẫn trỏ python.exe ở đường dẫn cũ -> "Fatal error in launcher"), hoặc frida.exe bị xoá
function Get-FridaDiag {
    $r = [pscustomobject]@{ Kind = 'ok'; Version = $null; Error = ''; PyVer = '' }
    $vpy = Get-VenvBin 'python'
    if (-not (Test-Path $vpy)) {
        $r.Kind = 'novenv'
        if (Test-Path (Join-Path $script:VenvDir 'pyvenv.cfg')) { $r.Kind = 'brokenvenv'; $r.Error = 'thiếu python.exe' }
        return $r
    }
    $o = @(Invoke-Native -Exe $vpy -Arguments @('-c', 'import sys; print("TMM_PY=%d.%d.%d" % sys.version_info[:3]); import frida; print("TMM_FRIDA=" + frida.__version__)') -Quiet)
    $py = $o | Where-Object { $_ -match '^TMM_PY=(\S+)' } | Select-Object -First 1
    if ($py) { $r.PyVer = ($py -replace '.*TMM_PY=', '').Trim() }
    $fr = $o | Where-Object { $_ -match '^TMM_FRIDA=(\S+)' } | Select-Object -First 1
    $errLine = ($o | Where-Object { $_ -match '\S' -and $_ -notmatch '^TMM_' -and $_ -notmatch '^\s*\^+\s*$' } | Select-Object -Last 1)
    if (-not $py) { $r.Kind = 'brokenvenv'; $r.Error = "$errLine"; return $r }
    if (-not $fr) {
        if ($o -match "No module named '?frida'?") { $r.Kind = 'nofrida' } else { $r.Kind = 'importerror' }
        $r.Error = "$errLine"
        return $r
    }
    $r.Version = ($fr -replace '.*TMM_FRIDA=', '').Trim()
    $exe = Get-VenvBin 'frida'
    if (-not (Test-Path $exe)) { $r.Kind = 'launcher'; $r.Error = 'không có ' + (Split-Path -Leaf $exe) + ' trong venv'; return $r }
    $v = @(Invoke-Native -Exe $exe -Arguments @('--version') -Quiet)
    if (-not ($v | Where-Object { $_ -match '^\s*\d+\.\d+\.\d+' })) {
        $r.Kind = 'launcher'
        $r.Error = "$(($v | Where-Object { $_ -match '\S' } | Select-Object -Last 1))"
    }
    return $r
}

function Get-FridaDiagText($d) {
    $e = (("$($d.Error)" -split "[\r\n]+")[0] -replace '\s*At \S+:\d+ char:\d+.*$', '').Trim()
    if ($e.Length -gt 160) { $e = $e.Substring(0, 160) + '...' }
    $d = [pscustomobject]@{ Kind = $d.Kind; Version = $d.Version; Error = $e; PyVer = $d.PyVer }
    switch ($d.Kind) {
        'novenv' { return 'Chưa có tools\venv' }
        'brokenvenv' { return "Python trong tools\venv không chạy ($($d.Error)): Python gốc đã gỡ hoặc đổi bản" }
        'nofrida' { return 'tools\venv chưa cài frida' }
        'importerror' { return "Có frida nhưng import lỗi: $($d.Error)" }
        'launcher' { return "frida $($d.Version) cài rồi nhưng frida.exe không chạy ($($d.Error)). Hay gặp khi chép / đổi tên thư mục toolkit" }
    }
    return ''
}

function Install-FridaVenv {
    $py = Find-Python
    if (-not $py) { return $false }
    $pyExe = $py[0]
    $pyArgs = @()
    if ($py.Count -gt 1) { $pyArgs = @($py[1..($py.Count - 1)]) }
    $d = Get-FridaDiag
    if ($d.Kind -eq 'brokenvenv') {
        Warn (Get-FridaDiagText $d)
        Info 'Xoá tools\venv cũ rồi tạo lại (chỉ là môi trường Python của toolkit, không đụng gì khác).'
        Remove-Item -Recurse -Force -Path $script:VenvDir -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path (Get-VenvBin 'python'))) {
        Info 'Tạo môi trường Python riêng cho toolkit (tools\venv) để không đụng Python hệ thống'
        Invoke-Native -Exe $pyExe -Arguments ($pyArgs + @('-m', 'venv', $script:VenvDir)) -Display "py -m venv tools\venv" -Status 'Tạo Python venv' | Out-Null
    }
    $vpy = Get-VenvBin 'python'
    if (-not (Test-Path $vpy)) { Bad 'Tạo venv thất bại'; return $false }
    $spec = 'frida'
    if ($script:Cfg.FridaVersion) { $spec = "frida==$($script:Cfg.FridaVersion)" }
    $pip = 'tools\venv\Scripts\python -m pip install'
    $d = Get-FridaDiag
    if ($d.Kind -in @('novenv', 'nofrida') -or ($script:Cfg.FridaVersion -and $d.Version -and $d.Version -ne $script:Cfg.FridaVersion)) {
        Invoke-Native -Exe $vpy -Arguments @('-m', 'pip', 'install', '--upgrade', 'pip') -Display "$pip --upgrade pip" -Status 'Cập nhật pip' | Out-Null
        $out = Invoke-Native -Exe $vpy -Arguments @('-m', 'pip', 'install', '--upgrade', $spec, 'frida-tools') -Display "$pip --upgrade $spec frida-tools" -Status 'Tải + cài frida, frida-tools (pip)'
        $out | Select-Object -Last 3 | ForEach-Object { Say "       $_" 'DarkGray' }
        $d = Get-FridaDiag
    }
    if ($d.Kind -eq 'launcher') {
        Warn (Get-FridaDiagText $d)
        Info 'Cài lại frida-tools để tạo lại frida.exe, frida-ps.exe trỏ đúng thư mục hiện tại:'
        Invoke-Native -Exe $vpy -Arguments @('-m', 'pip', 'install', '--force-reinstall', '--no-deps', 'frida-tools') -Display "$pip --force-reinstall --no-deps frida-tools" -Status 'Tạo lại frida.exe' | Out-Null
        $d = Get-FridaDiag
    }
    if ($d.Kind -eq 'importerror') {
        Warn (Get-FridaDiagText $d)
        Info 'Tải lại frida (bỏ cache pip) phòng trường hợp file _frida bị hỏng / bị antivirus xoá:'
        Invoke-Native -Exe $vpy -Arguments @('-m', 'pip', 'install', '--force-reinstall', '--no-cache-dir', $spec, 'frida-tools') -Display "$pip --force-reinstall --no-cache-dir $spec frida-tools" -Status 'Tải lại frida' | Out-Null
        $d = Get-FridaDiag
    }
    if ($d.Kind -ne 'ok' -and $d.Kind -ne 'novenv' -and (Confirm-Yes 'Vẫn chưa được. Xoá hẳn tools\venv và cài lại từ đầu?')) {
        Remove-Item -Recurse -Force -Path $script:VenvDir -ErrorAction SilentlyContinue
        Invoke-Native -Exe $pyExe -Arguments ($pyArgs + @('-m', 'venv', $script:VenvDir)) -Display "py -m venv tools\venv" -Status 'Tạo Python venv' | Out-Null
        if (Test-Path $vpy) {
            Invoke-Native -Exe $vpy -Arguments @('-m', 'pip', 'install', '--upgrade', 'pip') -Display "$pip --upgrade pip" -Status 'Cập nhật pip' | Out-Null
            Invoke-Native -Exe $vpy -Arguments @('-m', 'pip', 'install', '--no-cache-dir', $spec, 'frida-tools') -Display "$pip --no-cache-dir $spec frida-tools" -Status 'Tải + cài frida, frida-tools (pip)' | Out-Null
        }
        $d = Get-FridaDiag
    }
    if ($d.Kind -eq 'ok') { Ok "frida $($d.Version) chạy được (Python $($d.PyVer))"; return $true }
    Bad (Get-FridaDiagText $d)
    if ($d.Kind -eq 'importerror') {
        Hint "Python của venv: $($d.PyVer). Nếu lỗi là DLL load failed / No module named '_frida': kiểm tra Windows Security > Protection history (Defender hay xoá file của frida), cho phép rồi chạy lại; hoặc cài Python 3.12 rồi xoá tools\venv."
    }
    return $false
}

# ---------------------------------------------------------------- frida-server
function Get-FridaArch([string]$Abi) {
    switch ($Abi) {
        'arm64-v8a' { return 'arm64' }
        'armeabi-v7a' { return 'arm' }
        'x86_64' { return 'x86_64' }
        'x86' { return 'x86' }
    }
    return $null
}

# Tải frida-server đúng version + kiến trúc, giải nén .xz bằng Python (lzma).
function Get-FridaServerFile([string]$Version, [string]$Arch) {
    $dir = Join-Path $script:ToolsDir 'frida'
    $bin = Join-Path $dir "frida-server-$Version-android-$Arch"
    if (Test-Path $bin) { return $bin }
    $xz = "$bin.xz"
    $url = "$($script:Cfg.Urls.FridaRelease)/$Version/frida-server-$Version-android-$Arch.xz"
    if (-not (Get-Download $url $xz)) { return $null }
    $vpy = Get-VenvBin 'python'
    Invoke-Native -Exe $vpy -Arguments @('-c', 'import lzma,shutil,sys; shutil.copyfileobj(lzma.open(sys.argv[1]), open(sys.argv[2],''wb''))', $xz, $bin) -Display "python -c (giải nén .xz bằng lzma) $(Split-Path -Leaf $xz)" | Out-Null
    if (Test-Path $bin) { Remove-Item -Force $xz; return $bin }
    return $null
}

# Kien truc cua /data/local/tmp/frida-server hien tai. File that (khong phai symlink) -> coi nhu
# kien truc that cua may, vi do la cach setup cu / lam tay.
function Get-FridaRemoteArch {
    $l = ((AdbQ shell readlink /data/local/tmp/frida-server) -join '').Trim()
    if ($l -match 'frida-server-(\S+)$') { return $Matches[1] }
    $exists = ((AdbQ shell ls /data/local/tmp/frida-server) -join '')
    if ($exists -match 'No such file') { return '' }
    if ($script:Dev) { return (Get-FridaArch $script:Dev.Abi) }
    return ''
}

function Get-FridaServerState {
    $ver = ((AdbQ shell /data/local/tmp/frida-server --version) -join ' ').Trim()
    if ($ver -notmatch '^\d+\.\d+\.\d+') { $ver = '' }
    $fpid = ((Invoke-Root 'pidof frida-server' -Quiet) -join ' ').Trim()
    return [pscustomobject]@{ Version = $ver; Running = ($fpid -match '^\d+'); Arch = (Get-FridaRemoteArch) }
}

# Dat frida-server dung kien truc: giu moi ban o /data/local/tmp/frida-server-<arch>,
# roi symlink /data/local/tmp/frida-server sang ban dang can (doi qua lai khong phai push lai).
function Set-FridaServerArch([string]$Arch, [string]$Version) {
    $remote = "/data/local/tmp/frida-server-$Arch"
    $have = ((AdbQ shell ls $remote) -join '')
    if ($have -notmatch 'No such file') {
        # Ban cu tren may ao (vd 17.31.0) ma frida tren host da len 17.31.1 -> xoa de day ban khop
        $oldVer = ((AdbQ shell $remote --version) -join ' ').Trim()
        if ($oldVer -ne $Version) {
            Info "frida-server-$Arch tren may ao la ban '$oldVer', can $Version -> tai + day ban moi"
            Invoke-Root 'pkill -f frida-server' | Out-Null
            Invoke-Root "rm -f $remote" | Out-Null
            $have = 'No such file'
        }
    }
    if ($have -match 'No such file') {
        $devArch = ''
        if ($script:Dev) { $devArch = Get-FridaArch $script:Dev.Abi }
        $curArch = Get-FridaRemoteArch
        $curVer = ((AdbQ shell /data/local/tmp/frida-server --version) -join ' ').Trim()
        $isPlainFile = -not (((AdbQ shell readlink /data/local/tmp/frida-server) -join '').Trim())
        if ($isPlainFile -and $Arch -eq $devArch -and $curArch -eq $Arch -and $curVer -eq $Version) {
            Info "Giu lai frida-server $Arch da co san tren may ao"
            Invoke-Root "mv /data/local/tmp/frida-server $remote" | Out-Null
        } else {
            $bin = Get-FridaServerFile $Version $Arch
            if (-not $bin) {
                Wait-User "Tai frida-server-$Version-android-$Arch.xz (github.com/frida/frida/releases), giai nen vao tools\frida\ voi ten frida-server-$Version-android-$Arch"
                $bin = Get-FridaServerFile $Version $Arch
                if (-not $bin) { return $false }
            }
            Adb push $bin $remote | Out-Null
        }
    }
    Invoke-Root "chmod 755 $remote" | Out-Null
    Invoke-Root "ln -sf $remote /data/local/tmp/frida-server" | Out-Null
    return $true
}

function Start-FridaServer {
    if ($script:RootMode -eq 'magisk') {
        $a = @(Get-AdbBase) + @('shell', 'su -c "/data/local/tmp/frida-server -D"')
        Show-Cmd 'adb shell su -c "/data/local/tmp/frida-server -D"   (chạy nền)'
    } else {
        $a = @(Get-AdbBase) + @('shell', '/data/local/tmp/frida-server -D')
        Show-Cmd 'adb shell /data/local/tmp/frida-server -D   (chạy nền)'
    }
    if ($script:IsWin) { Start-Process -FilePath $script:AdbExe -ArgumentList $a -WindowStyle Hidden | Out-Null }
    else { Start-Process -FilePath $script:AdbExe -ArgumentList $a | Out-Null }
    Wait-Countdown 'Đợi frida-server khởi động' 3
}

function Test-FridaPs {
    $fp = Get-VenvBin 'frida-ps'
    $out = Invoke-Native -Exe $fp -Arguments @('-D', $script:Serial) -Display "frida-ps -D $($script:Serial)"
    return (($out -join "`n") -match 'PID\s+Name')
}

# ---------------------------------------------------------------- script hook
function Get-HooksDir { $d = Join-Path $script:ToolsDir 'hooks'; if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }; return $d }

$script:HttpToolkitFiles = @('config.js', 'native-tls-hook.js', 'android/android-system-certificate-injection.js',
    'android/android-certificate-unpinning.js', 'android/android-certificate-unpinning-fallback.js')

function Update-HookSources([switch]$Force) {
    $d = Get-HooksDir
    $ok = $true
    $nv = Join-Path $d 'nviso-disable-flutter-tls.js'
    if ($Force -or -not (Test-Path $nv)) { $ok = (Get-Download $script:Cfg.Urls.NvisoFlutter $nv) -and $ok }
    $ht = Join-Path $d 'httptoolkit'
    foreach ($f in $script:HttpToolkitFiles) {
        $local = Join-Path $ht ($f.Replace('/', [IO.Path]::DirectorySeparatorChar))
        if ($Force -or -not (Test-Path $local)) { $ok = (Get-Download ($script:Cfg.Urls.HttpToolkitBase + $f) $local) -and $ok }
    }
    return $ok
}

# Chèn pattern trong hooks\flutter\extra-patterns.json vào cuối mảng tương ứng của script NVISO.
function Merge-FlutterPatterns([string]$Js, $Extra) {
    $added = 0
    $start = $Js.IndexOf('"android"')
    if ($start -lt 0 -or -not $Extra -or -not $Extra.android) { return @($Js, 0) }
    foreach ($archProp in $Extra.android.PSObject.Properties) {
        $rx = New-Object Text.RegularExpressions.Regex ('"' + [regex]::Escape($archProp.Name) + '"\s*:\s*\[')
        $m = $rx.Match($Js, $start)
        if (-not $m.Success) { Warn "Không thấy mảng '$($archProp.Name)' trong script NVISO"; continue }
        $i = $m.Index + $m.Length; $depth = 1
        while ($i -lt $Js.Length -and $depth -gt 0) {
            if ($Js[$i] -eq '[') { $depth++ } elseif ($Js[$i] -eq ']') { $depth-- }
            $i++
        }
        $close = $i - 1
        $ins = ''
        foreach ($p in $archProp.Value) {
            if ($Js.Contains('"' + $p.pattern + '"')) { continue }
            $note = "$($p.note)" -replace '[\r\n]', ' '
            $ins += "`n                { pattern: `"$($p.pattern)`", retval: $([int]$p.retval) }, // TheMythOf_Mobile: $note"
            $added++
        }
        if (-not $ins) { continue }
        $before = $Js.Substring(0, $close).TrimEnd()
        if (-not ($before.EndsWith(',') -or $before.EndsWith('['))) { $ins = ',' + $ins }
        $Js = $before + $ins + "`n            " + $Js.Substring($close)
    }
    return @($Js, $added)
}

function Get-ExtraPatternsFile { return (Join-Path (Join-Path (Join-Path $script:TMM 'hooks') 'flutter') 'extra-patterns.json') }

function Get-FlutterHook {
    $d = Get-HooksDir
    $nv = Join-Path $d 'nviso-disable-flutter-tls.js'
    if (-not (Test-Path $nv)) { [void](Update-HookSources) }
    if (-not (Test-Path $nv)) { return $null }
    $extraFile = Get-ExtraPatternsFile
    $extra = $null
    if (Test-Path $extraFile) { $extra = Get-Content -Raw $extraFile | ConvertFrom-Json }
    $r = Merge-FlutterPatterns (Get-Content -Raw $nv) $extra
    $js = "console.log('[+] TheMythOf_Mobile: them $($r[1]) pattern tu hooks/flutter/extra-patterns.json');`n" + $r[0]
    $out = Join-Path $d 'flutter-tls.patched.js'
    Write-TextLF $out $js
    return $out
}

function Get-AndroidHooks($Cert) {
    $d = Join-Path (Get-HooksDir) 'httptoolkit'
    if (-not (Test-Path (Join-Path $d 'config.js'))) { [void](Update-HookSources) }
    $cfgSrc = Join-Path $d 'config.js'
    if (-not (Test-Path $cfgSrc)) { return @() }
    $txt = Get-Content -Raw $cfgSrc
    $a = $txt.IndexOf('const CERT_PEM = `')
    if ($a -ge 0) {
        $b = $txt.IndexOf('`;', $a + 18)
        $txt = $txt.Substring(0, $a) + 'const CERT_PEM = `' + $Cert.PemText.Trim() + '`;' + $txt.Substring($b + 2)
    } else { Warn 'config.js của HTTP Toolkit đã đổi định dạng: không chèn được CERT_PEM' }
    $txt = [regex]::Replace($txt, "const PROXY_HOST = '[^']*';", "const PROXY_HOST = '$($script:Cfg.ProxyHostFromDevice)';")
    $txt = [regex]::Replace($txt, 'const PROXY_PORT = \d+;', "const PROXY_PORT = $($script:Cfg.ProxyPort);")
    $gen = Join-Path $d 'config.generated.js'
    Write-TextLF $gen $txt
    $list = @($gen)
    foreach ($f in $script:HttpToolkitFiles) {
        if ($f -eq 'config.js') { continue }
        $p = Join-Path $d ($f.Replace('/', [IO.Path]::DirectorySeparatorChar))
        if (Test-Path $p) { $list += $p }
    }
    return $list
}

# Danh sách script sẽ nạp vào app: theo framework + hooks\custom\*.js + hooks\custom\<package>\*.js
function Get-HookScripts($Prof, $Cert) {
    $list = @()
    if ($Prof.Hook -eq 'flutter') {
        $f = Get-FlutterHook
        if ($f) { $list += $f }
        if ($script:Cfg.FlutterAlsoJavaHooks) { $list += Get-AndroidHooks $Cert }
    } else {
        $list += Get-AndroidHooks $Cert
    }
    $custom = Join-Path (Join-Path $script:TMM 'hooks') 'custom'
    $list += @(Get-ChildItem -Path $custom -Filter '*.js' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $list += @(Get-ChildItem -Path (Join-Path $custom $Prof.Package) -Filter '*.js' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    return $list
}

# Mở cửa sổ riêng chạy frida (spawn app + nạp script), output ghi ra logs\frida-*.log.
# Lệnh cũng được lưu thành logs\hook-<package>.ps1 để bạn tự chạy lại.
function Start-Hook($Prof, [string[]]$Scripts, [switch]$Attach) {
    $frida = Get-VenvBin 'frida'
    $log = Join-Path $script:LogDir ("frida-{0}-{1}.log" -f $Prof.Package, (Get-Date -Format 'HHmmss'))
    $mode = @('-f', $Prof.Package)
    if ($Attach) { $mode = @('-n', $Prof.Package) }
    $parts = @("& '$frida'", '-D', $script:Serial) + $mode
    foreach ($s in $Scripts) { $parts += @('-l', "'$s'") }
    $parts += @('-o', "'$log'")
    $cmd = $parts -join ' '
    $runner = Join-Path $script:LogDir "hook-$($Prof.Package).ps1"
    $body = "# Chạy lại hook bằng tay: powershell -ExecutionPolicy Bypass -File `"$runner`"`r`n" +
        "`$Host.UI.RawUI.WindowTitle = 'Frida - $($Prof.Package)'`r`n" + $cmd + "`r`n"
    [IO.File]::WriteAllText($runner, $body, (New-Object System.Text.UTF8Encoding $true))
    $flag = '-f'
    if ($Attach) { $flag = '-n' }
    Show-Cmd ("frida -D {0} {1} {2} {3} -o logs\{4}" -f $script:Serial, $flag, $Prof.Package, (($Scripts | ForEach-Object { '-l ' + (Split-Path -Leaf $_) }) -join ' '), (Split-Path -Leaf $log))
    Info "Lệnh đầy đủ lưu ở: $runner"
    if ($Attach) {
        Info 'Chế độ attach: mở app trước rồi Frida bám vào tiến trình đang chạy.'
        Start-AppNormally $Prof.Package
        Start-Sleep -Seconds 1
    } else {
        Adb shell am force-stop $Prof.Package | Out-Null
    }
    if ($script:IsWin) {
        Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$runner`"") | Out-Null
    } else {
        Start-Process -FilePath 'pwsh' -ArgumentList @('-NoProfile', '-File', $runner) | Out-Null
    }
    return $log
}

function Read-LogText([string]$Path) {
    if (-not (Test-Path $Path)) { return '' }
    try {
        $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $sr = New-Object IO.StreamReader($fs)
        try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
    } catch { return '' }
}

# Đọc log frida để biết hook có thành công không.
function Watch-HookLog([string]$Log, [string]$Kind) {
    $end = (Get-Date).AddSeconds([int]$script:Cfg.HookWaitSec)
    Info "Đang đọc log frida ($([int]$script:Cfg.HookWaitSec)s): $Log"
    $warned = $false
    while ((Get-Date) -lt $end) {
        $t = Read-LogText $Log
        if ($t -match 'is for EM_|UnsatisfiedLinkError|has unexpected e_machine') {
            Bad 'App crash do lệch kiến trúc: tiến trình chạy khác kiến trúc với thư viện của app'
            return 'archmismatch'
        }
        if ($t -match 'unable to find process with name|Failed to attach') {
            Bad 'Không attach được vào tiến trình (app chưa chạy hoặc đã thoát)'
            return 'noprocess'
        }
        if ($t -match 'Failed to spawn|unable to (find|connect)|need Gadget|server terminated|Process crashed|Process terminated') {
            Bad 'Frida báo lỗi khi spawn/attach (xem cửa sổ frida)'
            return 'error'
        }
        if ($Kind -eq 'flutter') {
            if ($t -match 'ssl_verify_peer_cert has been patched') { Ok 'Flutter: ssl_verify_peer_cert has been patched'; return 'patched' }
            if ($t -match 'could not be located') { Bad 'Flutter: libflutter.so có, nhưng không pattern nào khớp ssl_verify_peer_cert'; return 'nopattern' }
            if (-not $warned -and $t -match 'Flutter library not found') { Warn 'Chưa thấy libflutter.so (app chưa nạp Flutter, hoặc không phải Flutter)'; $warned = $true }
        } else {
            if ($t -match 'Certificate unpinning completed') { Ok 'Android: unpinning đã nạp xong'; return 'patched' }
        }
        for ($k = 0; $k -lt 8; $k++) {
            Write-Status ('Đợi Frida nạp script vào app  còn {0:0}s' -f [Math]::Max(0, ($end - (Get-Date)).TotalSeconds))
            Start-Sleep -Milliseconds 250
        }
    }
    Clear-Status
    Warn 'Hết thời gian chờ mà log chưa có kết quả. Xem trực tiếp cửa sổ frida.'
    return 'timeout'
}
