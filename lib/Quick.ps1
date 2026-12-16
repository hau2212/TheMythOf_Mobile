# Quick.ps1 - "chạy nhanh": chỉ cần APK + CA Burp + địa chỉ proxy, script tự làm hết phần còn lại.
#   1. Kiểm tra APK: chọn ABI có ĐỦ lib (x86_64 chạy thẳng, không thì arm64-v8a chạy qua lớp dịch ARM).
#   2. Android SDK: cmdline-tools, platform-tools, emulator, image Android 16 (API 36) Google APIs x86_64.
#   3. Máy ảo riêng TMM_Lab_API36 (tạo một lần, giữ dữ liệu giữa các lần chạy; -Fresh để xoá sạch).
#   4. sni_shim (helpers\sni_shim.py) đứng trước Burp; emulator chạy với -http-proxy trỏ vào shim:
#      MỌI kết nối TCP của máy ảo đi qua Burp, không cần iptables, app có bỏ qua proxy Wi-Fi cũng không thoát.
#   5. adb root, CA Burp bind-mount vào /system/etc/security/cacerts (Dart/Flutter đọc chỗ này) và
#      /apex/com.android.conscrypt/cacerts (Java, Android 14+), cho zygote và mọi app.
#   6. Cài app (--abi), frida-server tên ngẫu nhiên ở cổng 27142, mở app (kèm script Frida nếu có).
# Ý tưởng luồng này lấy từ frt-emulator-run (Ubuntu/WSL2); đây là bản viết lại cho Windows + Linux của toolkit.

$script:QuickAvd = 'TMM_Lab_API36'
$script:QuickImage = 'system-images;android-36;google_apis;x86_64'
$script:QuickFridaPort = 27142
$script:CmdlineToolsWin = 'https://dl.google.com/android/repository/commandlinetools-win-13114758_latest.zip'
$script:CmdlineToolsLinux = 'https://dl.google.com/android/repository/commandlinetools-linux-13114758_latest.zip'

function Get-QuickDir {
    $d = Join-Path $script:WorkDir 'quick'
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    return $d
}

function Get-SdkRootForQuick {
    $s = Find-Sdk
    if ($s) { return $s }
    $s = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
    if (-not $script:IsWin) { $s = Join-Path $HOME 'Android/Sdk' }
    New-Item -ItemType Directory -Force -Path $s | Out-Null
    $env:ANDROID_HOME = $s
    return $s
}

function Get-SdkTool([string]$Sdk, [string]$Name) {
    $ext = ''
    if ($script:IsWin) { $ext = '.bat' }
    $p = Join-Path $Sdk "cmdline-tools\latest\bin\$Name$ext"
    if (-not $script:IsWin) { $p = Join-Path $Sdk "cmdline-tools/latest/bin/$Name" }
    if (Test-Path $p) { return $p }
    return $null
}

# Chạy sdkmanager / avdmanager, có thể bơm sẵn câu trả lời (y cho điều khoản, no cho custom hardware profile).
function Invoke-SdkTool([string]$Tool, [string[]]$Arguments, [string]$Answer = '', [string]$JavaHome, [string]$Message = '') {
    $old = $env:JAVA_HOME
    if ($JavaHome) { $env:JAVA_HOME = $JavaHome }
    # Tên gói SDK có dấu ; nên luôn đặt trong nháy (ConvertTo-ArgString). sdkmanager in "[===   ] 45% Downloading x.zip":
    # bắt % đó để vẽ thanh tiến độ; avdmanager không in % thì hiện vòng quay + thời gian đã chạy.
    if (-not $Message) { $Message = Split-Path -Leaf $Tool }
    $disp = (Split-Path -Leaf $Tool) + ' ' + (ConvertTo-ArgString $Arguments)
    try {
        $out = Invoke-NativeStatus -Exe $Tool -Arguments $Arguments -Display $disp -Message $Message -Answer $Answer -PctRegex '(\d{1,3})%\s*([A-Za-z][^\r\n\[]*)'
    } finally { $env:JAVA_HOME = $old }
    return @($out | Where-Object { $_ -notmatch '^\s*\[=*\s*\]|Unzipping|Downloading' })
}

function Install-CmdlineTools([string]$Sdk) {
    if (Get-SdkTool $Sdk 'sdkmanager') { return $true }
    Info 'Chưa có Android SDK Command-line Tools (sdkmanager, avdmanager): tải về.'
    $url = $script:CmdlineToolsWin
    if (-not $script:IsWin) { $url = $script:CmdlineToolsLinux }
    $zip = Join-Path $script:ToolsDir 'cmdline-tools.zip'
    if (-not (Get-Download $url $zip)) { return $false }
    $tmp = Join-Path $script:ToolsDir 'cmdline-tools-x'
    Expand-ZipTo $zip $tmp
    $dest = Join-Path (Join-Path $Sdk 'cmdline-tools') 'latest'
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
    Move-Item (Join-Path $tmp 'cmdline-tools') $dest
    Remove-Item -Recurse -Force $tmp, $zip -ErrorAction SilentlyContinue
    if (-not $script:IsWin) { & chmod +x (Join-Path $dest 'bin/sdkmanager') (Join-Path $dest 'bin/avdmanager') 2>$null }
    return [bool](Get-SdkTool $Sdk 'sdkmanager')
}

function Test-SdkPackage([string]$Sdk, [string]$Pkg) {
    return (Test-Path (Join-Path $Sdk ($Pkg -replace ';', [IO.Path]::DirectorySeparatorChar)))
}

# platform-tools, emulator, image API 36. Điều khoản SDK của Google: hỏi một lần rồi tự trả lời y.
function Install-QuickSdk([string]$Sdk, [string]$JavaHome) {
    $pkgs = @('platform-tools', 'emulator', $script:QuickImage)
    $miss = @($pkgs | Where-Object { -not (Test-SdkPackage $Sdk $_) })
    if (-not $miss.Count) { Ok "SDK đã có: $($pkgs -join ', ')"; return $true }
    if (-not (Install-CmdlineTools $Sdk)) { Bad 'Không cài được cmdline-tools'; return $false }
    $sm = Get-SdkTool $Sdk 'sdkmanager'
    Info "Cần tải: $($miss -join ', ') (image Android 16 khoảng 1,5 GB, lần đầu mất vài phút)."
    if (-not (Confirm-Yes 'Đồng ý điều khoản Android SDK của Google (sdkmanager --licenses) và tải về?')) { return $false }
    [void](Invoke-SdkTool $sm @("--sdk_root=$Sdk", '--licenses') 'y' $JavaHome 'Ghi nhận điều khoản Android SDK')
    $out = Invoke-SdkTool $sm (@("--sdk_root=$Sdk", '--install') + $miss) 'y' $JavaHome ("Tải + cài $($miss.Count) gói SDK")
    foreach ($l in ($out | Select-Object -Last 6)) { Say "     $l" 'DarkGray' }
    $still = @($miss | Where-Object { -not (Test-SdkPackage $Sdk $_) })
    if ($still.Count) { Bad "sdkmanager chưa cài được: $($still -join ', ')"; return $false }
    Ok "Đã cài: $($miss -join ', ')"
    return $true
}

# Máy ảo riêng cho chế độ chạy nhanh. Giữ lại giữa các lần chạy (giữ đăng nhập app); -Fresh thì xoá dữ liệu khi bật.
function New-QuickAvd([string]$Sdk, [string]$JavaHome) {
    $home2 = Get-AvdHome
    $ini = Join-Path $home2 "$($script:QuickAvd).ini"
    $cfg = Join-Path $home2 "$($script:QuickAvd).avd\config.ini"
    if (-not $script:IsWin) { $cfg = Join-Path $home2 "$($script:QuickAvd).avd/config.ini" }
    if ((Test-Path $ini) -and (Test-Path $cfg)) { Ok "Máy ảo $($script:QuickAvd) đã có (dùng lại, giữ dữ liệu)"; return $true }
    if (-not (Install-CmdlineTools $Sdk)) { return $false }
    $am = Get-SdkTool $Sdk 'avdmanager'
    Info "Tạo máy ảo $($script:QuickAvd): Pixel 6, Android 16 Google APIs x86_64 (có lớp dịch ARM)"
    $out = Invoke-SdkTool $am @('create', 'avd', '-n', $script:QuickAvd, '-k', $script:QuickImage, '-d', 'pixel_6', '--force') 'no' $JavaHome 'Tạo máy ảo'
    if (-not (Test-Path $cfg)) {
        foreach ($l in ($out | Select-Object -Last 6)) { Say "     $l" 'DarkGray' }
        Bad 'avdmanager không tạo được máy ảo'
        return $false
    }
    $keep = @(Get-Content $cfg | Where-Object { $_ -notmatch '^(hw\.ramSize|disk\.dataPartition\.size|hw\.gpu\.enabled|hw\.keyboard|hw\.cpu\.ncore)=' })
    $keep += @('hw.ramSize=4096', 'disk.dataPartition.size=8G', 'hw.gpu.enabled=yes', 'hw.keyboard=yes', 'hw.cpu.ncore=4')
    Write-TextLF $cfg (($keep -join "`n") + "`n")
    Ok "Đã tạo máy ảo $($script:QuickAvd) (RAM 4 GB, bộ nhớ 8 GB, bàn phím máy tính dùng được)"
    return $true
}

# Cửa sổ ẩn cho tiến trình nền (tham số -WindowStyle chỉ có trên Windows).
function Get-HiddenStyle {
    if ($script:IsWin) { return @{ WindowStyle = 'Hidden' } }
    return @{}
}

function Get-QuickPort {
    for ($p = 5584; $p -le 5680; $p += 2) {
        if (-not (Test-TcpPort '127.0.0.1' $p 300) -and -not (Test-TcpPort '127.0.0.1' ($p + 1) 300)) { return $p }
    }
    return 5584
}

# Dừng phiên chạy nhanh trước đó (máy ảo + shim), nếu còn.
function Stop-QuickSession([switch]$Quiet) {
    $ser = Get-StateValue 'QuickSerial'
    $shim = Get-StateValue 'QuickShimPid'
    if ($ser) {
        $old = $script:Serial; $script:Serial = $ser
        $st = ((AdbQ get-state) -join '').Trim()
        if ($st -eq 'device') {
            if (-not $Quiet) { Info "Tắt máy ảo $ser (phiên chạy nhanh)" }
            AdbQ emu kill | Out-Null
            Start-Sleep -Seconds 3
        }
        AdbQ forward --remove ("tcp:$($script:QuickFridaPort)") | Out-Null
        $script:Serial = $old
    }
    if ($shim) {
        try { Stop-Process -Id ([int]$shim) -Force -ErrorAction Stop; if (-not $Quiet) { Info "Tắt sni_shim (pid $shim)" } } catch { }
    }
    Set-StateValue 'QuickSerial' ''
    Set-StateValue 'QuickShimPid' ''
}

function Start-QuickShim([string]$BurpHost, [int]$BurpPort) {
    $dir = Get-QuickDir
    $pf = Join-Path $dir 'shim.port'
    Remove-Item -Force $pf -ErrorAction SilentlyContinue
    $py = Get-VenvBin 'python'
    $helper = Join-Path (Join-Path $script:TMM 'helpers') 'sni_shim.py'
    $log = Join-Path $script:LogDir 'quick-shim.log'
    $err = Join-Path $script:LogDir 'quick-shim.err.log'
    Show-Cmd "python helpers\sni_shim.py --upstream ${BurpHost}:$BurpPort --port-file work\quick\shim.port   (chạy nền, log: logs\quick-shim.log)"
    $hid = Get-HiddenStyle
    $p = Start-Process -FilePath $py -ArgumentList @('-u', (Format-Arg $helper), '--listen', '127.0.0.1:0', '--upstream', "${BurpHost}:$BurpPort", '--port-file', (Format-Arg $pf)) `
        -RedirectStandardOutput $log -RedirectStandardError $err -PassThru @hid
    for ($i = 0; $i -lt 50; $i++) { if ((Test-Path $pf) -and (Get-Content $pf -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 100 }
    if (-not (Test-Path $pf)) { Bad "sni_shim không chạy: $(Get-Content $err -ErrorAction SilentlyContinue)"; return $null }
    $port = [int]((Get-Content $pf | Select-Object -First 1).Trim())
    Set-StateValue 'QuickShimPid' "$($p.Id)"
    Ok "sni_shim 127.0.0.1:$port -> Burp ${BurpHost}:$BurpPort (pid $($p.Id))"
    return $port
}

function Get-QuickCert([string]$CaPath, [string]$BurpHost, [int]$BurpPort) {
    if (-not $CaPath) {
        Info "Không đưa file CA: tải CA trực tiếp từ Burp (http://${BurpHost}:$BurpPort/cert)."
        $oh = $script:Cfg.BurpHost; $op = $script:Cfg.ProxyPort
        $script:Cfg.BurpHost = $BurpHost; $script:Cfg.ProxyPort = $BurpPort
        try { $c = Get-BurpCa } finally { $script:Cfg.BurpHost = $oh; $script:Cfg.ProxyPort = $op }
        if (-not $c) { Bad 'Không tải được CA từ Burp. Xuất CA: Burp > Proxy > Proxy settings > Import / export CA certificate > Certificate in DER format.'; return $null }
        return $c
    }
    if (-not (Test-Path $CaPath)) { Bad "Không thấy file CA: $CaPath"; return $null }
    $raw = [IO.File]::ReadAllBytes((Resolve-Path $CaPath))
    $txt = [Text.Encoding]::ASCII.GetString($raw)
    if ($txt -match '-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----') { $raw = [Convert]::FromBase64String(($Matches[1] -replace '\s', '')) }
    try { $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $raw) }
    catch { Bad "File CA không đọc được (cần DER hoặc PEM): $CaPath"; return $null }
    $hash = Get-SubjectHashOld $cert
    $dir = Join-Path $script:ToolsDir 'burp'
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $pem = Join-Path $dir "$hash.0"
    Write-TextLF $pem (ConvertTo-Pem $raw)
    Ok "CA: $($cert.Subject) -> $hash.0"
    return [pscustomobject]@{ Hash = $hash; Pem = $pem; Subject = $cert.Subject }
}

function Install-QuickCa($Cert) {
    Info 'Đưa CA Burp vào kho CA hệ thống (bind-mount, cho cả Flutter/Dart lẫn Java):'
    AdbQ shell 'rm -rf /data/local/tmp/tmm-certs; mkdir -p /data/local/tmp/tmm-certs' | Out-Null
    Adb push $Cert.Pem "/data/local/tmp/tmm-certs/$($Cert.Hash).0" | Out-Null
    Adb push (Join-Path (Join-Path $script:TMM 'helpers') 'device_ca.sh') /data/local/tmp/tmm-ca.sh | Out-Null
    $out = (Adb shell sh /data/local/tmp/tmm-ca.sh) -join ' '
    if ($out -match 'TMM_CA_OK') { Ok "CA $($Cert.Hash).0 có trong /system/etc/security/cacerts và /apex/.../cacerts (nhìn từ zygote)"; return $true }
    Bad "Cài CA chưa được: $out"
    return $false
}

function Install-QuickApp($Info) {
    $files = @($Info.files)
    $args2 = @()
    if ($files.Count -gt 1) { $args2 += 'install-multiple' } else { $args2 += 'install' }
    $args2 += @('-r', '-t', '-g')
    if ($Info.install_abi) { $args2 += @('--abi', $Info.install_abi) }
    $names = ($files | ForEach-Object { Split-Path -Leaf $_ }) -join ' '
    for ($try = 0; $try -lt 2; $try++) {
        $sz = 0; foreach ($f in $files) { $sz += (Get-Item $f).Length }
        $out = Invoke-NativeStatus -Exe $script:AdbExe -Arguments (@(Get-AdbBase) + $args2 + $files) -Display ("adb " + ($args2 -join ' ') + " $names") -Message ("Cài app ({0})" -f (Format-Size $sz))
        $txt = $out -join ' '
        if ($txt -match 'Success') { return $true }
        if ($try -eq 0 -and $txt -match 'INSTALL_FAILED_UPDATE_INCOMPATIBLE|signatures do not match' -and $Info.package) {
            Warn "Trên máy ảo đã có $($Info.package) ký bằng khoá khác (vd bản patch): phải gỡ trước (mất dữ liệu app)."
            if (Confirm-Yes "Gỡ $($Info.package) rồi cài lại?") { Adb uninstall $Info.package | Out-Null; continue }
        }
        $why = $txt
        if ($txt -match '(INSTALL_[A-Z_]+[^\]]*)') { $why = $Matches[1] }
        Bad "Cài app thất bại: $why"
        return $false
    }
    return $false
}

function Start-QuickFrida {
    $ver = Get-FridaClientVersion
    if (-not $ver) { Warn 'Chưa có frida trong venv: bỏ qua frida-server.'; return $false }
    $abi = ((AdbQ shell getprop ro.product.cpu.abi) -join '').Trim()
    $arch = switch ($abi) { 'arm64-v8a' { 'arm64' } 'x86_64' { 'x86_64' } 'x86' { 'x86' } default { 'arm' } }
    # Đồng nhất trước: dừng + xoá mọi frida-server lệch version (kể cả fsNNNNN của lần trước), có đúng bản $ver
    if (-not (Sync-FridaServer -Arch $arch -Version $ver -NoStart -RemoveRandom)) { Bad "Không chuẩn bị được frida-server $ver ($arch)"; return $false }
    $name = 'fs' + (Get-Random -Minimum 10000 -Maximum 99999)
    Adb shell cp "/data/local/tmp/frida-server-$arch" "/data/local/tmp/$name" | Out-Null
    $p = $script:QuickFridaPort
    $hid = Get-HiddenStyle
    Show-Cmd "adb shell `"chmod 755 /data/local/tmp/$name; /data/local/tmp/$name -l 127.0.0.1:$p -D`"   (tên ngẫu nhiên, cổng ${p}: app hay dò tên frida-server và cổng 27042)"
    Start-Process -FilePath $script:AdbExe -ArgumentList (@(Get-AdbBase) + @('shell', "chmod 755 /data/local/tmp/$name; /data/local/tmp/$name -l 127.0.0.1:$p -D")) @hid | Out-Null
    [void](Wait-Until -Message 'Đợi frida-server chạy' -TimeoutSec 15 -IntervalSec 1 -Check { [bool](((AdbQ shell pidof $name) -join '').Trim()) })
    Adb forward "tcp:$p" "tcp:$p" | Out-Null
    $inv = Get-FridaInventory
    $run = $inv.Procs | Where-Object { $_.Bin -eq "/data/local/tmp/$name" } | Select-Object -First 1
    $bad = $inv.Procs | Where-Object { $_.Version -ne $ver }
    if (-not $run -or $bad) { Warn "frida-server trên máy ảo chưa khớp frida $ver trên máy tính:"; Show-FridaInventory $inv $ver; return $false }
    Ok "máy tính frida $ver = máy ảo frida-server $ver ($arch, $name, pid $($run.Pid)), cổng 127.0.0.1:$p (đã forward)"
    return $true
}

function Read-QuickInputs($Apk, $Ca, $Proxy, [bool]$CaGiven) {
    if (-not $Apk -and -not $script:NonInteractive) {
        $cands = @()
        if (Test-Path (Join-Path $script:TMM 'apps')) { $cands = @(Get-ChildItem -File (Join-Path $script:TMM 'apps') | Where-Object { $_.Name -match '\.(apk|apks|xapk|apkm)$' } | Sort-Object LastWriteTime -Descending) }
        $last = Get-StateValue 'QuickApk'
        Say '  File APK của app (apk / .apks / .xapk / thư mục split APK):' 'White'
        for ($i = 0; $i -lt $cands.Count; $i++) { Say ("   {0}. {1}" -f ($i + 1), $cands[$i].Name) }
        if ($last) { Say "   Enter = dùng lại: $last" 'DarkGray' }
        $a = "$(Read-Host '  Chọn số hoặc dán đường dẫn')".Trim().Trim('"')
        $n = 0
        if (-not $a -and $last) { $Apk = $last }
        elseif ([int]::TryParse($a, [ref]$n) -and $n -ge 1 -and $n -le $cands.Count) { $Apk = $cands[$n - 1].FullName }
        else { $Apk = $a }
    }
    if (-not $CaGiven -and -not $script:NonInteractive) {
        $lastCa = Get-StateValue 'QuickCa'
        Say '  File CA của Burp (.der / .crt / .pem). Enter = tự tải từ Burp đang chạy.' 'White'
        if ($lastCa) { Say "   (lần trước: $lastCa, gõ l để dùng lại)" 'DarkGray' }
        $c = "$(Read-Host '  Đường dẫn CA')".Trim().Trim('"')
        if ($c -eq 'l' -and $lastCa) { $Ca = $lastCa } else { $Ca = $c }
    }
    if (-not $Proxy) {
        $def = "http://$($script:Cfg.BurpHost):$($script:Cfg.ProxyPort)"
        $lastP = Get-StateValue 'QuickProxy'
        if ($lastP) { $def = $lastP }
        if ($script:NonInteractive) { $Proxy = $def }
        else {
            $p = "$(Read-Host "  Địa chỉ proxy Burp (Enter = $def)")".Trim()
            if ($p) { $Proxy = $p } else { $Proxy = $def }
        }
    }
    return [pscustomobject]@{ Apk = $Apk; Ca = $Ca; Proxy = $Proxy }
}

function Invoke-QuickRun {
    param([string]$Apk, [string]$Ca, [string]$Proxy, [string[]]$Scripts, [switch]$Fresh, [string]$Gpu = 'auto', [switch]$Headless, [switch]$CaGiven)
    $script:CurStage = 'run'
    Title 'Chạy nhanh: APK + CA + proxy -> máy ảo Android 16 có app, traffic qua Burp, Frida sẵn sàng'
    Hint 'Script tự lo: SDK, image Android 16, máy ảo riêng, CA hệ thống, đẩy traffic qua Burp, cài app, frida-server.'
    $in = Read-QuickInputs $Apk $Ca $Proxy ([bool]$CaGiven)
    if (-not $in.Apk) { Bad 'Chưa có file APK.'; return $false }
    if (-not (Test-Path $in.Apk)) { Bad "Không thấy APK: $($in.Apk)"; return $false }
    if ($in.Proxy -notmatch '^(https?://)?([^/:]+):(\d+)/?$') { Bad "Proxy phải có dạng http://host:port (nhận: $($in.Proxy))"; return $false }
    $bh = $Matches[2]; $bp = [int]$Matches[3]
    $apkFull = (Resolve-Path $in.Apk).Path
    Set-StateValue 'QuickApk' $apkFull
    Set-StateValue 'QuickProxy' $in.Proxy
    if ($in.Ca) { Set-StateValue 'QuickCa' ((Resolve-Path $in.Ca -ErrorAction SilentlyContinue).Path) }

    # 1. công cụ trên máy tính (Python venv + frida)
    Title 'Bước 1/7 - Công cụ trên máy tính'
    if (-not (Invoke-Stage $script:StageDefs['host'] 'auto')) { return $false }

    # 2. đọc APK trước các bước tải nặng: APK hỏng / chỉ 32-bit thì dừng sớm
    Title 'Bước 2/7 - Đọc APK'
    $ex = Join-Path (Get-QuickDir) 'apk'
    $out = Invoke-NativeStatus -Exe (Get-VenvBin 'python') -Arguments @('-I', (Join-Path (Join-Path $script:TMM 'helpers') 'apk_info.py'), $apkFull, $ex) -Display "python helpers\apk_info.py `"$(Split-Path -Leaf $apkFull)`" work\quick\apk" -Message 'Giải nén + đọc APK'
    $info = $null
    try { $info = (($out | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1) | ConvertFrom-Json) } catch { }
    if (-not $info) { Bad "apk_info.py lỗi: $($out -join ' ')"; return $false }
    if ($info.error) { Bad $info.error; return $false }
    Ok "$($info.package) $($info.version_name) ($($info.version_code)) | lib: $(@($info.abis) -join ', ') | Flutter: $($info.flutter)"
    Info "Cách cài: $($info.note)"
    if ($info.translated) { Hint 'Lib arm64 chạy qua lớp dịch ARM của máy ảo: Frida hook được tầng Java, KHÔNG hook được code native ARM.' }

    # 3. SDK + image + máy ảo
    Title 'Bước 3/7 - Android SDK, image Android 16, máy ảo riêng'
    $sdk = Get-SdkRootForQuick
    $jh = Find-JavaHome
    if (-not $jh) { Bad 'Cần Java 17+ (Android Studio có sẵn trong thư mục jbr).'; return $false }
    if (-not (Install-QuickSdk $sdk $jh)) { return $false }
    if (-not $script:AdbExe) { $script:AdbExe = Find-Adb }
    if (-not (New-QuickAvd $sdk $jh)) { return $false }

    # 4. Burp + CA + shim
    Title 'Bước 4/7 - Burp, CA, sni_shim'
    if (-not (Test-TcpPort $bh $bp)) { Bad "Không kết nối được Burp ở ${bh}:$bp. Mở Burp, kiểm tra Proxy > Proxy settings > listener."; return $false }
    Ok "Burp đang nghe ${bh}:$bp (chế độ thường là được, không cần invisible proxying)"
    $cert = Get-QuickCert $in.Ca $bh $bp
    if (-not $cert) { return $false }
    Stop-QuickSession -Quiet
    $shimPort = Start-QuickShim $bh $bp
    if (-not $shimPort) { return $false }

    # 5. bật máy ảo
    Title 'Bước 5/7 - Bật máy ảo'
    $port = Get-QuickPort
    $script:Serial = "emulator-$port"
    $emuArgs = @('-avd', $script:QuickAvd, '-port', "$port", '-no-snapshot', '-no-boot-anim', '-no-metrics', '-gpu', $Gpu, '-http-proxy', "http://127.0.0.1:$shimPort")
    if ($Fresh) { $emuArgs += '-wipe-data' }
    if ($Headless) { $emuArgs += @('-no-window', '-no-audio') }
    Show-Cmd ('emulator ' + ($emuArgs -join ' '))
    $elog = Join-Path $script:LogDir 'quick-emulator.log'
    $eerr = Join-Path $script:LogDir 'quick-emulator.err.log'
    $emuProc = Start-Process -FilePath (Find-Emulator) -ArgumentList $emuArgs -RedirectStandardOutput $elog -RedirectStandardError $eerr -PassThru
    Set-StateValue 'QuickSerial' $script:Serial
    Info 'Lần đầu (hoặc -Fresh) mất 1-3 phút, các lần sau nhanh hơn.'
    $script:QuickEmuDied = $false
    $ok = Wait-Until -Message "Đợi $($script:Serial) khởi động" -TimeoutSec 360 -IntervalSec 3 -Check {
        if ($emuProc.HasExited) { $script:QuickEmuDied = $true; return $true }
        if (((AdbQ get-state) -join '').Trim() -ne 'device') { $script:WaitNote = 'emulator đang mở, adb chưa thấy máy'; return $false }
        $script:WaitNote = 'Android đang khởi động'
        return (((AdbQ shell getprop sys.boot_completed) -join '').Trim() -eq '1')
    }
    if ($script:QuickEmuDied) { Bad 'Emulator đã tắt khi đang khởi động.'; Get-Content $elog, $eerr -Tail 15 -ErrorAction SilentlyContinue | ForEach-Object { Say "     $_" 'DarkGray' }; return $false }
    if (-not $ok) { Bad 'Máy ảo khởi động quá lâu (6 phút). Xem logs\quick-emulator.log'; return $false }
    $rel = ((AdbQ shell getprop ro.build.version.release) -join '').Trim()
    $abil = ((AdbQ shell getprop ro.product.cpu.abilist) -join '').Trim()
    Ok "Đã khởi động: Android $rel | abilist $abil"

    # 6. root + CA + SELinux + app
    Title 'Bước 6/7 - Root, CA hệ thống, cài app'
    Adb root | Out-Null
    Start-Sleep -Seconds 2
    Adb wait-for-device | Out-Null
    [void](Wait-Until -Message 'Đợi adbd chạy lại bằng root' -TimeoutSec 30 -IntervalSec 1 -Check { (((AdbQ shell id) -join '')) -match 'uid=0' })
    if (-not (Install-QuickCa $cert)) { return $false }
    Adb shell setenforce 0 | Out-Null
    Info 'Tắt SELinux enforcing (setenforce 0) cho máy ảo lab: frida-server và bind-mount chạy ổn định hơn.'
    if (-not (Install-QuickApp $info)) { return $false }
    $pkg = $info.package
    if (-not $pkg) { $pkg = (((AdbQ shell pm list packages -3) | Select-Object -First 1) -replace '^package:', '').Trim() }
    $pabi = ((AdbQ shell dumpsys package $pkg) | Where-Object { $_ -match 'primaryCpuAbi=' } | Select-Object -First 1) -replace '.*primaryCpuAbi=', ''
    Ok "Đã cài $pkg (primaryCpuAbi=$($pabi.Trim()))"
    Set-StateValue 'QuickPackage' $pkg

    # 7. frida-server + mở app
    Title 'Bước 7/7 - frida-server, mở app'
    $fridaOk = Start-QuickFrida
    $vfrida = Get-VenvBin 'frida'
    if ($Scripts -and $Scripts.Count -and $fridaOk) {
        $fa = @('-H', "127.0.0.1:$($script:QuickFridaPort)", '-f', $pkg)
        foreach ($s in $Scripts) { $fa += @('-l', (Resolve-Path $s).Path) }
        Show-Cmd ("frida " + ($fa -join ' '))
        Start-Process -FilePath $vfrida -ArgumentList ($fa | ForEach-Object { Format-Arg $_ }) | Out-Null
        Ok "Đã mở $pkg qua Frida (cửa sổ frida riêng)"
    } else {
        Adb shell monkey -p $pkg -c android.intent.category.LAUNCHER 1 | Out-Null
        Ok "Đã mở $pkg"
    }
    Wait-Countdown "Đợi $pkg mở xong (app tự tắt trong lúc này = crash)" 8
    $appPid = ((AdbQ shell pidof $pkg) -join '').Trim()
    if ($appPid) { Ok "App đang chạy (pid $appPid)." }
    else {
        Warn 'App đã tắt sau khi mở. Đọc logcat để đoán lý do:'
        $t = Test-AppLaunch $pkg 8
        Show-LaunchDiagnosis $t
    }

    $sh = "logs\quick-shim.log"
    Say ''
    Say '================================================================================' 'Green'
    Say ' PHIÊN ĐÃ SẴN SÀNG' 'Green'
    Say "   máy ảo : $($script:Serial) ($($script:QuickAvd), Android $rel)"
    Say "   app    : $pkg  abi=$($info.install_abi)  qua lớp dịch=$($info.translated)  Flutter=$($info.flutter)"
    Say "   traffic: mọi TCP của máy ảo -> sni_shim -> Burp ${bh}:$bp   (từng kết nối ghi ở $sh)"
    Say "   adb    : adb -s $($script:Serial) shell"
    Say "   frida  : tools\venv\Scripts\frida -H 127.0.0.1:$($script:QuickFridaPort) -n $pkg        (hoặc -f $pkg -l hook.js)"
    Say '   Xem request: Burp > Proxy > HTTP history. Lỗi TLS ở mọi host của app = app có pin chứng chỉ riêng.' 'Yellow'
    Say '================================================================================' 'Green'
    Add-Report 'run' 'Chạy nhanh' 'OK' "$pkg trên $($script:Serial)"
    if ($script:NonInteractive) { return $true }
    $a = "$(Read-Host '  [Enter] = để máy ảo chạy tiếp, về menu | x = dừng phiên (tắt máy ảo + shim)')".Trim().ToLower()
    if ($a -eq 'x') { Stop-QuickSession }
    return $true
}
