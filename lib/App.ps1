# App.ps1 - liệt kê / cài / chọn app, nhận diện framework, profile theo từng app.

$script:App = $null

function Get-ThirdPartyApps {
    $list = @()
    foreach ($l in (AdbQ shell pm list packages -3 -U)) {
        if ($l -match '^package:(\S+)\s+uid:(\d+)') { $list += [pscustomobject]@{ Package = $Matches[1]; Uid = $Matches[2] } }
    }
    return @($list | Sort-Object Package)
}

function Get-AppUid([string]$Pkg) {
    foreach ($l in (AdbQ shell pm list packages -U $Pkg)) {
        if ($l -match '^package:(\S+)\s+uid:(\d+)' -and $Matches[1] -eq $Pkg) { return $Matches[2] }
    }
    return $null
}

function Get-AppDumpInfo([string]$Pkg) {
    $txt = (AdbQ shell dumpsys package $Pkg) -join "`n"
    $info = [pscustomobject]@{ VersionName = ''; VersionCode = ''; PrimaryAbi = ''; Signature = '' }
    if ($txt -match 'versionName=(\S+)') { $info.VersionName = $Matches[1] }
    # signatures:[e8cbe5d6] = ma bam chung chi ky: doi khi cai ban patch / cai lai ban goc
    if ($txt -match 'signatures:\[([0-9a-fA-F, ]+)\]') { $info.Signature = $Matches[1] }
    if ($txt -match 'versionCode=(\d+)') { $info.VersionCode = $Matches[1] }
    if ($txt -match 'primaryCpuAbi=(\S+)') { $info.PrimaryAbi = $Matches[1] }
    return $info
}

function Get-ProfilePath([string]$Pkg) { return (Join-Path $script:ProfileDir "$Pkg.json") }

function Get-AppProfile([string]$Pkg) {
    $f = Get-ProfilePath $Pkg
    if (Test-Path $f) { try { return (Get-Content -Raw $f | ConvertFrom-Json) } catch { } }
    return $null
}

function Save-AppProfile($Prof) {
    $f = Get-ProfilePath $Prof.Package
    [IO.File]::WriteAllText($f, ($Prof | ConvertTo-Json -Depth 5), $script:Utf8NoBom)
}

# Kéo các file APK (base + split) của app về work\apps\<pkg>\ để phân tích.
function Get-AppApks([string]$Pkg) {
    $dir = Join-Path (Join-Path $script:WorkDir 'apps') $Pkg
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $files = @()
    foreach ($l in (Adb shell pm path $Pkg)) {
        if ($l -match '^package:(.+\.apk)\s*$') {
            $remote = $Matches[1]
            $local = Join-Path $dir ([IO.Path]::GetFileName($remote))
            $size = ((AdbQ shell stat -c %s $remote) -join '').Trim()
            if (-not ((Test-Path $local) -and ("$((Get-Item $local).Length)" -eq $size))) {
                $kb = 0; [void][int64]::TryParse($size, [ref]$kb)
                [void](Invoke-Native -Exe $script:AdbExe -Arguments (@(Get-AdbBase) + @('pull', $remote, $local)) -Display "adb pull $remote $(Split-Path -Leaf $local)" -Status ("Kéo $(Split-Path -Leaf $local) về máy tính ({0})" -f (Format-Size $kb)))
            }
            if (Test-Path $local) { $files += $local }
        }
    }
    return $files
}

# Nhận diện framework dựa vào file bên trong APK.
function Get-AppFramework([string[]]$Apks) {
    $entries = @()
    foreach ($a in $Apks) { try { $entries += Get-ZipEntries $a } catch { } }
    $abis = @($entries | Where-Object { $_ -match '^lib/([^/]+)/[^/]+\.so$' } | ForEach-Object { ($_ -split '/')[1] } | Sort-Object -Unique)
    $has = { param($rx) [bool](@($entries | Where-Object { $_ -match $rx }).Count) }
    $fw = 'Native (Java/Kotlin)'
    if (& $has '^lib/[^/]+/libflutter\.so$') { $fw = 'Flutter' }
    elseif ((& $has '^lib/[^/]+/libreactnativejni\.so$') -or (& $has '^lib/[^/]+/libhermes\.so$') -or (& $has '^assets/index\.android\.bundle$')) { $fw = 'React Native' }
    elseif ((& $has '^lib/[^/]+/libmonodroid\.so$') -or (& $has '^lib/[^/]+/libmonosgen') -or (& $has '^assemblies/')) { $fw = 'Xamarin/.NET MAUI' }
    elseif ((& $has '^lib/[^/]+/libunity\.so$') -or (& $has '^lib/[^/]+/libil2cpp\.so$')) { $fw = 'Unity' }
    elseif ((& $has '^assets/(www|public)/cordova\.js$') -or (& $has '^assets/capacitor\.config\.json$')) { $fw = 'Cordova/Capacitor (WebView)' }
    # ABI nao THUC SU co libflutter.so (APK co the co lib x86_64 cua plugin nhung engine Flutter chi co arm64)
    $engine = @($entries | Where-Object { $_ -match '^lib/([^/]+)/libflutter\.so$' } | ForEach-Object { ($_ -split '/')[1] } | Sort-Object -Unique)
    return [pscustomobject]@{ Framework = $fw; Abis = $abis; EngineAbis = $engine }
}

function Get-HookKind([string]$Framework) {
    if ($Framework -eq 'Flutter') { return 'flutter' }
    return 'android'
}

# Nhom kien truc: lib arm chay tren may x86 = chay qua lop dich ARM (ndk-translation).
function Get-AbiFamily([string]$Abi) {
    switch -Wildcard ($Abi) {
        'arm64*' { return 'arm' }
        'armeabi*' { return 'arm' }
        'x86_64' { return 'x86' }
        'x86' { return 'x86' }
    }
    return ''
}

# ABI ma Android thuc su chay app bang, va co phai dang chay qua lop dich khong.
# Quan trong: ro.product.cpu.abilist tren emulator co ARM translation CO liet ke arm64-v8a,
# nen phai so voi ro.product.cpu.abi (kien truc that cua may), khong so voi abilist.
function Get-AbiPlan([string]$PrimaryAbi, $AppAbis, $EngineAbis) {
    $devAbi = ''
    if ($script:Dev) { $devAbi = $script:Dev.Abi }
    # LibMismatch: Android chay app bang $PrimaryAbi (vi APK co vai lib ABI do) nhung libflutter.so khong co ban
    # cho ABI do -> app crash ngay khi mo, ke ca khong co Frida. Sua: cai de voi --abi <ABI co libflutter.so>.
    $engine = @($EngineAbis | Where-Object { $_ })
    $libMismatch = $false
    $fixAbi = ''
    if ($engine.Count -and $PrimaryAbi -and ($engine -notcontains $PrimaryAbi)) {
        $libMismatch = $true
        $fixAbi = $engine[0]
        if ($engine -contains 'arm64-v8a') { $fixAbi = 'arm64-v8a' }
    }
    $appAbi = $PrimaryAbi
    if (-not $appAbi) {
        $list = @($AppAbis)
        if ($list -contains $devAbi) { $appAbi = $devAbi }
        elseif ($list.Count) { $appAbi = $list[0] }
    }
    if (-not $appAbi) { $appAbi = $devAbi }   # app thuan Java, khong co lib native
    $translated = $false
    if ($appAbi -and $devAbi -and (Get-AbiFamily $appAbi) -ne (Get-AbiFamily $devAbi)) { $translated = $true }
    $arch = Get-FridaArch $appAbi
    if (-not $arch) { $arch = Get-FridaArch $devAbi }
    return [pscustomobject]@{ AppAbi = $appAbi; Translated = $translated; FridaArch = $arch; LibMismatch = $libMismatch; FixAbi = $fixAbi }
}

# Cai de app voi --abi de Android chay app bang ABI co libflutter.so. -r giu du lieu (cung chu ky).
# Bo cac split_config.<abi>.apk cua ABI khac de pm khong tu choi.
function Repair-AppAbi($Prof) {
    $abi = $Prof.FixAbi
    $apks = @(Get-AppApks $Prof.Package)
    $keep = @()
    foreach ($a in $apks) {
        $n = [IO.Path]::GetFileName($a)
        if ($n -match '^split_config\.(arm64_v8a|armeabi_v7a|armeabi|x86_64|x86)\.apk$') {
            $splitAbi = @{ 'arm64_v8a' = 'arm64-v8a'; 'armeabi_v7a' = 'armeabi-v7a'; 'armeabi' = 'armeabi'; 'x86_64' = 'x86_64'; 'x86' = 'x86' }[$Matches[1]]
            if ($splitAbi -ne $abi) { Info "Bỏ $n (khác ABI $abi)"; continue }
        }
        $keep += $a
    }
    if (-not $keep.Count) { Bad 'Không có file APK để cài lại'; return $false }
    if ($keep.Count -eq 1) {
        $out = Adb install -r --abi $abi $keep[0]
    } else {
        $out = Invoke-Native -Exe $script:AdbExe -Arguments (@(Get-AdbBase) + @('install-multiple', '-r', '--abi', $abi) + $keep) -Display ("adb install-multiple -r --abi $abi " + (($keep | ForEach-Object { Split-Path -Leaf $_ }) -join ' ')) -Status 'Cài lại app'
    }
    return (($out -join ' ') -match 'Success')
}

# Tạo hoặc cập nhật profile cho app (phân tích lại khi app đổi versionCode).
function Update-AppProfile([string]$Pkg, [switch]$Force) {
    $uid = Get-AppUid $Pkg
    if (-not $uid) { return $null }
    $dump = Get-AppDumpInfo $Pkg
    $prof = Get-AppProfile $Pkg
    # Ban patch (patch-apk): con dung chu ky luc patch thi giu; chu ky doi = app da duoc cai lai -> bo.
    $patched = $null
    if ($prof -and $prof.PSObject.Properties['Patched'] -and $prof.Patched) { $patched = $prof.Patched }
    if ($patched -and $patched.Signature -and $dump.Signature -and $patched.Signature -ne $dump.Signature) { $patched = $null }
    if ($Force -or -not $prof -or "$($prof.VersionCode)" -ne "$($dump.VersionCode)" -or -not $prof.PSObject.Properties['EngineAbis']) {
        Info "Phân tích $Pkg (kéo APK về work\apps\$Pkg\ ...)"
        $apks = Get-AppApks $Pkg
        $fw = Get-AppFramework $apks
        $prof = [pscustomobject]@{
            Package = $Pkg; VersionName = $dump.VersionName; VersionCode = $dump.VersionCode
            Framework = $fw.Framework; Abis = $fw.Abis; EngineAbis = $fw.EngineAbis; PrimaryAbi = $dump.PrimaryAbi
            Hook = (Get-HookKind $fw.Framework); Uid = $uid; Analyzed = (Get-Date -Format 's')
        }
    }
    $prof | Add-Member -NotePropertyName Uid -NotePropertyValue $uid -Force
    $prof | Add-Member -NotePropertyName PrimaryAbi -NotePropertyValue $dump.PrimaryAbi -Force
    $prof | Add-Member -NotePropertyName Signature -NotePropertyValue $dump.Signature -Force
    if ($patched) { $prof | Add-Member -NotePropertyName Patched -NotePropertyValue $patched -Force }
    elseif ($prof.PSObject.Properties['Patched']) { $prof.PSObject.Properties.Remove('Patched') }
    $plan = Get-AbiPlan $dump.PrimaryAbi $prof.Abis $prof.EngineAbis
    $prof | Add-Member -NotePropertyName LibMismatch -NotePropertyValue $plan.LibMismatch -Force
    $prof | Add-Member -NotePropertyName FixAbi -NotePropertyValue $plan.FixAbi -Force
    $prof | Add-Member -NotePropertyName AppAbi -NotePropertyValue $plan.AppAbi -Force
    $prof | Add-Member -NotePropertyName Translated -NotePropertyValue $plan.Translated -Force
    $prof | Add-Member -NotePropertyName FridaArch -NotePropertyValue $plan.FridaArch -Force
    # HookMode: 'frida' = chay Frida; 'none' = khong Frida (chi DNAT + CA he thong).
    # Chi dat mac dinh khi chua co; gia tri da luu (vd bi ha xuong 'none' do app crash) duoc giu lai.
    # -Force (chon lai app tu menu) = xet lai tu dau, ke ca cho app truoc do da bi ha xuong 'none'.
    if ($Force -or -not $prof.PSObject.Properties['HookMode'] -or -not $prof.HookMode) {
        $prof | Add-Member -NotePropertyName HookMode -NotePropertyValue 'frida' -Force
    }
    # Flutter chi co lib ARM tren may x86: libflutter.so nap qua lop dich ARM (linker rieng), Frida ban may khong
    # thay/hook duoc, spawn thi lam app crash. Khong thu Frida nua, khoi lam app crash.
    # Ban patch: libflutter.so da bo kiem tra chung chi, khong can (va khong duoc) chay Frida.
    if (($prof.Framework -eq 'Flutter' -and $plan.Translated) -or $patched) {
        $prof | Add-Member -NotePropertyName HookMode -NotePropertyValue 'none' -Force
    }
    Save-AppProfile $prof
    return $prof
}

function Set-HookMode($Prof, [string]$Mode) {
    $Prof | Add-Member -NotePropertyName HookMode -NotePropertyValue $Mode -Force
    Save-AppProfile $Prof
}

# Sau khi Frida spawn hong app arm64 tren may x86_64, Android con giu thu muc lib da giai nen sai.
# Xoa di de lan mo sau app tu giai nen lai dung kien truc.
function Clear-AppNativeLibs([string]$Pkg) {
    Info "Dọn thư mục lib đã giải nén của $Pkg (app sẽ tự tạo lại khi mở)"
    Adb shell am force-stop $Pkg | Out-Null
    Invoke-Root "rm -rf /data/data/$Pkg/app_lib" | Out-Null
    Invoke-Root "rm -rf /data/data/$Pkg/code_cache" | Out-Null
}

function Start-AppNormally([string]$Pkg) {
    Adb shell am force-stop $Pkg | Out-Null
    Adb shell monkey -p $Pkg -c android.intent.category.LAUNCHER 1 | Out-Null
}

function Show-AppWarnings($Prof) {
    $devAbi = ''
    if ($script:Dev) { $devAbi = $script:Dev.Abi }
    if ($Prof.PSObject.Properties['Patched'] -and $Prof.Patched) {
        Ok "App đang cài là bản patch (patch-apk $($Prof.Patched.Abi), ssl_verify_peer_cert tại $($Prof.Patched.Addr)): không cần Frida."
        Hint 'Chỉ cần DNAT ép traffic sang Burp. Muốn về bản gốc: menu Unpatch-apk (hoặc Start.cmd unpatch-apk).'
        return
    }
    if ($Prof.LibMismatch) {
        Bad "Android đang chạy app bằng $($Prof.PrimaryAbi), nhưng libflutter.so chỉ có bản $(@($Prof.EngineAbis) -join ', ')."
        Hint 'App sẽ crash ngay khi mở (kể cả không có Frida): dlopen ... is for EM_AARCH64 instead of EM_X86_64.'
        Hint "Nguyên nhân: APK có vài lib $($Prof.PrimaryAbi) của plugin nên Android chọn $($Prof.PrimaryAbi), nhưng engine Flutter thì không có bản đó."
        Hint "Sửa: cài đè app với --abi $($Prof.FixAbi) (giữ nguyên dữ liệu) để app chạy qua lớp dịch ARM."
        return
    }
    if ($Prof.Translated -and $Prof.Framework -eq 'Flutter') {
        Bad "App Flutter chỉ có lib $($Prof.AppAbi), máy ảo là ${devAbi}: app chạy qua lớp dịch ARM."
        Hint 'Frida KHÔNG hook được libflutter.so trong trường hợp này (lib nạp bằng linker riêng của lớp dịch), spawn còn làm app crash.'
        Hint 'Script sẽ ép traffic sang Burp và KHÔNG chạy Frida. Dart đọc CA hệ thống (đã bind), nên app không pin cert thì vẫn đọc được HTTPS.'
        Hint 'Nếu Burp báo lỗi TLS (app có pin) và app vẫn MỞ ĐƯỢC qua lớp dịch: Patch-apk (menu 10) - patch libflutter.so arm64 trong APK,'
        Hint 'hoặc xin bản APK có lib x86_64 (universal), hoặc dùng máy Android thật arm64.'
        return
    }
    if ($Prof.Translated) {
        Warn "App dùng thư viện $($Prof.AppAbi) trên máy $devAbi — nó đang chạy qua lớp dịch ARM."
        Hint "Frida bản $devAbi spawn app này sẽ làm app crash (dlopen từ chối lib khác kiến trúc)."
        Hint "Script sẽ dùng frida-server bản $($Prof.FridaArch) chạy qua lớp dịch; hỏng thì tự chuyển sang chế độ không Frida."
        if ($Prof.HookMode -eq 'none') {
            Info 'App này đang đặt ở chế độ không Frida: chỉ DNAT + CA hệ thống.'
            if ($Prof.Framework -eq 'Flutter') { Info 'Flutter: chế độ này đọc được HTTPS nếu app không pin cert (Dart đọc CA hệ thống đã bind).' }
        }
    }
    switch -Wildcard ($Prof.Framework) {
        'Xamarin*' { Warn 'Xamarin/.NET dùng TLS riêng (Mono/BoringSSL). Script unpinning Java có thể chưa đủ.' }
        'Unity' { Warn 'Unity (il2cpp) thường dùng UnityWebRequest/BoringSSL riêng. Script unpinning Java có thể chưa đủ.' }
        'React Native' { Info 'React Native dùng OkHttp phía Java: script unpinning Android thường bắt được.' }
    }
}

# ---------------------------------------------------------------- cài app
function Install-ApkFile([string]$File) {
    $ext = [IO.Path]::GetExtension($File).ToLower()
    if ($ext -eq '.apk') {
        $out = Adb install -r -g $File
        return (($out -join ' ') -match 'Success')
    }
    if ($ext -in @('.apks', '.xapk', '.zip')) {
        $tmp = Join-Path $script:WorkDir ('split-' + [IO.Path]::GetFileNameWithoutExtension($File))
        Expand-ZipTo $File $tmp
        $apks = @(Get-ChildItem -Path $tmp -Filter '*.apk' -Recurse | ForEach-Object { $_.FullName })
        if (-not $apks.Count) { Bad 'Không thấy file .apk nào bên trong'; return $false }
        if (Get-ChildItem -Path $tmp -Filter '*.obb' -Recurse -ErrorAction SilentlyContinue) { Warn 'Gói có file OBB: script không tự chép OBB.' }
        $out = Invoke-Native -Exe $script:AdbExe -Arguments (@(Get-AdbBase) + @('install-multiple', '-r', '-g') + $apks) -Display ('adb install-multiple -r -g ' + (($apks | ForEach-Object { Split-Path -Leaf $_ }) -join ' ')) -Status 'Cài app'
        return (($out -join ' ') -match 'Success')
    }
    Bad "Không hỗ trợ định dạng $ext (.apkm bị mã hoá: dùng APKMirror Installer trên máy ảo)"
    return $false
}

function Find-NewPackage($Before) {
    $after = Get-ThirdPartyApps
    $new = @($after | Where-Object { $Before.Package -notcontains $_.Package })
    if ($new.Count -ge 1) { return $new[0].Package }
    return $null
}

# Menu chọn app: app đã cài / cài từ apps\ / mở Play Store.
function Select-App {
    $appsDir = Join-Path $script:TMM 'apps'
    while ($true) {
        $list = @(Get-ThirdPartyApps)
        Say ''
        Say '     Chọn app để bắt traffic:' 'White'
        for ($i = 0; $i -lt $list.Count; $i++) {
            $p = Get-AppProfile $list[$i].Package
            $tag = ''
            if ($p) { $tag = "  [$($p.Framework)]" }
            Say ("     {0,3}. {1}  (uid {2}){3}" -f ($i + 1), $list[$i].Package, $list[$i].Uid, $tag)
        }
        $n = $list.Count
        Say ("     {0,3}. Cài APK từ thư mục apps\" -f ($n + 1)) 'Cyan'
        Say ("     {0,3}. Mở Google Play trên máy ảo để cài app" -f ($n + 2)) 'Cyan'
        Say ("     {0,3}. Lọc theo tên" -f ($n + 3)) 'Cyan'
        $c = Read-Choice 'Nhập số' ($n + 3)
        if ($c -le $n) { return $list[$c - 1].Package }
        if ($c -eq $n + 1) {
            $files = @(Get-ChildItem -Path $appsDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in @('.apk', '.apks', '.xapk', '.zip') })
            if (-not $files.Count) { Warn "Thư mục $appsDir chưa có file .apk/.apks/.xapk. Chép file vào rồi chọn lại."; continue }
            for ($i = 0; $i -lt $files.Count; $i++) { Say ("     {0}. {1}" -f ($i + 1), $files[$i].Name) }
            $k = Read-Choice 'Chọn file' $files.Count
            $before = $list
            if (Install-ApkFile $files[$k - 1].FullName) {
                Ok 'Cài xong'
                $np = Find-NewPackage $before
                if ($np) { return $np }
            } else { Bad 'Cài thất bại (xem log)'; }
            continue
        }
        if ($c -eq $n + 2) {
            $q = Read-Host '  Nhập package id (vd com.example.app) hoặc từ khoá tìm kiếm'
            if (-not $q) { continue }
            $uri = "market://search?q=$q"
            if ($q -match '^[a-zA-Z][\w]*(\.[\w]+)+$') { $uri = "market://details?id=$q" }
            $before = $list
            Adb shell am start -a android.intent.action.VIEW -d $uri | Out-Null
            Wait-User 'Trên máy ảo: đăng nhập Google (nếu cần) và bấm Install, đợi cài xong'
            $np = Find-NewPackage $before
            if ($np) { Ok "Đã cài: $np"; return $np }
            if ($q -match '\.' -and (Get-AppUid $q)) { return $q }
            Warn 'Chưa thấy app mới. Chọn lại trong danh sách.'
            continue
        }
        $f = Read-Host '  Từ khoá'
        $m = @($list | Where-Object { $_.Package -like "*$f*" })
        if ($m.Count -eq 1) { return $m[0].Package }
        Warn "$($m.Count) app khớp '$f'"
    }
}

# Mở app bình thường (không Frida), đợi vài giây, xem app còn sống không; chết thì đọc logcat đoán nguyên nhân.
# Kind: running | java | translation | native | missinglib | frida | unknown
function Test-AppLaunch([string]$Pkg, [int]$WaitSec = 8) {
    Info "Thử mở $Pkg (không Frida) rồi đợi $WaitSec giây xem app có tự tắt không..."
    Adb shell am force-stop $Pkg | Out-Null
    Adb logcat -c | Out-Null
    Adb shell monkey -p $Pkg -c android.intent.category.LAUNCHER 1 | Out-Null
    Wait-Countdown "Đợi $Pkg mở (tự tắt trong lúc này = crash)" $WaitSec
    $appPid = ((AdbQ shell pidof $Pkg) -join ' ').Trim()
    if ($appPid) { return [pscustomobject]@{ Running = $true; Kind = 'running'; Lines = @(); Pid = $appPid } }
    $log = @(Invoke-Native -Exe $script:AdbExe -Arguments (@(Get-AdbBase) + @('logcat', '-d')) -Display 'adb logcat -d' -Quiet)
    $keep = @($log | Where-Object { $_ -match 'FATAL EXCEPTION|AndroidRuntime: |Fatal signal|ndk_translation|dlopen failed|UnsatisfiedLinkError|EM_AARCH64|Impeller|backtrace:|#0[0-3] pc|Abort message|has died' } | Select-Object -Last 25)
    $txt = $keep -join "`n"
    $kind = 'unknown'
    if ($txt -match 'EM_AARCH64') { $kind = 'frida' }
    elseif ($txt -match 'dlopen failed|UnsatisfiedLinkError') { $kind = 'missinglib' }
    elseif ($txt -match 'FATAL EXCEPTION') { $kind = 'java' }
    elseif ($txt -match 'Fatal signal' -and $txt -match 'ndk_translation') { $kind = 'translation' }
    elseif ($txt -match 'Fatal signal') { $kind = 'native' }
    return [pscustomobject]@{ Running = $false; Kind = $kind; Lines = $keep; Pid = '' }
}

function Show-LaunchDiagnosis($T) {
    if ($T.Running) { Ok "App đang chạy (pid $($T.Pid))."; return }
    Bad 'App đã tự tắt (crash) sau khi mở.'
    foreach ($l in ($T.Lines | Select-Object -Last 12)) { Say "       $l" 'DarkGray' }
    switch ($T.Kind) {
        'translation' {
            Warn 'Crash xảy ra trong lớp dịch ARM (ndk_translation) của máy ảo: lib arm64 của app không chạy được trên máy ảo này.'
            Hint 'patch-apk / Frida đều KHÔNG cứu được vì app chết trước khi kịp làm gì.'
            Hint 'Hướng xử lý: xin bản APK có lib x86_64 (universal), dùng điện thoại thật arm64, hoặc thử image máy ảo mới hơn.'
        }
        'missinglib' {
            Warn 'Thiếu thư viện .so cho kiến trúc Android đang chọn (lệch kiến trúc).'
            Hint 'Chạy Auto/Hook: giai đoạn app sẽ đề nghị cài đè với --abi arm64-v8a.'
        }
        'frida' { Warn 'Còn Frida (sai kiến trúc) bám vào app.'; Hint 'Chạy Hook: script tự đổi frida-server hoặc chuyển chế độ không Frida.' }
        'java' { Warn 'App crash ở tầng Java (FATAL EXCEPTION). Đọc dòng "Caused by" ở trên: có thể app phát hiện root/emulator hoặc thiếu Google Play services.' }
        'native' { Warn 'App crash trong thư viện native (không phải lớp dịch).'; Hint 'Có thể app phát hiện root / sửa đổi (anti-tamper), hoặc bản patch hỏng: thử Unpatch-apk.' }
        default { Warn 'Không đọc được lý do trong logcat. Xem toàn bộ: adb logcat -d > crash.txt' }
    }
}
