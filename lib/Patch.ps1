# Patch.ps1 - patch-apk / unpatch-apk: patch tinh libflutter.so trong APK de doc HTTPS app Flutter ma khong can Frida.
# Dung khi Frida khong hook duoc app Flutter, dien hinh: app chi co libflutter.so arm64 tren may ao x86_64
# (lib chay qua lop dich ARM, Frida khong thay). Phan patch nam o helpers\patch_apk.py (dung chung Windows/Linux).

$script:BuildToolsPkg = 'build-tools;35.0.0'
$script:PatchAbis = @('arm64-v8a', 'x86_64')

function Get-PatchKeystore { return (Join-Path $script:ToolsDir 'tmm-patch.keystore') }

function Get-VersionKey([string]$v) {
    return (($v -split '[.\-]') | ForEach-Object { $n = 0; [void][int]::TryParse($_, [ref]$n); '{0:D6}' -f $n }) -join '.'
}

function Get-JavaMajor([string]$JavaExe) {
    $out = Invoke-Native -Exe $JavaExe -Arguments @('-version') -Quiet
    foreach ($l in $out) {
        if ("$l" -match 'version "(\d+)(?:\.(\d+))?') {
            $m = [int]$Matches[1]
            if ($m -eq 1 -and $Matches[2]) { $m = [int]$Matches[2] }
            return $m
        }
    }
    return 0
}

# Java 17+: JAVA_HOME, JDK di kem Android Studio (jbr), hoac java tren PATH.
function Find-JavaHome {
    $c = @()
    if ($env:JAVA_HOME) { $c += $env:JAVA_HOME }
    if ($env:ProgramFiles) { $c += (Join-Path $env:ProgramFiles 'Android\Android Studio\jbr') }
    if ($env:LOCALAPPDATA) { $c += (Join-Path $env:LOCALAPPDATA 'Programs\Android Studio\jbr') }
    $j = Get-Command java -ErrorAction SilentlyContinue
    if ($j) { $c += (Split-Path -Parent (Split-Path -Parent $j.Source)) }
    foreach ($h in $c) {
        if (-not $h) { continue }
        foreach ($name in @('java.exe', 'java')) {
            $exe = Join-Path (Join-Path $h 'bin') $name
            if ((Test-Path $exe) -and ((Get-JavaMajor $exe) -ge 17)) { return $h }
        }
    }
    return $null
}

function Find-ApksignerJar {
    $sdk = Find-Sdk
    if (-not $sdk) { return $null }
    $bt = Join-Path $sdk 'build-tools'
    if (-not (Test-Path $bt)) { return $null }
    $vers = @(Get-ChildItem -Directory $bt | Sort-Object { Get-VersionKey $_.Name } -Descending)
    foreach ($v in $vers) {
        $jar = Join-Path (Join-Path $v.FullName 'lib') 'apksigner.jar'
        if (Test-Path $jar) { return $jar }
    }
    return $null
}

function Find-Sdkmanager {
    $sdk = Find-Sdk
    if (-not $sdk) { return $null }
    foreach ($n in @('sdkmanager.bat', 'sdkmanager')) {
        $p = Join-Path $sdk "cmdline-tools\latest\bin\$n"
        if (Test-Path $p) { return $p }
    }
    return $null
}

# java + keytool + apksigner.jar (SDK Build-Tools). Thieu thi cai bang sdkmanager hoac huong dan lam tay.
function Get-PatchTools {
    $jh = Find-JavaHome
    if (-not $jh) {
        Bad 'Không thấy Java 17+ (cần để chạy apksigner).'
        Hint 'Android Studio có sẵn Java trong thư mục jbr. Cài Android Studio, hoặc đặt JAVA_HOME trỏ tới JDK 17+.'
        Wait-User 'Cài Java 17+ / Android Studio rồi bấm Enter'
        $jh = Find-JavaHome
        if (-not $jh) { return $null }
    }
    $exe = ''
    if ($script:IsWin) { $exe = '.exe' }
    $java = Join-Path (Join-Path $jh 'bin') "java$exe"
    $keytool = Join-Path (Join-Path $jh 'bin') "keytool$exe"
    $jar = Find-ApksignerJar
    if (-not $jar) {
        Warn 'Chưa có Android SDK Build-Tools (chứa apksigner để ký lại APK).'
        $sm = Find-Sdkmanager
        if ($sm -and (Confirm-Yes "Cài $($script:BuildToolsPkg) bằng sdkmanager?")) {
            $old = $env:JAVA_HOME
            $env:JAVA_HOME = $jh
            $out = Invoke-Native -Exe $sm -Arguments @($script:BuildToolsPkg) -Display "sdkmanager `"$($script:BuildToolsPkg)`""
            $env:JAVA_HOME = $old
            foreach ($l in ($out | Select-Object -Last 5)) { Say "     $l" }
            $jar = Find-ApksignerJar
        }
        if (-not $jar) {
            Wait-User 'Cài Build-Tools: Android Studio > More Actions (hoặc Tools) > SDK Manager > tab SDK Tools > tick "Android SDK Build-Tools" > Apply'
            $jar = Find-ApksignerJar
        }
    }
    if (-not $jar) { Bad 'Vẫn chưa có build-tools\<ver>\lib\apksigner.jar trong Android SDK'; return $null }
    Ok "Java: $java | apksigner: $jar"
    return [pscustomobject]@{ Java = $java; Keytool = $keytool; Apksigner = $jar }
}

# ABI se patch + cai. Co libflutter.so dung ABI may -> dung luon; khong thi arm64 (chay qua lop dich).
function Get-PatchAbi($Prof) {
    $devAbi = ''
    if ($script:Dev) { $devAbi = $script:Dev.Abi }
    $engines = @($Prof.EngineAbis)
    if (($engines -contains $devAbi) -and ($script:PatchAbis -contains $devAbi)) { return $devAbi }
    foreach ($a in $script:PatchAbis) { if ($engines -contains $a) { return $a } }
    return $null
}

function Test-AppPatched($Prof) {
    return [bool]($Prof -and $Prof.PSObject.Properties['Patched'] -and $Prof.Patched)
}

function Get-ApkList([string]$Dir) {
    if (-not (Test-Path $Dir)) { return @() }
    return @(Get-ChildItem -File -Path $Dir -Filter '*.apk' | Sort-Object Name | ForEach-Object { $_.FullName })
}

function Get-RelPath([string]$Path) {
    $root = $script:TMM.TrimEnd('\', '/')
    if ($Path.StartsWith($root)) { return $Path.Substring($root.Length + 1) }
    return $Path
}

function Save-OriginalApks($Prof, [string[]]$Apks) {
    $d = Join-Path (Join-Path (Join-Path $script:WorkDir 'apps') $Prof.Package) "original-$($Prof.VersionCode)"
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    foreach ($a in $Apks) {
        $dst = Join-Path $d (Split-Path -Leaf $a)
        if (-not ((Test-Path $dst) -and ((Get-Item $dst).Length -eq (Get-Item $a).Length))) { Copy-Item -Force $a $dst }
    }
    $info = [pscustomobject]@{ Package = $Prof.Package; VersionName = $Prof.VersionName; VersionCode = $Prof.VersionCode
        PrimaryAbi = $Prof.PrimaryAbi; EngineAbis = $Prof.EngineAbis; Abis = $Prof.Abis; Signature = $Prof.Signature }
    [IO.File]::WriteAllText((Join-Path $d 'info.json'), ($info | ConvertTo-Json -Depth 4), $script:Utf8NoBom)
    Ok "Đã lưu APK gốc vào $(Get-RelPath $d) (dùng cho unpatch-apk)"
    return $d
}

function Install-ApkSet([string[]]$Apks, [string]$Abi, [switch]$Replace) {
    $names = ($Apks | ForEach-Object { Split-Path -Leaf $_ }) -join ' '
    $flags = @('-g')
    if ($Replace) { $flags = @('-r', '-g') }
    $fl = $flags -join ' '
    if ($Apks.Count -eq 1) {
        $out = Invoke-Native -Exe $script:AdbExe -Arguments (@(Get-AdbBase) + @('install') + $flags + @('--abi', $Abi, $Apks[0])) -Display "adb install $fl --abi $Abi $names" -Status 'Cài app'
    } else {
        $out = Invoke-Native -Exe $script:AdbExe -Arguments (@(Get-AdbBase) + @('install-multiple') + $flags + @('--abi', $Abi) + $Apks) -Display "adb install-multiple $fl --abi $Abi $names" -Status 'Cài app'
    }
    $txt = $out -join ' '
    if ($txt -notmatch 'Success') {
        $why = $txt
        if ($txt -match '(INSTALL_[A-Z_]+[^\]]*)') { $why = $Matches[1] }
        Bad "Cài thất bại: $why"
        return $false
    }
    return $true
}

function Show-PatchExplain {
    Say '  patch-apk làm gì:' 'White'
    Hint '1. Lấy libflutter.so trong APK, tìm hàm ssl_verify_peer_cert (BoringSSL của Flutter) và thay đầu hàm bằng'
    Hint '   "return 0" = ssl_verify_ok: Flutter chấp nhận mọi chứng chỉ, kể cả chứng chỉ Burp tự ký.'
    Hint '2. Đóng gói lại APK, ký lại bằng khoá riêng (tools\tmm-patch.keystore), gỡ app gốc, cài bản patch.'
    Hint 'Sau đó không cần Frida nữa: chỉ cần DNAT (iptables) ép traffic sang Burp.'
    Say '  Lưu ý:' 'White'
    Hint '- Chữ ký đổi nên phải GỠ app trước khi cài: mất dữ liệu app (đăng nhập, cache). APK gốc được lưu để khôi phục.'
    Hint '- App có kiểm tra chữ ký / chống sửa đổi (anti-tamper) có thể từ chối chạy bản patch.'
    Hint '- Chỉ bỏ kiểm tra TLS của Dart. Request đi qua Java (WebView, Firebase, OkHttp của plugin) vẫn dùng CA hệ thống.'
    Hint '- Đây là kỹ thuật đóng gói lại (OWASP MASTG-TECH-0026): ghi rõ trong báo cáo là kiểm thử trên bản đã patch.'
}

function Restore-OriginalApks([string]$Dir, [string]$Abi) {
    $map = @{ 'arm64_v8a' = 'arm64-v8a'; 'armeabi_v7a' = 'armeabi-v7a'; 'armeabi' = 'armeabi'; 'x86_64' = 'x86_64'; 'x86' = 'x86' }
    $keep = @()
    foreach ($a in (Get-ApkList $Dir)) {
        $n = Split-Path -Leaf $a
        if ($n -match '^split_config\.(arm64_v8a|armeabi_v7a|armeabi|x86_64|x86)\.apk$' -and $map[$Matches[1]] -ne $Abi) { continue }
        $keep += $a
    }
    if (-not $keep.Count) { return $false }
    return (Install-ApkSet $keep $Abi)
}

function Set-PatchedMark([string]$Pkg, [string]$Abi, $Result, [string]$OrigDir) {
    $prof = Update-AppProfile $Pkg -Force
    if (-not $prof) { return $null }
    $mark = [pscustomobject]@{ Abi = $Abi; Addr = "$($Result.addr)"; How = "$($Result.how)"; ImpellerOff = [bool]$Result.impeller_off; Signature = $prof.Signature
        VersionCode = $prof.VersionCode; Original = (Get-RelPath $OrigDir); Date = (Get-Date -Format 's') }
    $prof | Add-Member -NotePropertyName Patched -NotePropertyValue $mark -Force
    $prof | Add-Member -NotePropertyName HookMode -NotePropertyValue 'none' -Force
    Save-AppProfile $prof
    Info "UID mới của app: $($prof.Uid) (cài lại nên UID đổi: rule iptables phải đặt lại)."
    return $prof
}

# Tra ve profile moi neu da cai ban patch, $null neu khong lam / khong duoc.
function Invoke-PatchApk($Prof) {
    $pkg = $Prof.Package
    $script:CurStage = 'patch-apk'
    Title "patch-apk: $pkg $($Prof.VersionName)"
    if ($Prof.Framework -ne 'Flutter') {
        Warn "patch-apk chỉ dành cho app Flutter (app này: $($Prof.Framework)). App Java/Kotlin dùng hook Frida hoặc CA hệ thống."
        return $null
    }
    $repatch = $null
    if (Test-AppPatched $Prof) {
        $imp = 'bật'
        if ($Prof.Patched.PSObject.Properties['ImpellerOff'] -and $Prof.Patched.ImpellerOff) { $imp = 'tắt' }
        Ok "App đang cài đã là bản patch ($($Prof.Patched.Abi), hàm $($Prof.Patched.Addr), Impeller $imp)."
        if (-not (Ask-YesNo 'Patch lại từ APK gốc (ví dụ để tắt/bật Impeller)?' $false)) { return $Prof }
        $repatch = Find-OriginalDir $Prof
        if (-not $repatch) {
            Bad "Không thấy APK gốc đã lưu (work\apps\$pkg\original-*): chạy Unpatch-apk hoặc cài lại bản gốc trước."
            return $null
        }
    }
    $abi = $null
    if ($repatch) { $abi = $Prof.Patched.Abi } else { $abi = Get-PatchAbi $Prof }
    if (-not $abi) {
        Bad "libflutter.so chỉ có bản $(@($Prof.EngineAbis) -join ', '): chưa hỗ trợ patch tĩnh (chỉ arm64-v8a và x86_64)."
        return $null
    }
    Show-PatchExplain
    $buildOnly = $false
    if (-not $repatch) {
        # patch-apk chỉ có ích khi app MỞ ĐƯỢC (chỉ có Frida là không hook được). Crash thì patch không cứu được.
        $t = Test-AppLaunch $pkg
        Show-LaunchDiagnosis $t
        Adb shell am force-stop $pkg | Out-Null
        if (-not $t.Running) {
            if ($t.Kind -eq 'translation') {
                Bad 'Dừng patch-apk: app chết trong lớp dịch ARM, bản patch cũng sẽ chết y như vậy.'
                if (-not (Ask-YesNo 'Vẫn muốn tạo file APK đã patch (vd để cài lên điện thoại thật arm64)?' $false)) { return $null }
                $buildOnly = $true
            } elseif (-not (Ask-YesNo 'App đang crash. Vẫn tiếp tục patch?' $false)) { return $null }
        }
    }
    $note = ''
    if ($script:Dev -and $abi -ne $script:Dev.Abi) { $note = ' (app chạy qua lớp dịch ARM)' }
    Info "Sẽ patch lib/$abi/libflutter.so$note"
    $tools = Get-PatchTools
    if (-not $tools) { return $null }
    if ($repatch) {
        $orig = $repatch
        Info "Patch lại từ APK gốc: $(Get-RelPath $orig)"
    } else {
        $apks = @(Get-AppApks $pkg)
        if (-not $apks.Count) { Bad "Không kéo được APK của $pkg"; return $null }
        $orig = Save-OriginalApks $Prof $apks
    }
    $nv = Join-Path (Get-HooksDir) 'nviso-disable-flutter-tls.js'
    if (-not (Test-Path $nv)) { [void](Update-HookSources) }
    $outDir = Join-Path (Join-Path (Join-Path $script:WorkDir 'apps') $pkg) ('patched-' + ((Split-Path -Leaf $orig) -replace '^original-', ''))
    $helper = Join-Path (Join-Path $script:TMM 'helpers') 'patch_apk.py'
    $args2 = @('-I', $helper, '--abi', $abi, '--out', $outDir, '--java', $tools.Java, '--keytool', $tools.Keytool,
        '--apksigner', $tools.Apksigner, '--keystore', (Get-PatchKeystore), '--extra', (Get-ExtraPatternsFile))
    if (Test-Path $nv) { $args2 += @('--js', $nv) }
    Hint 'Tuỳ chọn: tắt Impeller (bộ vẽ mới của Flutter) để Flutter vẽ bằng Skia. Thường KHÔNG cần;'
    Hint 'chỉ thử khi bản patch crash ngay sau dòng logcat "Using the Impeller rendering backend".'
    $noImp = Ask-YesNo 'Tắt Impeller trong AndroidManifest.xml?' $false
    $impArg = ''
    if ($noImp) { $args2 += '--disable-impeller'; $impArg = ' --disable-impeller' }
    $args2 += (Get-ApkList $orig)
    $disp = "python helpers\patch_apk.py --abi $abi --out $(Get-RelPath $outDir) --apksigner <build-tools>\lib\apksigner.jar --keystore tools\tmm-patch.keystore --js nviso-disable-flutter-tls.js --extra hooks\flutter\extra-patterns.json$impArg $(Get-RelPath $orig)\*.apk"
    $out = Invoke-Native -Exe (Get-VenvBin 'python') -Arguments $args2 -Display $disp -Status 'Patch libflutter.so, đóng gói + ký lại APK'
    $rc = $script:LastExit
    $result = $null
    foreach ($l in $out) {
        if ("$l".StartsWith('TMM_RESULT ')) {
            try { $result = ("$l".Substring(11) | ConvertFrom-Json) } catch { }
        } else { Say "     $l" }
    }
    if (-not $result) { $result = [pscustomobject]@{ ok = $false; error = "exit $rc" } }
    $result | Add-Member -NotePropertyName impeller_off -NotePropertyValue ([bool]$noImp) -Force
    if ($rc -eq 2 -and $result.error -eq 'already') {
        Ok 'libflutter.so của app đang cài đã được patch sẵn: ghi nhận vào profile.'
        return (Set-PatchedMark $pkg $abi $result $orig)
    }
    if ($rc -ne 0 -or -not $result.ok) {
        Bad "patch_apk.py thất bại ($($result.error))"
        if ($result.error -eq 'locate') { Hint "Không tìm được ssl_verify_peer_cert: gửi libflutter.so (work\apps\$pkg\) để thêm pattern." }
        return $null
    }
    Ok "Đã patch $($result.lib_apk) tại $($result.addr) ($($result.how)) và ký lại $(@($result.apks).Count) APK"
    if ($buildOnly) {
        Info "Chỉ tạo file, KHÔNG cài lên máy ảo này. APK đã patch: $(Get-RelPath $outDir)"
        Hint "Cài lên điện thoại thật arm64: adb -s <serial> install-multiple -g (các file .apk trong thư mục trên)"
        Hint 'Trên điện thoại vẫn cần ép traffic sang Burp (root + iptables, hoặc app VPN chuyển traffic).'
        return $null
    }
    if ($repatch) {
        Info 'Bản đang cài cũng ký bằng khoá patch: cài đè (-r), giữ dữ liệu app.'
        if (Install-ApkSet @($result.apks) $abi -Replace) {
            Ok 'Đã cài đè bản patch mới.'
            return (Set-PatchedMark $pkg $abi $result $orig)
        }
        Warn 'Cài đè không được, phải gỡ rồi cài lại.'
    }
    Warn "Bước tiếp theo GỠ app ${pkg}: mất dữ liệu app (đăng nhập, cache, file đã tải)."
    if (-not (Ask-YesNo 'Gỡ app gốc và cài bản patch?' $false)) {
        Info "Chưa cài. APK đã patch nằm ở $(Get-RelPath $outDir), cài tay:"
        Say "     adb uninstall $pkg" 'Yellow'
        Say "     adb install-multiple -g --abi $abi (các file .apk trong $(Get-RelPath $outDir))" 'Yellow'
        return $null
    }
    Adb shell am force-stop $pkg | Out-Null
    Adb uninstall $pkg | Out-Null
    if (-not (Install-ApkSet @($result.apks) $abi)) {
        Warn 'Cài lại bản gốc để không mất app...'
        if (Restore-OriginalApks $orig $abi) { Ok 'Đã cài lại bản gốc.' }
        else {
            Bad 'Cài lại bản gốc cũng thất bại: app đang KHÔNG được cài. Cài tay:'
            Say "     adb install-multiple -g --abi $abi (các file .apk trong $(Get-RelPath $orig))" 'Yellow'
        }
        Hint 'Lỗi INSTALL_PARSE_FAILED_NO_CERTIFICATES / INVALID_APK: thử build-tools mới hơn, hoặc gửi log để kiểm tra.'
        if ($noImp) { Hint 'Lỗi INSTALL_PARSE_FAILED_* về manifest: chạy lại patch-apk và trả lời "n" ở câu tắt Impeller.' }
        return $null
    }
    Ok 'Đã cài bản patch.'
    return (Set-PatchedMark $pkg $abi $result $orig)
}

function Find-OriginalDir($Prof) {
    if ((Test-AppPatched $Prof) -and $Prof.Patched.Original) {
        $p = Join-Path $script:TMM $Prof.Patched.Original
        if ((Get-ApkList $p).Count) { return $p }
    }
    $base = Join-Path (Join-Path $script:WorkDir 'apps') $Prof.Package
    if (-not (Test-Path $base)) { return $null }
    $cands = @(Get-ChildItem -Directory $base | Where-Object { $_.Name -like 'original-*' } | Sort-Object { Get-VersionKey ($_.Name -replace '^original-', '') } -Descending)
    foreach ($d in $cands) { if ((Get-ApkList $d.FullName).Count) { return $d.FullName } }
    return $null
}

function Invoke-UnpatchApk($Prof) {
    $pkg = $Prof.Package
    $script:CurStage = 'unpatch-apk'
    Title "unpatch-apk: cài lại bản gốc của $pkg"
    $orig = Find-OriginalDir $Prof
    if (-not $orig) {
        Bad "Không thấy APK gốc trong work\apps\$pkg\original-*\"
        Hint 'Cài lại app từ file gốc (thư mục apps\) bằng menu App.'
        return $null
    }
    $abi = ''
    if (Test-AppPatched $Prof) { $abi = $Prof.Patched.Abi }
    if (-not $abi) { $abi = Get-PatchAbi $Prof }
    if (-not $abi -and $script:Dev) { $abi = $script:Dev.Abi }
    Info "APK gốc: $(Get-RelPath $orig) (cài với --abi $abi)"
    if (-not (Test-AppPatched $Prof)) { Warn 'Profile không ghi nhận app đang cài là bản patch.' }
    Warn 'Chữ ký khác nhau nên phải GỠ bản đang cài: mất dữ liệu app.'
    if (-not (Ask-YesNo 'Gỡ bản đang cài và cài lại bản gốc?' $false)) { return $null }
    Adb shell am force-stop $pkg | Out-Null
    Adb uninstall $pkg | Out-Null
    if (-not (Restore-OriginalApks $orig $abi)) { return $null }
    $prof = Update-AppProfile $pkg -Force
    if ($prof) {
        if ($prof.PSObject.Properties['Patched']) { $prof.PSObject.Properties.Remove('Patched') }
        Save-AppProfile $prof
        Ok "Đã cài lại bản gốc (uid $($prof.Uid))."
    }
    return $prof
}
