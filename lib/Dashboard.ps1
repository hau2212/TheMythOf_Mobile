# Dashboard.ps1 - màn hình chính tương tác: bảng trạng thái, đề xuất bước tiếp theo, giải thích từng mục, hỏi đáp khi gặp lỗi.
# Nội dung giải thích lấy từ docs\help.json (dùng chung với bản Linux và trang docs\guide.html).

$script:Help = $null
$script:Board = @()
$script:BoardStages = @('host', 'device', 'root', 'burp', 'cert', 'app', 'frida', 'redirect')
$script:MenuGroups = @(
    @{ Name = 'CHẠY NHANH (APK + CA + proxy)'; Items = @(@('13', 'run'), @('14', 'run-stop')) },
    @{ Name = 'CHẠY'; Items = @(@('1', 'auto'), @('2', 'resume'), @('6', 'hook')) },
    @{ Name = 'APP'; Items = @(@('5', 'app'), @('10', 'patch-apk'), @('11', 'unpatch-apk'), @('12', 'antidetect'), @('7', 'flutter-scan')) },
    @{ Name = 'KIỂM TRA / HỌC'; Items = @(@('3', 'check'), @('4', 'learn')) },
    @{ Name = 'DỌN / CHUẨN BỊ'; Items = @(@('8', 'clean'), @('9', 'prefetch')) }
)

function Get-Help {
    if (-not $script:Help) {
        $p = Join-Path (Join-Path $script:TMM 'docs') 'help.json'
        try { $script:Help = (Get-Content -Raw -Encoding UTF8 $p | ConvertFrom-Json) }
        catch { $script:Help = [pscustomobject]@{ actions = [pscustomobject]@{}; stages = [pscustomobject]@{}; problems = @(); flow = [pscustomobject]@{ lines = @(); summary = @() } } }
    }
    return $script:Help
}

function Get-HelpItem($Obj, [string]$Key) {
    if ($Obj -and $Obj.PSObject.Properties[$Key]) { return $Obj.$Key }
    return $null
}

function Get-MenuKeyMap {
    $m = @{}
    foreach ($g in $script:MenuGroups) { foreach ($it in $g.Items) { $m[$it[0]] = $it[1] } }
    return $m
}

# ------------------------------------------------------------------ bảng trạng thái
# Chạy phần KIỂM TRA (không sửa) của từng giai đoạn, im lặng, không hỏi gì.
function Update-Board {
    $rows = New-Object System.Collections.ArrayList
    $oldSilent = $script:Silent; $oldNI = $script:NonInteractive
    $script:Silent = $true; $script:NonInteractive = $true
    $script:App = $null; $script:Rebooted = $false
    $ok = @{}
    try {
        foreach ($id in $script:BoardStages) {
            $S = $script:StageDefs[$id]
            $need = @()
            switch ($id) {
                'device' { if (-not $script:AdbExe) { $need = @('host') } }
                'root' { $need = @('device') }
                'cert' { $need = @('device', 'root', 'burp') }
                'app' { $need = @('device') }
                'frida' { $need = @('root', 'app') }
                'redirect' { $need = @('root', 'app') }
            }
            $miss = @($need | Where-Object { -not $ok[$_] })
            if ($miss.Count) {
                $n = (Get-HelpItem (Get-Help).stages $miss[0]).name
                [void]$rows.Add([pscustomobject]@{ Id = $id; State = 'WAIT'; Msg = "chờ: cần '$n' trước"; Hint = '' })
                continue
            }
            $script:CurStage = $id
            try { $r = & $S.Check } catch { $r = New-Result $false "lỗi khi kiểm tra: $($_.Exception.Message)" }
            if ($id -eq 'host' -and -not $script:AdbExe) { $script:AdbExe = Find-Adb }
            $ok[$id] = [bool]$r.Ok
            $st = 'FAIL'
            if ($r.Ok) { $st = 'OK' }
            [void]$rows.Add([pscustomobject]@{ Id = $id; State = $st; Msg = "$($r.Msg)"; Hint = "$($r.Hint)" })
        }
    } finally {
        $script:Silent = $oldSilent; $script:NonInteractive = $oldNI
    }
    $script:Board = $rows
    return $rows
}

function Get-BoardRow([string]$Id) { return ($script:Board | Where-Object { $_.Id -eq $Id } | Select-Object -First 1) }

function Show-Board {
    $h = Get-Help
    Say '  TRẠNG THÁI (chỉ kiểm tra, chưa sửa gì):' 'White'
    $i = 0
    foreach ($r in $script:Board) {
        $i++
        $name = (Get-HelpItem $h.stages $r.Id).name
        if (-not $name) { $name = $r.Id }
        $icon = '[ OK ]'; $col = 'Green'
        if ($r.State -eq 'FAIL') { $icon = '[ XX ]'; $col = 'Red' }
        if ($r.State -eq 'WAIT') { $icon = '[ -- ]'; $col = 'DarkGray' }
        $msg = $r.Msg
        if ($msg.Length -gt 78) { $msg = $msg.Substring(0, 75) + '...' }
        Say ('   {0} {1}. {2,-26} {3}' -f $icon, $i, $name, $msg) $col
    }
    if ($script:Rebooted) { Say '   >> Máy ảo đã KHỞI ĐỘNG LẠI từ lần cấu hình trước: CA tạm, frida-server, iptables đã mất.' 'Yellow' }
    Say '   (gõ s<số> để xem giai đoạn đó là gì, vd s3)' 'DarkGray'
}

# ------------------------------------------------------------------ đề xuất bước tiếp theo
function Get-Suggestion {
    $b = @{}
    foreach ($r in $script:Board) { $b[$r.Id] = $r }
    $app = $script:App
    if ($b['host'].State -ne 'OK' -and -not $script:AdbExe) {
        return @{ Action = 'auto'; Text = 'Chưa có công cụ (adb / Python / frida).'; Why = 'Auto sẽ tự tải và cài vào thư mục tools\.' }
    }
    if ($b['device'].State -ne 'OK') {
        return @{ Action = 'auto'; Text = 'Chưa có máy ảo nào đang chạy.'; Why = 'Bật máy ảo trong Android Studio (Device Manager > nút Play) rồi gõ r để làm mới, hoặc chọn Auto để script bật giúp.' }
    }
    if ($b['root'].State -ne 'OK') {
        return @{ Action = 'auto'; Text = 'Máy ảo chưa có root.'; Why = 'Auto sẽ thử adb root, không được thì root bằng rootAVD + Magisk (có bước bạn bấm Grant trong Magisk).' }
    }
    if ($b['host'].State -ne 'OK') {
        return @{ Action = 'auto'; Text = "Công cụ trên máy tính chưa đủ: $($b['host'].Msg)"; Why = 'Auto sẽ cài / cập nhật frida trong tools\venv.' }
    }
    if ($b['burp'].State -ne 'OK') {
        return @{ Action = ''; Text = "Burp chưa sẵn sàng: $($b['burp'].Msg)"; Why = 'Mở Burp > Proxy > Proxy settings: listener 127.0.0.1:8080, Edit > Request handling > tick Support invisible proxying. Xong gõ r để làm mới.' }
    }
    if ($script:Rebooted) {
        return @{ Action = 'resume'; Text = 'Máy ảo vừa khởi động lại.'; Why = 'Resume dựng lại CA tạm, frida-server và iptables đã mất.' }
    }
    if ($b['app'].State -eq 'WAIT' -or ($b['app'].State -eq 'FAIL' -and $b['app'].Msg -match 'Chưa chọn|chưa được cài')) {
        return @{ Action = 'app'; Text = 'Chưa chọn app để test (hoặc app chưa được cài).'; Why = 'Chọn app trong danh sách, hoặc bỏ file .apk vào thư mục apps\ để script cài.' }
    }
    if ($app -and $app.LibMismatch) {
        return @{ Action = 'hook'; Text = 'App Flutter sẽ crash vì Android chọn nhầm kiến trúc lib.'; Why = "Giai đoạn app sẽ đề nghị cài đè với --abi $($app.FixAbi) (giữ dữ liệu)." }
    }
    if ($app -and $app.Framework -eq 'Flutter' -and $app.Translated -and -not (Test-AppPatched $app)) {
        return @{ Action = 'patch-apk'; Text = 'App Flutter chạy lib arm64 qua lớp dịch ARM: Frida KHÔNG hook được.'; Why = 'Patch-apk sẽ thử mở app trước: mở được thì patch để đọc HTTPS không cần Frida; crash thì script giải thích và dừng (khi đó cần APK có lib x86_64 hoặc máy thật arm64).' }
    }
    foreach ($id in @('cert', 'frida', 'redirect')) {
        if ($b[$id].State -ne 'OK') {
            return @{ Action = 'resume'; Text = "Chưa xong: $((Get-HelpItem (Get-Help).stages $id).name) ($($b[$id].Msg))"; Why = 'Resume sẽ tự làm các bước còn thiếu.' }
        }
    }
    return @{ Action = 'hook'; Text = 'Mọi thứ đã sẵn sàng.'; Why = 'Hook: mở app, thao tác trong app, rồi xem Burp > Proxy > HTTP history.' }
}

# ------------------------------------------------------------------ giải thích
function Show-ActionHelp([string]$Name) {
    $h = Get-HelpItem (Get-Help).actions $Name
    if (-not $h) { Warn "Chưa có giải thích cho $Name"; return }
    Title "$($h.name): $($h.short)"
    Say '  Làm gì:' 'White'
    foreach ($l in $h.what) { Say "    - $l" }
    if (@($h.when).Count) { Say '  Khi nào dùng:' 'White'; foreach ($l in $h.when) { Say "    - $l" } }
    if (@($h.you).Count) { Say '  Bạn cần làm:' 'White'; foreach ($l in $h.you) { Say "    - $l" 'Yellow' } }
    $cmd = $Name
    Say "  Chạy thẳng không qua menu: .\mobile.ps1 $cmd" 'DarkGray'
}

function Show-StageHelp([int]$N) {
    if ($N -lt 1 -or $N -gt $script:Board.Count) { Warn "Chọn s1..s$($script:Board.Count)"; return }
    $r = $script:Board[$N - 1]
    $h = Get-HelpItem (Get-Help).stages $r.Id
    $S = $script:StageDefs[$r.Id]
    Title "$($S.Title)"
    if ($h) {
        Say "  Là gì : $($h.what)"
        Say "  Vì sao: $($h.why)"
        Say "  Script tự làm khi thiếu: $($h.fix)" 'Cyan'
    }
    foreach ($w in $S.Why) { Say "  $w" 'DarkCyan' }
    $col = 'Green'
    if ($r.State -eq 'FAIL') { $col = 'Red' }
    if ($r.State -eq 'WAIT') { $col = 'DarkGray' }
    Say "  Hiện tại: [$($r.State)] $($r.Msg)" $col
    if ($r.Hint) { Hint $r.Hint }
    $cmds = @()
    if ($script:StageCmds.ContainsKey($r.Id)) { $cmds = @($script:StageCmds[$r.Id] | Select-Object -Unique) }
    if ($cmds.Count) {
        Say '  Lệnh script vừa dùng để kiểm tra (tự gõ lại được):' 'White'
        foreach ($c in $cmds) { Say "     > $c" 'DarkGray' }
    }
}

function Show-Flow {
    $h = Get-Help
    Title $h.flow.title
    foreach ($l in $h.flow.lines) { Say $l 'Cyan' }
    Say ''
    Say '  Thứ tự các giai đoạn:' 'White'
    $i = 0
    foreach ($id in $script:Pipelines['auto']) {
        $i++
        $s = Get-HelpItem $h.stages $id
        if ($s) { Say ('   {0}. {1,-26} {2}' -f $i, $s.name, $s.what) }
    }
    Say ''
    Say '  Bắt đầu: 1. Auto (lần đầu) | 2. Resume (mỗi lần bật lại máy ảo) | 6. Hook (chỉ mở app để bắt)' 'Yellow'
}

function Invoke-Troubleshoot {
    $h = Get-Help
    $probs = @($h.problems)
    Title 'Bạn đang gặp vấn đề gì?'
    for ($i = 0; $i -lt $probs.Count; $i++) { Say ("   {0}. {1}" -f ($i + 1), $probs[$i].title) }
    Say '   0. Quay lại'
    $a = "$(Read-Host '  Chọn')".Trim()
    $n = 0
    if (-not [int]::TryParse($a, [ref]$n) -or $n -lt 1 -or $n -gt $probs.Count) { return }
    $p = $probs[$n - 1]
    Title $p.title
    Say '  Nguyên nhân thường gặp:' 'White'
    foreach ($l in $p.causes) { Say "    - $l" }
    if (@($p.checks).Count) { Say '  Kiểm tra:' 'White'; foreach ($l in $p.checks) { Say "     > $l" 'DarkGray' } }
    Say '  Cách xử lý:' 'White'
    foreach ($l in $p.fixes) { Say "    - $l" 'Yellow' }
    if ($p.action -eq 'diagnose') {
        if (Confirm-Yes 'Để script mở thử app và đọc logcat đoán nguyên nhân?') { Invoke-LaunchDiagnose }
    } elseif ($p.action) {
        $nm = (Get-HelpItem $h.actions $p.action).name
        if (Confirm-Yes "Chạy $nm ngay?") { Invoke-Action $p.action }
    }
}

function Invoke-LaunchDiagnose {
    Reset-Run
    if (-not (Invoke-Pipeline 'base' 'auto')) { return }
    $pkg = $script:PackageArg
    if (-not $pkg) { $pkg = Get-StateValue 'Package' }
    if (-not $pkg) { Warn 'Chưa chọn app: chọn 5. App trước.'; return }
    Title "Chẩn đoán: mở thử $pkg"
    $t = Test-AppLaunch $pkg
    Show-LaunchDiagnosis $t
}

function Open-Guide {
    $g = Join-Path (Join-Path $script:TMM 'docs') 'guide.html'
    if (-not (Test-Path $g)) { Warn "Không thấy $g"; return }
    Info "Mở trang hướng dẫn: $g"
    try { Start-Process $g } catch { Hint "Mở tay file này bằng trình duyệt: $g" }
}

# ------------------------------------------------------------------ màn hình chính
function Show-Home([switch]$NoRefresh) {
    $h = Get-Help
    Title 'TheMythOf_Mobile - bắt HTTPS của app Android qua Burp'
    Say '  Mục tiêu: app trên máy ảo -> iptables -> Burp đọc được HTTPS. Gõ e để xem toolkit làm gì, h nếu đang gặp lỗi.' 'DarkCyan'
    Say ''
    if (-not $NoRefresh -or -not $script:Board) {
        Info 'Đang kiểm tra nhanh trạng thái (vài giây)...'
        [void](Update-Board)
    }
    Show-Board
    $sg = Get-Suggestion
    $script:Suggest = $sg
    Say ''
    Say "  ĐỀ XUẤT: $($sg.Text)" 'Yellow'
    Say "           $($sg.Why)" 'Yellow'
    if ($sg.Action) {
        $nm = (Get-HelpItem $h.actions $sg.Action).name
        Say "           -> bấm Enter để chạy $nm" 'Yellow'
    }
    Say ''
    foreach ($g in $script:MenuGroups) {
        Say "  $($g.Name)" 'White'
        foreach ($it in $g.Items) {
            $a = Get-HelpItem $h.actions $it[1]
            Say ('   {0,2}. {1,-13} {2}' -f $it[0], $a.name, $a.short)
        }
    }
    Say ''
    Say '  ?<số> giải thích mục (vd ?10) | s<số> giải thích giai đoạn | e toolkit làm gì | h gặp lỗi | g trang hướng dẫn | r làm mới | 0 thoát' 'DarkGray'
}

function Show-Dashboard {
    $keys = Get-MenuKeyMap
    $redraw = $true
    $refresh = $true
    while ($true) {
        if ($redraw) {
            if ($refresh) { Reset-Run; Show-Home } else { Show-Home -NoRefresh }
        }
        $redraw = $true
        $refresh = $false
        $a = "$(Read-Host '  Chọn')".Trim().ToLower()
        if ($a -in @('0', 'q', 'exit')) { return }
        if ($a -eq '') {
            if ($script:Suggest -and $script:Suggest.Action) { Invoke-Action $script:Suggest.Action; Pause-Back }
            $refresh = $true
            continue
        }
        if ($a -eq 'r') { $refresh = $true; continue }
        if ($a -eq 'e') { Show-Flow; Pause-Back; continue }
        if ($a -eq 'h') { Invoke-Troubleshoot; Pause-Back; $refresh = $true; continue }
        if ($a -eq 'g') { Open-Guide; $redraw = $false; continue }
        if ($a -match '^\?\s*(\d+)$') {
            $k = $Matches[1]
            if ($keys.ContainsKey($k)) { Show-ActionHelp $keys[$k] } else { Warn "Không có mục $k" }
            Pause-Back; continue
        }
        if ($a -match '^s\s*(\d+)$') { Show-StageHelp ([int]$Matches[1]); Pause-Back; continue }
        if ($keys.ContainsKey($a)) {
            $nm = (Get-HelpItem (Get-Help).actions $keys[$a]).name
            Info "$nm - $((Get-HelpItem (Get-Help).actions $keys[$a]).short)"
            Invoke-Action $keys[$a]
            Pause-Back
            $refresh = $true
            continue
        }
        Warn 'Không hiểu lựa chọn. Gõ số mục, ?số, s số, e, h, g, r hoặc 0.'
        $redraw = $false
    }
}

function Pause-Back {
    if ($script:NonInteractive) { return }
    [void](Read-Host '  [Enter] để về màn hình chính')
}
