# AntiDetect.ps1 - giai doan chong phat hien root/may ao: goi helpers\antidetect.py
# (dung chung Windows/Linux). Chi kiem thu CO UY QUYEN.

function Invoke-AntiDetect([string]$Step = 'all') {
    $prof = $script:App
    if (-not $prof) { Bad 'Chua chon app (chay giai doan app truoc).'; return $false }

    # Python: uu tien venv (co khi da cai frida), khong thi python he thong.
    $pyExe = Get-VenvBin 'python'
    $pyPre = @()
    if (-not (Test-Path $pyExe)) {
        $f = Find-Python
        if (-not $f) { Bad 'Khong tim thay Python 3. Chon 1 (Auto) de script cai, hoac cai Python 3.'; return $false }
        $pyExe = $f[0]
        if ($f.Count -gt 1) { $pyPre = @($f[1..($f.Count - 1)]) }
    }

    $helper = Join-Path (Join-Path $script:TMM 'helpers') 'antidetect.py'
    if (-not (Test-Path $helper)) { Bad 'Thieu helpers\antidetect.py'; return $false }

    $rootMode = $script:RootMode
    if (-not $rootMode) { $rootMode = 'magisk' }
    $pyArgs = $pyPre + @(
        $helper, $Step,
        '--adb', $script:AdbExe,
        '--package', $prof.Package,
        '--root', $rootMode,
        '--tmm-root', $script:TMM
    )
    if ($script:Serial) { $pyArgs += @('--serial', $script:Serial) }
    $frida = Get-VenvBin 'frida'
    if ((Test-Path $frida) -and ($Step -eq 'all' -or $Step -eq 'verify')) { $pyArgs += @('--frida', $frida) }

    Info 'Giai doan chong phat hien: tu quet APK, an root/may ao (Magisk), ghi audit.'
    Info 'App gui traffic ra SERVER THAT cua FRT (ban production): chi lam trong pham vi THD duoc phep.'
    $disp = "python helpers\antidetect.py $Step --package $($prof.Package)"
    $out = Invoke-Native -Exe $pyExe -Arguments $pyArgs -Display $disp
    foreach ($l in $out) { Say "  $l" }

    $ws = Join-Path (Join-Path (Join-Path $script:TMM 'work') 'antidetect') $prof.Package
    $audit = Join-Path $ws 'audit-latest.json'
    if (Test-Path $audit) {
        Ok "Audit (JSON, dua Claude doc khi that bai): $audit"
        $script:LastAudit = $audit
    }
    Info "Cau hinh theo app luu o: $ws  (con nguyen khi ban xoa & cai lai may ao; chay 'reattach' de ap lai)"
    Add-Report 'antidetect' 'Anti-detect' 'OK' "$($prof.Package) -> work\antidetect\$($prof.Package)\"
    return $true
}
