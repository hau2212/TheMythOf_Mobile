# Làm bằng tay từ đầu (không dùng script)

Đây đúng là những gì `mobile.ps1 auto` làm. Muốn được dẫn từng bước kèm kiểm tra tự động thì chạy `.\mobile.ps1 learn`.

Ký hiệu:
- `<SERIAL>`: serial máy ảo, ví dụ `emulator-5554`.
- `<PKG>`: package id của app.
- `<UID>`: UID của app.
- `<HASH>`: hash cert của Burp, ví dụ `9a5ba575`.
- `<V>`: version frida.

Máy dùng Magisk thì chạy lệnh root theo dạng `adb shell su -c "..."`. Image Google APIs đã `adb root` thì bỏ `su -c`.

> **Bẫy quoting trên Windows.** PowerShell bỏ dấu `"` trước khi đưa cho adb, nên
> `adb shell su -c "lenh1 ; lenh2"` chạy `lenh1` bằng root còn `lenh2` bằng user shell —
> `lenh2` sẽ báo `Permission denied (you must be root)`. Cùng lý do với `||` và `&&`.
> Vì vậy: **mỗi lệnh root một lần gọi adb**, hoặc bọc hai lớp `adb shell "su -c 'lenh'"`,
> hoặc viết nhiều lệnh vào file `.sh` rồi `adb push` lên và chạy `su -c "sh /data/local/tmp/x.sh"`
> (đây là cách `mobile.ps1` dùng, nên nó không dính lỗi này).

## 1. Host

```powershell
adb version                                   # %LOCALAPPDATA%\Android\Sdk\platform-tools
py --version                                  # Python 3
py -m venv tools\venv
tools\venv\Scripts\python -m pip install frida frida-tools
tools\venv\Scripts\frida --version            # = <V>
Set-Alias frida "$PWD\tools\venv\Scripts\frida.exe"
Set-Alias frida-ps "$PWD\tools\venv\Scripts\frida-ps.exe"
```

## 2. Máy ảo

Tạo trong Android Studio: Device Manager > Create Virtual Device > Pixel > image **x86_64**.

| Image | Root | Play Store |
|---|---|---|
| Google APIs | `adb root` có sẵn | không |
| Google Play | phải dùng rootAVD + Magisk | có |

```powershell
emulator -list-avds
emulator -avd <TEN_AVD>                      # thêm -no-snapshot-load để cold boot
adb devices
adb shell getprop sys.boot_completed          # 1
adb shell getprop ro.build.version.sdk        # 34 = Android 14
adb shell getprop ro.product.cpu.abi          # x86_64
```

## 3. Root

```powershell
adb root                                      # Google APIs
adb shell id                                  # uid=0(root)
```

Với image Google Play:

```powershell
# tải https://gitlab.com/newbit/rootAVD (Download zip), giải nén, AVD đang chạy
cd rootAVD-master
.\rootAVD.bat ListAllAVDs
.\rootAVD.bat system-images\android-34\google_apis_playstore\x86_64\ramdisk.img
# AVD tự tắt -> Cold Boot Now -> mở app Magisk (Additional Setup -> OK)
adb shell su -c id                            # bấm GRANT trên máy ảo
```

Gỡ root: `.\rootAVD.bat <ramdisk.img> restore`.

## 4. Burp

- Proxy > Proxy settings > listener cổng `8080`, Running.
- Edit > Request handling > tick **Support invisible proxying**.
- Intercept: off.

```powershell
Invoke-WebRequest http://127.0.0.1:8080/cert -OutFile burp-ca.der
openssl x509 -inform DER -in burp-ca.der -subject_hash_old -noout     # <HASH>
openssl x509 -inform DER -in burp-ca.der -out <HASH>.0                # PEM
```

## 5. CA vào system store (tạm, mất sau reboot)

```powershell
adb push <HASH>.0 /data/local/tmp/
adb shell
su
```

Hai chỗ cần CA: `/system/etc/security/cacerts` (Dart/Flutter, Java Android ≤ 13) và
`/apex/com.android.conscrypt/cacerts` (Java Android 14+). App chạy trong mount namespace riêng của zygote, nên phải
bind trong namespace của zygote và từng app đang chạy, không chỉ trong shell của bạn.

```sh
H=<HASH>
S=/system/etc/security/cacerts; A=/apex/com.android.conscrypt/cacerts; K=/data/local/tmp/tmm-cacerts; T=/data/local/tmp/tmm-ca-copy
rm -rf $T; mkdir -p $T $K
if [ -d $A ] && [ -n "$(ls $A)" ]; then cp $A/* $T/; else cp $S/* $T/; fi    # CA gốc
cp $T/* $K/; rm -rf $T
cp /data/local/tmp/$H.0 $K/                                                     # + CA Burp
chown -R root:root $K; chmod 755 $K; chmod 644 $K/*; chcon -R u:object_r:system_file:s0 $K
b() { if [ "$1" = self ]; then N=""; else N="nsenter --mount=/proc/$1/ns/mnt --"; fi; $N /bin/mount --bind $K $S; [ -d $A ] && $N /bin/mount --bind $K $A; return 0; }
b self
for Z in $(pidof zygote) $(pidof zygote64); do b $Z; for P in $(ps -o PID -P $Z | grep -v PID); do b $P; done; done
# kiểm tra từ góc nhìn của zygote (app mở sau sẽ thấy giống vậy)
nsenter --mount=/proc/$(pidof zygote64)/ns/mnt -- ls $S/$H.0 $A/$H.0
```

Muốn CA tồn tại qua reboot: cài CA vào User store (Settings > Security > Install certificate), rồi cài module Magisk
**AlwaysTrustUserCerts** (Android ≤ 13) hoặc **ConscryptTrustUserCerts** (Android 14+).

## 6. App

```powershell
adb shell pm list packages -3 -U              # package + uid
adb install -r app.apk
adb install-multiple -r base.apk split_config.x86_64.apk
adb shell pm path <PKG>
adb pull /data/app/.../base.apk .
adb shell dumpsys package <PKG> | findstr "userId primaryCpuAbi"
```

Mở APK bằng 7-Zip để nhận diện framework:

| File trong APK | Framework |
|---|---|
| `lib/*/libflutter.so` | Flutter |
| `libreactnativejni.so` / `libhermes.so` | React Native |
| `libmonodroid.so` | Xamarin |
| `libil2cpp.so` / `libunity.so` | Unity |
| không có các file trên | Java/Kotlin |

App Flutter chỉ có `arm64-v8a` mà chạy trên emulator x86_64 thì đang chạy qua lớp dịch ARM, khi đó Frida không patch được `libflutter.so`.

## 7. frida-server

```powershell
# https://github.com/frida/frida/releases/download/<V>/frida-server-<V>-android-x86_64.xz  (giải nén bằng 7-Zip)
adb push frida-server-<V>-android-x86_64 /data/local/tmp/frida-server
adb shell su -c "chmod 755 /data/local/tmp/frida-server"
adb shell su -c "/data/local/tmp/frida-server -D"
frida-ps -U
```

## 8. iptables theo UID

Viết vào file `rules.sh` (dùng LF, không CRLF) rồi đẩy lên máy ảo — cách này tránh được bẫy quoting:

```sh
UID_APP=<UID>
iptables -w -t nat -N TMM_OUT 2>/dev/null; iptables -w -t nat -F TMM_OUT
iptables -w -t nat -C OUTPUT -j TMM_OUT 2>/dev/null || iptables -w -t nat -A OUTPUT -j TMM_OUT
iptables -w -t nat -A TMM_OUT -m owner --uid-owner $UID_APP -p tcp -d 127.0.0.0/8 -j RETURN
iptables -w -t nat -A TMM_OUT -m owner --uid-owner $UID_APP -p tcp -j DNAT --to-destination 10.0.2.2:8080
iptables -w -N TMM_FLT 2>/dev/null; iptables -w -F TMM_FLT
iptables -w -C OUTPUT -j TMM_FLT 2>/dev/null || iptables -w -I OUTPUT 1 -j TMM_FLT
iptables -w -A TMM_FLT -m owner --uid-owner $UID_APP -p udp ! --dport 53 -j REJECT
ip6tables -w -N TMM_FLT6 2>/dev/null; ip6tables -w -F TMM_FLT6
ip6tables -w -C OUTPUT -j TMM_FLT6 2>/dev/null || ip6tables -w -I OUTPUT 1 -j TMM_FLT6
ip6tables -w -A TMM_FLT6 -m owner --uid-owner $UID_APP -p tcp -j REJECT
```

```powershell
adb push rules.sh /data/local/tmp/
adb shell su -c "sh /data/local/tmp/rules.sh"
adb shell su -c "iptables -w -t nat -L TMM_OUT -v -n -x"
```

Kết quả phải là `Chain TMM_OUT (1 references)`. Thấy `(0 references)` nghĩa là chain có rule nhưng
không có gì nhảy vào nó — lệnh thêm jump đã thất bại, thêm lại bằng một lệnh riêng:

```powershell
adb shell su -c "iptables -w -t nat -A OUTPUT -j TMM_OUT"
```

Ba bộ đếm cần nhìn khi traffic không ra Burp:

```powershell
adb shell su -c "iptables -w -t nat -L TMM_OUT -v -n -x"    # DNAT: gói đã ép sang Burp
adb shell su -c "iptables -w -L TMM_FLT -v -n -x"           # UDP bị chặn: app đang thử QUIC
adb shell su -c "ip6tables -w -L TMM_FLT6 -v -n -x"         # IPv6 bị chặn: app đi IPv6
```

```powershell
adb shell settings get global http_proxy      # null hoặc :0
adb shell settings put global http_proxy :0   # gỡ proxy cũ
```

## 9. Hook

```powershell
adb shell am force-stop <PKG>
# Flutter: script NVISO (+ pattern trong hooks\flutter\extra-patterns.json)
frida -U -f <PKG> -l disable-flutter-tls.js          # đợi: ssl_verify_peer_cert has been patched
# Java/Kotlin: HTTP Toolkit (sửa CERT_PEM trong config.js)
frida -U -f <PKG> -l config.js -l native-tls-hook.js -l android/android-system-certificate-injection.js -l android/android-certificate-unpinning.js -l android/android-certificate-unpinning-fallback.js
```

Không đóng app sau khi hook. Nếu app báo lỗi ngay lúc mở thì đăng xuất rồi đăng nhập lại.
Cuối cùng kiểm tra **Burp > Proxy > HTTP history**.

## App arm64 chạy trên emulator x86_64

Dấu hiệu: `adb shell dumpsys package <PKG> | findstr primaryCpuAbi` ra `arm64-v8a` trong khi
`adb shell getprop ro.product.cpu.abi` ra `x86_64`. App vẫn mở được nhờ lớp dịch ARM của emulator,
nhưng `frida -f` sẽ spawn tiến trình ở chế độ x86_64 và app crash:

```
dlopen failed: ".../libflutter.so" is for EM_AARCH64 (183) instead of EM_X86_64 (62)
```

Sau khi dính crash đó, dọn thư mục lib đã giải nén rồi mới mở lại app, nếu không app crash cả khi mở bình thường:

```powershell
adb shell am force-stop <PKG>
adb shell su -c "rm -rf /data/data/<PKG>/app_lib"
adb shell monkey -p <PKG> -c android.intent.category.LAUNCHER 1
```

Thứ tự nên thử:

1. **frida-server đúng kiến trúc của app** (arm64), chạy qua lớp dịch. Giữ nhiều bản rồi symlink:

```powershell
adb push frida-server-<V>-android-arm64 /data/local/tmp/frida-server-arm64
adb shell su -c "chmod 755 /data/local/tmp/frida-server-arm64"
adb shell su -c "ln -sf /data/local/tmp/frida-server-arm64 /data/local/tmp/frida-server"
adb shell su -c "/data/local/tmp/frida-server -D"
frida-ps -U
```

2. **Attach thay vì spawn**: mở app bình thường rồi `frida -U -n <PKG> -l script.js`.
3. **Bỏ Frida**: chỉ DNAT + CA Burp trong system store. Đủ cho app không pin cert, **kể cả Flutter**:
   Dart trên Android đọc CA từ `/system/etc/security/cacerts`. Android 14+ phải bind CA vào cả thư mục này
   lẫn `/apex/com.android.conscrypt/cacerts`, trong namespace của zygote (xem `helpers/device_ca.sh`).
   Burp vẫn báo lỗi TLS ở mọi host thì app có pin cert.
4. App Flutter arm64, hoặc app có pin cert thật, thì cần **patch APK** (mục dưới), **máy Android thật**
   đúng kiến trúc, hoặc xin bản APK có lib x86_64.

## patch-apk bằng tay

Patch tĩnh `ssl_verify_peer_cert` trong `libflutter.so`, đóng gói lại, ký lại, cài lại. Cần Python 3, Java 17+
(Android Studio có sẵn ở `C:\Program Files\Android\Android Studio\jbr`) và Android SDK Build-Tools
(`%LOCALAPPDATA%\Android\Sdk\build-tools\<ver>\`).

```powershell
# 1. Kéo mọi APK của app về (base + split)
adb shell pm path <PKG>
mkdir work\orig; adb pull /data/app/.../base.apk work\orig\   # lặp lại cho từng dòng pm path

# 2. Xem libflutter.so có cho ABI nào (lib/x86_64 có thể chỉ chứa lib plugin, KHÔNG có libflutter.so)
tar -tf work\orig\base.apk | findstr libflutter.so

# 3. Patch + đóng gói + ký (script tự tạo keystore nếu chưa có, in từng lệnh keytool/apksigner nó chạy)
$J = "C:\Program Files\Android\Android Studio\jbr\bin"
$BT = "$env:LOCALAPPDATA\Android\Sdk\build-tools\35.0.0"
python helpers\patch_apk.py --abi arm64-v8a --out work\patched `
  --java "$J\java.exe" --keytool "$J\keytool.exe" --apksigner "$BT\lib\apksigner.jar" `
  --keystore tools\tmm-patch.keystore --extra hooks\flutter\extra-patterns.json (Get-ChildItem work\orig\*.apk).FullName

# 4. Gỡ bản gốc (MẤT dữ liệu app) rồi cài bản patch, ép ABI
adb uninstall <PKG>
adb install-multiple -g --abi arm64-v8a (Get-ChildItem work\patched\*.apk).FullName

# 5. UID đổi sau khi cài lại -> đặt lại iptables (mục 8) với UID mới, rồi mở app bình thường (không Frida)
adb shell pm list packages -U <PKG>
adb shell monkey -p <PKG> -c android.intent.category.LAUNCHER 1
```

`patch_apk.py` làm gì, nếu muốn tự làm từng bước:

1. Tìm đầu hàm `ssl_verify_peer_cert`: `python helpers\flutter_scan.py libflutter.so --extra hooks\flutter\extra-patterns.json`
   (in ra địa chỉ). `--patch-out libflutter.patched.so` ghi luôn bản đã patch.
2. Ghi đè đầu hàm bằng `return 0`: arm64 `E0 03 1F 2A C0 03 5F D6` (`mov w0, wzr ; ret`),
   x86_64 `31 C0 C3` (`xor eax, eax ; ret`). Hàm trả về `ssl_verify_result_t`, `0` = `ssl_verify_ok`.
3. Thay `lib/<abi>/libflutter.so` trong APK; xoá `META-INF/*.SF`, `*.RSA`, `MANIFEST.MF`.
   `.so` và `resources.arsc` phải để **không nén** (stored) và căn lề: `zipalign -f -P 16 4 in.apk out.apk`.
4. Ký **tất cả** APK cùng một khoá:
   `java -jar apksigner.jar sign --ks tmm-patch.keystore --ks-key-alias tmmpatch out.apk`, kiểm tra bằng `apksigner verify --print-certs`.

App crash khi mở qua lớp dịch ARM vì Impeller: thêm `--disable-impeller` vào lệnh `patch_apk.py` ở bước 3
(thêm `<meta-data android:name="io.flutter.embedding.android.EnableImpeller" android:value="false"/>` vào manifest).
Xem/sửa manifest riêng: `python helpers\axml.py AndroidManifest.xml --dump`.

Về bản gốc: `adb uninstall <PKG>` rồi `adb install-multiple -g --abi arm64-v8a` các APK trong `work\orig\`
(bỏ `split_config.x86_64.apk` nếu có).

Ghi trong báo cáo: kiểm thử trên bản đã đóng gói lại và ký lại (OWASP MASTG-TECH-0026). App có anti-tamper có thể không chạy.

## Gỡ

```sh
iptables -w -t nat -D OUTPUT -j TMM_OUT; iptables -w -t nat -F TMM_OUT; iptables -w -t nat -X TMM_OUT
iptables -w -D OUTPUT -j TMM_FLT; iptables -w -F TMM_FLT; iptables -w -X TMM_FLT
ip6tables -w -D OUTPUT -j TMM_FLT6; ip6tables -w -F TMM_FLT6; ip6tables -w -X TMM_FLT6
pkill -f frida-server
```
