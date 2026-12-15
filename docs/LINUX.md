# Bản Linux

Dựng toàn bộ môi trường Android từ con số 0 (chỉ cần đã tải Android Studio, hoặc thậm chí chưa tải) rồi bắt HTTPS của app
qua Burp. Viết bằng Python 3, chỉ dùng thư viện chuẩn. Dùng chung `config.json`, `hooks/`, `helpers/`, `apps/` với bản Windows.

> Chỉ dùng cho app bạn được phép kiểm thử.

## Dùng nhanh

```bash
git clone https://github.com/hau2212/TheMythOf_Mobile.git
cd TheMythOf_Mobile
./start.sh            # menu
./start.sh auto       # từ đầu đến cuối
./start.sh run --apk app.apk --ca burp.der --proxy http://127.0.0.1:8080   # chạy nhanh: chỉ cần APK + CA + proxy
```

Chạy nhanh dùng máy ảo riêng `TMM_Lab_API36` (Android 16), traffic qua `helpers/sni_shim.py` + `-http-proxy` của
emulator (không cần iptables), CA bind vào `/system/etc/security/cacerts` + APEX. Không có màn hình đồ hoạ thì tự chạy
`-no-window` với GPU `swiftshader_indirect`. Chi tiết ở README, mục *Chạy nhanh*.

**Chạy bằng user thường, đừng `sudo ./start.sh`.** Nếu chạy bằng root, SDK và máy ảo sẽ thuộc root và Android Studio của
bạn không dùng được. Chỗ nào cần sudo (cài gói, nhóm kvm) script sẽ in lệnh ra, hỏi bạn, và bạn tự gõ mật khẩu.

Chỉ cần làm sẵn: **mở Burp Suite** (chưa có thì tải Burp Suite Community ở portswigger.net). Script sẽ chỉ bạn cấu hình listener.

## 13 giai đoạn

Giai đoạn nào cũng chạy theo vòng: **kiểm tra → (tự sửa hoặc dừng chờ bạn) → kiểm tra lại**. Lệnh nào cũng được in ra
màn hình và ghi vào `logs/report-*.md` theo từng giai đoạn.

| # | Giai đoạn | Script tự làm | Chỗ bạn phải làm |
|---|---|---|---|
| 1 | Host | tạo `tools/venv-linux`, cài frida + frida-tools | gõ mật khẩu sudo nếu distro thiếu `python3-venv` |
| 2 | Java + Android Studio | tìm Android Studio đã giải nén, dùng Java có sẵn trong nó (`jbr`); thấy file `android-studio-*-linux.tar.gz` ở `~/Downloads` thì hỏi rồi giải nén ra `~/android-studio` | không có Studio lẫn Java: đồng ý cài JDK 17 bằng sudo |
| 3 | Android SDK | tải cmdline-tools vào `~/Android/Sdk`, cài platform-tools + emulator | **đọc điều khoản SDK và gõ `y`** (script không đồng ý thay bạn) |
| 4 | KVM | kiểm tra CPU bật ảo hoá, `/dev/kvm`, quyền, thư viện emulator, `emulator -accel-check` | gõ mật khẩu sudo để vào nhóm kvm; bật VT-x/SVM trong BIOS nếu đang tắt |
| 5 | Máy ảo (AVD) | menu chọn loại image / API / mẫu máy / tên, tải system image, tạo AVD, chỉnh `config.ini` | chọn |
| 6 | Bật máy ảo | chạy emulator nền (log ở `logs/emulator-<tên>.log`), chờ boot, nhận loại image (có GMS / Play Store không) | - |
| 7 | Root | `adb root`; image Google Play thì tải `rootAVD.sh`, patch ramdisk, cold boot, cài Magisk | mở Magisk, bấm **Grant** |
| 8 | Burp | kiểm tra cổng, thử bắt tay TLS trực tiếp (biết invisible proxying bật chưa), tải CA, tính hash | cấu hình listener |
| 9 | CA hệ thống | bind kho CA gộp vào `/system/etc/security/cacerts` (Dart/Flutter, Java ≤13) và APEX (Java 14+) trong namespace zygote + app | - |
| 10 | App | chọn app đã cài / cài từ `apps/` / mở Play Store; nhận diện framework và kiến trúc lib | chọn; bấm Install trên Play Store |
| 11 | frida-server | đúng version client, đúng kiến trúc **app** chạy | - |
| 12 | iptables | DNAT theo UID trong chain `TMM_OUT`, chặn QUIC/IPv6 | - |
| 13 | Hook | spawn → attach → không Frida; đọc log, đếm gói DNAT, chẩn đoán 3 mức | thao tác trong app, xác nhận Burp thấy request |

Giai đoạn 4 và 5 tự bỏ qua khi đã có một thiết bị đang chạy (emulator bật sẵn hoặc máy thật cắm USB).

## Chọn máy ảo

| Loại image | Root | GMS | Play Store | Khi nào chọn |
|---|---|---|---|---|
| **Google APIs** | `adb root` | có | không | **mặc định khuyên dùng**: Firebase, Maps, đăng nhập Google chạy được, khỏi Magisk |
| Google Play | rootAVD + Magisk | có | có | cần cài app từ Play Store |
| AOSP (`default`) | `adb root` | không | không | app không cần GMS |

| API | Android | Ghi chú |
|---|---|---|
| **33** | 13 | khuyên dùng: cert ở `/system/etc/security/cacerts`, không dính APEX |
| 30–32 | 11–12L | app cũ |
| 34–35 | 14–15 | cert trong APEX conscrypt: script xử lý được nhưng thêm một lớp dễ sai |

Kiến trúc image theo máy: máy x86_64 dùng image `x86_64`, máy ARM64 dùng `arm64-v8a`. App chỉ có lib `arm64-v8a` vẫn mở được
trên image x86_64 nhờ lớp dịch ARM, nhưng Frida khó hơn (xem phần *App arm64* trong README).

Giá trị mặc định của menu nằm trong `config.json`: `AvdApi`, `AvdTag`, `AvdDevice`, `AvdRamMb`, `AvdDataSize`.
Muốn tạo thêm máy ảo hoặc đổi máy: `./start.sh avd`.

## Các chế độ

```
./start.sh                 menu
./start.sh auto            13 giai đoạn
./start.sh setup           chỉ dựng môi trường (1-7)
./start.sh avd             chọn / tạo máy ảo
./start.sh resume          sau khi tắt/mở máy ảo
./start.sh check           chỉ kiểm tra
./start.sh learn           hướng dẫn từng bước, bạn tự gõ lệnh ở terminal khác
./start.sh app             chọn / cài app khác
./start.sh hook            chạy hook
./start.sh flutter-scan    tìm pattern libflutter.so
./start.sh patch-apk       patch libflutter.so trong APK (Flutter mà Frida không hook được), cài bản patch
./start.sh unpatch-apk     cài lại bản gốc đã lưu lúc patch
./start.sh clean           gỡ iptables, tắt frida
./start.sh prefetch        tải trước frida-server, rootAVD, script hook
./start.sh antidetect      tự vượt kiểm tra root / máy ảo (quét + ẩn + ghi audit)
./start.sh run             chạy nhanh: --apk --ca --proxy [--script hook.js] [--fresh] [--gpu M] [--headless]
./start.sh run-stop        tắt máy ảo + shim + frida của chế độ chạy nhanh

Tuỳ chọn: --package <id>  --serial <emulator-5554>  -y (tự đồng ý các câu xin phép)  -n (không hỏi gì)
```

`-y` không áp dụng cho điều khoản Android SDK và mật khẩu sudo: hai thứ đó luôn do bạn gõ.

## Frida chạy nền

Khác bản Windows: Frida chạy nền bằng `frida ... -q -t inf -o logs/frida-*.log` (không prompt, chạy mãi). Có màn hình đồ hoạ
thì script mở thêm một cửa sổ terminal `tail -f` log đó; không có thì in lệnh để bạn tự xem. Lệnh đầy đủ lưu ở
`logs/hook-<package>.sh` (bỏ `-q -t inf` nếu muốn có prompt frida). Chạy hook mới sẽ tự dừng frida cũ.

## Tắt máy, mở lại

Cold boot hoặc reboot máy ảo làm mất: **adb root**, frida-server, iptables, CA tạm. Menu báo *"Máy ảo đã khởi động lại"*
(so `boot_id`), chọn **3. Resume** để script làm lại từng thứ. Máy ảo chưa bật thì giai đoạn 6 bật lại AVD đã chọn.

Tắt cả máy Linux thì sau khi mở lại: `./start.sh resume` — nó bật emulator, `adb root`, rồi khôi phục như trên.

## Lỗi thường gặp trên Linux

| Hiện tượng | Nguyên nhân | Cách sửa |
|---|---|---|
| `CPU không báo vmx/svm` | ảo hoá tắt trong BIOS, hoặc Linux chạy trong VM | bật VT-x / SVM; trong VMware/VirtualBox bật nested virtualization |
| `Không có /dev/kvm` | chưa nạp module | `sudo modprobe kvm_intel` (hoặc `kvm_amd`), cài `qemu-kvm` |
| `User không có quyền đọc/ghi /dev/kvm` | chưa vào nhóm kvm | `sudo usermod -aG kvm $USER` rồi đăng nhập lại; dùng ngay: `sudo setfacl -m u:$USER:rw /dev/kvm` |
| `Emulator thiếu thư viện: libpulse.so.0 ...` | distro tối giản | script gợi ý gói apt; distro khác thì cài gói chứa file `.so` đó |
| `ensurepip is not available` | Debian/Ubuntu tách venv | `sudo apt install python3-venv` (script tự hỏi) |
| `Chưa đồng ý điều khoản Android SDK` | bạn gõ `n` hoặc bỏ qua | `./start.sh setup` lại, đọc và gõ `y` |
| Emulator mở rồi tắt ngay | thiếu RAM / GPU | xem `logs/emulator-<tên>.log`; thử `EmulatorArgs` thêm `-gpu swiftshader_indirect` trong `config.json` |
| Không mở được cửa sổ log frida | không có màn hình / không có terminal quen | dùng `tail -f logs/frida-*.log`, hoặc đặt `"HookTerminal": false` |

Các lỗi về Burp, iptables, Flutter, app arm64, patch-apk: xem [LOI_THUONG_GAP.md](LOI_THUONG_GAP.md) (giống bản Windows).

## Màn hình chính

`./start.sh` mở màn hình chính giống bản Windows (xem README, mục *Màn hình chính*): bảng trạng thái 12 giai đoạn,
dòng ĐỀ XUẤT (Enter để chạy), menu theo nhóm, `?số` / `s số` / `e` / `h` / `g` / `r` để xem giải thích.

## patch-apk

Giống bản Windows (xem phần *patch-apk* trong README): menu **12. Patch-apk** / **13. Unpatch-apk**, hoặc trả lời `y` khi
giai đoạn hook đề nghị. Java lấy từ `jbr` của Android Studio (giai đoạn 2), `apksigner.jar` lấy từ
`~/Android/Sdk/build-tools/<ver>/lib/`; thiếu thì script cài `build-tools;35.0.0` bằng sdkmanager. Lệnh làm tay:

```bash
python3 helpers/patch_apk.py --abi arm64-v8a --out work/patched \
  --java ~/android-studio/jbr/bin/java --keytool ~/android-studio/jbr/bin/keytool \
  --apksigner ~/Android/Sdk/build-tools/35.0.0/lib/apksigner.jar \
  --keystore tools/tmm-patch.keystore --extra hooks/flutter/extra-patterns.json work/apps/<PKG>/original-*/*.apk
adb uninstall <PKG>                                   # MẤT dữ liệu app
adb install-multiple -g --abi arm64-v8a work/patched/*.apk
```

## Làm tay toàn bộ (không dùng script)

```bash
# Java: dùng Java trong Android Studio
tar -xzf ~/Downloads/android-studio-*-linux.tar.gz -C ~
export JAVA_HOME=~/android-studio/jbr

# SDK
mkdir -p ~/Android/Sdk/cmdline-tools && cd /tmp
curl -LO https://dl.google.com/android/repository/commandlinetools-linux-<BUILD>_latest.zip
unzip commandlinetools-linux-*_latest.zip && mv cmdline-tools ~/Android/Sdk/cmdline-tools/latest
export ANDROID_HOME=~/Android/Sdk
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
sdkmanager --licenses
sdkmanager "platform-tools" "emulator" "platforms;android-33" "system-images;android-33;google_apis;x86_64"

# KVM
grep -cE 'vmx|svm' /proc/cpuinfo
sudo usermod -aG kvm $USER          # rồi đăng nhập lại
emulator -accel-check

# Máy ảo
echo no | avdmanager create avd -n TMM_API33 -k "system-images;android-33;google_apis;x86_64" -d pixel_5
emulator -avd TMM_API33 -no-boot-anim &
adb wait-for-device && adb root
```

Phần sau (Burp, cert, app, frida-server, iptables, hook) giống [HUONG_DAN_THU_CONG.md](HUONG_DAN_THU_CONG.md), chỉ khác
cú pháp shell. Lệnh root nhiều câu thì viết vào file `.sh`, `adb push` lên rồi chạy `adb shell "su -c 'sh /data/local/tmp/x.sh'"`
(image Google APIs đã `adb root` thì `adb shell sh /data/local/tmp/x.sh`). Gõ `adb shell su -c "a; b"` trên bash cũng dính bẫy
giống PowerShell: adb ghép các tham số lại rồi gửi đi, nên `b` chạy bằng user shell.
