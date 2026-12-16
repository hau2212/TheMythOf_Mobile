# Lỗi thường gặp

Chạy `.\mobile.ps1 check` để xem giai đoạn nào đang FAIL. Chi tiết lệnh và output nằm trong `logs\session-*.log`.

## Xác định traffic đang tắc ở mức nào

| Mức | Xem ở đâu | Đạt khi |
|---|---|---|
| 1. Bị ép sang Burp | `iptables -t nat -L TMM_OUT -v -n -x` (script in "đã chuyển N gói") | pkts của dòng DNAT tăng khi dùng app |
| 2. Tới được Burp | Burp > Dashboard > Event log | có kết nối tới host của app, không có lỗi TLS |
| 3. Giải mã được | Burp > Proxy > HTTP history | đọc được request/response |

## Bảng lỗi

| Hiện tượng | Nguyên nhân | Cách sửa |
|---|---|---|
| DNAT pkts = 0 | UID đổi do cài lại app, máy ảo reboot, hoặc app giữ kết nối cũ | `resume`, rồi `hook` (script tự force-stop app) |
| `Chain TMM_OUT (0 references)` | chain có rule nhưng không có gì nhảy vào | `resume`, hoặc `adb shell su -c "iptables -w -t nat -A OUTPUT -j TMM_OUT"` |
| DNAT = 0 mà TMM_FLT6 tăng | app đi IPv6 rồi bị REJECT, không lùi về IPv4 | bỏ chặn để kiểm chứng: `ip6tables -w -F TMM_FLT6`; muốn ép IPv4 thì tắt IPv6 ở máy ảo |
| DNAT = 0 mà TMM_FLT tăng | app đi QUIC/HTTP3 và bị chặn, không lùi về TCP | bỏ chặn: `iptables -w -F TMM_FLT`, rồi tìm cách tắt HTTP/3 phía app |
| `Permission denied (you must be root)` ở nửa sau lệnh | PowerShell bỏ dấu `"`, phần sau `;` hoặc `\|\|` chạy bằng user shell | mỗi lệnh root một lần gọi adb, hoặc `adb shell "su -c 'lenh'"`, hoặc đẩy file `.sh` lên chạy |
| `dlopen failed: ... is for EM_AARCH64 (183) instead of EM_X86_64 (62)` | app dùng lib arm64 trên máy x86_64, Frida spawn ở chế độ x86_64 | script tự đổi frida-server sang arm64, rồi attach, rồi chế độ không Frida |
| App crash cả khi mở bình thường, sau khi chạy Frida | thư mục lib đã giải nén còn kẹt trạng thái sai | `adb shell su -c "rm -rf /data/data/<PKG>/app_lib"` rồi mở lại (script tự làm) |
| Hook báo `nohook` | app ở chế độ không Frida | bình thường nếu Burp vẫn đọc được. App Flutter: chạy patch-apk. App Java có pin: máy thật arm64 / APK đúng kiến trúc |
| Burp Event log: `violates HTTP protocol` | chưa bật invisible proxying | Burp > listener > Request handling > Support invisible proxying |
| Burp Event log: `certificate_unknown` / `Remote host terminated the handshake` | app từ chối CA: hook chưa patch, hoặc CA chưa vào system store | xem log frida; với Flutter chạy `flutter-scan` |
| Frida: `ssl_verify_peer_cert could not be located` | pattern không khớp bản libflutter.so | menu 7 (`flutter-scan`) |
| Frida: `Flutter library not found` | app chưa nạp Flutter, không phải Flutter, hoặc chạy qua lớp dịch ARM | kiểm tra framework/ABI ở giai đoạn 6 |
| App báo lỗi ngay lúc mở (vd `-6 Lỗi kiểm tra phân quyền`) | request đầu tiên chạy trước khi hook xong | **không tắt app**, đăng xuất rồi đăng nhập lại |
| `frida-ps` lỗi / `unable to connect` | frida-server chết hoặc lệch version | `resume` (giai đoạn 7 tự thay đúng bản) |
| Chrome trên máy ảo: `ERR_PROXY_CONNECTION_FAILED` | proxy hệ thống cũ trỏ vào Burp đang tắt | `adb shell settings put global http_proxy :0` (script tự gỡ ở giai đoạn 8) |
| `su: not found` / không có popup Grant | Magisk chưa xong Additional Setup | mở app Magisk, bấm OK, chờ reboot |
| `adbd cannot run as root in production builds` | image Google Play | để script root bằng rootAVD, hoặc dùng image Google APIs |
| rootAVD báo lỗi trên Windows | chạy trong PowerShell, hoặc AVD chưa bật | script đã gọi qua `cmd.exe`; bật AVD trước rồi chạy lại |
| `Unauthorized` trong `adb devices` | chưa chấp nhận RSA key | bấm Allow trên máy |
| Script không chạy: `running scripts is disabled` | Execution Policy | dùng `Start.cmd` (đã có `-ExecutionPolicy Bypass`) |
| Chữ tiếng Việt bị lỗi font | console cũ | dùng Windows Terminal; `Start.cmd` đã đặt `chcp 65001` |
| App Flutter chỉ có thư viện arm64 | emulator x86_64 chạy app qua lớp dịch ARM | patch-apk (menu 10 Windows / 12 Linux), hoặc bản APK có x86_64, hoặc máy thật |
| Có `lib/x86_64/` mà app Flutter vẫn crash khi mở | thư mục đó chỉ có lib plugin, không có `libflutter.so`; Android vẫn chọn x86_64 | giai đoạn app tự cài đè `--abi arm64-v8a`; rồi patch-apk |
| `frida-server X khác client Y` lặp mãi dù chọn `a` | bản cũ: máy ảo còn file `frida-server-<arch>` version cũ, script chỉ đổi symlink; hoặc file đã thay mà tiến trình cũ vẫn chạy | đã sửa: bước 7 kiểm kê mọi file `frida-server*` / `fsNNNNN` (so sha256 với file trên máy tính) và mọi tiến trình đang chạy, dừng + xoá hết bản lệch, đẩy đúng version rồi kiểm tra lại, in bảng máy tính / máy ảo khi vẫn lệch. Làm tay: `adb shell su -c "pkill -f frida-server; rm -f /data/local/tmp/frida-server*"` rồi chọn `a`; hoặc hạ frida máy tính: `pip install "frida==<bản máy ảo>" frida-tools` + đặt `FridaVersion` trong config.json |
| `Chưa có frida trong tools\venv` lặp mãi dù chọn `a`, pip báo `Requirement already satisfied` | bản cũ: frida đã cài nhưng `frida.exe` không chạy, thường do chép / đổi tên thư mục toolkit (frida.exe vẫn trỏ `python.exe` ở đường dẫn cũ: *Fatal error in launcher*), hoặc antivirus xoá file của frida | đã sửa: script báo đúng lỗi và tự xử lý (cài lại frida-tools để tạo lại frida.exe / tải lại frida / xoá và tạo lại venv). Làm tay: xoá thư mục `tools\venv` rồi chạy lại |
| patch-apk: `Thiếu apksigner.jar` | chưa cài Android SDK Build-Tools | SDK Manager > SDK Tools > Android SDK Build-Tools (script tự hỏi cài bằng sdkmanager) |
| patch-apk: `Khong tim duoc ssl_verify_peer_cert` | bản libflutter.so lạ | gửi file `libflutter.so` (trong `work/apps/<pkg>/`) để thêm pattern |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | cài bản patch đè bản gốc (khác chữ ký) | phải `adb uninstall <PKG>` trước (script tự làm, có hỏi) |
| `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | APK chưa ký / ký thiếu split | ký lại **tất cả** APK cùng một khoá; script cài lại bản gốc nếu cài bản patch lỗi |
| App Flutter arm64 crash ngay khi mở dù đã cài `--abi arm64-v8a`: `Fatal signal 11 (SIGSEGV)` ở `<anonymous:...>` ngay sau `Using the Impeller rendering backend` | Impeller chạy qua lớp dịch ARM (`ndk_translation`) bị lỗi | patch-apk, trả lời `y` ở câu **Tắt Impeller**. Vẫn crash: cập nhật Emulator + system image, thử API 35/36; cuối cùng là APK có lib x86_64 hoặc máy thật arm64 |
| Bản patch mở ra tự thoát / báo bị sửa đổi | app có anti-tamper / kiểm tra chữ ký | unpatch-apk về bản gốc; cần bypass kiểm tra chữ ký (ngoài phạm vi script) hoặc máy thật arm64 |
| Bản patch: Burp vẫn báo lỗi TLS ở vài host | request đó đi qua Java (Firebase, WebView), không qua Dart | kiểm tra CA Burp trong system store (giai đoạn cert); pin Java thì cần hook Java |

## Sau khi tắt/mở máy ảo

- **Quick boot** khôi phục cả RAM, nên frida-server, iptables và CA tạm thường vẫn còn.
- **Cold boot** thì mất 3 thứ đó. Script so `boot_id` để báo cho bạn, sau đó chạy `resume`.
- **Cài lại app** thì UID đổi: `resume` phát hiện ra *"đang DNAT UID cũ"* và tạo lại rule.
