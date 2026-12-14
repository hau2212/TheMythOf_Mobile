# Chống phát hiện root / máy ảo (Anti-detect)

Giai đoạn này giúp app **không nhận ra** máy đang chạy là máy ảo đã root, để bắt được HTTPS
trong lúc kiểm thử **có uỷ quyền** (OWASP MASTG, MASVS-RESILIENCE). App bản production gửi traffic
ra **server thật**, nên chỉ chạy trên app trong phạm vi bạn được phép test.

## Chạy

- Windows: `Start.cmd` → **12. Anti-detect** (hoặc `.\mobile.ps1 antidetect`)
- Linux: `./start.sh` → **14. Anti-detect** (hoặc `./start.sh antidetect`)

Nên chạy **sau** giai đoạn redirect và **cùng** hook unpinning. Script tự chọn app đang chọn.

## Nó tự làm gì (3 bước)

1. **detect** — kéo APK về `work/apps/<app>/`, quét xem app dùng gì để phát hiện:
   - RootBeer, freeRASP/Talsec, Play Integrity, SafetyNet
   - RASP thương mại: Promon SHIELD, Appdome, LIAPP, AppSealing, DexGuard, Arxan, Zimperium, Verimatrix
   - package Dart (app Flutter): `safe_device`, `flutter_jailbreak_detection`, `freerasp`...
   - chuỗi/so kiểm tra su, magisk, qemu, frida, adb_enabled
   - đọc prop thiết bị + ABI để biết app có chạy qua lớp dịch ARM không

   Rồi tự xếp **mức** (`tier`):
   - `java_only`: chỉ kiểm tra ở tầng Java → Magisk hide + Frida thường đủ.
   - `native_rasp`: kiểm tra chủ yếu trong `.so` (freeRASP core, Promon...) → Frida bản máy ảo
     khó/không hook; cần **điện thoại thật arm64** hoặc xin build không RASP.
   - có Play Integrity → **server** quyết định, máy ảo không bao giờ đạt; xin FRT whitelist thiết bị
     hoặc build tắt kiểm tra.

2. **harden** — ẩn root + máy ảo ở phía thiết bị:
   - đặt script `resetprop` (đổi `ro.product.*`, `ro.build.tags=release-keys`, `ro.debuggable=0`,
     `verifiedbootstate=green`...) vào `/data/adb/service.d/tmm-antidetect.sh` → **giữ qua reboot**.
     KHÔNG đụng `ro.kernel.qemu`/`ro.hardware` vì đổi là máy ảo hỏng.
   - thêm app vào **Magisk DenyList** nếu có `magisk --denylist`.
   - nạp `hooks/antidetect/tmm-antidetect.js` vào `hooks/custom/` để **tự chạy cùng** script unpinning.

   Để ẩn kỹ hơn, nên bật trong Magisk: **Zygisk** + module **Shamiko** (hoặc ZygiskNext 1.3+/
   Zygisk-Assistant), để **Enforce DenyList = tắt**, và **Hide the Magisk app**. Script không tự cài
   module Magisk được (phải làm trong app Magisk), nên phần này là của bạn.

3. **verify** — mở app, chạy Frida với `tmm-antidetect.js` (+ unpin), đọc log Frida và logcat,
   rồi **chấm điểm** (`verdict`): `bypassed_java_checks`, `still_detected`, `app_crash`, `no_signal`,
   kèm gợi ý bước tiếp.

`tmm-antidetect.js` can thiệp được ở tầng **Java/Kotlin** và **MethodChannel của Flutter**
(File, Runtime.exec, PackageManager, SystemProperties, Build, Telephony, Settings, RootBeer, callback
Talsec, kết quả bool của MethodChannel). Kiểm tra nằm trong **thư viện native** thì Frida bản máy ảo
không thấy — script ghi rõ giới hạn này vào audit.

## File audit (để Claude đọc khi thất bại)

Mỗi lần chạy ghi `work/antidetect/<app>/audit-<thời-gian>.json` và `audit-latest.json`.
Định dạng JSON (`"schema":"tmm-antidetect/1"`), tối ưu cho máy đọc, gồm: thư viện phát hiện tìm thấy,
prop thiết bị, ABI/lớp dịch, các bước harden đã làm, từng kiểm tra Frida bắt được (`detect`/`channel`),
dấu hiệu trong logcat, `verdict` và `next`. **Khi vượt không được, gửi file này** — người hay Claude đọc
là biết app kiểm tra gì, đã thử gì, hỏng ở đâu, không cần quan tâm ngôn ngữ.

## Workspace: giữ cấu hình khi cài lại máy ảo

Mọi cấu hình theo app nằm ở `work/antidetect/<app>/` (profile.json, props service, audit) — **ngoài máy ảo**.
Xoá và cài lại máy ảo thì phần này **còn nguyên**. Chỉ cần gắn máy ảo mới vào rồi chạy:

- Windows: `.\mobile.ps1 antidetect` (hoặc riêng bước) — hiện menu gọi `all`; để chỉ áp lại cấu hình
  đã lưu dùng `python helpers\antidetect.py reattach --adb <adb> --serial <s> --package <pkg> --root magisk --tmm-root .`
- Linux: tương tự với `./helpers/antidetect.py reattach ...`

`reattach` đặt lại script resetprop vào service.d và nạp lại hook cho app đã có profile.

### Về snapshot máy ảo (đã cân nhắc, tạm không tự động hoá)

AVD snapshot của Android Emulator **lưu được cả trạng thái đã root + đã cấu hình**, nhưng:
- cần `emulator -no-snapshot-load` lần đầu để Magisk/Zygisk nạp đúng, rồi mới lưu snapshot;
- snapshot nặng (vài GB), dễ hỏng khi đổi cấu hình AVD hoặc nâng cấp emulator;
- khoá AVD, không chạy song song nhiều phiên được.

Vì ba lý do đó, bộ script **không tự tạo/khôi phục snapshot** (dễ gây hỏng máy ảo im lặng).
Cách bền hơn là workspace ở trên: cấu hình theo app lưu ngoài máy ảo, cài lại máy ảo xong `reattach` là xong.
Nếu bạn vẫn muốn snapshot, làm tay: `Tools > AVD Manager` hoặc `emulator -snapshot <tên>` sau khi harden xong.

## Giới hạn (ghi vào báo cáo)

- Chỉ chặn kiểm tra ở tầng Java/Kotlin/Flutter. RASP native, Play Integrity (server-side),
  anti-tamper chữ ký thì cần điện thoại thật arm64 hoặc phối hợp với FRT.
- Can thiệp cơ chế chống phát hiện là kỹ thuật kiểm thử MASVS-RESILIENCE — ghi rõ trong báo cáo
  là đã test với các cơ chế này bị vô hiệu hoá.
