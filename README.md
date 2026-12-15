# TheMythOf_Mobile

Bộ script PowerShell cho Windows để **bắt và đọc HTTPS của app Android (kể cả Flutter) bằng Burp Suite** trên emulator Android Studio.
Script tự kiểm tra, tự tải những gì còn thiếu, dừng lại ở bước cần bạn làm tay và kiểm tra lại sau khi bạn làm xong.
Lệnh nào script cũng in ra màn hình, nên bạn học được cách tự làm từng bước.

> Chỉ dùng cho app bạn được phép kiểm thử (lab, app của mình, dự án pentest có ủy quyền).

## Xem nhanh

[![Toolkit làm gì: app trên máy ảo, iptables, Burp, server; CA hệ thống cho Java, Frida hoặc patch-apk cho Flutter](docs/img/guide-flow.png)](https://hau2212.github.io/TheMythOf_Mobile/)

**Trang hướng dẫn tương tác** (bấm từng khối, từng giai đoạn, chọn tình huống để biết nên chạy gì):
[https://hau2212.github.io/TheMythOf_Mobile/](https://hau2212.github.io/TheMythOf_Mobile/) · bản dự phòng: [raw.githack](https://raw.githack.com/hau2212/TheMythOf_Mobile/main/docs/guide.html) · offline: `docs/guide.html` (hoặc gõ `g` trong script).

<details>
<summary><b>Các giai đoạn script chạy</b></summary>

![9 giai đoạn: công cụ, máy ảo, root, Burp, CA, app, frida-server, iptables, mở app](docs/img/guide-stages.png)
</details>

<details>
<summary><b>Gặp lỗi: chọn tình huống để biết nguyên nhân và cách sửa</b></summary>

![Bảng tình huống: Burp không thấy request, lỗi TLS, app crash, Frida lỗi, bắt cập nhật...](docs/img/guide-troubleshoot.png)
</details>

<details>
<summary><b>App Flutter: Frida hay patch-apk?</b></summary>

![Sơ đồ quyết định cho app Flutter](docs/img/guide-flutter.png)
</details>

Có hai bản, dùng chung `config.json`, `hooks/`, `helpers/`, `apps/`:

| | Windows | Linux |
|---|---|---|
| Chạy | `Start.cmd` | `./start.sh` |
| Viết bằng | PowerShell 5.1 | Python 3 (chỉ thư viện chuẩn) |
| Giả định | đã có Android Studio + AVD | **máy mới tinh**: script tự dựng Java, Android SDK, KVM, system image, AVD |
| Tài liệu | phần dưới đây | [docs/LINUX.md](docs/LINUX.md) |

## Màn hình chính (tương tác)

Mở `Start.cmd` (hoặc `./start.sh`) là vào màn hình chính:

- **Bảng trạng thái**: kiểm tra nhanh từng giai đoạn (công cụ, máy ảo, root, Burp, CA, app, frida-server, iptables),
  chỉ kiểm tra chứ không sửa. Mỗi dòng ghi OK / XX / chờ và lý do.
- **ĐỀ XUẤT**: script đọc bảng trạng thái và nói bước tiếp theo nên làm, kèm lý do. Bấm **Enter** là chạy luôn.
- **Menu theo nhóm**: Chạy / App / Kiểm tra-học / Dọn-chuẩn bị, mỗi mục có một dòng mô tả.
- Phím giải thích:

| Gõ | Xem |
|---|---|
| `?10` | mục 10 làm gì, khi nào dùng, bạn cần làm gì |
| `s3` | giai đoạn 3 là gì, vì sao cần, script tự làm gì, lệnh vừa dùng để kiểm tra |
| `e` | sơ đồ luồng traffic và thứ tự các giai đoạn |
| `h` | gặp lỗi: chọn triệu chứng, xem nguyên nhân, cách kiểm tra, cách sửa, chạy luôn bước sửa (app crash: script mở thử app và đọc logcat đoán lý do) |
| `g` | mở trang hướng dẫn `docs/guide.html` trong trình duyệt |
| `r` | kiểm tra lại trạng thái |

Toàn bộ chữ giải thích nằm ở `docs/help.json`, dùng chung cho bản Windows, bản Linux và trang `docs/guide.html`.
Sửa nội dung ở đó rồi chạy `python helpers/build_guide.py` để cập nhật trang hướng dẫn.

## Chạy nhanh: chỉ cần APK + CA + proxy

Không muốn đi từng giai đoạn? Đưa 3 thứ, script làm hết phần còn lại trên một máy ảo **riêng** (Android 16, API 36):

```
Windows:  Start.cmd run -Apk "apps\Long Chill v1.2.5 (43).apk" -Ca burp.der -Proxy http://127.0.0.1:8080
Linux:    ./start.sh run --apk "apps/Long Chill v1.2.5 (43).apk" --ca burp.der --proxy http://127.0.0.1:8080
          (hoặc menu: Windows 13 / Linux 15 "Chạy nhanh"; thiếu tham số thì script hỏi, Enter ở CA = tải từ Burp)
```

| Bước | Script làm gì |
|---|---|
| 1. Đọc APK (`helpers/apk_info.py`) | chọn kiến trúc có **đủ** lib: `x86_64` chạy thẳng, không thì `arm64-v8a` chạy qua lớp dịch ARM của máy ảo; nhận `.apk`, `.apks`, `.xapk`, thư mục split |
| 2. SDK + máy ảo | tải cmdline-tools, platform-tools, emulator, image `android-36;google_apis;x86_64` (hỏi điều khoản SDK một lần), tạo AVD `TMM_Lab_API36` (giữ dữ liệu giữa các lần; `-Fresh`/`--fresh` để xoá sạch) |
| 3. Burp + shim (`helpers/sni_shim.py`) | emulator chạy với `-http-proxy` trỏ vào shim; shim đọc SNI rồi gửi `CONNECT host:port` cho Burp. **Mọi** kết nối TCP của máy ảo qua Burp, không cần iptables, Burp để chế độ thường |
| 4. CA (`helpers/device_ca.sh`) | `adb root`, bind CA Burp vào `/system/etc/security/cacerts` (Dart/Flutter đọc chỗ này) **và** `/apex/com.android.conscrypt/cacerts` (Java Android 14+), trong namespace của zygote và mọi app |
| 5. App + Frida | cài đúng `--abi`, `setenforce 0`, frida-server tên ngẫu nhiên ở cổng `27142` (đã `adb forward`), mở app; có `-Script hook.js` / `--script hook.js` thì mở qua Frida |
| 6. Kiểm tra | app tự tắt thì đọc logcat đoán lý do (lớp dịch ARM, thiếu lib, Java crash...) |

Xong việc: gõ `x` ở cuối, hoặc `Start.cmd run-stop` / `./start.sh run-stop`. Log từng kết nối qua shim: `logs/quick-shim.log`.
App không pin chứng chỉ (kể cả Flutter) là đọc được ngay trong Burp; lỗi TLS ở mọi host của app = app có pin, khi đó
thêm script Frida hoặc dùng patch-apk. Lib arm64 chạy qua lớp dịch thì Frida chỉ hook được tầng Java.

## Dùng nhanh (Windows)

1. Tải repo về (Code > Download ZIP), giải nén ra một thư mục, ví dụ `C:\TheMythOf_Mobile`.
2. Mở **Burp Suite**. Bật listener cổng `8080` và tick **Support invisible proxying** (script sẽ kiểm tra giúp).
3. Double-click **`Start.cmd`**, xem bảng trạng thái và dòng **ĐỀ XUẤT**, bấm Enter (lần đầu thường là **1. Auto**).

Lần đầu chạy, script tự tải về `tools\`: platform-tools (nếu chưa có adb), Python venv có frida, frida-server đúng version,
rootAVD (nếu cần root) và các script hook. Những lần sau thì dùng lại.

Chỉ có những việc sau là bạn phải làm tay, và script sẽ dừng lại chờ bạn ở đúng bước đó:

| Việc | Khi nào |
|---|---|
| Tạo AVD trong Android Studio | chưa có máy ảo nào |
| Cấu hình listener trong Burp | Burp chưa bật invisible proxying |
| Mở app Magisk, bấm **Grant** cho `su` | vừa root bằng rootAVD |
| Bấm **Install** trên Google Play | chọn cài app từ Play Store |
| Thao tác trong app và xác nhận Burp đã thấy request | bước cuối |

## Các chế độ

```
.\mobile.ps1                 màn hình chính: bảng trạng thái + đề xuất + giải thích (Start.cmd mở cái này)
.\mobile.ps1 auto            chạy 9 giai đoạn từ đầu đến cuối
.\mobile.ps1 resume          sau khi tắt/mở máy ảo: kiểm tra + khôi phục cấu hình bị mất
.\mobile.ps1 check           chỉ kiểm tra, in bảng OK/FAIL, không sửa gì
.\mobile.ps1 learn           mỗi bước: giải thích + in lệnh để bạn tự gõ, Enter để script kiểm tra
.\mobile.ps1 app             chọn / cài app khác (mỗi app có profile riêng)
.\mobile.ps1 hook            chạy Frida vào app đang chọn
.\mobile.ps1 flutter-scan    tự tìm pattern mới khi Flutter báo "could not be located"
.\mobile.ps1 patch-apk       patch libflutter.so trong APK (app Flutter mà Frida không hook được), cài bản patch
.\mobile.ps1 unpatch-apk     cài lại bản gốc đã lưu lúc patch
.\mobile.ps1 antidetect     tự vượt kiểm tra root / máy ảo của app (quét + ẩn + ghi audit)
.\mobile.ps1 clean           gỡ iptables, tắt frida-server, gỡ proxy hệ thống
.\mobile.ps1 prefetch        tải trước mọi công cụ (để dùng khi không có mạng)
.\mobile.ps1 update-hooks    tải lại script hook mới nhất
.\mobile.ps1 run             CHẠY NHANH: -Apk <file> -Ca <burp.der> -Proxy http://127.0.0.1:8080 [-Script hook.js] [-Fresh] [-Headless]
.\mobile.ps1 run-stop        tắt máy ảo + shim của chế độ chạy nhanh

Tuỳ chọn: -Package <id>  -Serial <emulator-5554>  -Yes  -NonInteractive
```

**Trạng thái khi đang chờ:** việc nào lâu hơn vài giây cũng có một dòng tự cập nhật, để biết script vẫn đang chạy:

```
  [#########...............]  38% Tải frida-server-17.6.2-android-x86_64.xz  4.1 MB / 10.8 MB  2.3 MB/s  còn ~00:03
  [##############..........]  60% Tải + cài 1 gói SDK  01:12  (Downloading x86_64-36_r07.zip)
  [ / ] Đợi emulator-5584 khởi động - Android đang khởi động  00:42 / tối đa 06:00
  [ | ] Cài app (182.4 MB)  00:09
```

Có thanh `%` khi biết tổng (tải file, giải nén, sdkmanager, đếm ngược), còn lại là vòng quay + thời gian đã chờ.
Output chuyển sang file (không phải cửa sổ console) thì in một dòng mỗi 15 giây. Viết thêm bước mới: dùng
`Get-Download` / `Wait-Until` / `Wait-Countdown` / `Invoke-Native -Status` (Windows) hoặc
`C.download` / `C.wait_until` / `C.countdown` / `C.run(status_msg=...)` (Linux) thay cho `Start-Sleep` / `time.sleep`.

Mỗi lần chạy sẽ ghi:
- `logs\session-*.log`: toàn bộ lệnh và output.
- `logs\report-*.md`: bảng kết quả từng giai đoạn kèm **danh sách lệnh đã chạy ở giai đoạn đó**, để bạn tự làm lại bằng tay.
- `logs\hook-<package>.ps1`: lệnh frida đầy đủ, chạy lại được bằng tay.
- `work\tmm_*.sh`: các script đã chạy trên máy ảo (cài CA, iptables...).

## 9 giai đoạn

Giai đoạn nào cũng chạy theo vòng: **kiểm tra → (tự sửa hoặc dừng chờ bạn) → kiểm tra lại**.

| # | Giai đoạn | Script tự làm | Mất khi reboot máy ảo? |
|---|---|---|---|
| 1 | Host: adb, Python, Frida | tải platform-tools, tạo `tools\venv`, `pip install frida frida-tools` (Python thì cài qua winget, hỏi trước) | không |
| 2 | Máy ảo | liệt kê AVD, bật máy ảo, chờ boot, ghi nhớ `boot_id` | - |
| 3 | Root | thử `adb root`; không được thì tải **rootAVD** và patch `ramdisk.img`, cold boot, cài Magisk | không |
| 4 | Burp | kiểm tra cổng, **thử bắt tay TLS trực tiếp** để biết invisible proxying đã bật chưa, tải CA, tính hash `<hash>.0` | - |
| 5 | CA trong system store | bind CA vào `/system/etc/security/cacerts` (Dart/Flutter) và `/apex/com.android.conscrypt/cacerts` (Java 14+), trong namespace zygote + app | **có** |
| 6 | App | chọn app / cài từ `apps\` / mở Play Store; kéo APK về để nhận diện Flutter, React Native, Xamarin, Unity, Java; xác định app chạy bằng lib kiến trúc nào | UID đổi khi cài lại app |
| 7 | frida-server | tải đúng version client và **đúng kiến trúc mà app chạy**, push, chạy bằng root | **có** |
| 8 | iptables | DNAT theo UID sang `10.0.2.2:8080` trong chain riêng `TMM_OUT`, chặn QUIC/IPv6, gỡ proxy hệ thống cũ | **có** |
| 9 | Hook | spawn app bằng frida trong cửa sổ riêng, đọc log, theo dõi bộ đếm DNAT, hỏi bạn Burp đã thấy request chưa, chưa thấy thì chẩn đoán theo 3 mức (kèm bộ đếm chặn QUIC/IPv6) | **có** |

```mermaid
flowchart LR
  A[App trong emulator] -- TCP theo UID --> B[iptables DNAT<br/>10.0.2.2:8080]
  B --> C[Burp listener<br/>invisible proxying]
  A -. Frida hook .-> D[tắt kiểm tra TLS<br/>libflutter.so / Java]
  E[CA Burp trong<br/>system store] -.-> A
```

## Tắt máy, mở lại

Có 2 trường hợp:

- **Quick boot (snapshot)**: máy ảo được khôi phục nguyên trạng thái, nên thường không mất gì. Chạy `check` để chắc chắn.
- **Cold boot / reboot**: frida-server, iptables và CA tạm bị mất. Menu sẽ báo *"Máy ảo đã khởi động lại"* (script so `boot_id`).
  Khi đó chọn **2. Resume**: script kiểm tra từng thứ, làm lại những gì đã mất, rồi hỏi bạn có chạy hook luôn không.

Cài lại app thì UID đổi, `resume` cũng tự phát hiện và sửa rule iptables.

## Nhiều app

- Menu **5. App** liệt kê các app đã cài (kèm UID và framework nếu đã phân tích). Từ đây bạn cũng cài được app từ `apps\` hoặc mở Google Play.
- Mỗi app có `profiles\<package>.json` lưu framework, ABI, loại hook và UID.
- Chọn script hook theo framework:
  - **Flutter**: script của NVISO (tải lúc chạy), chèn thêm pattern trong `hooks\flutter\extra-patterns.json`.
  - **Các loại khác**: bộ script unpinning của HTTP Toolkit (tải lúc chạy), CA của Burp được chèn sẵn vào `config.js`.
  - Script tự viết thì đặt vào `hooks\custom\` (nạp cho mọi app) hoặc `hooks\custom\<package>\` (chỉ nạp cho app đó).

## App arm64 chạy trên emulator x86_64

Nhiều app chỉ build lib cho `arm64-v8a`. Trên emulator x86_64 app vẫn mở được nhờ lớp dịch ARM,
nhưng `frida -f` spawn tiến trình ở chế độ x86_64 nên app crash ngay:

```
dlopen failed: ".../libflutter.so" is for EM_AARCH64 (183) instead of EM_X86_64 (62)
```

Giai đoạn 6 nhận ra việc này (so lib của app với `ro.product.cpu.abi`, không so với `abilist`
vì abilist có liệt kê cả arm64 nhờ lớp dịch). Sau đó script đi theo thang:

1. Dùng **frida-server đúng kiến trúc của app** (arm64) chạy qua lớp dịch. Mỗi bản giữ ở
   `/data/local/tmp/frida-server-<arch>` rồi symlink, nên đổi qua lại giữa các app không phải push lại.
2. Chạy không được thì thử **attach** thay vì spawn (mở app bình thường rồi Frida bám vào).
3. Vẫn không được thì chuyển app sang **chế độ không Frida**: chỉ DNAT + CA Burp trong system store.
   Cách này giải mã được app không pin cert, **kể cả Flutter**: Dart trên Android đọc CA từ
   `/system/etc/security/cacerts`, và giai đoạn cert bind CA Burp vào đó (cùng APEX cho Java) trong namespace
   của zygote và mọi app. Burp báo lỗi TLS ở mọi host của app thì app có pin cert: cần patch-apk / máy thật.
   Lựa chọn này được ghi vào `profiles\<package>.json` (`HookMode: none`) để lần sau khỏi thử lại;
   chọn lại app từ menu **5. App** sẽ đặt về mặc định để thử Frida lần nữa.

Sau mỗi lần spawn hỏng, script tự xoá thư mục lib đã giải nén của app (`/data/data/<pkg>/app_lib`),
nếu không app sẽ crash cả khi mở bình thường.

Vì vậy với **app Flutter chỉ có lib arm64** trên emulator x86_64, Frida và chế độ không Frida đều không đọc được
HTTPS. Script sẽ đề nghị **patch-apk** (phần dưới). Cách khác: **máy Android thật** arm64, hoặc xin bản APK có lib x86_64.

### APK có thư mục `lib/x86_64/` nhưng app vẫn crash

Có thư mục `x86_64` chưa chắc là có bản x86_64 của Flutter. Nhiều bản build chỉ có **lib của plugin** trong `lib/x86_64/`
(sqlite, datastore...), còn `libflutter.so` + `libapp.so` chỉ có trong `lib/arm64-v8a/`. Android thấy `lib/x86_64/` nên chọn
`primaryCpuAbi=x86_64`, rồi Flutter không tìm thấy `libflutter.so` bản x86_64 và crash ngay khi mở, kể cả không có Frida.
Xem bên trong từng thư mục:

```powershell
Get-ChildItem -Recurse lib -Filter *.so | Select-Object @{n='ABI';e={$_.Directory.Name}}, Name, Length | Sort-Object ABI, Name
```

Giai đoạn 6 nhận ra trường hợp này (`LibMismatch`) và đề nghị cài đè với `--abi arm64-v8a` (giữ dữ liệu).
Sau đó app chạy qua lớp dịch ARM, tức là quay về trường hợp ở trên: Frida không hook được, nên dùng patch-apk.

## patch-apk: patch tĩnh libflutter.so

Dùng khi Frida không hook được app Flutter (điển hình: app chỉ có `libflutter.so` arm64 trên emulator x86_64).
Chạy **10. Patch-apk** (`.\mobile.ps1 patch-apk`), hoặc trả lời `y` khi giai đoạn hook đề nghị. Script sẽ:

0. **Mở thử app** (không Frida) 8 giây. App crash thì đọc logcat: crash trong lớp dịch ARM (`ndk_translation` +
   `Fatal signal`) nghĩa là máy ảo không chạy được bản build này, patch cũng không cứu được, script dừng
   (vẫn cho tạo file APK đã patch để cài lên điện thoại thật nếu bạn muốn).
1. Kéo APK của app về, **lưu bản gốc** vào `work\apps\<pkg>\original-<versionCode>\`.
2. `helpers\patch_apk.py` lấy `lib/<abi>/libflutter.so`, tìm hàm `ssl_verify_peer_cert` của BoringSSL
   (pattern NVISO / `extra-patterns.json`, không khớp thì tự lần theo chuỗi `ssl/handshake.cc` như flutter-scan),
   rồi thay đầu hàm bằng `return 0` (= `ssl_verify_ok`):
   arm64 `mov w0, wzr ; ret` (8 byte), x86_64 `xor eax, eax ; ret` (3 byte).
   Flutter khi đó chấp nhận mọi chứng chỉ, kể cả chứng chỉ Burp tự ký.
3. Đóng gói lại từng APK (base + split): bỏ chữ ký cũ, bỏ lib của ABI khác, giữ kiểu nén, căn lề file không nén
   (4 byte, `.so` 16 KB). Ký lại **tất cả** APK bằng cùng một khoá (`tools\tmm-patch.keystore`, tự tạo) bằng `apksigner`
   trong Android SDK Build-Tools, rồi `apksigner verify`.
4. Hỏi bạn rồi mới **gỡ app gốc** (chữ ký khác nên không cài đè được: **mất dữ liệu app**), cài bản patch với `--abi`,
   đặt lại iptables cho UID mới. App đánh dấu `Patched` trong `profiles\<pkg>.json`: không chạy Frida nữa, chỉ cần DNAT.

ABI được chọn: bản đúng kiến trúc máy ảo nếu APK có `libflutter.so` cho nó, không thì `arm64-v8a`.
Hỗ trợ `arm64-v8a` và `x86_64` (chưa hỗ trợ `armeabi-v7a`). Cần Java 17+ (có sẵn trong Android Studio, thư mục `jbr`)
và Build-Tools (thiếu thì script cài `build-tools;35.0.0` bằng sdkmanager hoặc chỉ bạn tick trong SDK Manager).

Về bản gốc: **11. Unpatch-apk** (`.\mobile.ps1 unpatch-apk`), cũng phải gỡ bản patch trước.

**App Flutter crash ngay khi mở qua lớp dịch ARM** (logcat: `Using the Impeller rendering backend` rồi
`Fatal signal 11 (SIGSEGV)` trong vùng `<anonymous:...>`): patch-apk hỏi thêm **Tắt Impeller** (mặc định *có* khi app chạy
qua lớp dịch). Script thêm `<meta-data android:name="io.flutter.embedding.android.EnableImpeller" android:value="false"/>`
vào `AndroidManifest.xml` (sửa thẳng binary XML bằng `helpers\axml.py`), Flutter sẽ vẽ bằng Skia thay Impeller.
Chạy patch-apk lần nữa trên app đã patch thì script patch lại **từ APK gốc đã lưu** và cài đè `-r` (cùng khoá ký, giữ dữ liệu),
dùng để bật/tắt Impeller mà không phải gỡ app.

Giới hạn, nên biết trước:
- **Đây là đóng gói lại (repackaging)**, kỹ thuật chuẩn trong kiểm thử mobile (OWASP MASTG-TECH-0026; reFlutter,
  objection `patchapk` cũng làm vậy). Ghi rõ trong báo cáo là kiểm thử trên bản đã patch, ký lại.
- App có kiểm tra chữ ký / chống sửa đổi (anti-tamper, Play Integrity) có thể tự thoát hoặc từ chối đăng nhập.
- Chỉ bỏ kiểm tra TLS của **Dart**. Request đi qua Java (WebView, Firebase, plugin dùng OkHttp/Cronet) vẫn dùng CA hệ thống
  (giai đoạn 5 đã cài CA Burp vào đó); pin ở tầng Java thì vẫn cần hook Java.
- App Flutter có pin riêng ở tầng Dart (so khớp fingerprint trong `badCertificateCallback`...) thì cần xem thêm.

Làm tay từng lệnh: xem [docs/HUONG_DAN_THU_CONG.md](docs/HUONG_DAN_THU_CONG.md), mục *patch-apk*.

## Flutter báo "ssl_verify_peer_cert could not be located"

Nghĩa là pattern của NVISO không khớp với bản `libflutter.so` của app. Chạy **7. Flutter-scan**:
1. Script lấy `libflutter.so` từ APK và thử mọi pattern (in ra pattern nào khớp, khớp bao nhiêu lần).
2. Nếu không pattern nào khớp và lib là **x86_64** hoặc **arm64**, `helpers\flutter_scan.py` tự tìm `ssl_verify_peer_cert`. Nó lần theo chuỗi `ssl/handshake.cc`
   kết hợp mã lỗi `SSL_R_SERVER_CERT_CHANGED` / `SSL_R_CERTIFICATE_VERIFY_FAILED`, rồi dùng bảng `.eh_frame_hdr` để tìm đầu hàm.
   Sau đó nó sinh một pattern chỉ khớp đúng 1 chỗ và ghi vào `extra-patterns.json`.
   Cách này đã thử trên 14 mẫu x64 của NVISO và trên lib Dart 3.13.7: lần nào cũng ra đúng hàm.
3. Chạy lại hook.

Lib **arm64** cũng tự tìm được: lần theo các hàm phụ báo lỗi (machine outliner) và mã lỗi `0x111` (SERVER_CERT_CHANGED).
Lib `armeabi-v7a` thì chỉ kiểm tra được pattern có sẵn.

## Cấu hình (`config.json`)

| Khoá | Mặc định | Ý nghĩa |
|---|---|---|
| `ProxyHostFromDevice` | `10.0.2.2` | địa chỉ máy host nhìn từ máy ảo (máy thật: IP LAN của PC; Genymotion: `10.0.3.2`) |
| `BurpHost` / `ProxyPort` | `127.0.0.1` / `8080` | Burp trên máy host |
| `FridaVersion` | `""` | rỗng = bản mới nhất trên pip; ghi cố định, ví dụ `"17.27.0"` |
| `BlockQuic` / `BlockIPv6` | `true` | chặn UDP và IPv6 của app để ép app về IPv4 TCP |
| `HookWaitSec` / `TrafficWaitSec` | `90` | thời gian chờ log frida / chờ bộ đếm DNAT |
| `FlutterAlsoJavaHooks` | `false` | app Flutter thì nạp thêm script unpinning Java |

## Cấu trúc thư mục

```
start.sh, linux/             bản Linux (linux/mobile.py + linux/tmm/*.py)
Start.cmd, mobile.ps1        bản Windows: menu + lệnh
config.json                  cấu hình
lib\                         Common, Device (adb/root/rootAVD), Burp (CA), App, Frida, Redirect (iptables), Patch (patch-apk), Quick (chạy nhanh), Stages
helpers\flutter_scan.py      kiểm tra/tìm pattern libflutter.so (chỉ dùng thư viện chuẩn Python)
helpers\patch_apk.py         patch-apk: patch libflutter.so, đóng gói + ký lại APK (dùng chung Windows/Linux)
helpers\axml.py              sửa AndroidManifest.xml dạng binary (thêm/sửa meta-data, vd tắt Impeller)
helpers\apk_info.py          chạy nhanh: đọc APK/split, chọn ABI đủ lib, package + version
helpers\sni_shim.py          chạy nhanh: proxy nhỏ đọc SNI, CONNECT tới Burp bằng tên miền
helpers\device_ca.sh         chạy trên máy ảo: bind CA vào /system/etc/security/cacerts + APEX (zygote + app)
hooks\flutter\extra-patterns.json   pattern Flutter bổ sung
hooks\custom\                script Frida của bạn
apps\                        thả .apk/.apks/.xapk vào đây
docs\                        hướng dẫn làm tay + lỗi thường gặp
tools\ logs\ work\ profiles\ state.json   sinh ra khi chạy (không commit)
```

## Tài liệu

- [docs/HUONG_DAN_THU_CONG.md](docs/HUONG_DAN_THU_CONG.md): làm toàn bộ bằng tay, không cần script (có phần bẫy quoting của PowerShell và phần app arm64).
- [docs/LOI_THUONG_GAP.md](docs/LOI_THUONG_GAP.md): bảng lỗi, nguyên nhân và cách sửa.
- [docs/CHONG_PHAT_HIEN.md](docs/CHONG_PHAT_HIEN.md): vượt kiểm tra root / máy ảo (anti-detect), file audit, workspace giữ cấu hình qua lần cài lại máy ảo.
- [docs/LINUX.md](docs/LINUX.md): bản Linux — dựng môi trường từ con số 0, chọn máy ảo, lỗi riêng của Linux (KVM, venv...).

## Ghi công

Các công cụ dưới đây được tải lúc chạy, không đóng gói sẵn trong repo, nên vẫn theo license của từng dự án:

- [Frida](https://frida.re)
- [rootAVD](https://gitlab.com/newbit/rootAVD) (newbit) và [Magisk](https://github.com/topjohnwu/Magisk)
- [disable-flutter-tls-verification](https://github.com/NVISOsecurity/disable-flutter-tls-verification) (NVISO)
- [frida-interception-and-unpinning](https://github.com/httptoolkit/frida-interception-and-unpinning) (HTTP Toolkit, AGPL-3.0). Cách inject CA cho Android 14 cũng theo bài viết của HTTP Toolkit.
