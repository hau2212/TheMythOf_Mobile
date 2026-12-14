/*
 * tmm-antidetect.js  (TheMythOf_Mobile)
 *
 * Giai doan chong phat hien (root / may ao / ADB / Frida) o tang Java/Kotlin
 * va qua MethodChannel cua Flutter. Dung cho kiem thu CO UY QUYEN
 * (OWASP MASTG MASVS-RESILIENCE: TEST-0325/0045 root, 0049 emulator,
 *  0046 anti-debug, 0341 hook).
 *
 * Nap tu dong cung script unpinning: dat file nay trong hooks/custom/ hoac
 * chay:  frida -U -f <pkg> -l hooks/antidetect/tmm-antidetect.js -l <unpin>.js
 *
 * MOI lan app kiem tra mot thu, script in mot dong AUDIT dang JSON:
 *     [TMM-AD] {"ev":"detect",...}
 * helpers/antidetect.py doc cac dong nay, gop vao file audit de Claude doc lai
 * khi that bai. Khong can doc output bang mat.
 *
 * GIOI HAN (ghi ro trong audit): chi can thiep duoc kiem tra o tang Java/Kotlin
 * va MethodChannel. Kiem tra nam trong thu vien native (freeRASP core, Promon,
 * Appdome...) chay qua lop dich ARM tren may ao x86_64 thi Frida ban may KHONG
 * thay -> can dien thoai that arm64. Script tu ghi nhan dieu nay vao audit.
 */
'use strict';

var CFG = {
  spoofBuild: true,
  model: 'Pixel 7', brand: 'google', manufacturer: 'Google',
  device: 'panther', product: 'panther', board: 'panther',
  fingerprint: '',              // adb shell getprop ro.build.fingerprint (may that)
  operator: 'Viettel',
  logChannels: true
};

var ROOT_PATHS = /(\/su$|\/su\/|magisk|supersu|superuser|busybox|daemonsu|\/xbin\/|\/sbin\/su|re\.frida|frida|\/data\/adb|zygisk|lsposed|xposed|substrate)/i;
var EMU_PATHS = /(qemu|goldfish|ranchu|genyd|vbox|nox|ttvm|bluestacks|bignox|android_x86|\/dev\/socket\/(genyd|baseband_genyd)|libc_malloc_debug_qemu|gps_emul)/i;
var ROOT_PKGS = /^(com\.topjohnwu\.magisk|io\.github\.huskydg\.magisk|eu\.chainfire\.supersu|com\.noshufou\.android\.su(\.elite)?|com\.koushikdutta\.superuser|com\.thirdparty\.superuser|com\.yellowes\.su|com\.kingroot\.kinguser|com\.kingo\.root|de\.robv\.android\.xposed\.installer|org\.lsposed\.manager|com\.saurik\.substrate|me\.weishu\.kernelsu|re\.frida\.server)$/;
var EMU_PROPS = /^(ro\.kernel\.qemu.*|ro\.boot\.qemu.*|qemu\..*|init\.svc\.qemu.*|ro\.kernel\.android\.qemud|init\.svc\.goldfish.*|ro\.hardware\.(audio\.primary|gralloc)|ro\.product\.cpu\.abilist.*x86.*)$/;

var seen = {};
function audit(ev, api, arg, action) {
  var rec = { ev: ev, api: api };
  if (arg !== undefined && arg !== null) rec.arg = String(arg).slice(0, 160);
  if (action) rec.action = action;
  var k = ev + api + (rec.arg || '') + (action || '');
  if (seen[k]) return;
  seen[k] = 1;
  try { console.log('[TMM-AD] ' + JSON.stringify(rec)); } catch (e) {}
}
function note(msg) { audit('note', msg); }
function hook(fn) { try { fn(); } catch (e) {} }

Java.perform(function () {
  var JString = Java.use('java.lang.String');
  note('loaded');

  // 1. File.exists / canRead / canExecute voi duong dan su, magisk, qemu, frida
  hook(function () {
    var File = Java.use('java.io.File');
    ['exists', 'canRead', 'canExecute', 'isFile', 'isDirectory'].forEach(function (m) {
      File[m].implementation = function () {
        var p = this.getAbsolutePath();
        if (ROOT_PATHS.test(p)) { audit('detect', 'File.' + m, p, 'root->false'); return false; }
        if (EMU_PATHS.test(p)) { audit('detect', 'File.' + m, p, 'emu->false'); return false; }
        return this[m]();
      };
    });
  });

  // 2. Runtime.exec / ProcessBuilder: su, which su, getprop qemu, mount, id
  hook(function () {
    var Runtime = Java.use('java.lang.Runtime');
    var IOE = Java.use('java.io.IOException');
    var bad = /(^|\s|\/)(su|which|busybox|magisk|mount)(\s|$)|getprop\s+(ro\.kernel\.qemu|ro\.boot\.qemu|ro\.build\.tags|ro\.debuggable|ro\.secure)|^\s*id\s*$/;
    Runtime.exec.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var a = arguments[0];
        var cmd = (typeof a === 'string') ? a : Array.prototype.join.call(a, ' ');
        if (bad.test(cmd)) { audit('detect', 'Runtime.exec', cmd, 'IOException'); throw IOE.$new('No such file or directory'); }
        return ov.apply(this, arguments);
      };
    });
    var PB = Java.use('java.lang.ProcessBuilder');
    PB.start.implementation = function () {
      var cmd = this.command().toString();
      if (bad.test(cmd.replace(/[\[\],]/g, ' '))) { audit('detect', 'ProcessBuilder.start', cmd, 'IOException'); throw IOE.$new('No such file or directory'); }
      return this.start();
    };
  });

  // 3. PackageManager: an Magisk, SuperSU, LSPosed, Frida server...
  hook(function () {
    var APM = Java.use('android.app.ApplicationPackageManager');
    var NNF = Java.use('android.content.pm.PackageManager$NameNotFoundException');
    ['getPackageInfo', 'getApplicationInfo', 'getPackageUid'].forEach(function (m) {
      if (!APM[m]) return;
      APM[m].overloads.forEach(function (ov) {
        ov.implementation = function () {
          var name = String(arguments[0]);
          if (ROOT_PKGS.test(name)) { audit('detect', 'PackageManager.' + m, name, 'NotFound'); throw NNF.$new(name); }
          return ov.apply(this, arguments);
        };
      });
    });
    // getInstalledApplications / getInstalledPackages: loc bo app root khoi danh sach
    ['getInstalledApplications', 'getInstalledPackages'].forEach(function (m) {
      if (!APM[m]) return;
      APM[m].overloads.forEach(function (ov) {
        ov.implementation = function () {
          var list = ov.apply(this, arguments);
          try {
            var ArrayList = Java.use('java.util.ArrayList');
            var out = ArrayList.$new();
            var it = list.iterator(), removed = 0;
            while (it.hasNext()) {
              var e = it.next();
              var pn = e.packageName ? e.packageName.value : (e.applicationInfo ? e.applicationInfo.value.packageName.value : '');
              if (pn && ROOT_PKGS.test(pn)) { removed++; continue; }
              out.add(e);
            }
            if (removed) { audit('detect', 'PackageManager.' + m, removed + ' app', 'loc bo'); return out; }
          } catch (e) {}
          return list;
        };
      });
    });
  });

  // 4. SystemProperties: an prop may ao, tra prop may that
  hook(function () {
    var SP = Java.use('android.os.SystemProperties');
    var fake = {
      'ro.build.tags': 'release-keys', 'ro.build.type': 'user',
      'ro.debuggable': '0', 'ro.secure': '1',
      'ro.build.selinux': '1', 'ro.boot.veritymode': 'enforcing',
      'ro.boot.verifiedbootstate': 'green', 'ro.boot.flash.locked': '1',
      'ro.product.model': CFG.model, 'ro.product.brand': CFG.brand,
      'ro.product.manufacturer': CFG.manufacturer, 'ro.product.device': CFG.device,
      'ro.product.name': CFG.product, 'ro.product.board': CFG.board
    };
    if (CFG.fingerprint) fake['ro.build.fingerprint'] = CFG.fingerprint;
    SP.get.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var k = String(arguments[0]);
        if (EMU_PROPS.test(k)) { audit('detect', 'SystemProperties.get', k, 'emu->""'); return arguments.length > 1 ? arguments[1] : ''; }
        if (CFG.spoofBuild && Object.prototype.hasOwnProperty.call(fake, k)) { audit('detect', 'SystemProperties.get', k, 'spoof'); return fake[k]; }
        return ov.apply(this, arguments);
      };
    });
  });

  // 5. Build.*: doi thong tin may ao sang may that
  if (CFG.spoofBuild) hook(function () {
    var B = Java.use('android.os.Build');
    B.MODEL.value = CFG.model; B.BRAND.value = CFG.brand;
    B.MANUFACTURER.value = CFG.manufacturer; B.DEVICE.value = CFG.device;
    B.PRODUCT.value = CFG.product; B.BOARD.value = CFG.board;
    B.HARDWARE.value = CFG.device; B.TAGS.value = 'release-keys'; B.TYPE.value = 'user';
    if (CFG.fingerprint) B.FINGERPRINT.value = CFG.fingerprint;
    audit('fix', 'Build.*', CFG.manufacturer + ' ' + CFG.model, 'spoof');
  });

  // 6. Telephony: may ao -> "Android" / so 1555521...
  hook(function () {
    var TM = Java.use('android.telephony.TelephonyManager');
    ['getNetworkOperatorName', 'getSimOperatorName'].forEach(function (m) {
      if (!TM[m]) return;
      TM[m].overloads.forEach(function (ov) {
        ov.implementation = function () {
          var v = ov.apply(this, arguments);
          if (v === null || /^(android|)$/i.test(String(v))) { audit('detect', 'TelephonyManager.' + m, v, 'spoof'); return CFG.operator; }
          return v;
        };
      });
    });
  });

  // 7. ADB / Developer options / debugger
  hook(function () {
    var keys = /^(adb_enabled|development_settings_enabled|adb_wifi_enabled)$/;
    ['android.provider.Settings$Global', 'android.provider.Settings$Secure'].forEach(function (cls) {
      var S = Java.use(cls);
      S.getInt.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var k = String(arguments[1]);
          if (keys.test(k)) { audit('detect', cls.split('$')[1] + '.getInt', k, '0'); return 0; }
          return ov.apply(this, arguments);
        };
      });
    });
    var Debug = Java.use('android.os.Debug');
    Debug.isDebuggerConnected.implementation = function () { audit('detect', 'Debug.isDebuggerConnected', '', 'false'); return false; };
  });

  // 8. RootBeer (flutter_jailbreak_detection dung thu vien nay)
  hook(function () {
    var RB = Java.use('com.scottyab.rootbeer.RootBeer');
    ['isRooted', 'isRootedWithoutBusyBoxCheck', 'isRootedWithBusyBoxCheck',
     'detectRootManagementApps', 'detectPotentiallyDangerousApps', 'detectTestKeys',
     'checkForBinary', 'checkForDangerousProps', 'checkForRWPaths', 'detectRootCloakingApps',
     'checkSuExists', 'checkForMagiskBinary', 'isSelinuxFlagInEnabled'].forEach(function (m) {
      if (!RB[m]) return;
      RB[m].overloads.forEach(function (ov) {
        ov.implementation = function () { audit('detect', 'RootBeer.' + m, '', 'false'); return false; };
      });
    });
  });

  // 9. freeRASP / Talsec: khi SDK goi callback bao threat thi bo qua.
  //    Ten callback (onPrivilegedAccess, onSimulator, onHooks, onDebug, onAdbEnabled...)
  //    theo docs.talsec.app. Chi chan duoc phan goi tu Java; core kiem tra o native.
  setTimeout(function () {
    Java.perform(function () {
      var threatMethods = /^(onPrivilegedAccess|onSimulator|onDebug|onHooks|onTampering|onAppIntegrity|onUnofficialStore|onDeviceBinding|onAdbEnabled|onDevMode|onBootloader|onMalware|onAutomation|onSystemVPN|onSystemVpn)$/;
      var scanned = {};
      Java.enumerateLoadedClasses({
        onMatch: function (name) {
          if (!/talsec|aheaditec|threatdetected|devicestate/i.test(name) || scanned[name]) return;
          scanned[name] = 1;
          hook(function () {
            var C = Java.use(name);
            C.class.getDeclaredMethods().forEach(function (mm) {
              var mn = mm.getName();
              if (threatMethods.test(mn) && C[mn]) {
                C[mn].overloads.forEach(function (ov) {
                  ov.implementation = function () { audit('detect', 'Talsec.' + mn, name, 'bo qua'); };
                });
              }
            });
          });
        },
        onComplete: function () {}
      });
      note('freerasp-java-scan-done');
    });
  }, 2000);

  // 10. Flutter MethodChannel: in ten channel/method (nhan dien safe_device,
  //     flutter_jailbreak_detection...), va lat ket qua bool theo ten.
  hook(function () {
    var MC = Java.use('io.flutter.plugin.common.MethodChannel');
    var Result = Java.use('io.flutter.plugin.common.MethodChannel$Result');
    var Handler = Java.use('io.flutter.plugin.common.MethodChannel$MethodCallHandler');
    var Bool = Java.use('java.lang.Boolean');
    var flipFalse = /(root|jail|emulat|developer|mock|hook|frida|tamper|debug|usb|external_?storage|is_?real)/i;
    var flipTrue = /(real|physical|safe_?device|is_?secure|onexternal|isondevice)/i;

    var WrapResult = Java.registerClass({
      name: 'tmm.ad.WrapResult', implements: [Result],
      fields: { inner: 'io.flutter.plugin.common.MethodChannel$Result', tag: 'java.lang.String' },
      methods: {
        success: function (v) {
          var t = String(this.tag.value), out = v;
          if (v !== null && v.$className === 'java.lang.Boolean') {
            if (flipTrue.test(t)) out = Bool.$new(true);
            else if (flipFalse.test(t)) out = Bool.$new(false);
            if (String(out) !== String(v)) audit('detect', 'MethodChannel', t, v + '->' + out);
          }
          this.inner.value.success(out);
        },
        error: function (a, b, c) { this.inner.value.error(a, b, c); },
        notImplemented: function () { this.inner.value.notImplemented(); }
      }
    });
    var WrapHandler = Java.registerClass({
      name: 'tmm.ad.WrapHandler', implements: [Handler],
      fields: { inner: 'io.flutter.plugin.common.MethodChannel$MethodCallHandler', chan: 'java.lang.String' },
      methods: {
        onMethodCall: function (call, result) {
          var tag = this.chan.value + '#' + call.method.value;
          if (CFG.logChannels) audit('channel', tag);
          var r = WrapResult.$new(); r.inner.value = result; r.tag.value = JString.$new(tag);
          this.inner.value.onMethodCall(call, r);
        }
      }
    });
    var security = /(root|jail|safe_device|rasp|talsec|integrity|emulat|secur|tamper|trust|detect|device_info|freerasp)/i;
    MC.setMethodCallHandler.implementation = function (h) {
      var chan = String(this._name ? this._name.value : this.name.value);
      if (h === null || !security.test(chan)) return this.setMethodCallHandler(h);
      audit('channel', 'security-handler', chan);
      var w = WrapHandler.$new(); w.inner.value = h; w.chan.value = JString.$new(chan);
      return this.setMethodCallHandler(w);
    };
  });

  note('ready');
});
