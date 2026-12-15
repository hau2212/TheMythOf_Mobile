#!/system/bin/sh
# device_ca.sh - chạy TRÊN máy ảo bằng root. Đưa mọi file <subject_hash_old>.0 trong /data/local/tmp/tmm-certs/
# vào kho CA hệ thống, không remount, không reboot. Một kho gộp (CA gốc + CA Burp) được bind-mount đè lên:
#   /system/etc/security/cacerts          Dart/Flutter (BoringSSL đọc thư mục này) + Java trên Android <= 13
#   /apex/com.android.conscrypt/cacerts   Java/Conscrypt trên Android 14+
# trong mount namespace của shell này, của zygote/zygote64 và của mọi app đang chạy.
# Mất sau reboot: chạy lại (script toolkit tự làm ở resume / run).
SRC=/data/local/tmp/tmm-certs
SYS=/system/etc/security/cacerts
APEX=/apex/com.android.conscrypt/cacerts
STORE=/data/local/tmp/tmm-cacerts

# Kho gộp: CA gốc lấy từ APEX (Android 14+) hoặc /system, chép qua thư mục tạm (nếu đã bind thì nguồn chính là
# kho, không chép đè lên chính nó). Không xoá kho vì có thể đang được bind ở namespace khác.
TMP=/data/local/tmp/tmm-ca-copy
rm -rf $TMP; mkdir -p $TMP $STORE
if [ -d $APEX ] && [ -n "$(ls $APEX 2>/dev/null)" ]; then cp $APEX/* $TMP/; else cp $SYS/* $TMP/; fi
cp $TMP/* $STORE/; rm -rf $TMP
cp $SRC/*.0 $STORE/
chown -R root:root $STORE
chmod 755 $STORE
chmod 644 $STORE/*
chcon -R u:object_r:system_file:s0 $STORE 2>/dev/null

bind_in() { # $1 = pid hoặc "self"
  if [ "$1" = self ]; then NS=""; else NS="nsenter --mount=/proc/$1/ns/mnt --"; fi
  $NS /bin/mount --bind $STORE $SYS 2>/dev/null
  [ -d $APEX ] && $NS /bin/mount --bind $STORE $APEX 2>/dev/null
  return 0
}
bind_in self
for Z in $(pidof zygote) $(pidof zygote64); do
  bind_in $Z
  for P in $(ps -o PID -P $Z | grep -v PID); do bind_in $P; done
done

# Kiểm tra từ góc nhìn của zygote (app mới sẽ thấy giống vậy)
OK=1
for C in $SRC/*.0; do
  N=$(basename $C)
  for Z in $(pidof zygote64) $(pidof zygote); do
    nsenter --mount=/proc/$Z/ns/mnt -- ls $SYS/$N >/dev/null 2>&1 || OK=0
    [ -d $APEX ] && { nsenter --mount=/proc/$Z/ns/mnt -- ls $APEX/$N >/dev/null 2>&1 || OK=0; }
  done
done
if [ $OK = 1 ]; then echo "TMM_CA_OK $(ls $SRC | tr '\n' ' ')"; else echo "TMM_CA_FAIL"; fi
