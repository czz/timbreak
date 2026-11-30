#!/bin/bash
# dumpparts.sh — dump delle partizioni via fifo root (/dev/amp/m)
# funziona identico su TIM box (uzw4010tim) e skipper (dwt765ti):
# stesso layout by-name, verificato.
#
# richiede: demone root up (chain untethered, fifo /dev/amp/m)
#
# uso:  ./dumpparts.sh <device> [p1 p7 p8 ...]
# es:   ./dumpparts.sh 192.168.1.27:5555           (tutte)
#       ./dumpparts.sh 192.168.1.115:5555 p7 p8    (solo boot+system)

D=${1:?uso: dumpparts.sh <device:porta> [partizioni...]}
cd "$(dirname "$0")"
mkdir -p "parts/$D"

# mappa by-name -> mmcblk0pN (stessa su entrambi i box)
declare -A MAP=(
 [p1]=factory_setting [p2]=tzk_recovery [p3]=bl_recovery [p4]=recovery
 [p5]=tzk_normal [p6]=bl_normal [p7]=boot [p8]=system
 [p9]=fastlogo [p10]=fts [p11]=tee [p12]=user_setting
 [p13]=factory_data [p14]=cache [p15]=misc [p16]=oem
 [p17]=userdata [p18]=timeshift
)

rsh() {
  printf '!%s\n' "$1" | timeout 90 adb -s "$D" shell \
    'cat >/dev/amp/m;sleep 2;cat /dev/amp/o' 2>/dev/null | sed '/^END$/d'
}

LIST=("${@:2}")
[ ${#LIST[@]} -eq 0 ] && LIST=(p1 p2 p3 p4 p5 p6 p7 p9 p10 p11 p12 p13 p14 p15 p16 p18)

for p in "${LIST[@]}"; do
  name=${MAP[$p]:-unknown}
  out="parts/$D/${p}_${name}.img"
  if [ -s "$out" ]; then echo "$p ($name): gia presente, skip"; continue; fi
  echo "== $p ($name) — dd on-box..."
  rsh "dd if=/dev/block/mmcblk0${p} of=/data/local/tmp/dump.img bs=1m 2>&1; chmod 644 /data/local/tmp/dump.img" >/dev/null
  sz=$(adb -s "$D" shell 'ls -la /data/local/tmp/dump.img' 2>/dev/null | awk '{print $5}')
  [ -z "$sz" ] || [ "$sz" = 0 ] && { echo "$p: ERRORE dump vuoto"; continue; }
  echo "   pull $sz byte..."
  timeout 300 adb -s "$D" pull /data/local/tmp/dump.img "$out" >/dev/null 2>&1 \
    && echo "   $out ok ($(ls -la "$out" | awk '{print $5}') byte)" \
    || echo "   ERRORE pull $p"
  rsh "rm -f /data/local/tmp/dump.img" >/dev/null
done

# boot0/boot1 (eMMC boot partitions — fuori da mmcblk0 numerate)
echo "== boot0/boot1..."
rsh 'echo 0 > /sys/block/mmcblk0boot0/force_ro 2>/dev/null; dd if=/dev/block/mmcblk0boot0 of=/data/local/tmp/dump.img bs=1m 2>&1; chmod 644 /data/local/tmp/dump.img' >/dev/null
timeout 120 adb -s "$D" pull /data/local/tmp/dump.img "parts/$D/boot0.img" >/dev/null 2>&1 && echo "   boot0 ok"
rsh 'echo 0 > /sys/block/mmcblk0boot1/force_ro 2>/dev/null; dd if=/dev/block/mmcblk0boot1 of=/data/local/tmp/dump.img bs=1m 2>&1; chmod 644 /data/local/tmp/dump.img' >/dev/null
timeout 120 adb -s "$D" pull /data/local/tmp/dump.img "parts/$D/boot1.img" >/dev/null 2>&1 && echo "   boot1 ok"
rsh "rm -f /data/local/tmp/dump.img" >/dev/null

echo "DONE — dump in parts/$D/"
