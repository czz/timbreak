#!/bin/bash
# Push the kit on the box. Layout atteso on-device:
#   /data/local/tmp/ops/{dbhook.so,rcmd-multi,go-en.sh}
#   /data/local/tmp/credr
#   /data/local/tmp/ghn3        (opzionale, phys-write standalone)
# config: timbox.conf nel repo (../ o ./) oppure ~/.config/timbox.conf
for cf in "$(dirname "$0")/../timbox.conf" "$(dirname "$0")/timbox.conf" "$HOME/.config/timbox.conf"; do
  [ -f "$cf" ] && . "$cf" && break
done
: "${TIMBOX:?imposta TIMBOX — vedi timbox.conf.example}"
DEV=${1:-$TIMBOX}
cd "$(dirname "$0")"
adb -s "$DEV" shell "mkdir -p /data/local/tmp/ops"
adb -s "$DEV" push dbhook.so rcmd-multi go-en.sh /data/local/tmp/ops/
adb -s "$DEV" push credr ghn3 /data/local/tmp/
adb -s "$DEV" shell "chmod 755 /data/local/tmp/ops/rcmd-multi /data/local/tmp/credr /data/local/tmp/ghn3"
echo "DEPLOY OK su $DEV"
