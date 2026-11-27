#!/bin/bash
# Power-cycle TIM Box via Shelly Plug Gen3 (TIMBOX_SHELLY)
# Uso: ./cycle.sh [sec_off]   (default 3s OFF)
# config: timbox.conf nel repo (../ o ./) oppure ~/.config/timbox.conf
for cf in "$(dirname "$0")/../timbox.conf" "$(dirname "$0")/timbox.conf" "$HOME/.config/timbox.conf"; do
  [ -f "$cf" ] && . "$cf" && break
done
: "${TIMBOX:?imposta TIMBOX — vedi timbox.conf.example}"
S=${1:-3}
SH=${TIMBOX_SHELLY:?imposta TIMBOX_SHELLY — vedi timbox.conf.example}
curl -s -m5 "http://$SH/relay/0?turn=off" && sleep "$S" \
  && curl -s -m5 "http://$SH/relay/0?turn=on" \
  && echo "cycled $(date +%H:%M:%S)"
