#!/bin/bash
# apply-xml-surgery.sh — applica la chirurgia su package-restrictions.xml
# e riavvia. Richiede: root daemon attivo, rsh nel PATH o TIMBOX impostata.
#
# uso: ./apply-xml-surgery.sh [launcher]
#      launcher = "package/.Component" (default com.moviango.mediaplayer/.HomeLauncher)
#
# ATTENZIONE: dopo la copia il reboot deve essere IMMEDIATO — il
# PackageManager riscrive il file a ogni evento pacchetto e annullerebbe
# l'edit. Non toccare nulla tra deploy e reboot.
#
# NOTA canale: fifo /dev/amp/m preferito; MAI `>` su shm (O_TRUNC = SIGBUS
# allocator). I comandi qui superano gli 80 byte — senza fifo lo script
# si ferma: il fallback shm corromperebbe la tabella blocchi a shm+0x60.

set -e
# config: $TIMBOX env vince sempre; timbox.conf (../ o ./) oppure
# ~/.config/timbox.conf sono solo il default quando TIMBOX non e' settata.
if [ -z "$TIMBOX" ]; then
  for cf in "$(dirname "$0")/../timbox.conf" "$(dirname "$0")/timbox.conf" "$HOME/.config/timbox.conf"; do
    [ -f "$cf" ] && . "$cf" && break
  done
fi
: "${TIMBOX:?imposta TIMBOX — vedi timbox.conf.example}"
D="adb -s $TIMBOX"
cd "$(dirname "$0")"
LAUNCHER="${1:-com.moviango.mediaplayer/.HomeLauncher}"

# 0. il fifo deve esistere — i comandi sono troppo lunghi per il fallback shm
$D shell 'test -p /dev/amp/m' || {
  echo "ERRORE: /dev/amp/m assente — il demone non e' ancora in modalita' fifo"
  echo "(appare ~60s dopo il boot-permissive; riprova tra poco)"
  exit 1
}

# 1. estrai il file live via root
$D shell 'printf "%s\n" "!toybox cp /data/system/users/0/package-restrictions.xml /data/local/tmp/pr.xml; toybox chmod 644 /data/local/tmp/pr.xml">/dev/amp/m; sleep 2'
$D pull /data/local/tmp/pr.xml ./pr.xml >/dev/null

# 2. edit locale (fallisce rumoroso se un target non matcha)
python3 xml-surgery.py ./pr.xml ./pr-final.xml "$LAUNCHER"

# 3. push + copia root + permessi + sync
$D push ./pr-final.xml /data/local/tmp/pr-new.xml >/dev/null
$D shell 'printf "%s\n" "!toybox cp /data/local/tmp/pr-new.xml /data/system/users/0/package-restrictions.xml; toybox chmod 660 /data/system/users/0/package-restrictions.xml; toybox chown system:system /data/system/users/0/package-restrictions.xml; toybox sync">/dev/amp/m; sleep 3'

# 4. verifica read-back: il file sul box deve essere identico a pr-final.xml
$D shell 'printf "%s\n" "!toybox cp /data/system/users/0/package-restrictions.xml /data/local/tmp/pr-check.xml; toybox chmod 644 /data/local/tmp/pr-check.xml">/dev/amp/m; sleep 2'
$D pull /data/local/tmp/pr-check.xml ./pr-check.xml >/dev/null
if ! cmp -s ./pr-final.xml ./pr-check.xml; then
  echo "ERRORE: read-back non corrisponde — NESSUN reboot, sistema intatto"
  echo "(il file originale resta attivo; investigare prima di riprovare)"
  exit 1
fi
echo "verifica read-back OK — il box ha il file chirurgico"

# 5. reboot immediato
$D reboot
echo "reboot lanciato — al boot: foglie disabilitate, HOME -> $LAUNCHER"
