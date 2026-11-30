#!/bin/bash
# tvfix.sh — rende i canali DVB del TvProvider leggibili da un'app a scelta.
#
# Il box TIM scrive i canali della scansione in TvContract con
# package_name=com.technicolor.android.dtvinput e searchable=0 —
# invisibili a qualunque app non privilegiata. Questo script flippa
# la ownership al package passato come argomento (default movian):
# il provider serve sempre le righe al proprietario senza permessi,
# quindi l'app proprietaria legge tutto subito. Vale per qualunque
# player che usi il TvProvider — un solo owner alla volta.
#
# Da rilanciare dopo OGNI scansione canali (la scan riscrive le righe).
# Richiede: root daemon attivo (fifo /dev/amp/m) + python3 locale.
#
# uso: ./tvfix.sh [host:porta] [owner]
#   device default: ../timbox.conf ($TIMBOX)
#   owner  default: com.moviango.mediaplayer

cd "$(dirname "$0")"
RSH=../rsh/rsh
DB=/data/data/com.android.providers.tv/databases/tv.db
TMP=/tmp/tvfix.db

source ../timbox.conf 2>/dev/null
DEV="${1:-$TIMBOX}"
OWNER="${2:-com.moviango.mediaplayer}"
: "${DEV:?specifica il device: ./tvfix.sh <host:porta> [owner]}"
D="adb -s $DEV"
echo "device: $DEV — owner: $OWNER"

# rsh eredita il device scelto (env vince sul conf)
rsh() { TIMBOX="$DEV" $RSH "$@"; }

# 1. stop del provider prima della copia (best effort — e' persistent,
#    il kill vero viene dopo il deploy)
rsh "pm force-stop com.android.providers.tv 2>/dev/null; cp $DB /data/local/tmp/tvf.db; cp $DB-wal /data/local/tmp/tvf.db-wal 2>/dev/null; cp $DB-shm /data/local/tmp/tvf.db-shm 2>/dev/null; chmod 644 /data/local/tmp/tvf.db*" >/dev/null 2>&1

$D pull /data/local/tmp/tvf.db $TMP >/dev/null 2>&1 || { echo "ERRORE: pull tv.db fallito"; exit 1; }
$D pull /data/local/tmp/tvf.db-wal $TMP-wal >/dev/null 2>&1
$D pull /data/local/tmp/tvf.db-shm $TMP-shm >/dev/null 2>&1

# 2. update locale (il wal viene replay'ato da sqlite, poi checkpoint)
python3 - "$TMP" "$OWNER" <<'EOF' || exit 1
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
owner = sys.argv[2]
n = db.execute(
    "UPDATE channels SET package_name=? WHERE package_name='com.technicolor.android.dtvinput'",
    (owner,)).rowcount
db.commit()
db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
tot = db.execute('SELECT COUNT(*) FROM channels').fetchone()[0]
mine = db.execute('SELECT COUNT(*) FROM channels WHERE package_name=?', (owner,)).fetchone()[0]
db.close()
print('flip: %d righe -> %s  (totale %d, ora possedute %d)' % (n, owner, tot, mine))
if tot == 0:
    print('ERRORE: db vuoto — mai eseguita la scansione?')
    sys.exit(1)
EOF

# 3. deploy + restart VERIFICATO del provider.
#    Il provider e' un processo persistent di sistema: force-stop non lo
#    uccide, serve kill -9. E finche' il processo vecchio vive continua
#    a servire il database che aveva in memoria — quindi il restart va
#    verificato sul serio confrontando il pid prima/dopo. Mai fidarsi
#    di un echo di comodo: se il pid non cambia, il fix non e' attivo.

# uid del provider letto dal box — MAI hardcoded: gli uid di sistema
# sono assegnati in ordine di scansione al primo boot e differiscono
# tra modelli/firmware (uzw4010tim: 10037, dwt765ti: 10002 — bug
# vissuto: chown al uid sbagliato -> provider crash-loop -> RescueParty)
PUID=$($D shell dumpsys package com.android.providers.tv 2>/dev/null | grep -m1 'userId=' | tr -d ' ' | cut -d= -f2)
case "$PUID" in
  ''|*[!0-9]*) echo "ERRORE: impossibile leggere l'uid di providers.tv dal box"; rm -f $TMP $TMP-wal $TMP-shm; exit 1 ;;
esac
echo "uid providers.tv: $PUID"

$D push $TMP /data/local/tmp/tvnew.db >/dev/null 2>&1 || { echo "ERRORE: push fallito"; exit 1; }

OLDPID=$($D shell ps -A 2>/dev/null | grep providers.tv | awk '{print $2}' | head -1)
echo "provider pid attuale: ${OLDPID:-non trovato}"

# deploy con catena && : se un passo fallisce DEPLOY-OK non arriva
rsh "cp /data/local/tmp/tvnew.db $DB && rm -f $DB-wal $DB-shm && chown $PUID:$PUID $DB && chmod 660 $DB && echo DEPLOY-OK" 2>/dev/null | grep -q DEPLOY-OK \
  || { echo "ERRORE nel deploy del db — verificare rsh/fifo"; rm -f $TMP $TMP-wal $TMP-shm; exit 1; }
echo "db installato"

# kill del pid ESATTO catturato prima (niente grep dentro la fifo)
if [ -n "$OLDPID" ]; then
  rsh "kill -9 $OLDPID" >/dev/null 2>&1
fi

# verifica vera: il pid deve essere cambiato entro 10 secondi
NEWPID=""
for i in 1 2 3 4 5; do
  sleep 2
  NEWPID=$($D shell ps -A 2>/dev/null | grep providers.tv | awk '{print $2}' | head -1)
  [ -n "$NEWPID" ] && [ "$NEWPID" != "$OLDPID" ] && break
done

rm -f $TMP $TMP-wal $TMP-shm

if [ -z "$NEWPID" ]; then
  echo "ERRORE: provider non ripartito — controllare il box"
  exit 1
elif [ "$NEWPID" = "$OLDPID" ]; then
  echo "ERRORE: kill fallito, pid invariato ($OLDPID) — il provider serve ancora i dati vecchi"
  exit 1
fi

echo "provider riavviato davvero: pid $OLDPID -> $NEWPID"
echo "movian ora legge tutti i canali (rilancialo se era aperto)"
