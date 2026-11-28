#!/bin/bash
# tvfix.sh — rende i canali DVB del TvProvider leggibili da movian.
#
# Il box TIM scrive i canali della scansione in TvContract con
# package_name=com.technicolor.android.dtvinput e searchable=0 —
# invisibili a qualunque app non privilegiata. Questo script flippa
# la ownership a movian: il provider serve sempre le righe al
# proprietario senza permessi, quindi movian legge tutto subito.
#
# Da rilanciare dopo OGNI scansione canali (la scan riscrive le righe).
# Richiede: root daemon attivo (fifo /dev/amp/m) + python3 locale.
#
# uso: ./tvfix.sh

cd "$(dirname "$0")"
RSH=./rsh
DB=/data/data/com.android.providers.tv/databases/tv.db
TMP=/tmp/tvfix.db
OWNER="${1:-com.moviango.mediaplayer}"

# 1. stop del provider prima della copia (best effort — e' persistent,
#    il kill vero viene dopo il deploy)
$RSH "pm force-stop com.android.providers.tv 2>/dev/null; cp $DB /data/local/tmp/tvf.db; cp $DB-wal /data/local/tmp/tvf.db-wal 2>/dev/null; cp $DB-shm /data/local/tmp/tvf.db-shm 2>/dev/null; chmod 644 /data/local/tmp/tvf.db*" >/dev/null 2>&1

source ../timbox.conf 2>/dev/null
D="adb -s ${TIMBOX:-192.168.1.115:5555}"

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

# 3. deploy + restart forzato del provider (persistent: solo kill -9)
$D push $TMP /data/local/tmp/tvnew.db >/dev/null 2>&1 || { echo "ERRORE: push fallito"; exit 1; }
$RSH "cp /data/local/tmp/tvnew.db $DB && rm -f $DB-wal $DB-shm && chown u0_a37:u0_a37 $DB && chmod 660 $DB && kill -9 \$(toybox ps -A 2>/dev/null | grep providers.tv | toybox awk '{print \$2}' | head -1) 2>/dev/null; echo DEPLOY-OK" 2>/dev/null | grep -q DEPLOY-OK \
  && echo "provider riavviato — movian legge i canali (rilancialo se era aperto)" \
  || echo "ERRORE nel deploy — verificare rsh/fifo"

rm -f $TMP $TMP-wal $TMP-shm
