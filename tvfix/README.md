# tvfix — canali DVB leggibili dalle app

Il box scrive i canali della scansione DVB in TvContract con
`package_name=com.technicolor.android.dtvinput` e `searchable=0` —
invisibili a qualunque app non privilegiata. TvProvider serve però sempre
le righe al proprietario senza permessi: tvfix riscrive il `package_name`
delle righe DVB assegnandole all'app scelta, che così legge l'intera
lista canali subito.

**Non è specifico per movian**: l'owner può essere qualunque package
installato — movian (`com.moviango.mediaplayer`) è solo il default.
Vale per qualunque player che legga i canali dal TvProvider (Live
Channels, alternative IPTV/DTV, app proprie): basta passare il package
name come secondo argomento. Attenzione però: un solo proprietario alla
volta — l'ultima esecuzione vince, e le app non-proprietarie tornano a
non vedere nulla.

Funziona identico su UZW4010TIM e DWT765TI (stesso firmware userspace).

## Uso

```sh
./tvfix.sh [host:porta] [owner]
```

- device default: `../timbox.conf` (`$TIMBOX`)
- owner default: `com.moviango.mediaplayer`

```sh
./tvfix.sh                          # box dal conf, owner movian
./tvfix.sh 192.168.1.27:5555        # skipper
./tvfix.sh 192.168.1.115:5555 com.altro.player   # owner custom
```

**Da rilanciare dopo OGNI scansione canali** — la scan riscrive le righe
con il package originale.

Prerequisiti: demone root attivo (fifo `/dev/amp/m`, vedi `../rsh/`) e
python3 sulla macchina locale.

## Come funziona

```
1. copia     via rsh: force-stop provider + copia tv.db (+wal/shm)
             in /data/local/tmp, poi adb pull in locale
2. update    sqlite locale: UPDATE channels SET package_name=<owner>
             WHERE package_name='com.technicolor.android.dtvinput'
             + wal checkpoint + conteggi di verifica
3. deploy    adb push del db modificato, poi via rsh: cp sul path vero
             + rm wal/shm + chown/chmod, catena && con conferma DEPLOY-OK
4. restart   kill -9 sul pid ESATTO del provider catturato prima del
             deploy, poi verifica vera: il pid deve cambiare entro 10s
```

Il punto critico è il passo 4: `com.android.providers.tv` è un processo
persistent di sistema — force-stop non lo uccide, e finché il processo
vecchio vive continua a servire il database che aveva in memoria. Il
restart va quindi verificato confrontando il pid prima/dopo: se non
cambia, lo script esce con errore esplicito invece di dichiarare successo.

## Note

- le 9 righe Google promotional/preview nel db non vengono toccate:
  il flip riguarda solo le righe del scan DVB Technicolor
- il db vive in `/data/data/com.android.providers.tv/databases/tv.db` —
  il deploy ripristina owner e permessi (660). L'uid del provider NON
  e' hardcoded: viene letto live dal box con `dumpsys package` perche'
  gli uid di sistema sono assegnati in ordine di scansione al primo
  boot e differiscono tra modelli/firmware (uzw4010tim: 10037,
  dwt765ti: 10002 — un chown al uid sbagliato manda il provider in
  crash-loop e RescueParty propone il factory reset)
- il fix non è persistente rispetto a una nuova scansione, ma sopravvive
  ai reboot (il db è su disco)
