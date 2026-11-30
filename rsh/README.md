# rsh — root shell client per TIM Box

Client per la shell di root esposta dal demone untethered (`timroot.apk`).
Il demone gira nel contesto di ampservice come `uid=0`, con SELinux
res permissive dalla write gal3d — esegue qualunque binario sul box.

## Come funziona

Il demone root implementa una mailbox su due file in `/dev/amp`:

```
/dev/amp/m     <-  scrivi "!comando\n" sulla FIFO (read bloccante,
                   zero CPU; creata dal demone ~13s dopo il flip permissive,
                   appena permissive consente mknod)
/dev/amp/shm   <-  fallback: SOLO write non-troncante 9<> — MAI `>`
                   (O_TRUNC restringe l'arena SHM allocator = SIGBUS
                   ampservice al primo alloc video)
/dev/amp/o     ->  leggi l'output, terminato da una riga "END"
```

Gli script qui sotto incapsulano questo protocollo: il comando viaggia
via stdin verso `adb shell` (zero problemi di quoting/escape) e l'output
torna su stdout.

Prerequisiti:
- box raggiungibile: `adb connect 192.168.1.115:5555`
- demone attivo: ~90s dopo il boot (`ls /dev/amp/o` esiste)
- canale fifo: ~13s dopo il flip permissive (`ls /dev/amp/m` esiste); prima del
  fifo il demone fa fallback su shm-poll — NON accendere video in quel
  primo minuto (lo spin martella il driver amp = freeze sotto video)
- per esecuzione completa (toybox ecc.): SELinux permissive, ~2-4 min
  dopo il boot (`adb shell getenforce` -> `Permissive`). Prima del flip
  valgono solo i permessi SELinux del dominio ampservice.

## rsh — esecuzione comandi

```sh
rsh id                    # un comando
rsh 'ls /data'            # comandi con spazi/pipe: tra apici
rsh 'cat /proc/mounts | grep system'
rsh                       # interattivo: prompt rsh#, exit per uscire
```

Device di default `192.168.1.115:5555`, override con `TIMBOX=ip:port`.

Risoluzione del device (identica in rsh/rpull/rpush, vale per tutti i
comandi qui sopra): **`$TIMBOX` nell'ambiente vince sempre**; altrimenti
viene letto il primo `timbox.conf` trovato in `../`, `./` o
`~/.config/timbox.conf`. Quindi per puntare un altro box (es. il
dwt765ti) basta il prefisso env, senza toccare il conf condiviso:

```sh
TIMBOX=192.168.1.27:5555 rsh id
TIMBOX=192.168.1.27:5555 rpull /dev/block/mmcblk0p7 boot-skipper.img
```

## rpull — scaricare file con accesso root

```sh
rpull /data/misc/wifi/wpa_supplicant.conf
rpull /data/misc/wifi/wpa_supplicant.conf wifi.conf   # dest esplicita
rpull /dev/block/mmcblk0p1 boot.img                   # dump partizioni
```

Il root copia il file in `/data/local/tmp` leggibile, poi `adb pull`
fa il trasporto veloce. Funziona per file illeggibili da shell-user
e persino per device a blocchi (dump di partizioni intere, lenti ma
diretti).

## rpush — caricare file in posizioni arbitrarie

```sh
rpush ./payload /data/local/tmp/payload
rpush ./su /data/xbin/su
```

`adb push` in staging + il root sposta nella destinazione finale.
Nota: `/system` e `/vendor` sono dm-verity — non scrivibili senza
disabilitare verity (non fatto in questo kit: tutto vive in `/data`).

## Limiti della mailbox

- **un comando per volta** — il demone legge una riga per ciclo (~1s di
  polling). Output grandi: alza il delay o redirigi su file e usa rpull.
- la mailbox e' condivisa: due writer concorrenti si sovrascrivono.
- **mai killare il demone** (lo `sh` che legge shm): vive dentro
  `system()` di ampservice — se unwinda, ampservice crasha e il box
  reboota (servizio critical).
- per rimuovere il root: `adb uninstall x.y` + reboot — tutto vive in
  RAM e `/data`, nessuna partizione modificata.

## Esempi utili

```sh
rsh 'id'                                   # verifica root
rsh 'ps -A | grep amp'                     # processi
rsh 'toybox df -h'                         # filesystem
rsh 'cat /proc/mounts'                     # mount table
rsh 'ls -la /data/data'                    # app installate
rpull /dev/block/mmcblk0p17 data.img       # dump partizione userdata (22G!)
rsh 'toybox dd if=/dev/block/mmcblk0p1 of=/data/local/tmp/p1 bs=1M'  # dump su box
```
