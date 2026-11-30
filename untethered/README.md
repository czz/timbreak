# timroot — untethered root via ampservice RCE + gal3d permissive write

Root persistente su TIM Box (UZW4010TIM e DWT765TI "skipper", armeabi-v7a
/ kernel arm64 4.9.96, Android 8.0 API26) senza toccare partizioni
firmate/dm-verity. Un APK installato in `/data` ripete la chain a ogni
`BOOT_COMPLETED`. Lo stesso APK gira invariato su entrambi i modelli: gli
offset kernel usati dal plant sono identici (verificati su vmlinux
estratto dal boot dump del DWT765TI).

**STATO: FUNZIONANTE E STABILE (27 nov): boot -> chain -> permissive ->
root shell uid=0 via fifo, zero spin, 15+ min video H264 senza crash.**
Root cause delle due storiche instabilita' trovate e fixate: O_TRUNC su
`/dev/amp/shm` (SIGBUS allocator, crash TV-on) e busy-spin del demone
(freeze kernel sotto video). Vedi `Limiti noti`.

**Tempistiche misurate** (boot->root usabile, 27 nov sera):
- `boot_completed` -> demone attivo (`/dev/amp/o` esiste): **~50-150s**
  (settle 60s + chain GIOP)
- demone -> fifo `/dev/amp/m`: **~13s** (mknod retry nel demone appena
  permissive atterra; prima era ~3-4 min — vedi Limiti noti)
- totale **~1-3 min** dal power-on alla shell root via fifo;
  prima del fifo i comandi vanno via shm `9<>` (<0x50 byte)
- la finestra di spin shm e' throttled (countdown aritmetico: decine di
  accessi/sec invece di migliaia) e dura solo finche' il fifo appare

## Architettura

```
boot -> BOOT_COMPLETED -> x.y.B receiver -> startService(x.y.S)
  -> S (foreground service: il processo non viene killato da LMK)
       `-> thread fire: System.load(libfire.so) -> Fire.go()
            0. se /dev/amp/o esiste gia' (demone vivo, boot corrente):
               salta la chain, va diretto al plant
            0b. settle 60s (ampservice a boot-fresh e' occupato dal
               middleware TIM: splat in traffico vivo = SIGBUS cascade;
               files/delay=N per cambiare, files/nodelay per saltare)
            FASE 1 — ampservice RCE (port di rcmd-lite):
            1. dlopen libOSAL.so + libampclient.so (shippati nell'APK)
            2. patch GOT di TUTTI gli oggetti caricati (dl_iterate_phdr):
               sendto/sendmsg/send/connect -> cattura doorbell;
               __assert2/abort -> park thread (la reply thread di
               libampclient asserisce sulle nostre splat e uccide l'app)
            3. MV_OSAL_Init + AMP_Initialize -> client amp registrato
            4. find_bufs(): ring tx/rx dmabuf via /proc/self/maps
            5. GIOP inject: CreateComponent -> K; QueryInfo -> leak libc
            6. stage script demone a /dev/amp/shm_dbg (carveout debug
               16MB SEPARATO dall'arena shm — mai scrivere dentro shm:
               offset 0x60+ ospita la tabella blocchi dell'allocator
               server e O_TRUNC restringe fisicamente l'oggetto)
            7. ring_quiet(8s): attende ring fermi (gli indirizzi del
               GetSTC fake sono calcolati sulla write pos del ring —
               traffico in mezzo = gadget sbagliato = crash)
            8. GetSTC splat: system("sh /dev/amp/shm_dbg &") — detach:
               system() torna subito, l'RPC GetSTC si completa (pr=1),
               niente frame parcheggiato -> niente watchdog timeout ->
               niente free/UAF. UNA SOLA RUN PER BOOT: una seconda
               injection su ampservice gia' corrotto uccide il box.
            FASE 2 — permissive (fisso, verificato):
            9. telemetria builtins-only via mailbox: il demone polla
               /sys/fs/selinux/enforce e avvia `cat /dev/kmsg >> klog`
               solo a flip avvenuto + heartbeat uptime app-side su
               files/hb (sopravvive a hang — il kernel non ha pstore)
           10. gal3d WRITE_DATA (ioctl 0x7530, cmd 18+15): 4 write
               spaziate 8s a selinux_enforcing, thrash prima/dopo.
               NIENTE keeper: ogni poke gal3d e' una giocata contro la
               pipeline video viva e ogni thrash 16MB e' una reclaim
               storm su un box con 1GB RAM e ~20MB liberi.
           11. il flip impiega ~1-4 min: enforcing e' una cacheline HOT
               (ogni check LSM la rilegge) e la write DRAM diventa
               visibile solo quando la linea viene espulsa
           12. il demone uid0 puo' ora eseguire TUTTO (toybox, setsid,
               qualsiasi binario) — in permissive SELinux non blocca nulla
```

## Indirizzi kernel (misurati sul box, 27 nov — GROUND TRUTH)

- `_text_phys` = **0x21880000** (bank1 DRAM base + 0x80000; trovato con
  uts oracle: write `XPWN` in init_uts_ns.nodename, osservato via uname()
  in-app — niente proc_sys, niente demone necessario)
- `selinux_enforcing`: VA 0xffffff8008eb8444 (vmlinux-to-elf sul kernel
  dumpato dal box, offset 0xe38444 da _text) -> phys = **0x226B8444**
- memstart=0, linear map: phys = VA - 0xffffffc000000000 (validato in
  tethered dal cred patch)
- boot.img `kernel_addr` = 0x01008000 (zImage vendor "IM*H"; il kernel
  decompresso sta altrove — la scansione oracle e' servita perche'
  l'indirizzo finale NON e' quello dell'header boot.img)
- ATTENZIONE: kva2phys di credr (`va&0xffffffff)+0x78000000` -> 0x80EB8444
  e' SBAGLIATA per questo box — scrivere li' = panic immediato
  (fuori DRAM/MMIO). Mai hardcodare guess.

## Il demone (script a shm_dbg@0)

```sh
umask 0
:>/dev/amp/o
i=0
while :;do
if [ -p /dev/amp/m ];then
read c</dev/amp/m||continue
[ "${c#!}" = "$c" ]&&continue
eval "${c#!}">/dev/amp/o 2>&1
echo END>>/dev/amp/o
else
i=$((i+1))
[ $i -gt 10 ]&&{ i=0;/system/bin/mknod /dev/amp/m p 2>/dev/null;/system/bin/chmod 666 /dev/amp/m 2>/dev/null;}
c=
read c</dev/amp/shm
[ "$c" ]&&[ "${c#!}" != "$c" ]&&(exec 9<>/dev/amp/shm;echo>&9;eval "${c#!}">/dev/amp/o 2>&1;echo END>>/dev/amp/o)
d=15000
while [ $d -gt 0 ];do d=$((d-1));done
fi
done
```

- Canale primario: **fifo `/dev/amp/m`** — `read` bloccante in kernel,
  zero CPU. Il fifo puo' essere creato SOLO dal demone (uid0): il
  processo x.y e' uid non-root e `/dev/amp` e' root-owned — mknod nativo
  li' e' EACCES a prescindere da SELinux (errno 13 verificato). A boot
  SELinux e' enforcing e toolbox exec e' negato: il loop parte in
  fallback shm-poll THROTTLED (countdown aritmetico `d=15000` — decine
  di accessi/sec invece di migliaia, latenza comandi <100ms) e riprova
  mknod ogni 10 poll: appena permissive atterra il fifo appare (~13s
  dopo demone-start, misurato) e il demone switcha — 0% CPU.
- Il busy-spin non-throttled su `read` di shm e' la causa dei FREEZE
  kernel sotto carico video o boot-churn (migliaia di open/read/sec sul
  driver amp = starvation progressiva: `binder thread pool starved`
  fino a 23.7s, poi wedge; si sblocca solo quando il video si ferma).
  Il countdown aritmetico brucia CPU utente ma non tocca il driver —
  stime misurato ~1.3s totali vs l'hammering continuo precedente.
- FALLBACK shm: scrivere `!cmd\n` a shm@0 SOLO via `9<>` (non-truncating)
  — `echo >shm` = O_TRUNC = restringe fisicamente l'arena dell'allocator
  server = SIGBUS in MV_OSAL_SHM_Allocate al primo alloc video (la vera
  root-cause dei crash TV-on: 3 tombstone identici, fault 0xXXXX2a08
  = tabella oltre la size rimpicciolita). Size persistente anche dopo
  restart del processo -> crash-loop -> recovery.
- Output in `/dev/amp/o` + `END`; comandi iniziano con `!`.
- Mailbox write cap: <0x60 byte (tabella allocator parte a 0x60).

## Dead end documentati

- **v2 (shm_dbg -> o2)**: il driver amp impedisce create/rm di nuovi nodi
  in `/dev/amp` anche a uid0+permissive (`can't create /dev/amp/o2`):
  il demone stream non puo' scrivere output. Inoltre mksh rigetta le
  subshell `(cmd)>` in input script. Il protocollo v1 basta: in permissive
  eval esegue qualsiasi cosa.
- **child cred-patch (credr port)**: `setresuid` e' seccomp-filtrato in
  dominio app -> SIGSYS (logcat: `Fatal signal 31`). Impossibile in-app.
- **scan sid**: centinaia di write phys al minuto per minuti = box morto.
  Inutile comunque: permissive elimina il problema alla radice.
- **thr0 oracle via /proc/sys**: proc_sys negato ad appdomain — usare
  uname()/gethostname() invece.

## Flag di debug in /data/data/x.y/files/

- `noenf` — salta la write enforcing (run chain-only per diagnostica)
- `delay` (contenuto: secondi) — settle pre-chain (default 60)
- `nodelay` — salta il settle
- `uts` — esegui SOLO lo scan uts oracle e logga (modalita' diagnostica)
- `wdtest`/`enfonly` — write isolate senza chain (diagnostica)
- `flog` — log persistente (sopravvive al panic; fire.log e' il mirror Java)
- `shmlog` — mirror live del log anche a shm@0x20000. OFF di default:
  scrivere 8K a shm a ogni riga durante il settle era l'unico writer shm
  pre-injection e rischia di corrompere l'heap dell'allocator SHM

## Canale utente (root shell)

Consigliato: `~/bin/rsh` (o `timbreak/rsh/rsh`) — prova fifo, fallback
shm, stampa l'output fino a END:

```
rsh id                    # un comando
rsh 'ls /data/data'       # comandi con spazi/pipe: tra apici
rsh                       # interattivo: prompt rsh#, exit per uscire
timbreak/rsh/rpull /data/data/x.y/shared_prefs/p.xml .   # pull file root-only
timbreak/rsh/rpush local.txt /data/data/x.y/             # push via root
```

Manuale, senza wrapper:

```
# fifo (da ~13s dopo demone-start, appena permissive):
adb shell 'printf "!id\n" > /dev/amp/m; sleep 1; cat /dev/amp/o'
# fallback shm — SOLO non-truncating, MAI `echo >` (O_TRUNC = landmine):
adb shell 'exec 9<>/dev/amp/shm;printf "!id\n">&9;cat /dev/amp/o'
# -> uid=0(root) gid=0(root) context=u:r:ampservice:s0, toybox completo
```

## Build

```
./build.sh   # NDK clang armeabi-v7a -> libfire.so; javac+dx; aapt2; apksigner
```

**Install**: dopo `adb install -r` attendere >=30s e verificare il md5 di
`lib/arm/libfire.so` (via `run-as x.y md5sum`) PRIMA di qualsiasi reboot
o power-cycle: un ciclo a ~20s dall'install ha corrotto la lib sul flash
(`bad ELF magic`, chain morta per l'intero boot — 27 nov).

File:
- `jni/fire.c` — chain + plant + diagnostiche. Log files/flog; mirror
  shm@0x20000 solo con flag shmlog (era landmine heap-corruption)
- `src/x/y/{B,S,P,A,Fire}.java` — receiver/service/bridge/activity/JNI
- `libs/` lib vendor estratte da p8
- `key.jks` keystore firma (CN=a)

## Limiti noti

- La chain e' una corsa contro il traffico di ampservice: a volte muore
  a meta' splat (SIGBUS -> critical reboot). Con settle+ring_quiet la
  percentuale di successo sale, ma non e' 100%: ogni boot e' una giocata.
- ROOT-CAUSE CRASH TV-on (27 nov, 3 tombstone + prove live): NON era
  corruzione di contenuto — era la **O_TRUNC su /dev/amp/shm** che
  restringe fisicamente l'arena dell'allocator condiviso (verificato:
  `echo>` -> wc -c = 1; riestendere legge zeri). Ogni `echo '!cmd'>`host
  e ogni clear `echo>` del demone troncavano l'arena; al primo alloc
  video la mappatura server tocca pagine oltre la size -> SIGBUS
  BUS_ADRERR in MV_OSAL_SHM_Allocate+1360 (str veleno su entry tabella
  a ~+0x2a08). Size persistente tra restart -> crash-loop -> recovery.
  I registri bad2dead/dead001e dei tombstone sono i TIMBRI NORMALI di
  poison dell'allocator (entry 0x14B a partire da 0x60), non corruzione.
  FIX: mai `>` su shm — `9<>` o pwrite; heal byte a 0x13ffff; staging
  su shm_dbg. Verificato: 15+ min video H264 continui, tabella intatta.
- ROOT-CAUSE FREEZE (27 nov, 2 freeze documentati): busy-spin del
  demone su `read` di shm = migliaia di open/read/sec sul driver amp;
  sotto carico video = starvation progressiva (binder starved -> wedge
  kernel -> si sblocca SOLO quando il video si ferma). Gia' sospettato
  il 6 nov. FIX: fifo /dev/amp/m con read bloccante (auto-upgrade
  appena permissive consente mknod). La finestra di spin residua e'
  ~1min tra demone-start e flip permissive — non accendere video in
  quel minuto.
- Corollario: movian (HOME) NON era il colpevole delle tempeste
  MediaCodec — erano sintomo del problema shm/freeze.
- Se il box resta giu': power-cycle Shelly (`exploits/26-tethered-root/cycle.sh`).
- In permissive TUTTO il sistema e' piu' permissivo (ogni dominio puo'
  tutto): prezzo accettato per il root completo senza hop di dominio.
