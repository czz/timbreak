# timbreak — root su TIM Box (Technicolor UZW4010TIM / DWT765TI)

<p align="center"><img src="timbreak.jpg" width="480"></p>

Root completo sul decoder TIM Box (armv7 userspace / kernel arm64 4.9.96,
Android 8.0 API26, SELinux enforcing, KASLR off) **senza toccare partizioni
firmate né dm-verity**. Due modalità complementari:

## Dispositivi supportati

| device | model | kernel | stato |
|---|---|---|---|
| TIM Box | UZW4010TIM | 4.9.96 build Apr 12 2022 | verificato stabile |
| "skipper" | DWT765TI | 4.9.96 build Apr 21 2022 | verificato — exploit identico, zero modifiche |

La piattaforma Technicolor/TIM è condivisa: libc, libampclient, libOSAL e
l'intero userspace vendor risultano byte-identici tra i due modelli, e gli
offset kernel usati dal plant (`init_uts_ns`, `selinux_enforcing`,
`audit_enabled`) coincidono esattamente — verificati contro il vmlinux
estratto dal boot dump di entrambi i dispositivi. La chain untethered è
stata provata end-to-end sul DWT765TI: boot → demone root → permissive →
fifo, stabile oltre la finestra critica (~11 min).

| | tethered | untethered |
|---|---|---|
| trigger | manuale via adb a ogni boot | automatico a ogni boot (APK installato) |
| risultato | uid=0 dominio **dumpstate** | uid=0 dominio ampservice + **SELinux permissive** |
| shell | completa (toybox/toolbox) | completa (toybox, in permissive nessun blocco) |
| tempo al root | ~10-20 min (boot ~90s + settle load + fire ~5s + credr ~4-13min) | ~1-3 min (automatico; fifo ~13s dopo il demone) |
| stato | maturo, deterministico | stabile (chain in corsa col middleware — a volte serve un secondo boot) |

L'untethered eredita tutte le primitive scoperte col tethered: **stessa
chain ampservice RCE, stessa write physmem gal3d**, solo orchestrate da un
APK invece che da shell adb.

## La chain in comune

```
/dev/graphics/gal3d ioctl cmd18 WRITE_DATA
  -> write physmem u32 arbitraria via ioremap (DRAM diretta, no cache)

ampservice RCE (GIOP inject nel ring buffer dmabuf)
  -> system("sh /dev/amp/shm_dbg &") nel demone ampservice (uid=0) —
     detach: system() torna, l'RPC GetSTC si completa (niente frame
     parcheggiato = niente watchdog free/UAF)
```

⚠ regole d'oro del canale (root-cause dei crash storici, 27 nov):
- **MAI `>` su `/dev/amp/shm`**: O_TRUNC restringe fisicamente l'arena
  dello SHM allocator server → SIGBUS in MV_OSAL_SHM_Allocate al primo
  alloc video (crash TV-on, boot-loop, recovery). Write solo via `9<>`
  o pwrite; la mailbox vera e' la fifo `/dev/amp/m`.
- script/staging SOLO su `/dev/amp/shm_dbg` — a shm+0x60 inizia la
  tabella blocchi dell'allocator (poison bad2dead/dead001e nei
  tombstone = timbri normali, non corruzione).
- il demone deve leggere su fifo bloccante — il poll busy-spin su shm
  martella il driver amp e wedge il kernel sotto carico video.

## tethered/

Root a dominio **dumpstate** con SELinux ancora enforcing — hop di dominio
via patch del security blob (`task_security_struct.sid`).

1. `go-en.sh` arma ftrace kmem (`kmem_cache_alloc`/`kmalloc` loggano i puntatori)
2. `credr` fa burst setresuid da un figlio → leak dei VA di `struct cred` (192B)
   e del blob SELinux (24B) dal trace
3. write gal3d: uid=0+caps nel cred, poi sid-scan fino a trovare `dumpstate`
4. il figlio diventa uid=0/dumpstate → canale comandi `/data/local/tmp/rc`→`rco`

Richiede adb shell a ogni boot. Vedi `tethered/README.md`.

## untethered/

APK (`timroot.apk`, package `x.y`) con receiver `BOOT_COMPLETED`:

1. chain ampservice RCE in-process (lib vendor dlopenate, patch GOT per
   intercettare il doorbell, GIOP inject) → demone sh uid=0
2. **due write gal3d**: `selinux_enforcing` (phys `0x226B8444`) +
   `audit_enabled` (phys `0x226A645C`) — senza la seconda, la tempesta
   di avc in permissive (~1400 rec/s) uccide il box in minuti
3. il demone uid=0 esegue qualsiasi binario — canale mailbox fifo
   `/dev/amp/m` (read bloccante) → `/dev/amp/o`; client: `rsh/rsh`

Vedi `untethered/README.md` per architettura, indirizzi kernel e limiti noti.

## dumper/

`dumpparts.sh` — dump delle partizioni via fifo root (`/dev/amp/m`).
Identico su entrambi i modelli (il layout by-name della eMMC coincide):
dd on-box per partizione → chmod → `adb pull` in `parts/<device>/`,
più `boot0`/`boot1` eMMC. Richiede il demone root up; skip automatico
dei file già presenti (resume-friendly).

```sh
cd dumper
./dumpparts.sh 192.168.1.115:5555          # tutte le partizioni
./dumpparts.sh 192.168.1.115:5555 p7 p8    # solo boot+system
```

## tvfix/

`tvfix.sh` — flippa la ownership dei canali DVB nel db del TvProvider
da `com.technicolor.android.dtvinput` a un package a scelta (default
movian — vale per qualunque player che legga il TvProvider), che così
legge l'intera lista canali. Deploy verificato + restart reale del
provider (pid check). Da rilanciare dopo ogni scansione canali.
Vedi `tvfix/README.md`.

```sh
cd tvfix
./tvfix.sh                       # box da ../timbox.conf
./tvfix.sh 192.168.1.27:5555     # device esplicito
```

## Indirizzi kernel (misurati sul device — ground truth)

```
_text_phys        = 0x21880000   (oracle uts live: init_uts_ns nodename)
selinux_enforcing = 0x226B8444   (vmlinux-to-elf su kernel dumpato, off 0xe38444)
audit_enabled     = 0x226A645C   (off 0xe2645c — azzerare SEMPRE con enforcing)
init_uts_ns       = _text_phys + 0xcf7738
```

memstart=0, linear map: `phys = VA - 0xffffffc000000000`. KASLR assente:
gli indirizzi non cambiano tra boot.

## Infrastruttura di laboratorio

- box: `192.168.1.115:5555` (adb over wifi)
- power relay: Shelly Plug Gen3 @ `192.168.1.46` — `./tethered/cycle.sh`
  power-cycle hardware (necessario quando il box si impalla: i processi
  root non sono killabili da shell e `adb reboot` non morde)
- boot completo ~50-90s; se adb non torna entro 3min → ricicla

## Build

```sh
# tethered (aarch64 gcc + NDK):
cd tethered && ./build.sh

# untethered (NDK + JDK + android build-tools):
cd untethered && ./build.sh   # produce timroot.apk
```

## Sicurezza / stabilità

- `ampservice` è `critical` in init.rc: un suo crash riavvia il box.
  La chain è intrinsecamente una corsa contro il traffico reale del
  middleware TIM su quel servizio — il fallimento tipico è un reboot,
  non un hang. L'untethered riprova automaticamente al boot successivo.
- SELinux permissive espone l'intero sistema (ogni dominio può tutto):
  è il prezzo della semplicità — niente scan sid, niente hop di dominio,
  una write sola invece di centinaia.
- Nessuna modifica a partizioni: tutto vive in `/data` (APK) o in RAM
  (demone, patch kernel) — un factory reset o la disinstallazione
  dell'APK rimuove ogni traccia.

## Magic keycodes (wizard — box nuovo/factory reset)

Il wizard di setup TIM (`com.technicolor.android.skipper.setupwizard`,
`PartnerPreSetupActivity` — la primissima schermata) tiene un buffer
scorrevole degli ultimi 12 keycode e riconosce due varianti del Konami
code, digitabili da telecomando, tastiera USB o CEC:

```
↑ ↑ ↓ ↓ ← → ← → 1 2 1 2   →  adb_enabled=1 (Global)
↑ ↑ ↓ ↓ ← → ← → 2 1 2 1   →  skip wizard completo:
                             device_provisioned=1,
                             user_setup_complete=1,
                             tv_user_setup_complete=1,
                             setupwraith disabilitato
```

Su un box appena acceso basta la prima sequenza alla schermata di
pairing: `adbd` parte subito (`service.adb.tcp.port=5555` è già in
`default.prop` → ascolta su TCP appena `adb_enabled` va a 1). Resta
solo il click OK sul dialog di autorizzazione RSA alla prima
`adb connect`. Zero account TIM, zero wizard completato. La seconda
sequenza marca il provisioning come fatto e porta direttamente alla
home.

## Licenza e disclaimer

Licenza MIT — vedi [LICENSE](LICENSE). Questo progetto è solo per uso
didattico e di ricerca su dispositivi di propria proprietà: gli autori
non sono responsabili di alcun danno, brick, perdita di dati o uso
illecito — vedi [DISCLAIMER.md](DISCLAIMER.md). **L'uso è interamente
a proprio rischio.**
