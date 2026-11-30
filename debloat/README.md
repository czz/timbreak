# debloat — sblocco software del TIM Box

Debloat del TIM Box (Technicolor UZW4010TIM e DWT765TI "skipper",
Android 8.0 — inventario pacchetti identico) e sostituzione del launcher
TIM con un launcher a scelta come HOME.

Richiede: `adb` sul box + root daemon attivo con fifo (`../rsh/`).

## File

| File | Ruolo |
|---|---|
| `xml-surgery.py` | edit di `package-restrictions.xml`: disable foglie + launcher HOME |
| `apply-xml-surgery.sh` | pull → edit → push → verifica read-back → reboot immediato |
| `debloat.sh` | entry point: delega ad apply-xml-surgery.sh |

## Uso

```
./debloat.sh                                    # HOME = movian (default)
./debloat.sh org.example.tvhome/.MainActivity   # HOME = altro launcher
```

La chirurgia e' testabile offline senza toccare il box:

```
python3 xml-surgery.py pr.xml out.xml [launcher]   # exit 1 se un target non matcha
```

## Cosa fa la chirurgia XML

`/data/system/users/0/package-restrictions.xml` persiste per ogni
pacchetto lo stato enabled/disabled e le preferred-activities.
Un solo edit atomico, un solo reboot:

1. **`enabled="3"`** (disabled-user persistente) su 16 foglie:
   auto-update TIM (`timvision.upgrade`), gestione remota
   carrier (`com.movenda.*`, `com.technicolor.*ota*` — anti-unroot),
   cluster `it.telecomitalia.*` (tutti e 7 insieme — mai parziale),
   foglie partner (`dazn`, `hayu`, `figc`). I pacchetti Google restano
   per scelta. **`timvision.telemetry` NON si disabilita**: rompe la
   scansione canali — vedi Lezioni.
2. **HOME → launcher a scelta**: enable del componente HOME se serve
   (alias disabled-by-default come `.HomeLauncher` di movian) +
   preferred-activity HOME — il sistema risolve HOME direttamente
   senza chooser
3. **`BoxMainActivity` in disabled-components** di `timvision.launcher`:
   la UI TIM muore. Necessario su ogni box — anche con la HOME preferita
   altrove il componente verrebbe comunque avviato al boot e prenderebbe
   il focus (verificato su dwt765ti). Solo `BoxMainActivity`:
   `TvMainActivity` resta enabled — il player TV resta lanciabile —
   e i middleware sono componenti separati, non toccati.

`apply-xml-surgery.sh` verifica il read-back prima del reboot: se il
file sul box non corrisponde all'edit, NESSUN reboot e sistema intatto.

## Cosa NON fa — e perche'

**Niente uninstall, per design.** Tecnicamente i pacchetti si potrebbero
disinstallare (`pm uninstall`) o cancellare (`rm` su /data/app) — ma il
disable ottiene lo stesso risultato pratico a rischio zero:

| | disable (questo tool) | uninstall/delete |
|---|---|---|
| RAM/CPU/avvio boot | zero | zero |
| spazio liberato | zero | ~zero comunque: le copie base in `/system/priv-app` restano (partizione read-only) |
| revert | `pm enable <pkg>`, istantaneo | reinstallazione manuale, dati persi |
| rischio brick | nullo | reale — vedi sotto |

I dettagli:

- **NIENTE `pm uninstall`, NIENTE `rm -rf /data/app`**: la cancellazione
  fisica delle copie aggiornate delle priv-app e' IRREVERSIBILE — le app
  ricadono sulle versioni vecchie di /system, incompatibili coi dati
  esistenti, crash-loop al boot, tempesta binder su system_server,
  factory reset (successo il 27 nov). `enabled="3"` ha lo stesso
  effetto pratico ed e' reversibile.
- Le app di sistema vivono in `/system/priv-app` (read-only + verity):
  cancellarle davvero richiede repack e flash della system image —
  un progetto a parte, non un debloat.
- Il cluster `it.telecomitalia.*` ha dipendenze incrociate: rimozioni
  parziali lasciano client orfani in crash-loop.

**Se volete disinstallare lo stesso: a vostro rischio.** Non e' supportato,
non serve a niente in piu', e la strada del factory reset e' gia' stata
percorsa una volta.
- **`timvision.launcher` NON si disabilita a package-level**: contiene
  il player TV (`com.canal.ui.tv.TvMainActivity`) e i middleware —
  la TV live morirebbe. La chirurgia disabilita solo il componente
  `BoxMainActivity` (la UI), che e' tutto il risparmio che serve.

## Lezioni (errori gia' pagati una volta)

- **`timvision.telemetry` NON si disabilita — rompe la scansione canali**
  (verificato sullo smali, 28 nov): `dtvscan.project` scrive le sue
  "traps" con `ContentResolver.insert("content://timvision.telemetry/traps")`
  come PRIMA istruzione di `startScan()` — zero try/catch in tutto
  `TrapSender`. Col package disabled il provider non esiste, l'insert
  lancia `IllegalArgumentException` e la scansione muore prima di
  toccare il tuner. Stesso hook in scan completata/fallita/annullata.
  Non e' una foglia: e' un hard-dependency del flusso di scansione.
- **`com.android.providers.contacts` NON si rimuove**: il servizio
  Bluetooth PBAP registra un content observer su `com.android.contacts`;
  senza, `AdapterService` crasha in loop → BT morto + tempesta binder →
  freeze del box in 10-40 minuti. Stessa cautela per `providers.calendar`.
- I crash-loop di servizi di sistema esauriscono il binder vma di
  system_server — il danno NON guarisce a caldo, serve un boot pulito.
- Il cluster `it.telecomitalia.*` si binda a vicenda: disabilitarne
  una parte lascia le altre in crash-loop. O tutti e 7 o nessuno.
- Il PackageManager riscrive `package-restrictions.xml` a ogni evento:
  dopo il deploy reboot IMMEDIATO, niente operazioni pm in mezzo.

## Telemetria attiva ma muta: filtraggio egress (opzionale)

`timvision.telemetry` deve restare enabled per la scansione canali, ma
si puo' impedire che i dati escano: il provider vive, le trap si
accumulano nel buffer Room locale, gli upload falliscono.

Endpoint da bloccare (analisi del dex, 28 nov):

| host | ruolo |
|---|---|
| `DS-Telemetry-HUB.azure-devices.net` | collector principale — Azure IoT Hub TIM (MQTT :8883, HTTPS :443) |
| `api.ipify.org` | rilevamento IP pubblico |
| `app-measurement.com` | Google Analytics measurement protocol |
| `firebaseinstallations.googleapis.com`, `firebase-settings.crashlytics.com` | Firebase/Crashlytics (opzionale — usati anche da altre app) |

Metodi, in ordine di preferenza:

1. **DNS filter sul router/firewall** (Pi-hole, AdGuard, regole DNS del
   router): sinkhole dei domini sopra. Robusto — gli IP cloud di Azure
   ruotano, il dominio no.
2. **iptables sul box** (root): meno robusto per i domini cloud
   (IP variabili), efficace per il traffico IoT Hub sulla porta MQTT:
   ```
   iptables -I OUTPUT -p tcp --dport 8883 -j DROP
   ```
   Nota: le regole non sopravvivono al reboot — servirebbe re-apply
   via root mailbox a ogni boot.

Le trap restano nel buffer Room locale del box — esiste un meccanismo
di cleanup (`it.telecomitalia.action.EXEC_TELEMETRY_CLEAN` nel dex);
la dimensione reale del buffer non e' stata verificata.

## Movian come launcher

L'APK `movian-go.apk` (release GitHub czz/movian-go) ha gia' a bordo:

- activity-alias `.HomeLauncher` (HOME/DEFAULT, disabled di default —
  la chirurgia lo abilita)
- `HomeKeyService` — accessibility service che consuma il tasto HOME
  prima del sistema; va abilitato in settings secure:
  `settings put secure enabled_accessibility_services com.moviango.mediaplayer/com.moviango.mediaplayer.HomeKeyService`
  e `settings put secure accessibility_enabled 1`

Se movian manca o crasha, resta `com.android.tv.settings.system.FallbackHome`
(AOSP emergency home) come ultima spiaggia — il box non resta senza UI.
