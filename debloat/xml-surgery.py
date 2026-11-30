#!/usr/bin/env python3
# xml-surgery.py — edit di /data/system/users/0/package-restrictions.xml
#
# Operazioni (idempotenti, in un solo reboot):
#   1. enabled="3" (disabled-user persistente) sulle foglie — vedi DISABLE
#   2. launcher custom: enable del componente HOME se serve (alias
#      disabled-by-default) + preferred-activity HOME
#      (no-op se gia' deployato)
#
# uso:  python3 xml-surgery.py input.xml output.xml [launcher]
#       launcher = "package/.Component" oppure "package/com.full.Class"
#       default: com.moviango.mediaplayer/.HomeLauncher
#       es.:    python3 xml-surgery.py in.xml out.xml org.example.tvhome/.MainActivity
#
# REGOLE DURE (errori gia' pagati):
#   - timvision.launcher NON si tocca a package-level: contiene il player
#     TV (com.canal.ui.tv.TvMainActivity) e i middleware — enabled=3
#     uccide la TV live. La sua UI e' gia' morta via disabled-components.
#   - NIENTE pm uninstall, NIENTE rm -rf /data/app: la cancellazione
#     fisica delle copie aggiornate delle priv-app e' IRREVERSIBILE
#     (crash-loop al boot -> factory reset, gia' successo il 27 nov).
#
# exit 1 se un target DISABLE non matcha — mai no-op silenziosi.
import sys, re

src, dst = sys.argv[1], sys.argv[2]
launcher = sys.argv[3] if len(sys.argv) > 3 else 'com.moviango.mediaplayer/.HomeLauncher'

if '/' not in launcher:
    print("launcher deve essere nella forma package/.Component — ricevuto: %s" % launcher)
    sys.exit(2)
lpkg, lcomp = launcher.split('/', 1)
# classe completa per gli item enabled/disabled-components
lfull = (lpkg + lcomp) if lcomp.startswith('.') else lcomp
# forma flatten per preferred-activities (come la scrive PackageManager)
lflat = '%s/%s' % (lpkg, lcomp)

data = open(src).read()
fails = []

print("launcher target: %s (%s)" % (launcher, lfull))

# --- 1. componente HOME del launcher: disabled -> enabled ---------------
# serve solo se il launcher ship'pa il componente HOME disabilitato di
# default (es. l'alias .HomeLauncher di movian); per launcher normali
# non c'e' nulla da abilitare — informativo, non errore.
pat_dis = (r'(<pkg name="%s"[^>]*>)\s*<disabled-components>\s*<item name="%s" />\s*</disabled-components>'
           % (re.escape(lpkg), re.escape(lfull)))
data, n = re.subn(pat_dis,
    r'\1\n        <enabled-components>\n            <item name="%s" />\n        </enabled-components>' % lfull,
    data)
if n:
    print("launcher: componente HOME enabled (era in disabled-components)")
elif re.search(r'<item name="%s" />' % re.escape(lfull), data):
    print("launcher: componente HOME gia' enabled — no-op")
else:
    print("launcher: nessun componente da abilitare (normale se la HOME activity e' enabled di default)")

# --- 2. preferred-activity HOME -> launcher -----------------------------
ITEM = '''<item name="%s" match="108000" always="true" set="2">
            <set name="timvision.launcher/com.canal.box.ui.boot.BoxMainActivity" />
            <set name="%s" />
            <filter>
                <action name="android.intent.action.MAIN" />
                <cat name="android.intent.category.HOME" />
                <cat name="android.intent.category.DEFAULT" />
            </filter>
        </item>''' % (lflat, lflat)

if '<preferred-activities />' in data:
    data = data.replace('<preferred-activities />',
        '<preferred-activities>\n        %s\n    </preferred-activities>' % ITEM)
    print("preferred-activities: HOME -> %s registrata" % lflat)
elif re.search(r'<item name="%s[^"]*"[^>]*match=' % re.escape(lflat), data) or lflat in data:
    print("preferred-activities: HOME %s gia' registrata — no-op" % lflat)
else:
    print("preferred-activities: blocco esistente con altra HOME — edit manuale necessario")
    fails.append('preferred-activities')

# --- 2b. BoxMainActivity disabled — la UI TIM deve morire ---------------
# Su un box fresco BoxMainActivity NON e' in disabled-components e riparte
# al boot anche con la HOME preferita altrove (focus verificato su
# dwt765ti). Va disabilitato esplicitamente. Solo BoxMainActivity:
# TvMainActivity resta enabled — il player TV resta lanciabile, e i
# middleware sono componenti separati. Enabled=3 sul package ucciderebbe
# tutto (player + middleware) — mai farlo.
BOXACT = 'com.canal.box.ui.boot.BoxMainActivity'
m = re.search(r'(<pkg name="timvision\.launcher"[^>]*>)(.*?)(\n    </pkg>)', data, re.S)
if not m:
    print("timvision.launcher: pkg NON TROVATO")
    fails.append('timvision.launcher')
elif re.search(r'<item name="%s" />' % re.escape(BOXACT), m.group(2)):
    print("timvision.launcher: BoxMainActivity gia' disabled — no-op")
else:
    body = m.group(2)
    item = '\n            <item name="%s" />' % BOXACT
    if '<disabled-components>' in body:
        body = body.replace('<disabled-components>', '<disabled-components>' + item, 1)
    else:
        body = body + '\n        <disabled-components>' + item + '\n        </disabled-components>'
    data = data[:m.start()] + m.group(1) + body + m.group(3) + data[m.end():]
    print("timvision.launcher: BoxMainActivity -> disabled-components")

# --- 3. foglie da disabilitare (enabled="3") ---------------------------
#  - timvision.upgrade:          auto-update carrier
#  - movenda/technicolor.ota:    gestione remota carrier (anti-unroot)
#  - telecomitalia cluster:      accoppiati — o TUTTI o nessuno (qui: tutti)
#  - dazn/hayu/figc:             foglie content-partner preinstallate
# I pacchetti Google restano per scelta (printspooler, tvtutorials,
# partnersetup, onetimeinitializer, play.games, feedback).
# NON includere MAI: timvision.launcher (player TV + middleware),
# com.android.providers.contacts/calendar (BT PBAP crash-loop),
# timvision.telemetry: NON e' una foglia — dtvscan.project scrive le sue
# "traps" con insert() nuda sul provider content://timvision.telemetry/traps
# come PRIMA istruzione di startScan() (zero try/catch in TrapSender):
# con il package disabled il provider manca, l'eccezione uccide la
# scansione canali prima che parta. Verificato sullo smali il 28 nov.
DISABLE = [
    'timvision.upgrade',
    'com.movenda.omadm.tv', 'com.movenda.p4mcore',
    'com.technicolor.ota', 'com.technicolor.app.ota', 'com.technicolor.checkota',
    'it.telecomitalia.accountmanager', 'it.telecomitalia.linemanager',
    'it.telecomitalia.timppapp', 'it.telecomitalia.games',
    'it.telecomitalia.thefilmclub', 'it.telecomitalia.timmusic_tv',
    'it.telecomitalia.digitalsupport',
    'com.dazn', 'com.upst.hayu', 'com.figc.vivoazzurrotv',
]
ndis = 0
for pkg in DISABLE:
    pat = r'<pkg name="%s" ceDataInode="([^"]+)"(?![^>]*enabled=)([^>]*?)' % re.escape(pkg)
    data, n = re.subn(pat, r'<pkg name="%s" ceDataInode="\1" enabled="3"\2' % pkg, data)
    if n:
        ndis += 1
        print("disable: %-45s enabled=3" % pkg)
    elif re.search(r'<pkg name="%s" [^>]*enabled="3"' % re.escape(pkg), data):
        print("disable: %-45s gia' enabled=3 — no-op" % pkg)
    else:
        print("disable: %-45s NESSUN match" % pkg)
        fails.append(pkg)

open(dst, 'w').write(data)
import xml.etree.ElementTree as ET
ET.parse(dst)
print("---")
print("xml valido, %d pacchetti disabilitati" % ndis)
if fails:
    print("FALLITI: %s" % ', '.join(fails))
    sys.exit(1)
print("ok")
