#!/bin/bash
# debloat.sh — entry point del debloat: delega alla chirurgia XML.
#
# DOTTRINA (errori gia' pagati — vedi README.md e ../../DEBLOAT.md):
#   DEBLOAT SICURO = solo foglie via package-restrictions.xml.
#   NIENTE pm uninstall, NIENTE rm -rf /data/app — la cancellazione fisica
#   delle copie aggiornate delle priv-app e' IRREVERSIBILE: crash-loop al
#   boot, tempesta binder su system_server, factory reset (27 nov).
#   La versione precedente di questo script faceva entrambe le cose:
#   e' stata ritirata. enabled="3" ha lo stesso effetto pratico
#   (i pacchetti non partono) ed e' reversibile con un edit.
#
# uso: ./debloat.sh [launcher]     (default com.moviango.mediaplayer/.HomeLauncher)

cd "$(dirname "$0")"
exec ./apply-xml-surgery.sh "$@"
