#!/usr/bin/env bash
# =============================================================================
#  Pare-feu local UFW  —  ubuntu-victime (192.168.56.30)
#  Politique : tout refuser en entrée, sauf SSH et HTTP depuis le réseau du
#  laboratoire. Résultat attendu d'un « nmap -sS » depuis Kali : 22 et 80
#  ouverts, les autres ports filtrés.
#
#  ATTENTION : les ports publiés par Docker (8080, 8081, 3000) passent par la
#  chaîne DOCKER d'iptables et ne sont PAS filtrés par UFW. Le filtrage de ces
#  ports est assuré par OPNsense (voir pare-feu/opnsense/).
#
#  Usage : sudo bash ufw-setup.sh
# =============================================================================
set -euo pipefail

LAB_NET="192.168.56.0/24"

ufw --force reset

ufw default deny incoming
ufw default allow outgoing

# SSH, limité (au-delà de 6 connexions en 30 s depuis une même IP : refus)
ufw limit from "$LAB_NET" to any port 22 proto tcp comment 'SSH lab'

# HTTP Apache
ufw allow from "$LAB_NET" to any port 80 proto tcp comment 'HTTP Apache'

# Ping depuis le réseau du labo : autorisé par défaut dans /etc/ufw/before.rules

# Journalisation des paquets refusés (/var/log/ufw.log, collecté par Filebeat)
ufw logging medium

ufw --force enable
ufw status verbose
