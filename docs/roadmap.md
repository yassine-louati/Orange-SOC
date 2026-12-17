# Roadmap du projet

Chaque phase a été validée par une capture. Les dates proviennent des captures du rapport.

## Chronologie

| Date (2026)  | Jalon                                                            |
|--------------|------------------------------------------------------------------|
| 29 juillet   | Connexion SSH depuis Kali vers le serveur ELK                    |
| 31 juillet   | Services ELK, services de la victime et sonde Suricata actifs    |
| 10 août      | Premiers journaux dans Kibana : 61 documents en 15 minutes       |
| 20 août      | Scan Nmap et première alerte de scan                             |
| 31 août      | Récupération de 15 alertes en Python, modèle local installé      |
| Mi-novembre  | Création des trois conteneurs Docker                             |
| 16 novembre  | Première injection SQL détectée sur DVWA                         |
| 19 novembre  | Démonstration complète et mise en route d'OPNsense               |

---

## Phase 1 — Plan d'adressage IP et validation du réseau ✅

- Adresses statiques sur `192.168.56.0/24` (voir [architecture.md](architecture.md)).
- Connectivité testée (`ping`, `ssh orange@192.168.56.10` depuis Kali, `hostname` = `ubuntu-elk`).
- UFW sur la victime : SSH et HTTP autorisés, le reste refusé → [`victime/ufw/ufw-setup.sh`](../victime/ufw/ufw-setup.sh).

## Phase 2 — Centralisation et normalisation des journaux ✅

- Pipeline Logstash `/etc/logstash/conf.d/beats.conf` : entrée Beats 5044, filtres, sortie Elasticsearch
  → [`elk/logstash/beats.conf`](../elk/logstash/beats.conf).
- Filebeat orienté vers Logstash sur la victime et l'IDS → [`victime/filebeat`](../victime/filebeat), [`ids/filebeat`](../ids/filebeat).
- Data View Kibana `filebeat-*`, champ de temps `@timestamp`.
- Preuve : 61 documents reçus de `ubuntu-victime` le 10 août (auditd, sessions SSH).

**Difficultés :** erreur de résolution de nom puis `curl: (52) Empty reply from server`. Cause : Elasticsearch 8
active TLS par défaut, il faut interroger `https://` et non `http://`. Logstash redémarrait aussi en boucle
(compteur à 183) pendant la mise au point du pipeline : `sudo -u logstash /usr/share/logstash/bin/logstash
--path.settings /etc/logstash -t` permet de valider la syntaxe avant le redémarrage.

## Phase 3 — Suricata et durcissement ✅

- Signatures « SOC LAB » dans `/etc/suricata/rules/local.rules` → [`ids/suricata/local.rules`](../ids/suricata/local.rules).
- `eve.json` expédié à Logstash par Filebeat.
- auditd sur la victime → [`victime/auditd/soc.rules`](../victime/auditd/soc.rules).
- Durcissement SSH → [`victime/ssh/`](../victime/ssh/).

**Réglage :** la première version de la règle ICMP (SID 1000001) réagissait à tout ICMP, y compris aux
messages IPv6 de découverte de voisins, et noyait l'alerte de scan. En révision 3, elle ne vise plus que
les requêtes ping IPv4 (`itype:8`). Une classification a été ajoutée à chaque signature pour trier par gravité.

## Phase 4 — Simulation d'attaques depuis Kali ✅

Voir [`attaques/README.md`](../attaques/README.md).

| Scénario                 | Outil                         | Résultat                                       |
|--------------------------|-------------------------------|------------------------------------------------|
| Reconnaissance réseau    | Nmap, scan SYN                | Ports 22 et 80 ouverts, 998 ports filtrés      |
| Énumération web          | Gobuster, `common.txt`        | `index.html` (200), 4 chemins interdits (403)  |
| Brute force SSH          | Hydra                         | Deux essais, aucun mot de passe trouvé         |
| Injection SQL Apache     | curl → `page.php?id=…`        | 404, aucune exploitation                       |
| Injection SQL DVWA       | curl → port 8081              | Détectée par Suricata (SID 1000301)            |

## Phase 5 — Visualisation et corrélation dans Kibana ⚠️ partiel

- Tableaux de bord : [`elk/kibana/dashboards/`](../elk/kibana/dashboards/).
- Règle « Suricata Alert - SOC Lab » (Elasticsearch query, toutes les minutes) et connecteur SMTP
  `SOC-SMTP-Email` → [`elk/kibana/regles/`](../elk/kibana/regles/).
- **À corriger :** la requête initiale couvrait les SID 1000001–1000004 (l'injection SQL, SID 1000301,
  n'était pas incluse) et utilisait le champ `suricata.eve.alert.signature_id` au lieu de `alert.signature_id`.
  La requête corrigée est dans le dépôt. La réception d'un email reste à capturer.
- **Corrélation « > 10 échecs SSH puis un succès depuis la même IP » :** règle écrite
  ([`correlation-ssh-bruteforce.md`](../elk/kibana/regles/correlation-ssh-bruteforce.md)) mais non
  déclenchée, car les essais Hydra n'ont produit aucune connexion réussie.

## Phase 6 — Assistant SOC IA ⚠️ partiel

- `test_elasticsearch.py` : connexion validée.
- `get_alerts.py` : 15 alertes récupérées.
- Ollama + `llama3.2` installés sur ELK, premier test réussi (≈ 8 jetons/s sur CPU).
- `soc_assistant.py` : analyse des alertes à forte criticité et rapport Markdown → [`ia-assistant/`](../ia-assistant/).
- **À faire :** faire analyser une alerte réelle et relire le rapport produit.

## Phase 7 — Pare-feu OPNsense et DMZ 🚧 en cours

- OPNsense 26.7 démarré (mode live), règles WAN écrites → [`pare-feu/opnsense/`](../pare-feu/opnsense/).
- Le trafic de la démonstration n'a pas traversé le pare-feu (source `192.168.56.1` = hôte VirtualBox).
- Plan de segmentation LAN / DMZ : [dmz.md](dmz.md), tests : [validation.md](validation.md).

---

## Perspectives (par priorité)

1. Installer OPNsense sur disque, supprimer les contournements et tester le blocage.
2. Corriger la règle Kibana et prouver l'envoi d'un email sur l'injection SQL.
3. Envoyer les journaux du pare-feu vers ELK (syslog).
4. Faire analyser une alerte réelle par le modèle local, avec relecture par un analyste.
5. Valider la corrélation « dix échecs SSH puis un succès » et intégrer un poste Windows (Winlogbeat).
6. Migrer la victime dans la DMZ.
