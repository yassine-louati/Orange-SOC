# Orange-SOC — Laboratoire SOC / SIEM avec assistant IA

Projet de stage d'été (TEK-UP, Ingénierie SSIR-H / Cybersécurité) réalisé par **Jasser Iben Ezzine** et **Yassine Louati**.

Ce dépôt regroupe les configurations, règles de détection, scénarios d'attaque et scripts d'un laboratoire
qui reproduit un petit **Security Operations Center** : on suit une attaque de bout en bout, depuis le
paquet envoyé par l'attaquant jusqu'à l'alerte lue par l'analyste.

**Stack :** Elasticsearch · Logstash · Kibana · Filebeat · Suricata 8 · auditd · UFW · Docker · OPNsense · Python · Ollama (llama3.2)

> **Résultat principal.** Le 19 novembre 2026, une injection SQL envoyée depuis Kali vers DVWA a été
> détectée par Suricata à 13:20:51 et indexée dans Kibana à 13:20:55, soit **moins de 4 secondes** sans
> intervention humaine.

---

## Architecture

```
                         Réseau privé VirtualBox 192.168.56.0/24
 ┌──────────────────┐                                         ┌──────────────────────────┐
 │  Kali Linux      │  nmap / hydra / gobuster / curl         │  Ubuntu Victime          │
 │  192.168.56.106  │ ──────────────────────────────────────▶ │  192.168.56.30           │
 └──────────────────┘            │                            │  SSH, Apache, auditd,    │
                                 │ (trafic observé)           │  UFW, Filebeat, Docker : │
                                 ▼                            │  nginx:8080 dvwa:8081    │
                      ┌──────────────────────┐               │  juice-shop:3000         │
                      │  Ubuntu IDS          │               └────────────┬─────────────┘
                      │  Suricata + Filebeat │                            │ Filebeat (auth,
                      └──────────┬───────────┘                            │ apache, auditd)
                                 │ eve.json → 5044                        │ → 5044
                                 ▼                                        ▼
                      ┌───────────────────────────────────────────────────────────┐
                      │  Ubuntu ELK  192.168.56.10                                │
                      │  Logstash (beats.conf) → Elasticsearch → Kibana :5601     │
                      │  Règle d'alerte + email · Assistant IA (Python + Ollama)  │
                      └───────────────────────────────────────────────────────────┘

   OPNsense 26.7 (en intégration) : WAN 192.168.100.1/24 côté attaquant, LAN 192.168.56.254/24
```

Détails : [docs/architecture.md](docs/architecture.md)

### Plan d'adressage

| Machine        | Rôle                       | Composants                                             | Adresse                              |
|----------------|----------------------------|--------------------------------------------------------|--------------------------------------|
| Kali Linux     | Attaquant                  | Nmap 7.99, Hydra, Gobuster 3.8.2, curl                 | 192.168.56.106                       |
| Ubuntu Victime | Société simulée            | SSH, Apache 2.4.58, auditd, UFW, Filebeat, Docker      | 192.168.56.30                        |
| Ubuntu IDS     | Sonde de détection         | Suricata 8.0.6, Filebeat 8.19                          | réseau 192.168.56.0/24               |
| Ubuntu ELK     | SIEM et assistant IA       | Elasticsearch, Logstash, Kibana, Python, Ollama        | 192.168.56.10                        |
| OPNsense       | Pare-feu (en intégration)  | Filtrage attaquant → victime                           | WAN 192.168.100.1 / LAN 192.168.56.254 |

Tous les serveurs tournent sous Ubuntu Server 24.04.4 LTS dans Oracle VirtualBox.

---

## Chaîne fonctionnelle

1. Kali envoie un trafic de test vers la victime.
2. Suricata analyse le trafic et écrit ses alertes dans `fast.log` et `eve.json`.
3. Filebeat (IDS et victime) transmet les événements à Logstash sur le port **5044**.
4. Logstash normalise les événements, Elasticsearch les indexe (`filebeat-AAAA.MM.JJ`) et Kibana les affiche.
5. Une règle Kibana interroge les alertes chaque minute et déclenche un email.
6. L'assistant Python lit les alertes dans Elasticsearch et les fait analyser par un modèle local (Ollama).

---

## Organisation du dépôt

```
.
├── docs/                      Architecture, roadmap, résultats, plan DMZ et validation
├── elk/
│   ├── logstash/beats.conf    Pipeline Logstash (entrée 5044 → filtres → Elasticsearch)
│   └── kibana/                Data view, tableaux de bord, règles d'alerte et de corrélation
├── ids/
│   ├── suricata/              local.rules (signatures « SOC LAB ») et extrait de suricata.yaml
│   └── filebeat/              Filebeat de la sonde (envoi de eve.json)
├── victime/
│   ├── filebeat/              Filebeat de la victime (SSH, Apache, auditd)
│   ├── auditd/                Règles d'audit (commandes et fichiers sensibles)
│   ├── ufw/                   Politique du pare-feu local
│   ├── ssh/                   Durcissement du serveur SSH
│   └── docker/                Société simulée : nginx, DVWA, Juice Shop
├── pare-feu/opnsense/         Politique actuelle et règles de la DMZ cible
├── attaques/                  Scénarios d'attaque lancés depuis Kali
└── ia-assistant/              Assistant SOC : Elasticsearch + Ollama → rapport d'incident
```

---

## Roadmap et état d'avancement

| Phase | Contenu                                                                        | État        |
|-------|--------------------------------------------------------------------------------|-------------|
| 1     | Plan d'adressage IP, connectivité, UFW sur la victime                          | Réalisé     |
| 2     | Logstash `beats.conf`, Filebeat victime et IDS, Data View `filebeat-*`         | Réalisé     |
| 3     | Règles Suricata `local.rules`, envoi de `eve.json`, auditd                     | Réalisé     |
| 4     | Attaques depuis Kali : Nmap, Hydra, Gobuster, injection SQL                    | Réalisé     |
| 5     | Tableaux de bord Kibana, règle d'alerte et notification email                  | Partiel     |
| 6     | Assistant IA : alertes Elasticsearch + LLM local, rapport d'incident           | Partiel     |
| +     | Pare-feu OPNsense, puis segmentation LAN / DMZ                                  | En cours    |

Le détail par phase, avec les preuves et ce qui reste à faire, est dans [docs/roadmap.md](docs/roadmap.md).

---

## Démarrage rapide

```bash
# Serveur ELK
sudo cp elk/logstash/beats.conf /etc/logstash/conf.d/beats.conf
sudo cp elk/logstash/pipelines.yml /etc/logstash/pipelines.yml
sudo systemctl restart logstash

# Sonde IDS
sudo cp ids/suricata/local.rules /etc/suricata/rules/local.rules
sudo suricata -T -c /etc/suricata/suricata.yaml      # test de la configuration
sudo systemctl restart suricata
sudo cp ids/filebeat/filebeat.yml /etc/filebeat/filebeat.yml && sudo systemctl restart filebeat

# Victime
sudo bash victime/ufw/ufw-setup.sh
sudo cp victime/auditd/soc.rules /etc/audit/rules.d/soc.rules && sudo augenrules --load
sudo cp victime/filebeat/filebeat.yml /etc/filebeat/filebeat.yml && sudo systemctl restart filebeat
cd victime/docker && sudo docker compose up -d

# Assistant IA (sur ELK)
cd ia-assistant && python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt && cp .env.example .env    # renseigner .env
python soc_assistant.py --heures 24 --sortie rapports/
```

---

## Avertissement

Toutes les attaques visent uniquement les machines virtuelles du laboratoire, sur un réseau isolé.
DVWA et Juice Shop sont volontairement vulnérables : ne jamais les exposer sur un réseau réel ni y
placer de données réelles. Aucun mot de passe ni clé n'est stocké dans ce dépôt : les secrets sont
lus depuis des variables d'environnement ou le keystore Logstash.
