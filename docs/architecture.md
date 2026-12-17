# Architecture du laboratoire

## 1. Hyperviseur et réseaux

Le laboratoire fonctionne sous **Oracle VirtualBox** sur un hôte Windows.

- Réseau privé hôte `192.168.56.0/24` : réseau du laboratoire (adresses statiques).
- Carte NAT `10.0.2.15` sur chaque serveur : accès Internet pour les mises à jour.

> La carte NAT de chaque VM est un chemin qui contourne le pare-feu OPNsense. Elle doit être supprimée
> avant les tests de blocage (voir [validation.md](validation.md)).

## 2. Machines

| Machine        | Hostname        | Adresse           | Services                                                          |
|----------------|-----------------|-------------------|-------------------------------------------------------------------|
| Kali Linux     | kali            | 192.168.56.106    | Nmap, Hydra, Gobuster, curl                                       |
| Ubuntu Victime | ubuntu-victime  | 192.168.56.30     | SSH (22), Apache (80), auditd, UFW, Filebeat, Docker (8080/8081/3000) |
| Ubuntu IDS     | ubuntu-ids      | 192.168.56.0/24   | Suricata 8.0.6, Filebeat 8.19                                     |
| Ubuntu ELK     | ubuntu-elk      | 192.168.56.10     | Elasticsearch (9200), Logstash (5044), Kibana (5601), Ollama (11434) |
| OPNsense 26.7  | —               | WAN 192.168.100.1 / LAN 192.168.56.254 | Filtrage, en intégration                       |

> Le premier schéma plaçait ELK en `.20` et la sonde en `.10`. Le déploiement réel utilise
> **ELK = 192.168.56.10** (vérifié par la session SSH et l'URL de Kibana). C'est la valeur utilisée
> dans tout le dépôt.

Exemple de configuration Netplan statique (victime) :

```yaml
# /etc/netplan/50-lab.yaml
network:
  version: 2
  ethernets:
    enp0s3:            # carte NAT (Internet)
      dhcp4: true
    enp0s8:            # réseau du laboratoire
      dhcp4: false
      addresses: [192.168.56.30/24]
```

## 3. Versions relevées

| Logiciel       | Version                | Logiciel         | Version            |
|----------------|------------------------|------------------|--------------------|
| Ubuntu Server  | 24.04.4 LTS            | Nmap             | 7.99               |
| Suricata       | 8.0.6                  | Gobuster         | 3.8.2              |
| Filebeat       | 8.19.19                | Apache (victime) | 2.4.58             |
| OPNsense       | 26.7 (FreeBSD 15.1)    | Modèle Ollama    | llama3.2 (2,0 Go)  |

## 4. Flux de données

```
Kali ──attaque──▶ Victime (22, 80, 8080, 8081, 3000)
                     │
        Suricata (IDS) observe le trafic ──▶ eve.json ──Filebeat──┐
                                                                   ├──▶ Logstash :5044 ──▶ Elasticsearch :9200 ──▶ Kibana :5601
        Victime : auth.log, apache, audit.log ──Filebeat──────────┘                              │
                                                                                                 ├──▶ Règle d'alerte ──▶ Email (SMTP)
                                                                                                 └──▶ Assistant IA (Python + Ollama) ──▶ Rapport Markdown
```

## 5. Société simulée (Docker sur la victime)

| Conteneur             | Image                 | Port publié  | Mémoire    | Rôle                         |
|-----------------------|-----------------------|--------------|------------|------------------------------|
| entreprise-nginx      | nginx:latest          | 8080 → 80    | 15,2 Mio   | Site web de la société       |
| entreprise-dvwa       | vulnerables/web-dvwa  | 8081 → 80    | 137,8 Mio  | Application PHP vulnérable   |
| entreprise-juice-shop | bkimminich/juice-shop | 3000 → 3000  | 171,1 Mio  | Boutique en ligne vulnérable |

Les trois conteneurs consomment environ 324 Mio (16,5 % de la mémoire). Le port 80 reste occupé par
Apache, installé hors Docker.

> **Docker et UFW.** Les ports publiés par Docker passent par la chaîne `DOCKER` d'iptables et
> contournent les règles UFW. C'est une des raisons d'ajouter un pare-feu réseau (OPNsense) devant la
> victime.

## 6. Architecture cible avec DMZ

L'étape suivante sépare le laboratoire en un **LAN/SOC** (administration, Kali, SIEM) et une **DMZ**
(serveur Docker), avec OPNsense comme seul passage. Voir [dmz.md](dmz.md).
