# Rapport d'incidents — SOC Lab

- **Généré le :** 17/12/2026 10:36
- **Période :** fichier alertes_demo_2026-11-19.json
- **Alertes relevées :** 10 (dont 1 écartées comme bruit)
- **Incidents :** 4 — haute : 2, moyenne : 1, faible : 1

> Analyse produite automatiquement à partir des alertes Suricata. Les conclusions et les
> commandes proposées doivent être vérifiées par un analyste avant toute action.

## Synthèse

| # | Criticité | Type d'attaque | IP source | Cible(s) | Occurrences | Première / dernière |
|---|-----------|----------------|-----------|----------|-------------|---------------------|
| 1 | **haute** | Injection SQL | 192.168.56.1 | 192.168.56.30:8081 | 5 | 2026-11-19T12:47:15.830+01:00 / 2026-11-19T13:20:51.817+01:00 |
| 2 | **haute** | Injection SQL | 192.168.56.106 | 192.168.56.30:8081 | 1 | 2026-11-19T11:56:25.337+01:00 / 2026-11-19T11:56:25.337+01:00 |
| 3 | **moyenne** | Scan de ports (Nmap SYN) | 192.168.56.1 | 192.168.56.10:5601 | 1 | 2026-11-19T13:07:26.745+01:00 / 2026-11-19T13:07:26.745+01:00 |
| 4 | **faible** | Reconnaissance (ping ICMP) | 192.168.56.1 | 192.168.56.30 | 2 | 2026-11-19T13:02:33.646+01:00 / 2026-11-19T13:21:03.819+01:00 |

## Incident 1 — Injection SQL depuis 192.168.56.1

- **Signature :** SOC LAB - SQL Injection (OR 1=1) (SID 1000301, priorité IDS 1)
- **Catégorie :** Web Application Attack
- **Action IDS :** allowed
- **Criticité réévaluée :** haute — Criticité par défaut de la signature, 5 occurrence(s).
- **HTTP :** `{"hostname": "192.168.56.30", "url": "/?id=1'%20OR%201=1--", "http_method": "GET", "http_user_agent": "curl/8.x", "status": 302}`

### Explication

Suricata a levé la signature « SOC LAB - SQL Injection (OR 1=1) » (SID 1000301) 5 fois depuis 192.168.56.1 vers 192.168.56.30:8081. Action IDS : allowed (détection seule, le trafic n'a pas été bloqué). Rien dans l'alerte ne prouve à elle seule que l'attaque a réussi.

### Indicateurs

- IP source 192.168.56.1
- SID 1000301
- 192.168.56.30:8081

### Recommandations

- Vérifier dans les journaux applicatifs si la requête a renvoyé des données
- Utiliser des requêtes préparées / un WAF devant l'application
- Bloquer temporairement l'IP source si l'activité persiste

### Commandes proposées (à valider)

```bash
sudo ufw insert 1 deny from 192.168.56.1
sudo iptables -I INPUT -s 192.168.56.1 -j DROP
```

_Moteur d'analyse : règles (sans IA)_

## Incident 2 — Injection SQL depuis 192.168.56.106

- **Signature :** SOC LAB - SQL Injection (OR 1=1) (SID 1000301, priorité IDS 1)
- **Catégorie :** Web Application Attack
- **Action IDS :** allowed
- **Criticité réévaluée :** haute — Criticité par défaut de la signature, 1 occurrence(s).
- **HTTP :** `{"hostname": "192.168.56.30", "url": "/?id=1'%20OR%201=1--", "http_method": "GET", "http_user_agent": "curl/8.x", "status": 302}`

### Explication

Suricata a levé la signature « SOC LAB - SQL Injection (OR 1=1) » (SID 1000301) 1 fois depuis 192.168.56.106 vers 192.168.56.30:8081. Action IDS : allowed (détection seule, le trafic n'a pas été bloqué). Rien dans l'alerte ne prouve à elle seule que l'attaque a réussi.

### Indicateurs

- IP source 192.168.56.106
- SID 1000301
- 192.168.56.30:8081

### Recommandations

- Vérifier dans les journaux applicatifs si la requête a renvoyé des données
- Utiliser des requêtes préparées / un WAF devant l'application
- Bloquer temporairement l'IP source si l'activité persiste

### Commandes proposées (à valider)

```bash
sudo ufw insert 1 deny from 192.168.56.106
sudo iptables -I INPUT -s 192.168.56.106 -j DROP
```

_Moteur d'analyse : règles (sans IA)_

## Incident 3 — Scan de ports (Nmap SYN) depuis 192.168.56.1

- **Signature :** SOC LAB - Possible Port Scan (Nmap SYN) (SID 1000002, priorité IDS 2)
- **Catégorie :** Attempted Information Leak
- **Action IDS :** allowed
- **Criticité réévaluée :** moyenne — Criticité par défaut de la signature, 1 occurrence(s).
- **Faux positif possible :** oui

### Explication

Suricata a levé la signature « SOC LAB - Possible Port Scan (Nmap SYN) » (SID 1000002) 1 fois depuis 192.168.56.1 vers 192.168.56.10:5601. Action IDS : allowed (détection seule, le trafic n'a pas été bloqué). Rien dans l'alerte ne prouve à elle seule que l'attaque a réussi.

### Indicateurs

- IP source 192.168.56.1
- SID 1000002
- 192.168.56.10:5601

### Recommandations

- Vérifier la légitimité de l'IP source
- Surveiller la suite de l'activité de cette IP
- Réduire la surface exposée (ports inutiles fermés)

### Commandes proposées (à valider)

```bash
sudo ufw insert 1 deny from 192.168.56.1
sudo iptables -I INPUT -s 192.168.56.1 -j DROP
```

_Moteur d'analyse : règles (sans IA)_

## Incident 4 — Reconnaissance (ping ICMP) depuis 192.168.56.1

- **Signature :** SOC LAB - ICMP Echo Request (ping) (SID 1000001, priorité IDS 3)
- **Catégorie :** Misc activity
- **Action IDS :** allowed
- **Criticité réévaluée :** faible — Criticité par défaut de la signature, 2 occurrence(s).
- **Faux positif possible :** oui

### Explication

Suricata a levé la signature « SOC LAB - ICMP Echo Request (ping) » (SID 1000001) 2 fois depuis 192.168.56.1 vers 192.168.56.30. Action IDS : allowed (détection seule, le trafic n'a pas été bloqué). Rien dans l'alerte ne prouve à elle seule que l'attaque a réussi.

### Indicateurs

- IP source 192.168.56.1
- SID 1000001
- 192.168.56.30

### Recommandations

- Vérifier la légitimité de l'IP source
- Surveiller la suite de l'activité de cette IP
- Réduire la surface exposée (ports inutiles fermés)

### Commandes proposées (à valider)

```bash
sudo ufw insert 1 deny from 192.168.56.1
sudo iptables -I INPUT -s 192.168.56.1 -j DROP
```

_Moteur d'analyse : règles (sans IA)_
