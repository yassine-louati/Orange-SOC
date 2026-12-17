# Démonstration : une injection SQL de bout en bout (19 novembre 2026)

La démonstration a été enregistrée en vidéo (1 min 46 s). Depuis le bureau de Kali, quatre terminaux
sont ouverts : ELK, IDS, victime, et un terminal local pour l'attaque.

## Étape 1 — L'attaque (Kali)

```bash
curl -s -o /dev/null "http://192.168.56.30:8081/?id=1'%20OR%201=1--"
ping -c 4 192.168.56.30
```

## Étape 2 — La détection (Suricata, `fast.log`)

```
11/19/2026-13:20:51.817607 [**] [1:1000301:2] SOC LAB - SQL Injection (OR 1=1) [**]
[Classification: Web Application Attack] [Priority: 1] {TCP} 192.168.56.1:10137 -> 192.168.56.30:8081

11/19/2026-13:21:03.819543 [**] [1:1000001:3] SOC LAB - ICMP Echo Request (ping) [**]
[Classification: Misc activity] [Priority: 3] {ICMP} 192.168.56.1:8 -> 192.168.56.30:0
```

## Étape 3 — L'alerte dans Kibana

Discover, Data View `filebeat-*`, filtre KQL :

```
event_type : "alert"
```

Chaque document contient `alert.signature`, `alert.signature_id`, `alert.severity`, `alert.category`,
`alert.action`, `src_ip`, `dest_ip`, `dest_port`, `app_proto` et `agent.name : ubuntu-ids`.

## Délai de bout en bout

| Événement                   | Suricata      | Kibana        | Écart  |
|-----------------------------|---------------|---------------|--------|
| Scan de ports (SID 1000002) | 13:07:26,746  | 13:07:28,577  | 1,8 s  |
| Injection SQL (SID 1000301) | 13:20:51,818  | 13:20:55,438  | 3,6 s  |
| Ping (SID 1000001)          | 13:21:03,820  | 13:21:06,448  | 2,6 s  |

Sur ces trois événements, l'alerte arrive dans le SIEM en **moins de 4 secondes** (hors actualisation
manuelle de Discover).

## Lecture des résultats

- **Détecter n'est pas exploiter.** La requête visait la page d'accueil de DVWA, qui redirige vers la
  connexion. La démonstration prouve que l'attaque est vue, pas que des données ont été extraites.
- **Faux positif probable.** L'alerte de scan de 13:21:21 vise le port 5601 de Kibana au moment où la
  page est actualisée, sans scan lancé. La règle 1000002 exclut désormais le port 5601 (révision 3).
- **La sonde détecte, elle ne bloque pas.** `alert.action` vaut `allowed` : la requête a atteint DVWA.
- **Le pare-feu n'a pas été traversé.** La source `192.168.56.1` est l'hôte VirtualBox : Kali est sorti
  par sa carte NAT. Un flux routé par OPNsense porterait une adresse `192.168.100.x`.

## Bilan

| Objectif    | Résultat                                                         | État     |
|-------------|------------------------------------------------------------------|----------|
| Collecter   | Journaux système et alertes Suricata réunis dans Elasticsearch   | Réalisé  |
| Détecter    | Ping, scan Nmap et injection SQL reconnus par des règles dédiées | Réalisé  |
| Superviser  | Alertes dans Kibana en moins de 4 s ; email à prouver            | Partiel  |
| Analyser    | Alertes lues en Python, modèle local testé ; analyse à finaliser | Partiel  |
| Isoler      | Pare-feu démarré et politique écrite ; filtrage à prouver        | Partiel  |

### Limites connues

- Aucune alerte capturée pour le brute force SSH (1000003) ni Gobuster (1000004).
- Kibana est servi en HTTP et les scripts Python ne vérifient pas encore le certificat TLS.
- Les échanges entre conteneurs Docker échappent à la sonde et au pare-feu.
- OPNsense filtre les flux réseau mais ne corrige pas les failles applicatives.
