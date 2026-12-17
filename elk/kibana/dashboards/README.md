# Tableau de bord « SOC Lab — Supervision »

Construit avec **Lens** sur la Data View `filebeat-*`. Après création dans Kibana, l'exporter dans ce
dossier pour le versionner :

`Stack Management → Saved Objects → sélectionner le dashboard → Export` → `soc-lab-dashboard.ndjson`

Import sur une autre instance : `Saved Objects → Import`.

## Panneaux

| # | Panneau                                  | Type Lens         | Filtre KQL                                                     | Dimensions / métrique                                   |
|---|------------------------------------------|-------------------|----------------------------------------------------------------|---------------------------------------------------------|
| 1 | Alertes IDS (24 h)                       | Metric            | `event_type : "alert"`                                         | Count                                                   |
| 2 | Alertes graves (priorité 1)              | Metric            | `event_type : "alert" and alert.severity : 1`                  | Count                                                   |
| 3 | Échecs SSH                               | Metric            | `system.auth.ssh.event : "Failed"`                             | Count                                                   |
| 4 | IP sources distinctes                    | Metric            | `event_type : "alert"`                                         | Unique count de `src_ip`                                |
| 5 | Alertes dans le temps par sévérité       | Bar vertical empilé | `event_type : "alert"`                                       | X : `@timestamp` · Ventilation : `alert.severity`       |
| 6 | Répartition des alertes par sévérité     | Donut             | `event_type : "alert"`                                         | Tranches : `alert.severity`                             |
| 7 | Attaques par catégorie                   | Bar horizontal    | `event_type : "alert"`                                         | Top 10 `alert.category`                                 |
| 8 | Top 10 signatures                        | Table             | `event_type : "alert"`                                         | Top 10 `alert.signature` · `alert.signature_id` · Count |
| 9 | Top 10 IP sources d'attaques             | Bar horizontal    | `event_type : "alert"`                                         | Top 10 `src_ip`                                         |
| 10| Ports ciblés                             | Table             | `event_type : "alert"`                                         | Top 10 `dest_port` · Count                              |
| 11| Authentifications SSH : échecs / succès  | Bar vertical empilé | `event.module : "system" and system.auth.ssh.event : *`      | X : `@timestamp` · Ventilation : `system.auth.ssh.event`|
| 12| Top IP en échec SSH                      | Table             | `system.auth.ssh.event : "Failed"`                             | Top 10 `source.ip` · `user.name` · Count                |
| 13| Codes HTTP Apache                        | Donut             | `event.module : "apache" and event.dataset : "apache.access"`  | Tranches : `http.response.status_code` (200/403/404/500)|
| 14| Événements pare-feu UFW                  | Bar vertical      | `fields.log_type : "ufw"`                                      | X : `@timestamp`                                        |
| 15| Commandes sensibles (auditd)             | Table             | `event.module : "auditd" and tags : "audit"`               | Top `auditd.log.key` (ou `tags`) · `user.name` · Count  |
| 16| Journal des alertes                      | Saved search      | `event_type : "alert"`                                         | Colonnes : `alert.signature`, `alert.severity`, `src_ip`, `dest_ip`, `dest_port`, `alert.action` |

## KPI suivis

- Nombre d'alertes IDS et d'alertes graves sur la période.
- Délai Suricata → Kibana (mesuré manuellement : < 4 s le 19/11/2026).
- Ratio échecs / succès SSH par IP source.
- Nombre d'IP sources distinctes ayant déclenché une alerte.
