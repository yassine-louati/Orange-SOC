# Kibana — Data View, tableaux de bord et règles

Kibana : `http://192.168.56.10:5601`

## Data View

| Paramètre      | Valeur          |
|----------------|-----------------|
| Nom            | filebeat-orange |
| Index pattern  | `filebeat-*`    |
| Champ de temps | `@timestamp`    |

Création par API (Dev Tools ou curl) :

```bash
curl -s -u "$KIBANA_USER:$KIBANA_PASSWORD" -X POST "http://192.168.56.10:5601/api/data_views/data_view" \
  -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"data_view":{"title":"filebeat-*","name":"filebeat-orange","timeFieldName":"@timestamp"}}'
```

## Requêtes KQL utiles

| Besoin                               | KQL                                                                 |
|--------------------------------------|---------------------------------------------------------------------|
| Toutes les alertes IDS               | `event_type : "alert"`                                              |
| Alertes du laboratoire               | `event_type : "alert" and alert.signature_id >= 1000001 and alert.signature_id <= 1000999` |
| Alertes graves                       | `event_type : "alert" and alert.severity : 1`                       |
| Scan Nmap                            | `alert.signature_id : 1000002`                                      |
| Brute force SSH (réseau)             | `alert.signature_id : 1000003`                                      |
| Injection SQL                        | `alert.signature_id : 1000301`                                      |
| Échecs SSH (hôte)                    | `event.module : "system" and system.auth.ssh.event : "Failed"`      |
| Connexions SSH réussies              | `event.module : "system" and system.auth.ssh.event : "Accepted"`    |
| Événements auditd                    | `event.module : "auditd"`                                           |
| Refus UFW                            | `fields.log_type : "ufw" and message : "UFW BLOCK"`                 |

## Contenu

- [dashboards/](dashboards/) : tableau de bord « SOC Lab — Supervision ».
- [regles/suricata-alert-soc-lab.md](regles/suricata-alert-soc-lab.md) : règle d'alerte et notification email.
- [regles/correlation-ssh-bruteforce.md](regles/correlation-ssh-bruteforce.md) : corrélation « > 10 échecs SSH puis un succès ».
