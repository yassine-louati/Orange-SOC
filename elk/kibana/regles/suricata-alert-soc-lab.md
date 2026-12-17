# Règle « Suricata Alert - SOC Lab » et notification email

`Stack Management → Alerts and Insights → Rules → Create rule → Elasticsearch query`

## Définition

| Paramètre           | Valeur                                       |
|---------------------|----------------------------------------------|
| Nom                 | Suricata Alert - SOC Lab                     |
| Type                | Elasticsearch query (KQL)                    |
| Data View           | `filebeat-*`                                 |
| Condition           | `WHEN count() OVER all documents IS ABOVE 0` |
| Fenêtre             | `FOR THE LAST 5 minutes`                     |
| Taille              | 100 documents                                |
| Exécution           | toutes les 1 minute                          |
| Action              | SOC Lab Email, « On status changes »         |

## Requête

Requête initiale (ne se déclenchait pas sur l'injection SQL) :

```
suricata.eve.alert.signature_id >= 1000001 and suricata.eve.alert.signature_id <= 1000004
```

Deux écarts : la plage s'arrête à 1000004 (l'injection SQL porte le SID **1000301**), et les documents
indexés exposent le champ sous le nom **`alert.signature_id`** (eve.json décodé à la racine par Filebeat).

Requête corrigée, à valider avec « Test query » :

```
event_type : "alert" and alert.signature_id >= 1000001 and alert.signature_id <= 1000999
```

## Connecteur email

`Stack Management → Connectors → Create connector → Email`

| Paramètre  | Valeur                                                              |
|------------|---------------------------------------------------------------------|
| Nom        | SOC-SMTP-Email                                                      |
| Service    | SMTP (ex. Gmail : smtp.gmail.com, port 465, TLS, mot de passe d'application) |
| Expéditeur | adresse du compte SOC du laboratoire                                |
| Mot de passe | saisi dans Kibana uniquement, jamais versionné                    |

> Les actions Kibana nécessitent une clé de chiffrement dans `kibana.yml` :
> `xpack.encryptedSavedObjects.encryptionKey` (32 caractères minimum), générée avec
> `sudo /usr/share/kibana/bin/kibana-encryption-keys generate`.

## Message de l'action « SOC Lab Email »

Sujet :

```
[SOC Lab] {{context.hits.length}} alerte(s) Suricata — {{rule.name}}
```

Corps :

```
Règle : {{rule.name}}
Déclenchement : {{context.date}}
Condition : {{context.conditions}}

{{#context.hits}}
- {{_source.@timestamp}} | SID {{_source.alert.signature_id}} | {{_source.alert.signature}}
  Gravité : {{_source.alert.severity}} | Catégorie : {{_source.alert.category}}
  {{_source.src_ip}}:{{_source.src_port}} -> {{_source.dest_ip}}:{{_source.dest_port}} ({{_source.proto}})
{{/context.hits}}

Kibana : {{context.link}}
```

## État

- [x] Règle créée et activée, connecteur créé.
- [x] Requête corrigée (champ `alert.signature_id`, plage 1000001–1000999).
- [ ] Capturer un email reçu après une injection SQL (SID 1000301).
