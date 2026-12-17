# Corrélation : brute force SSH réussi

**Cas d'usage :** plus de 10 échecs d'authentification SSH suivis d'un succès depuis la même adresse IP
dans un intervalle court → compromission probable d'un compte.

**État :** règle écrite, non déclenchée en conditions réelles (les essais Hydra n'ont trouvé aucun mot
de passe). Pour la tester, créer temporairement un compte de test au mot de passe faible présent dans
`passwords.txt`, lancer Hydra, puis supprimer le compte.

Source : journaux `auth.log` de la victime, décodés par le module Filebeat `system`
(`event.category : authentication`, `event.outcome : failure | success`, `source.ip`, `user.name`).

## Option 1 — Règle de détection Elastic Security (EQL)

`Security → Rules → Detection rules → Create new rule → Event Correlation`

| Paramètre      | Valeur                                   |
|----------------|------------------------------------------|
| Index          | `filebeat-*`                             |
| Nom            | SOC Lab - Brute force SSH réussi         |
| Sévérité       | Critical (score 90)                      |
| Exécution      | toutes les 5 min, look-back 10 min       |
| Action         | SOC-SMTP-Email                           |

```eql
sequence by source.ip with maxspan=5m
  [authentication where event.module == "system" and event.outcome == "failure"] with runs=10
  [authentication where event.module == "system" and event.outcome == "success"]
```

## Option 2 — Règle de seuil (sans EQL)

Deux règles « Elasticsearch query » combinées dans un tableau de bord :

1. Seuil d'échecs : `system.auth.ssh.event : "Failed"`, regroupement **par `source.ip`**,
   `count() IS ABOVE 10` sur les 5 dernières minutes.
2. Succès suspect : `system.auth.ssh.event : "Accepted" and source.ip : <IP de la règle 1>`.

## Vérification dans Dev Tools

```json
GET filebeat-*/_eql/search
{
  "query": """
    sequence by source.ip with maxspan=5m
      [authentication where event.outcome == "failure"] with runs=10
      [authentication where event.outcome == "success"]
  """
}
```

## Réponse attendue de l'analyste

1. Confirmer la session ouverte (`last`, `who`, `auth.log`) et le compte concerné.
2. Bloquer l'IP source : `sudo ufw insert 1 deny from <IP>` (ou règle OPNsense).
3. Verrouiller le compte (`sudo passwd -l <user>`), révoquer les clés, changer le mot de passe.
4. Rechercher les actions post-connexion dans auditd : `sudo ausearch -ua <user> -i`.
