# Assistant SOC (Elasticsearch + LLM)

L'assistant s'exécute sur la machine ELK, dans un environnement Python isolé. Il lit les alertes dans
Elasticsearch, prépare leur contexte et le soumet à un modèle de langage, qui propose une qualification,
une explication et des actions. **L'analyste garde la décision** : aucune commande n'est exécutée.

```
Elasticsearch (filebeat-*) ──▶ relevé des alertes ──▶ filtrage du bruit ──▶ regroupement en incidents
        │                                                                            │
        └──── contexte de l'IP source (alertes, ports, SSH, HTTP) ◀──────────────────┘
                                                                                     ▼
                                         Ollama llama3.2 (local) ou API compatible OpenAI / Mistral
                                                                                     ▼
                              type d'attaque · criticité réévaluée · explication · remédiations
                                                                                     ▼
                                                     rapports/rapport_incidents_AAAAMMJJ_HHMMSS.md
```

## Installation

```bash
cd ia-assistant
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # renseigner ELASTIC_PASSWORD (jamais versionné)

# Modèle local
curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.2
ollama run llama3.2 "Bonjour, réponds en une phrase"
```

## Utilisation

| Étape | Commande                                                       | Rôle                                         |
|-------|----------------------------------------------------------------|----------------------------------------------|
| 1     | `python test_elasticsearch.py`                                 | Vérifier l'accès à Elasticsearch             |
| 2     | `python get_alerts.py --heures 24 --labo`                      | Lister les alertes (index, date, signature, gravité, IP) |
| 3     | `python soc_assistant.py --heures 24`                          | Analyser les alertes de priorité 1 et 2 et produire le rapport |
| —     | `python soc_assistant.py --heures 4 --severite 1`              | Seulement les alertes les plus graves        |
| —     | `python soc_assistant.py --fichier exemples/alertes_demo_2026-11-19.json --severite 3 --sans-ia` | Démonstration hors ligne, sans modèle |

Options principales de `soc_assistant.py` : `--heures`, `--severite {1,2,3}`, `--limite`,
`--max-incidents`, `--fichier`, `--sans-ia`, `--sortie`.

Pour une API hébergée (Mistral, OpenAI…) : `LLM_PROVIDER=openai`, `OPENAI_BASE_URL`, `OPENAI_MODEL`,
`OPENAI_API_KEY` dans `.env`. Le modèle local est privilégié : les journaux restent en interne.

## Format de réponse demandé au modèle

```json
{
  "type_attaque": "Injection SQL",
  "tactique_mitre": "TA0001 Initial Access / T1190",
  "criticite": "faible | moyenne | haute | critique",
  "justification_criticite": "…",
  "explication": "…",
  "indicateurs": ["…"],
  "recommandations": ["…"],
  "commandes_proposees": ["sudo ufw insert 1 deny from <IP>"],
  "faux_positif_possible": false
}
```

Si le modèle est indisponible ou répond un JSON invalide, l'incident est analysé par des règles propres
au laboratoire (table des SID « SOC LAB ») et le rapport l'indique (`Moteur d'analyse : règles`).

Exemple de rapport : [rapports/exemple_rapport_sans_ia.md](rapports/exemple_rapport_sans_ia.md)
(généré en mode `--sans-ia` sur les alertes de la démonstration du 19/11/2026).

## Résultats et limites

- Connexion à Elasticsearch validée, 15 alertes récupérées par `get_alerts.py` (31 août).
- Ollama + llama3.2 (2,0 Go) installés : sans GPU, ≈ 8 jetons/s, soit ≈ 36 s pour 300 jetons ; la
  première requête prend ≈ 22 s (chargement du modèle).
- Ollama occupe 2,7 Go à côté d'Elasticsearch (3,3 Go) et la machine utilise déjà le swap : une VM
  séparée pour l'IA éviterait de ralentir le SIEM.
- Le bruit ICMPv6 (découverte de voisins) est écarté avant l'analyse.
- **À finaliser :** analyse d'une alerte réelle par le modèle et relecture du rapport par un analyste.
- Un modèle de langage peut se tromper avec assurance : aucune suggestion, en particulier un blocage
  d'IP, ne doit être appliquée sans validation humaine. Toute clé d'API exposée doit être révoquée.
- `verify_certs=False` n'est utilisé que si `ELASTIC_CA_CERT` est vide : en dehors du laboratoire,
  toujours fournir le certificat de l'autorité d'Elasticsearch (`/etc/elasticsearch/certs/http_ca.crt`).
