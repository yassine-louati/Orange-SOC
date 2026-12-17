# Jeu d'alertes d'exemple

`alertes_demo_2026-11-19.json` reprend, au format eve.json, les alertes du journal `fast.log` de la
démonstration du 19 novembre 2026 (injections SQL sur DVWA, pings, alerte de scan vers Kibana:5601),
plus une alerte ICMPv6 de découverte de voisins (bruit d'août) pour illustrer le filtrage.
Les champs `http` sont reconstitués à partir de la commande curl de la démonstration.

Permet de tester l'assistant sans Elasticsearch :

```bash
python soc_assistant.py --fichier exemples/alertes_demo_2026-11-19.json --severite 3 --sans-ia
python soc_assistant.py --fichier exemples/alertes_demo_2026-11-19.json --severite 3   # avec Ollama
```
