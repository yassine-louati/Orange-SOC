# Plan de validation du pare-feu

## Tests du déploiement actuel (192.168.56.0/24)

Prérequis : Kali n'est relié qu'au WAN d'OPNsense (`192.168.100.0/24`) et la victime utilise
`192.168.56.254` comme passerelle de retour vers ce réseau.

| Test           | Commande depuis Kali                                  | Attendu                      |
|----------------|-------------------------------------------------------|------------------------------|
| Web autorisé   | `curl -I --max-time 5 http://192.168.56.30:8080/`     | Réponse HTTP                 |
| SSH autorisé   | `ssh orange@192.168.56.30`                            | Demande de mot de passe      |
| Ping autorisé  | `ping -c 4 192.168.56.30`                             | Quatre réponses              |
| Apache bloqué  | `curl -I --max-time 5 http://192.168.56.30:80/`       | Délai dépassé                |
| Kibana bloqué  | `curl -I --max-time 5 http://192.168.56.10:5601/`     | Délai dépassé                |

Pour chaque test, Live View doit montrer la décision, et `fast.log` une source en `192.168.100.x` :
c'est la preuve que le flux traverse OPNsense.

## Matrice de validation de la DMZ

| Test               | Origine → destination           | Attendu  | Preuve                   |
|--------------------|---------------------------------|----------|--------------------------|
| T1 Administration  | Windows → OPNsense:443          | Autorisé | Page Dashboard           |
| T2 Nginx           | Kali → DMZ:8080                 | Autorisé | curl et journal OPNsense |
| T3 Juice Shop      | Kali → DMZ:3000                 | Autorisé | Page web et journal      |
| T4 DVWA            | Kali → DMZ:8081                 | Autorisé | Page web et journal      |
| T5 SSH attaquant   | Kali → Ubuntu:22                | Refusé   | Live View                |
| T6 SSH admin       | Windows → Ubuntu:22             | Autorisé | Session et journaux SSH  |
| T7 Sortie web      | Ubuntu → Internet:443           | Autorisé | curl HTTPS et route      |
| T8 Isolation       | Ubuntu → Kali:9090              | Refusé   | Live View                |
| T9 Collecte        | Ubuntu → ELK:5044               | Autorisé | Filebeat et Discover     |
| T10 Exposition     | WAN → Ubuntu:8080, 8081, 3000   | Refusé   | Table NAT et test isolé  |

Depuis Kali :

```bash
ip route
curl -I --max-time 5 http://10.10.20.10:8080/
curl -I --max-time 5 http://10.10.20.10:8081/
curl -I --max-time 5 http://10.10.20.10:3000/
```

Depuis Ubuntu :

```bash
ip route
resolvectl query example.com
curl -I --max-time 10 https://example.com
sudo systemctl status filebeat --no-pager
```

Test T8 (service temporaire, à arrêter aussitôt après) :

```bash
# Sur Kali
python3 -m http.server 9090 --bind 10.10.10.10
# Sur Ubuntu
curl -v --max-time 4 http://10.10.10.10:9090
```
