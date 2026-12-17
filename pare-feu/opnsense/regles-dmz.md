# Règles OPNsense de l'architecture cible (LAN / DMZ)

OPNsense applique les règles dans l'ordre : les autorisations précises au-dessus des refus généraux.
La règle « allow any » créée par défaut sur le LAN est désactivée une fois l'accès d'administration confirmé.
Le filtrage est à états : la réponse à une connexion autorisée passe sans règle supplémentaire.

## Alias

| Alias          | Type     | Valeur                                       |
|----------------|----------|----------------------------------------------|
| UBUNTU_DMZ     | Hôte     | 10.10.20.10                                  |
| ADMIN_PC       | Hôte     | 10.10.10.100                                 |
| KALI_LAB       | Hôte     | 10.10.10.10                                  |
| ELK_SIEM       | Hôte     | 10.10.10.20                                  |
| WEB_LAB_PORTS  | Ports    | 8080, 8081, 3000                             |
| WEB_EGRESS     | Ports    | 80, 443                                      |
| PRIVATE_NETS   | Réseaux  | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16    |

## Interface LAN

| N° | Action       | Source   | Destination     | Service                   |
|----|--------------|----------|-----------------|---------------------------|
| L1 | PASS         | ADMIN_PC | LAN address     | TCP 443 (administration)  |
| L2 | PASS         | LAN net  | LAN address     | TCP/UDP 53 (DNS)          |
| L3 | PASS         | LAN net  | UBUNTU_DMZ      | TCP WEB_LAB_PORTS         |
| L4 | PASS         | ADMIN_PC | UBUNTU_DMZ      | TCP 22 (SSH)              |
| L5 | REJECT + log | LAN net  | DMZ net         | Tous les autres flux      |
| L6 | REJECT + log | LAN net  | PRIVATE_NETS    | Réseaux privés restants   |
| L7 | PASS         | LAN net  | ! PRIVATE_NETS  | TCP WEB_EGRESS            |

`!` inverse la destination : L7 autorise Internet mais pas les réseaux privés. L3 peut être limitée à
KALI_LAB et ADMIN_PC.

## Interface DMZ

| N° | Action       | Source     | Destination     | Service                            |
|----|--------------|------------|-----------------|------------------------------------|
| D1 | PASS         | DMZ net    | DMZ address     | TCP/UDP 53 (DNS)                   |
| D2 | PASS         | UBUNTU_DMZ | ELK_SIEM        | TCP 5044 (Filebeat → Logstash)     |
| D3 | REJECT + log | DMZ net    | LAN net         | Tous les autres flux               |
| D4 | REJECT + log | DMZ net    | PRIVATE_NETS    | Autres réseaux privés              |
| D5 | PASS         | DMZ net    | ! PRIVATE_NETS  | TCP WEB_EGRESS (mises à jour)      |

La DMZ ne reçoit jamais de règle générale « pass any ». Aucune redirection de port du WAN vers DVWA,
Juice Shop ou Nginx.
