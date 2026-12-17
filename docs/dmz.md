# Évolution prévue : segmentation LAN / DMZ

> Plan de déploiement, pas encore réalisé. Les adresses `10.10.x.x` remplacent alors les adresses
> `192.168.56.x` : ne pas mélanger les deux plans.

## Réseaux virtuels

| Zone      | VMware (schéma)     | Équivalent VirtualBox | Réglage important                               |
|-----------|---------------------|-----------------------|-------------------------------------------------|
| WAN       | VMnet8, NAT         | NAT                   | Adresse fournie par DHCP                        |
| LAN / SOC | VMnet2, host-only   | Réseau privé hôte     | Hôte autorisé pour l'administration, DHCP off   |
| DMZ       | VMnet3, host-only   | Réseau interne        | Aucun accès direct depuis l'hôte, DHCP off      |

## Plan d'adressage cible

| Machine ou interface | Adresse          | Rôle                                           |
|----------------------|------------------|------------------------------------------------|
| OPNsense WAN         | DHCP             | Mises à jour, sans exposition publique         |
| OPNsense LAN         | 10.10.10.1/24    | Passerelle du LAN et administration HTTPS      |
| Kali                 | 10.10.10.10/24   | Tests autorisés depuis le LAN                  |
| ELK et assistant IA  | 10.10.10.20/24   | Collecte et corrélation                        |
| Hôte Windows         | 10.10.10.100/24  | Administration d'OPNsense et SSH vers Ubuntu   |
| OPNsense DMZ         | 10.10.20.1/24    | Passerelle de la DMZ                           |
| Ubuntu Docker        | 10.10.20.10/24   | Nginx, Juice Shop et DVWA                      |

## Installation d'OPNsense

VM conseillée : 2 vCPU, 4 Go RAM, 20 Go disque, trois cartes réseau.

1. Faire un instantané de la VM Ubuntu et garder un accès console.
2. Créer les trois réseaux virtuels.
3. Télécharger l'image sur https://opnsense.org/download/ et créer une VM FreeBSD 64 bits.
4. Installer OPNsense **sur disque** (en mode live la configuration est perdue au redémarrage).
5. Affecter WAN, LAN et DMZ d'après les adresses MAC.
6. LAN = `10.10.10.1/24`, DMZ = `10.10.20.1/24`, sans passerelle sur ces interfaces.
7. Depuis l'hôte, ouvrir `https://10.10.10.1`, changer le mot de passe, limiter l'administration au LAN, mettre à jour.
8. Désactiver le déchargement matériel des cartes (recommandé en virtuel).

Le WAN du laboratoire reçoit une adresse privée : l'option « Block private networks » peut devoir être
désactivée ici, jamais sur un WAN public.

## Migration du serveur Ubuntu (depuis la console)

```bash
ip -br addr
ip route
sudo ls -l /etc/netplan/
sudo mkdir -p /root/netplan-backup
sudo cp -a /etc/netplan/*.yaml /root/netplan-backup/
```

```yaml
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: false
      addresses: [10.10.20.10/24]
      routes:
        - to: default
          via: 10.10.20.1
      nameservers:
        addresses: [10.10.20.1]
```

```bash
sudo netplan generate
sudo netplan try        # revient en arrière si non confirmé
ip route
resolvectl status
```

Supprimer toute autre carte NAT ou pont, sinon le pare-feu est contourné. Les conteneurs, volumes et le
fichier Compose sont conservés.

## Kali et ELK

```bash
nmcli connection show
sudo nmcli connection modify "CONN_NAME" \
  ipv4.method manual ipv4.addresses 10.10.10.10/24 \
  ipv4.gateway 10.10.10.1 ipv4.dns 10.10.10.1
sudo nmcli connection up "CONN_NAME"
ip route
```

ELK passe en `10.10.10.20` selon la même logique ; `output.logstash.hosts` est adapté dans chaque Filebeat.

## Règles

Les alias et les règles LAN / DMZ sont dans [`pare-feu/opnsense/regles-dmz.md`](../pare-feu/opnsense/regles-dmz.md).

## Services complémentaires

- Conserver le NAT sortant automatique (double NAT acceptable dans ce labo privé).
- Activer Unbound DNS pour LAN et DMZ.
- Aucune redirection de port du WAN vers DVWA, Juice Shop ou Nginx ; ne pas exposer l'administration.
- Journaliser les refus, les suivre dans Live View, sauvegarder la configuration.
- Envoyer les journaux du pare-feu à Logstash par syslog (port dédié, voir `beats.conf`).
- Une sonde connectée au seul LAN ne voit pas la DMZ : activer l'IDS d'OPNsense (mode alerte) ou
  dupliquer le trafic vers Suricata.

## Liste de contrôle

- [ ] Sauvegarder Ubuntu, volumes Docker, Netplan et Filebeat ; créer des instantanés.
- [ ] Créer les réseaux LAN et DMZ, garder le WAN d'OPNsense en NAT privé.
- [ ] Installer OPNsense sur disque, changer le mot de passe root, appliquer les mises à jour.
- [ ] Migrer Ubuntu vers `10.10.20.10/24`, supprimer routes et cartes de contournement.
- [ ] Créer les alias et règles LAN / DMZ, dont Filebeat → ELK:5044.
- [ ] Exécuter les tests autorisés et refusés, garder les captures de Live View.
- [ ] Vérifier dans Kibana la réception, les horodatages et les nouvelles adresses.
- [ ] Vérifier l'absence de redirection WAN vers les applications vulnérables et de toute donnée réelle.
