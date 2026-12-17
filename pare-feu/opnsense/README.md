# Pare-feu OPNsense

OPNsense 26.7 (FreeBSD 15.1) s'exécute dans sa propre VM.

| Interface | Adresse            | Côté                               |
|-----------|--------------------|------------------------------------|
| WAN       | 192.168.100.1/24   | Attaquant (Kali)                   |
| LAN       | 192.168.56.254/24  | Victime et SIEM                    |

## Politique actuelle (interface WAN)

Principe du moindre privilège : seuls les flux des scénarios sont autorisés, une règle finale bloque le reste.

### Alias

| Alias      | Type  | Valeur               |
|------------|-------|----------------------|
| VICTIME    | Hôte  | 192.168.56.30        |
| PORTS_WEB  | Ports | 8080, 8081, 3000     |

### Règles

| Ordre | Action   | Proto | Source → destination      | Port       | Description                |
|-------|----------|-------|---------------------------|------------|----------------------------|
| 1     | Autorisé | TCP   | WAN net → VICTIME         | PORTS_WEB  | Attaquant vers services web|
| 2     | Autorisé | TCP   | WAN net → VICTIME         | 22 (ssh)   | Attaquant vers SSH         |
| 3     | Autorisé | ICMP  | WAN net → VICTIME         | —          | Ping vers la victime       |
| 4     | Bloqué   | Tous  | any → any                 | Tous       | Blocage par défaut (log)   |

Le port 80 d'Apache n'est pas dans `PORTS_WEB` : il doit être bloqué, c'est le premier test de refus.

## État et travaux restants

- [x] VM démarrée, interfaces WAN / LAN configurées, règles écrites.
- [ ] Installer sur disque (le mode live perd la configuration et le disque est plein à 100 %).
- [ ] Configurer une passerelle (mises à jour).
- [ ] Supprimer les cartes NAT qui contournent le pare-feu (la démo du 19/11 est arrivée depuis
      `192.168.56.1`, l'hôte VirtualBox, et non depuis `192.168.100.x`).
- [ ] Exécuter les tests de [docs/validation.md](../../docs/validation.md).
- [ ] Envoyer les journaux vers ELK par syslog ([opnsense-syslog.conf](../../elk/logstash/opnsense-syslog.conf)).

Architecture cible avec DMZ : [regles-dmz.md](regles-dmz.md) et [docs/dmz.md](../../docs/dmz.md).
