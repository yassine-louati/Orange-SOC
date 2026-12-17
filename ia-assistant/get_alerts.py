"""Affiche les alertes Suricata indexées dans Elasticsearch.

Exemples :
    python get_alerts.py                       # 24 dernières heures, toutes priorités
    python get_alerts.py --heures 2 --severite 1
    python get_alerts.py --labo               # seulement les signatures SOC LAB
"""
import argparse

from es_client import alertes, connexion


def main() -> None:
    p = argparse.ArgumentParser(description="Récupère les alertes Suricata")
    p.add_argument("--heures", type=float, default=24)
    p.add_argument("--severite", type=int, default=3, choices=[1, 2, 3],
                   help="priorité maximale (1 = la plus grave)")
    p.add_argument("--limite", type=int, default=50)
    p.add_argument("--labo", action="store_true", help="SID 1000001 à 1000999 uniquement")
    args = p.parse_args()

    es = connexion()
    resultats = alertes(es, args.heures, args.severite, args.limite,
                        *(1000001, 1000999) if args.labo else (None, None))

    print(f"[+] Nombre d'alertes trouvées : {len(resultats)}")
    for doc in resultats:
        alert = doc.get("alert", {})
        print("=" * 50)
        print("Index          :", doc.get("_index"))
        print("Timestamp      :", doc.get("@timestamp"))
        print("Event type     :", doc.get("event_type"))
        print("Signature      :", alert.get("signature"), f"(SID {alert.get('signature_id')})")
        print("Severity       :", alert.get("severity"))
        print("Source IP      :", f"{doc.get('src_ip')}:{doc.get('src_port', '')}")
        print("Destination IP :", f"{doc.get('dest_ip')}:{doc.get('dest_port', '')}")


if __name__ == "__main__":
    main()
