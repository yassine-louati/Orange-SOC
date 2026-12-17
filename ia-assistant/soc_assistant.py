"""Assistant SOC : analyse des alertes Suricata par un modèle de langage.

Chaîne de traitement :
  1. relever les alertes à forte criticité dans Elasticsearch (API REST) ;
  2. filtrer le bruit (ICMPv6 de découverte de voisins, etc.) ;
  3. regrouper les alertes en incidents (même IP source + même signature) ;
  4. enrichir chaque incident avec le contexte de l'IP (autres alertes, ports, SSH, HTTP) ;
  5. soumettre le contexte au modèle (Ollama en local par défaut) ;
  6. récupérer type d'attaque, criticité réévaluée, explication et remédiations ;
  7. produire un rapport d'incident Markdown sur la période.

L'assistant propose, l'analyste décide : aucune commande de remédiation n'est
exécutée automatiquement.

Exemples :
    python soc_assistant.py --heures 24
    python soc_assistant.py --heures 4 --severite 1 --sortie rapports/
    python soc_assistant.py --fichier exemples/alertes_demo_2026-11-19.json --sans-ia
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "ollama").lower()
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

CRITICITES = ["faible", "moyenne", "haute", "critique"]

# Connaissances propres au laboratoire, utilisées sans IA et pour guider le modèle
SIGNATURES_LABO = {
    1000001: ("Reconnaissance (ping ICMP)", "faible"),
    1000002: ("Scan de ports (Nmap SYN)", "moyenne"),
    1000003: ("Brute force SSH", "haute"),
    1000004: ("Énumération web (Gobuster)", "moyenne"),
    1000005: ("Scan furtif (Nmap FIN)", "moyenne"),
    1000006: ("Scan furtif (Nmap NULL)", "moyenne"),
    1000007: ("Scan furtif (Nmap Xmas)", "moyenne"),
    1000301: ("Injection SQL", "haute"),
    1000302: ("Injection SQL (UNION)", "haute"),
    1000303: ("Traversée de répertoires", "haute"),
    1000304: ("Traversée de répertoires (encodée)", "haute"),
    1000305: ("Scan de vulnérabilités web (Nikto)", "moyenne"),
}

PROMPT_SYSTEME = """Tu es un analyste SOC de niveau 2. Tu reçois un incident de sécurité détecté
par Suricata dans un laboratoire (réseau 192.168.56.0/24, victime 192.168.56.30 avec SSH, Apache et
trois conteneurs Docker : nginx:8080, DVWA:8081, Juice Shop:3000 ; SIEM ELK 192.168.56.10 ;
Kali 192.168.56.106 ; 192.168.56.1 est l'hôte VirtualBox, par lequel Kali peut sortir via sa carte NAT).
Analyse uniquement les faits fournis, sans inventer. Une alerte IDS signale une tentative, pas une
compromission : dis-le si rien ne prouve le succès. Réponds en français, UNIQUEMENT avec un objet
JSON valide de la forme :
{
  "type_attaque": "court libellé",
  "tactique_mitre": "ex. TA0043 Reconnaissance / T1046",
  "criticite": "faible | moyenne | haute | critique",
  "justification_criticite": "1 ou 2 phrases",
  "explication": "explication technique en 3 à 5 phrases",
  "indicateurs": ["IOC ou élément observé"],
  "recommandations": ["action de remédiation concrète"],
  "commandes_proposees": ["commande shell à valider par l'analyste, ex. sudo ufw insert 1 deny from IP"],
  "faux_positif_possible": true
}"""


# ---------------------------------------------------------------------------
# Collecte
# ---------------------------------------------------------------------------
def charger_alertes(args) -> tuple[list[dict], object | None]:
    if args.fichier:
        with open(args.fichier, encoding="utf-8") as f:
            return json.load(f), None
    from es_client import alertes, connexion  # import tardif : pas d'ES requis en mode fichier
    es = connexion()
    return alertes(es, args.heures, args.severite, args.limite), es


def est_bruit(doc: dict) -> bool:
    """Écarte le bruit connu : ICMP entre adresses IPv6 locales (découverte de voisins)."""
    if str(doc.get("proto", "")).upper() not in ("IPV6-ICMP", "ICMP"):
        return False
    try:
        src = ipaddress.ip_address(doc.get("src_ip", ""))
        return src.version == 6 and (src.is_link_local or src.is_multicast)
    except ValueError:
        return False


def regrouper(docs: list[dict]) -> list[dict]:
    """Un incident = une IP source + une signature sur la période."""
    groupes: dict[tuple, list[dict]] = defaultdict(list)
    for d in docs:
        groupes[(d.get("src_ip"), d.get("alert", {}).get("signature_id"))].append(d)

    incidents = []
    for (src, sid), lot in groupes.items():
        lot.sort(key=lambda x: x.get("@timestamp", ""))
        a = lot[0].get("alert", {})
        incidents.append({
            "src_ip": src,
            "signature_id": sid,
            "signature": a.get("signature"),
            "categorie": a.get("category"),
            "severite_ids": a.get("severity"),
            "action_ids": a.get("action"),
            "occurrences": len(lot),
            "premiere": lot[0].get("@timestamp"),
            "derniere": lot[-1].get("@timestamp"),
            "cibles": sorted({f"{x.get('dest_ip')}:{x.get('dest_port', '')}".rstrip(":") for x in lot}),
            "protocole": lot[0].get("proto"),
            "app_proto": lot[0].get("app_proto"),
            "http": {k: lot[0].get("http", {}).get(k) for k in
                     ("hostname", "url", "http_method", "http_user_agent", "status")
                     if lot[0].get("http", {}).get(k) is not None},
            "payload": (lot[0].get("payload_printable") or "")[:500],
            "brut": lot[0],
        })
    incidents.sort(key=lambda i: (i["severite_ids"] or 9, -i["occurrences"]))
    return incidents


# ---------------------------------------------------------------------------
# Analyse
# ---------------------------------------------------------------------------
def construire_contexte(inc: dict, ctx_ip: dict | None) -> str:
    donnees = {k: v for k, v in inc.items() if k != "brut"}
    if ctx_ip:
        donnees["activite_ip_source_periode"] = ctx_ip
    connu = SIGNATURES_LABO.get(inc["signature_id"] or 0)
    if connu:
        donnees["reference_labo"] = {"type": connu[0], "criticite_par_defaut": connu[1]}
    return json.dumps(donnees, ensure_ascii=False, indent=2, default=str)


def interroger_llm(contexte: str, timeout: int = 180) -> str:
    message = f"Incident à analyser :\n{contexte}"
    if LLM_PROVIDER == "ollama":
        r = requests.post(f"{OLLAMA_URL}/api/chat", timeout=timeout, json={
            "model": OLLAMA_MODEL,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.2},
            "messages": [{"role": "system", "content": PROMPT_SYSTEME},
                         {"role": "user", "content": message}],
        })
        r.raise_for_status()
        return r.json()["message"]["content"]

    r = requests.post(f"{OPENAI_BASE_URL}/chat/completions", timeout=timeout,
                      headers={"Authorization": f"Bearer {OPENAI_API_KEY}"},
                      json={
                          "model": OPENAI_MODEL,
                          "temperature": 0.2,
                          "response_format": {"type": "json_object"},
                          "messages": [{"role": "system", "content": PROMPT_SYSTEME},
                                       {"role": "user", "content": message}],
                      })
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]


def extraire_json(texte: str) -> dict:
    try:
        return json.loads(texte)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", texte, re.S)
        if not m:
            raise
        return json.loads(m.group(0))


def analyse_regles(inc: dict) -> dict:
    """Analyse sans IA, à partir des connaissances du laboratoire (repli ou --sans-ia)."""
    sid = inc["signature_id"] or 0
    type_, crit = SIGNATURES_LABO.get(sid, (inc.get("categorie") or "Activité suspecte", "moyenne"))
    if inc["occurrences"] >= 10 and crit != "critique":
        crit = CRITICITES[min(CRITICITES.index(crit) + 1, 3)]
    src = inc["src_ip"]
    reco = {
        "Injection SQL": ["Vérifier dans les journaux applicatifs si la requête a renvoyé des données",
                          "Utiliser des requêtes préparées / un WAF devant l'application",
                          "Bloquer temporairement l'IP source si l'activité persiste"],
        "Brute force SSH": ["Vérifier l'absence de connexion réussie depuis cette IP (auth.log)",
                            "Désactiver l'authentification par mot de passe, utiliser des clés",
                            "Activer fail2ban ou bloquer l'IP source"],
    }
    recommandations = next((v for k, v in reco.items() if type_.startswith(k)),
                           ["Vérifier la légitimité de l'IP source",
                            "Surveiller la suite de l'activité de cette IP",
                            "Réduire la surface exposée (ports inutiles fermés)"])
    return {
        "type_attaque": type_,
        "tactique_mitre": "",
        "criticite": crit,
        "justification_criticite": f"Criticité par défaut de la signature, {inc['occurrences']} occurrence(s).",
        "explication": (f"Suricata a levé la signature « {inc['signature']} » (SID {sid}) "
                        f"{inc['occurrences']} fois depuis {src} vers {', '.join(inc['cibles'])}. "
                        f"Action IDS : {inc['action_ids']} (détection seule, le trafic n'a pas été bloqué). "
                        "Rien dans l'alerte ne prouve à elle seule que l'attaque a réussi."),
        "indicateurs": [f"IP source {src}", f"SID {sid}"] + inc["cibles"],
        "recommandations": recommandations,
        "commandes_proposees": [f"sudo ufw insert 1 deny from {src}",
                                f"sudo iptables -I INPUT -s {src} -j DROP"],
        "faux_positif_possible": sid in (1000001, 1000002),
        "_moteur": "règles (sans IA)",
    }


def analyser(inc: dict, ctx_ip: dict | None, sans_ia: bool) -> dict:
    if sans_ia:
        return analyse_regles(inc)
    try:
        resultat = extraire_json(interroger_llm(construire_contexte(inc, ctx_ip)))
        if str(resultat.get("criticite", "")).lower() not in CRITICITES:
            resultat["criticite"] = analyse_regles(inc)["criticite"]
        resultat["_moteur"] = OLLAMA_MODEL if LLM_PROVIDER == "ollama" else OPENAI_MODEL
        return resultat
    except Exception as e:  # modèle indisponible, délai dépassé, JSON invalide...
        print(f"[!] Analyse IA impossible pour {inc['src_ip']} / SID {inc['signature_id']} : {e}",
              file=sys.stderr)
        return analyse_regles(inc)


# ---------------------------------------------------------------------------
# Rapport
# ---------------------------------------------------------------------------
def liste_md(items) -> str:
    return "\n".join(f"- {x}" for x in items) if items else "- (aucun)"


def rapport_markdown(incidents: list[dict], total: int, bruit: int, periode: str) -> str:
    maintenant = datetime.now().strftime("%d/%m/%Y %H:%M")
    ordre = {c: i for i, c in enumerate(reversed(CRITICITES))}
    incidents = sorted(incidents, key=lambda i: ordre.get(i["analyse"]["criticite"], 9))
    compte = defaultdict(int)
    for i in incidents:
        compte[i["analyse"]["criticite"]] += 1

    l = [
        "# Rapport d'incidents — SOC Lab",
        "",
        f"- **Généré le :** {maintenant}",
        f"- **Période :** {periode}",
        f"- **Alertes relevées :** {total} (dont {bruit} écartées comme bruit)",
        f"- **Incidents :** {len(incidents)} — "
        + ", ".join(f"{c} : {compte[c]}" for c in reversed(CRITICITES) if compte[c]),
        "",
        "> Analyse produite automatiquement à partir des alertes Suricata. Les conclusions et les",
        "> commandes proposées doivent être vérifiées par un analyste avant toute action.",
        "",
        "## Synthèse",
        "",
        "| # | Criticité | Type d'attaque | IP source | Cible(s) | Occurrences | Première / dernière |",
        "|---|-----------|----------------|-----------|----------|-------------|---------------------|",
    ]
    for n, i in enumerate(incidents, 1):
        a = i["analyse"]
        l.append(f"| {n} | **{a['criticite']}** | {a.get('type_attaque', '')} | {i['src_ip']} | "
                 f"{', '.join(i['cibles'])} | {i['occurrences']} | {i['premiere']} / {i['derniere']} |")

    for n, i in enumerate(incidents, 1):
        a = i["analyse"]
        l += [
            "", f"## Incident {n} — {a.get('type_attaque', '')} depuis {i['src_ip']}", "",
            f"- **Signature :** {i['signature']} (SID {i['signature_id']}, priorité IDS {i['severite_ids']})",
            f"- **Catégorie :** {i['categorie']}",
            f"- **Action IDS :** {i['action_ids']}",
            f"- **Criticité réévaluée :** {a['criticite']} — {a.get('justification_criticite', '')}",
        ]
        if a.get("tactique_mitre"):
            l.append(f"- **MITRE ATT&CK :** {a['tactique_mitre']}")
        if a.get("faux_positif_possible"):
            l.append("- **Faux positif possible :** oui")
        if i.get("http"):
            l.append(f"- **HTTP :** `{json.dumps(i['http'], ensure_ascii=False)}`")
        l += ["", "### Explication", "", a.get("explication", ""),
              "", "### Indicateurs", "", liste_md(a.get("indicateurs")),
              "", "### Recommandations", "", liste_md(a.get("recommandations")),
              "", "### Commandes proposées (à valider)", "", "```bash",
              *a.get("commandes_proposees", []), "```",
              "", f"_Moteur d'analyse : {a.get('_moteur', '')}_"]
    return "\n".join(l) + "\n"


# ---------------------------------------------------------------------------
def main() -> None:
    p = argparse.ArgumentParser(description="Assistant SOC : alertes Suricata → rapport d'incidents")
    p.add_argument("--heures", type=float, default=24, help="période analysée (défaut : 24 h)")
    p.add_argument("--severite", type=int, default=2, choices=[1, 2, 3],
                   help="priorité IDS maximale relevée (défaut : 2 = priorités 1 et 2)")
    p.add_argument("--limite", type=int, default=500, help="nombre maximal d'alertes relevées")
    p.add_argument("--max-incidents", type=int, default=10, help="incidents soumis au modèle")
    p.add_argument("--fichier", help="lire les alertes depuis un fichier JSON au lieu d'Elasticsearch")
    p.add_argument("--sans-ia", action="store_true", help="analyse par règles, sans modèle")
    p.add_argument("--sortie", default="rapports", help="dossier du rapport Markdown")
    args = p.parse_args()

    docs, es = charger_alertes(args)
    if args.fichier:
        docs = [d for d in docs if (d.get("alert", {}).get("severity") or 3) <= args.severite]
    utiles = [d for d in docs if not est_bruit(d)]
    print(f"[+] {len(docs)} alertes relevées, {len(docs) - len(utiles)} écartées comme bruit")

    incidents = regrouper(utiles)[: args.max_incidents]
    print(f"[+] {len(incidents)} incident(s) à analyser "
          f"({'règles' if args.sans_ia else LLM_PROVIDER})")

    for inc in incidents:
        ctx = None
        if es is not None and inc["src_ip"]:
            from es_client import contexte_ip
            try:
                ctx = contexte_ip(es, inc["src_ip"], args.heures)
            except Exception as e:
                print(f"[!] Contexte indisponible pour {inc['src_ip']} : {e}", file=sys.stderr)
        print(f"    - {inc['src_ip']} / SID {inc['signature_id']} ({inc['occurrences']}x) ...")
        inc["analyse"] = analyser(inc, ctx, args.sans_ia)

    periode = (f"fichier {Path(args.fichier).name}" if args.fichier
               else f"{args.heures:g} dernière(s) heure(s)")
    rapport = rapport_markdown(incidents, len(docs), len(docs) - len(utiles), periode)

    sortie = Path(args.sortie)
    sortie.mkdir(parents=True, exist_ok=True)
    chemin = sortie / f"rapport_incidents_{datetime.now():%Y%m%d_%H%M%S}.md"
    chemin.write_text(rapport, encoding="utf-8")
    print(f"[+] Rapport écrit : {chemin}")


if __name__ == "__main__":
    main()
