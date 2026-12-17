"""Connexion à Elasticsearch et requêtes communes à l'assistant SOC."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from elasticsearch import Elasticsearch

load_dotenv()

INDEX = os.getenv("ELASTIC_INDEX", "filebeat-*")


def connexion() -> Elasticsearch:
    """Ouvre un client Elasticsearch à partir des variables d'environnement."""
    ca_cert = os.getenv("ELASTIC_CA_CERT") or None
    if ca_cert and not os.path.exists(ca_cert):
        ca_cert = None
    return Elasticsearch(
        os.getenv("ELASTIC_URL", "https://localhost:9200"),
        basic_auth=(os.getenv("ELASTIC_USER", "elastic"), os.getenv("ELASTIC_PASSWORD", "")),
        ca_certs=ca_cert,
        verify_certs=ca_cert is not None,
        ssl_show_warn=False,
        request_timeout=30,
    )


def plage(heures: float) -> tuple[str, str]:
    fin = datetime.now(timezone.utc)
    debut = fin - timedelta(hours=heures)
    return debut.isoformat(), fin.isoformat()


def alertes(es: Elasticsearch, heures: float = 24, severite_max: int = 3,
            limite: int = 200, sid_min: int | None = None, sid_max: int | None = None) -> list[dict]:
    """Alertes Suricata de la période, triées de la plus récente à la plus ancienne.

    severite_max : 1 = seulement priorité 1 ; 2 = priorités 1 et 2 ; 3 = toutes.
    """
    debut, fin = plage(heures)
    filtres = [
        {"term": {"event_type": "alert"}},
        {"range": {"@timestamp": {"gte": debut, "lte": fin}}},
        {"range": {"alert.severity": {"lte": severite_max}}},
    ]
    if sid_min is not None or sid_max is not None:
        r = {}
        if sid_min is not None:
            r["gte"] = sid_min
        if sid_max is not None:
            r["lte"] = sid_max
        filtres.append({"range": {"alert.signature_id": r}})

    res = es.search(
        index=INDEX,
        query={"bool": {"filter": filtres}},
        sort=[{"@timestamp": {"order": "desc"}}],
        size=limite,
    )
    return [{"_index": h["_index"], **h["_source"]} for h in res["hits"]["hits"]]


def contexte_ip(es: Elasticsearch, ip: str, heures: float = 24) -> dict:
    """Activité liée à une IP source : alertes, ports visés, échecs/succès SSH, HTTP."""
    debut, fin = plage(heures)
    periode = {"range": {"@timestamp": {"gte": debut, "lte": fin}}}
    res = es.search(
        index=INDEX,
        size=0,
        query={"bool": {"filter": [periode], "should": [
            {"term": {"src_ip": ip}}, {"term": {"source.ip": ip}}], "minimum_should_match": 1}},
        aggs={
            "signatures": {"terms": {"field": "alert.signature_id", "size": 20}},
            "ports": {"terms": {"field": "dest_port", "size": 20}},
            "ssh": {"terms": {"field": "system.auth.ssh.event", "size": 5}},
            "http": {"terms": {"field": "http.response.status_code", "size": 10}},
        },
    )
    a = res["aggregations"]
    seau = lambda nom: {str(b["key"]): b["doc_count"] for b in a[nom]["buckets"]}  # noqa: E731
    return {
        "evenements": res["hits"]["total"]["value"],
        "signatures": seau("signatures"),
        "ports_vises": seau("ports"),
        "ssh": seau("ssh"),
        "codes_http": seau("http"),
    }
