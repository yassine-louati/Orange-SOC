"""Vérifie l'accès à Elasticsearch avec les identifiants du fichier .env."""
import os

from dotenv import load_dotenv
from elasticsearch import Elasticsearch

load_dotenv()

ELASTIC_URL = os.getenv("ELASTIC_URL")
ELASTIC_USER = os.getenv("ELASTIC_USER")
ELASTIC_PASSWORD = os.getenv("ELASTIC_PASSWORD")
ELASTIC_CA_CERT = os.getenv("ELASTIC_CA_CERT") or None

print("URL:", ELASTIC_URL)
print("User:", ELASTIC_USER)
print("Password loaded:", "YES" if ELASTIC_PASSWORD else "NO - EMPTY!")

es = Elasticsearch(
    ELASTIC_URL,
    basic_auth=(ELASTIC_USER, ELASTIC_PASSWORD),
    ca_certs=ELASTIC_CA_CERT,
    verify_certs=ELASTIC_CA_CERT is not None,
)

try:
    info = es.info()
    print("[+] Elasticsearch accessible")
    print(info)
except Exception as e:
    print("[-] Erreur détaillée :", e)
