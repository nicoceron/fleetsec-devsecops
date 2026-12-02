"""Semgrep unit tests for custom FleetSec Python security rules (`semgrep --test`)."""

import jwt
import lxml.etree
import xml.etree.ElementTree as ET
from defusedxml import ElementTree as DefusedET


def bad_sql(conn, plate: str):
    # ruleid: fleetsec-python-raw-sql-format
    conn.execute(f"SELECT * FROM vehicles WHERE plate = '{plate}'")


def good_sql(conn, plate: str):
    # ok: fleetsec-python-raw-sql-format
    conn.execute("SELECT * FROM vehicles WHERE plate = ?", (plate,))


def bad_jwt(token: str, key: str):
    # ruleid: fleetsec-python-insecure-jwt-decode
    return jwt.decode(token, key, algorithms=["HS256", "none"])


def good_jwt(token: str, key: str):
    # ok: fleetsec-python-insecure-jwt-decode
    return jwt.decode(token, key, algorithms=["HS256"])


def bad_xml(raw: bytes):
    # ruleid: fleetsec-python-unsafe-xml-entities
    parser = lxml.etree.XMLParser(resolve_entities=True)
    # ruleid: fleetsec-python-unsafe-xml-entities
    ET.fromstring(raw)
    return parser


def good_xml(raw: bytes):
    # ok: fleetsec-python-unsafe-xml-entities
    return DefusedET.fromstring(raw, forbid_dtd=True, forbid_external=True)
