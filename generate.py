#!/usr/bin/env python3
"""Secret Santa link generator.

Reads names.json, draws a valid Secret Santa (no one gets themselves or their
partner, everyone gives and receives once), encrypts each result into its own
static page, and writes the links to links.txt.

Only links are printed. Receiver names never leave memory in plain text: they
exist only inside the encrypted pages. The decryption key lives in each link's
#fragment, which browsers never send to the web host.

Usage:
    python3 generate.py                      # uses names.json
    python3 generate.py names.example.json   # test run with placeholder names
    SANTA_BASE_URL=https://user.github.io/secret-santa/ python3 generate.py
"""

import base64
import glob
import json
import os
import secrets
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "template.html")
OUT_DIR = os.path.join(HERE, "docs")
LINKS_FILE = os.path.join(HERE, "links.txt")
BASE_URL = os.environ.get("SANTA_BASE_URL", "").rstrip("/") + "/" if os.environ.get("SANTA_BASE_URL") else ""


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def load_people(path: str):
    with open(path, encoding="utf-8") as f:
        people = json.load(f)["people"]
    names = [p["name"].strip() for p in people]
    if len(set(names)) != len(names):
        sys.exit("Error: duplicate names in the list.")
    partners = {}
    for p in people:
        partner = (p.get("partner") or "").strip()
        if partner:
            if partner not in names:
                sys.exit("Error: a partner is missing from the list.")
            partners[p["name"].strip()] = partner
    return names, partners


def draw(names, partners):
    """Return {giver: receiver} as a derangement that avoids partners."""
    banned = {n: {n} for n in names}
    for a, b in partners.items():
        banned[a].add(b)
        banned[b].add(a)
    rng = secrets.SystemRandom()
    for _ in range(200_000):
        receivers = names[:]
        rng.shuffle(receivers)
        pairs = dict(zip(names, receivers))
        if all(r not in banned[g] for g, r in pairs.items()):
            return pairs
    sys.exit("Error: no valid draw found. Check the partner pairings.")


def encrypt(payload: dict):
    key = secrets.token_bytes(32)
    iv = secrets.token_bytes(12)
    plaintext = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ct = AESGCM(key).encrypt(iv, plaintext, None)
    return key, {"iv": b64u(iv), "ct": b64u(ct)}


def main():
    names_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "names.json")
    if not os.path.exists(names_path):
        sys.exit(f"Error: {names_path} not found. Copy names.example.json to names.json and fill it in.")

    names, partners = load_people(names_path)
    if len(names) < 3:
        sys.exit("Error: need at least 3 people.")
    pairs = draw(names, partners)

    with open(TEMPLATE, encoding="utf-8") as f:
        template = f.read()

    # Clear pages from any previous run so old links stop working.
    for old in glob.glob(os.path.join(OUT_DIR, "*.html")):
        os.remove(old)
    os.makedirs(OUT_DIR, exist_ok=True)
    open(os.path.join(OUT_DIR, ".nojekyll"), "w").close()

    lines = []
    for giver, receiver in pairs.items():
        slug = secrets.token_hex(10)
        key, payload = encrypt({"from": giver, "to": receiver})
        html = template.replace("null /*PAYLOAD*/", json.dumps(payload))
        with open(os.path.join(OUT_DIR, f"{slug}.html"), "w", encoding="utf-8") as f:
            f.write(html)
        lines.append(f"{giver}: {BASE_URL}{slug}.html#{b64u(key)}")

    with open(LINKS_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Generated {len(lines)} links in {LINKS_FILE}\n")
    for line in lines:
        print(line)


if __name__ == "__main__":
    main()
