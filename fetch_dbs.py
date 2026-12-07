#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fetch_dbs.py - télécharge / met à jour les bases locales utilisées par ipintel.py.

    python fetch_dbs.py --list                 # ce qui est disponible
    python fetch_dbs.py                        # groupes « légers » (asn rir dbip blocklists ranges peeringdb)
    python fetch_dbs.py --only ripe            # RIPE split (gros : plusieurs centaines de Mo)
    python fetch_dbs.py --only maxmind         # GeoLite2 (compte + clé de licence gratuits requis)

MaxMind : définir MAXMIND_ACCOUNT_ID et MAXMIND_LICENSE_KEY (https://www.maxmind.com, compte
GeoLite2 gratuit). Respectez les conditions d'utilisation de chaque fournisseur.

Les URL ont été écrites de mémoire : certaines peuvent avoir changé. Un échec est signalé
en rouge mais n'arrête pas le reste ; corrigez simplement l'URL dans SOURCES.
Chaque téléchargement est écrit dans un fichier .part puis renommé (jamais de base à moitié écrite).
"""
from __future__ import annotations

import argparse
import base64
import gzip
import io
import os
import shutil
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

C = sys.stderr.isatty() and not os.environ.get("NO_COLOR")
col = lambda code, s: f"\033[{code}m{s}\033[0m" if C else s

# (groupe, nom_fichier_local, url, mode)       mode : raw | gunzip | maxmind
SOURCES = [
    # --- iptoasn : plage -> ASN (domaine public)
    ("asn", "asn/ip2asn-combined.tsv.gz", "https://iptoasn.com/data/ip2asn-combined.tsv.gz", "raw"),
    # --- RIR : statistiques déléguées (pays, statut, date)
    ("rir", "rir/delegated-ripencc-extended-latest", "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest", "raw"),
    ("rir", "rir/delegated-arin-extended-latest", "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest", "raw"),
    ("rir", "rir/delegated-apnic-extended-latest", "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest", "raw"),
    ("rir", "rir/delegated-lacnic-extended-latest", "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest", "raw"),
    ("rir", "rir/delegated-afrinic-extended-latest", "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest", "raw"),
    # --- DB-IP Lite (MMDB, CC-BY 4.0) : {ym} = année-mois, essaie le mois courant puis le précédent
    ("dbip", "mmdb/dbip-city-lite.mmdb", "https://download.db-ip.com/free/dbip-city-lite-{ym}.mmdb.gz", "gunzip"),
    ("dbip", "mmdb/dbip-asn-lite.mmdb", "https://download.db-ip.com/free/dbip-asn-lite-{ym}.mmdb.gz", "gunzip"),
    # --- MaxMind GeoLite2 (clé requise)
    ("maxmind", "mmdb/GeoLite2-City.mmdb", "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz", "maxmind"),
    ("maxmind", "mmdb/GeoLite2-ASN.mmdb", "https://download.maxmind.com/geoip/databases/GeoLite2-ASN/download?suffix=tar.gz", "maxmind"),
    ("maxmind", "mmdb/GeoLite2-Country.mmdb", "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz", "maxmind"),
    # --- RIPE : base whois découpée (GROS). Données personnelles filtrées par le RIPE.
    *[("ripe", f"rpsl/ripe.db.{o}.gz", f"https://ftp.ripe.net/ripe/dbase/split/ripe.db.{o}.gz", "raw")
      for o in ("inetnum", "inet6num", "route", "route6", "aut-num", "organisation", "role")],
    # --- APNIC whois
    *[("apnic", f"rpsl/apnic.db.{o}.gz", f"https://ftp.apnic.net/apnic/whois/apnic.db.{o}.gz", "raw")
      for o in ("inetnum", "inet6num", "route", "route6", "aut-num", "role")],
    # --- Listes de blocage / réputation
    ("blocklists", "blocklists/firehol_level1.netset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "raw"),
    ("blocklists", "blocklists/firehol_level2.netset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset", "raw"),
    ("blocklists", "blocklists/ipsum.txt", "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", "raw"),
    ("blocklists", "blocklists/feodo.txt", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "raw"),
    ("blocklists", "blocklists/blocklist_de.txt", "https://lists.blocklist.de/lists/all.txt", "raw"),
    ("blocklists", "blocklists/et_compromised.txt", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "raw"),
    ("blocklists", "blocklists/cins_army.txt", "http://cinsscore.com/list/ci-badguys.txt", "raw"),
    # --- Plages taguées : Tor, VPN, datacenters, cloud, CDN
    ("ranges", "ranges/tor_exit.txt", "https://check.torproject.org/torbulkexitlist", "raw"),
    ("ranges", "ranges/vpn_x4b.txt", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt", "raw"),
    ("ranges", "ranges/datacenter_x4b.txt", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt", "raw"),
    ("ranges", "ranges/aws.json", "https://ip-ranges.amazonaws.com/ip-ranges.json", "raw"),
    ("ranges", "ranges/gcp.json", "https://www.gstatic.com/ipranges/cloud.json", "raw"),
    ("ranges", "ranges/oracle.json", "https://docs.oracle.com/iaas/tools/public_ip_ranges.json", "raw"),
    ("ranges", "ranges/github.json", "https://api.github.com/meta", "raw"),
    ("ranges", "ranges/cloudflare_v4.txt", "https://www.cloudflare.com/ips-v4", "raw"),
    ("ranges", "ranges/cloudflare_v6.txt", "https://www.cloudflare.com/ips-v6", "raw"),
    # --- PeeringDB (type d'opérateur, politique de peering) ; l'API anonyme est limitée en débit
    ("peeringdb", "peeringdb/net.json", "https://www.peeringdb.com/api/net", "raw"),
]
DEFAULT_GROUPS = ["asn", "rir", "dbip", "blocklists", "ranges", "peeringdb"]
ALL_GROUPS = ["asn", "rir", "dbip", "maxmind", "ripe", "apnic", "blocklists", "ranges", "peeringdb"]


def bar(done, total, label, t0):
    rate = done / max(time.time() - t0, 1e-6)
    if total:
        n = int(24 * done / total)
        b = col("36", "█" * n) + col("2", "░" * (24 - n))
        txt = f"{done / 1e6:7.1f}/{total / 1e6:.1f} Mo"
    else:
        b, txt = col("2", "░" * 24), f"{done / 1e6:7.1f} Mo"
    if C:
        sys.stderr.write(f"\r\033[K  {label[:34]:<34} {b} {txt}  {rate / 1e6:5.1f} Mo/s")
        sys.stderr.flush()


def download(url: str, dest: Path, label: str, headers=None) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "ipintel-fetch/1.0", **(headers or {})})
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as out:
        total, done = int(r.headers.get("Content-Length") or 0), 0
        while chunk := r.read(1 << 16):
            out.write(chunk)
            done += len(chunk)
            bar(done, total, label, t0)
    os.replace(part, dest)


def fetch_one(group, rel, url, mode, data: Path) -> bool:
    dest = data / rel
    label = rel
    try:
        if mode == "gunzip":
            ym = time.strftime("%Y-%m")
            prev = time.strftime("%Y-%m", time.localtime(time.time() - 32 * 86400))
            tmp = dest.with_name(dest.name + ".gz")
            for cand in (ym, prev):
                try:
                    download(url.format(ym=cand), tmp, label)
                    break
                except urllib.error.HTTPError as e:
                    if e.code != 404 or cand == prev:
                        raise
            with gzip.open(tmp, "rb") as fi, open(dest.with_name(dest.name + ".part"), "wb") as fo:
                shutil.copyfileobj(fi, fo)
            os.replace(dest.with_name(dest.name + ".part"), dest)
            tmp.unlink()
        elif mode == "maxmind":
            acc, key = os.environ.get("MAXMIND_ACCOUNT_ID"), os.environ.get("MAXMIND_LICENSE_KEY")
            if not (acc and key):
                print(col("33", f"⚠ {rel}: définir MAXMIND_ACCOUNT_ID et MAXMIND_LICENSE_KEY"), file=sys.stderr)
                return False
            tmp = dest.with_name(dest.name + ".tar.gz")
            tok = base64.b64encode(f"{acc}:{key}".encode()).decode()
            download(url, tmp, label, {"Authorization": f"Basic {tok}"})
            with tarfile.open(tmp) as tf:   # on n'extrait QUE le .mmdb, vers un nom que nous choisissons
                m = next(x for x in tf.getmembers() if x.isfile() and x.name.endswith(".mmdb"))
                with tf.extractfile(m) as fi, open(dest.with_name(dest.name + ".part"), "wb") as fo:
                    shutil.copyfileobj(fi, fo)
            os.replace(dest.with_name(dest.name + ".part"), dest)
            tmp.unlink()
        else:
            download(url, dest, label)
        size = dest.stat().st_size / 1e6
        sys.stderr.write(f"\r\033[K" if C else "")
        print(f"{col('32', '✔')} {rel:<46} {size:9.1f} Mo", file=sys.stderr)
        return True
    except Exception as e:
        sys.stderr.write(f"\r\033[K" if C else "")
        print(f"{col('31', '✘')} {rel:<46} {type(e).__name__}: {e}", file=sys.stderr)
        for p in (dest.with_name(dest.name + ".part"),):
            p.unlink(missing_ok=True)
        return False


def main():
    ap = argparse.ArgumentParser(description="Télécharge les bases locales d'ipintel.")
    ap.add_argument("-d", "--data", default=os.environ.get("IPINTEL_DATA", "data"))
    ap.add_argument("--only", nargs="+", choices=ALL_GROUPS, help="groupes à télécharger")
    ap.add_argument("--all", action="store_true", help="tous les groupes (y compris ripe, apnic, maxmind)")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()

    groups = ALL_GROUPS if a.all else (a.only or DEFAULT_GROUPS)
    if a.list:
        for g in ALL_GROUPS:
            items = [s for s in SOURCES if s[0] == g]
            tag = "" if g in DEFAULT_GROUPS else col("33", "  (opt-in)")
            print(f"{col('1;36', g)}{tag}")
            for _, rel, url, _ in items:
                print(f"   {rel:<42} {col('2', url)}")
        return 0
    data = Path(a.data)
    todo = [s for s in SOURCES if s[0] in groups]
    print(col("1;36", f"→ {len(todo)} fichiers vers {data.resolve()}"), file=sys.stderr)
    ok = sum(fetch_one(*s, data) for s in todo)
    print(col("1", f"\n{ok}/{len(todo)} téléchargés."), file=sys.stderr)
    return 0 if ok == len(todo) else 1


if __name__ == "__main__":
    sys.exit(main())
