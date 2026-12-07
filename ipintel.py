#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ipintel - enrichissement 100 % LOCAL d'adresses IP (aucune requête réseau).

Usage :
    python ipintel.py ips.txt                    # tableau + ips.enriched.json
    python ipintel.py ips.txt -o out.csv         # .json / .jsonl / .csv selon l'extension
    python ipintel.py ips.txt --detail           # toutes les données brutes, IP par IP
    python ipintel.py ips.txt --graph net.gexf   # export graphe GEXF (Gephi)
    python ipintel.py ips.txt --webui            # dashboard web local (Gradio)
    python ipintel.py --sources                  # état des bases locales trouvées

Les bases sont lues dans ./data (ou --data DIR, ou $IPINTEL_DATA) :

    data/mmdb/        *.mmdb   GeoLite2 City/ASN/Country (MaxMind), DB-IP Lite, IPinfo Lite,
                               sapics/ip-location-db... (tout fichier MMDB fonctionne)
    data/asn/         ip2asn-combined.tsv(.gz)            (iptoasn.com, domaine public)
    data/rir/         delegated-*-extended-latest         (RIPE, ARIN, APNIC, LACNIC, AFRINIC)
    data/rpsl/        ripe.db.inetnum.gz, ripe.db.inet6num.gz, ripe.db.route.gz, ripe.db.route6.gz,
                      ripe.db.aut-num.gz, ripe.db.organisation.gz, ripe.db.role.gz
                      (idem avec le préfixe apnic.db.* ; afrinic.db.gz combiné accepté)
    data/blocklists/  *.netset *.ipset *.txt              (FireHOL, ipsum, Feodo, blocklist.de...)
    data/ranges/      *.json *.txt                        (AWS, GCP, Oracle, GitHub, Cloudflare,
                                                           Tor, listes VPN/datacenter...)
    data/peeringdb/   net.json                            (dump PeeringDB : type d'opérateur, politique)

Chaque source est optionnelle : celles qui manquent sont simplement ignorées.
Les fichiers volumineux (RIPE, iptoasn...) sont lus en flux et seules les lignes qui
concernent VOS adresses sont retenues : mémoire quasi constante.

Dépendances : Python >= 3.9. Optionnel : `pip install rich maxminddb networkx gradio plotly pandas`
  - sans rich       -> affichage ANSI de repli
  - sans maxminddb  -> les fichiers .mmdb sont ignorés (avertissement)
  - sans networkx   -> l'option --graph n'est pas disponible
  - sans gradio     -> l'option --webui n'est pas disponible
"""
from __future__ import annotations

import argparse
import bisect
import csv
import gzip
import io
import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path

try:
    import maxminddb
except ImportError:  # pragma: no cover
    maxminddb = None

try:
    from rich import box
    from rich.console import Console
    from rich.markup import escape as rich_escape
    from rich.panel import Panel
    from rich.progress import (BarColumn, Progress, SpinnerColumn, TaskProgressColumn,
                               TextColumn, TimeElapsedColumn)
    from rich.rule import Rule
    from rich.table import Table
    HAVE_RICH = True
except ImportError:  # pragma: no cover
    HAVE_RICH = False

# Imports optionnels pour les nouvelles fonctionnalités
try:
    from threat_scorer import calculate_threat_score
    HAVE_SCORER = True
except ImportError:
    HAVE_SCORER = False

try:
    from graph_exporter import export_gexf, get_graph_stats
    HAVE_GRAPH = True
except ImportError:
    HAVE_GRAPH = False

try:
    from web_dashboard import launch_dashboard
    HAVE_WEBUI = True
except ImportError:
    HAVE_WEBUI = False

VERSION = "1.1"  # Mise à jour de version

# ════════════════════════════════════════════════════════════════════════════
#  Catalogue des sources
# ════════════════════════════════════════════════════════════════════════════
SKIP_SUFFIXES = {".md", ".py", ".sh", ".mmdb", ".swp", ".part", ".tmp"}

#           clé        sous-dossier    motifs                         description
CATALOG = [
    ("mmdb",       "mmdb",       ("*.mmdb",),                   "MMDB : géoloc / ASN (MaxMind, DB-IP, IPinfo...)"),
    ("iptoasn",    "asn",        ("*.tsv", "*.tsv.gz"),         "iptoasn : plage -> ASN, pays, nom"),
    ("rir",        "rir",        ("delegated-*",),              "RIR : registre, pays, statut, date (delegated)"),
    ("rpsl",       "rpsl",       ("*.db*",),                    "RPSL : RIPE/APNIC (netname, org, abuse, routes)"),
    ("blocklists", "blocklists", ("*",),                        "Listes noires : FireHOL, ipsum, Feodo, blocklist.de..."),
    ("ranges",     "ranges",     ("*",),                        "Plages taguées : cloud, Tor, VPN, CDN..."),
    ("peeringdb",  "peeringdb",  ("*.json", "*.json.gz"),       "PeeringDB : type d'opérateur, politique de peering"),
]
CATALOG_BY_KEY = {c[0]: c for c in CATALOG}

def find_files(data: Path, key: str) -> list[Path]:
    _, sub, patterns, _ = CATALOG_BY_KEY[key]
    d = data / sub
    out: set[Path] = set()
    if d.is_dir():
        for pat in patterns:
            for p in d.glob(pat):
                if not p.is_file() or p.name.startswith("."):
                    continue
                if key in ("blocklists", "ranges") and p.suffix.lower() in SKIP_SUFFIXES:
                    continue
                out.add(p)
    return sorted(out)

# ════════════════════════════════════════════════════════════════════════════
#  Interface utilisateur : rich si disponible, sinon ANSI
# ════════════════════════════════════════════════════════════════════════════
ICONS = {"ok": ("32", "✔"), "skip": ("2", "○"), "warn": ("33", "⚠"),
         "err": ("31", "✘"), "info": ("36", "•")}
RICH_ICONS = {"ok": "[green]✔[/]", "skip": "[dim]○[/]", "warn": "[yellow]⚠[/]",
              "err": "[red]✘[/]", "info": "[cyan]•[/]"}

def flag_emoji(cc) -> str:
    if isinstance(cc, str) and len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())
    return "  "

def flag_style(flag: str) -> str:
    f = flag.lower()
    if f.startswith(("blocklist", "tor")):
        return "bold red"
    if f.startswith(("vpn", "proxy", "cloud")):
        return "yellow"
    if f.startswith("special"):
        return "dim"
    return "cyan"

def threat_color(level: str) -> str:
    """Retourne la couleur Rich pour un niveau de menace."""
    level = level.upper()
    if level == "CRITIQUE":
        return "bold red"
    elif level == "ÉLEVÉ":
        return "red"
    elif level == "MODÉRÉ":
        return "yellow"
    elif level == "FAIBLE":
        return "green"
    return "dim"

class _RichTask:
    def __init__(self, prog, label, total):
        self.p = prog
        self.id = prog.add_task(rich_escape(label), total=max(total, 1))

    def update(self, pos):
        self.p.update(self.id, completed=pos)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.p.remove_task(self.id)

class RichUI:
    def __init__(self, quiet=False):
        self.quiet = quiet
        self.err = Console(stderr=True)
        self.out = Console()
        self.prog = Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("[bold]{task.description}"),
            BarColumn(bar_width=None, complete_style="cyan", finished_style="green"),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=self.err, transient=True, disable=quiet,
        )

    def __enter__(self):
        self.prog.start()
        return self

    def __exit__(self, *a):
        self.prog.stop()

    def banner(self):
        if self.quiet:
            return
        self.err.print(Panel.fit(
            f"[bold cyan]ipintel[/] [dim]v{VERSION}[/]\n[dim]enrichissement IP 100 % local[/]",
            border_style="cyan", box=box.ROUNDED))

    def log(self, kind, msg):
        if self.quiet and kind not in ("err", "warn"):
            return
        self.prog.console.print(f"{RICH_ICONS[kind]} {rich_escape(msg)}")

    def task(self, label, total):
        return _RichTask(self.prog, label, total)

    # --- rendu des résultats ---------------------------------------------------
    def table(self, rows, stats):
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold cyan", pad_edge=False)
        for col in ("IP", "Pays", "Ville", "ASN", "Organisation", "Menace", "Indicateurs"):
            t.add_column(col, overflow="fold" if col == "Indicateurs" else "ellipsis",
                         no_wrap=col != "Indicateurs", max_width=34 if col == "Organisation" else None)
        for s in rows:
            flags = " ".join(f"[{flag_style(f)}]{rich_escape(f)}[/]" for f in s["flags"]) or "[dim]-[/]"
            threat = s.get("threat_assessment", {})
            level = threat.get("niveau", "INCONNU")
            score = threat.get("score", 0)
            threat_cell = f"[{threat_color(level)}]{level} ({score})[/]" if level != "INCONNU" else "[dim]-[/]"
            t.add_row(
                f"[bold]{s['ip']}[/]",
                f"{flag_emoji(s['country'])} {s['country'] or '?'}",
                rich_escape(s["city"] or "-"),
                f"AS{s['asn']}" if s["asn"] else "-",
                rich_escape(s["org"] or "-"),
                threat_cell,
                flags)
        self.out.print(t)
        self.out.print(Panel(rich_escape(stats), title="Bilan", border_style="green", box=box.ROUNDED, expand=False))

    def detail(self, ip, obj):
        self.out.print(Rule(f"[bold cyan]{ip}", style="cyan"))
        self.out.print_json(data=obj, default=str)

class _PlainTask:
    def __init__(self, ui, label, total):
        self.ui, self.label, self.total, self.last = ui, label, max(total, 1), 0.0

    def update(self, pos):
        if not self.ui.tty or self.ui.quiet:
            return
        now = time.time()
        if now - self.last < 0.1 and pos < self.total:
            return
        self.last = now
        frac = min(pos / self.total, 1.0)
        n = int(frac * 24)
        bar = self.ui.c("36", "█" * n) + self.ui.c("2", "░" * (24 - n))
        sys.stderr.write(f"\r\033[K  {self.label[:48]:<48} {bar} {int(frac * 100):3d}%")
        sys.stderr.flush()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        if self.ui.tty and not self.ui.quiet:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()

class PlainUI:
    def __init__(self, quiet=False, color=True):
        self.quiet = quiet
        self.tty = sys.stderr.isatty()
        self.color = color and (sys.stdout.isatty() or os.environ.get("FORCE_COLOR"))
        self.color = bool(self.color) and not os.environ.get("NO_COLOR")

    def c(self, code, s):
        return f"\033[{code}m{s}\033[0m" if self.color else s

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def banner(self):
        if not self.quiet:
            print(self.c("1;36", f"ipintel v{VERSION}") + self.c("2", " - enrichissement IP 100 % local"),
                  file=sys.stderr)

    def log(self, kind, msg):
        if self.quiet and kind not in ("err", "warn"):
            return
        code, icon = ICONS[kind]
        print(f"{self.c(code, icon)} {msg}", file=sys.stderr)

    def task(self, label, total):
        return _PlainTask(self, label, total)

    def table(self, rows, stats):
        head = ("IP", "Pays", "Ville", "ASN", "Organisation", "Menace", "Indicateurs")
        data = []
        for s in rows:
            threat = s.get("threat_assessment", {})
            level = threat.get("niveau", "INCONNU")
            score = threat.get("score", 0)
            threat_str = f"{level} ({score})" if level != "INCONNU" else "-"
            data.append((s["ip"], f"{flag_emoji(s['country'])} {s['country'] or '?'}", (s["city"] or "-")[:20],
                         f"AS{s['asn']}" if s["asn"] else "-", (s["org"] or "-")[:32],
                         threat_str, s["flags"]))
        w = [max(len(h), *(len(str(r[i])) for r in data)) if data else len(h) for i, h in enumerate(head[:6])]
        print(self.c("1;36", "  ".join(h.ljust(w[i]) for i, h in enumerate(head[:6])) + "  " + head[6]))
        print(self.c("2", "─" * (sum(w) + 2 * 6 + 12)))
        for r in data:
            cells = "  ".join(str(r[i]).ljust(w[i]) for i in range(6))
            flags = " ".join(self.c({"bold red": "1;31", "yellow": "33", "dim": "2", "cyan": "36"}[flag_style(f)], f)
                             for f in r[6]) or self.c("2", "-")
            print(f"{cells}  {flags}")
        print()
        print(self.c("32", "┌─ Bilan ─────────────────────────"))
        for line in stats.splitlines():
            print(self.c("32", "│ ") + line)
        print(self.c("32", "└─────────────────────────────────"))

    def detail(self, ip, obj):
        print(self.c("1;36", f"\n──── {ip} " + "─" * 40))
        print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))

# ════════════════════════════════════════════════════════════════════════════
#  Briques de base
# ════════════════════════════════════════════════════════════════════════════
def parse_ip(tok: str):
    """Accepte 1.2.3.4, 1.2.3.4:80, [::1]:80, 8[.]8[.]8[.]8 ; normalise (v4-mapped -> v4)."""
    tok = tok.replace("[.]", ".").replace("(.)", ".").strip(",;")
    m = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::\d+)?", tok)
    if m:
        tok = m.group(1)
    elif tok.count(":") == 1:
        tok = tok.split(":")[0]
    tok = tok.split("%")[0]
    try:
        a = ipaddress.ip_address(tok)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a)

def read_ips(path: Path):
    ips, seen, bad, dups = [], set(), [], 0
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            t = line.split("#", 1)[0].strip()
            if not t:
                continue
            ip = parse_ip(t.split()[0])
            if ip is None:
                bad.append((n, t[:60]))
            elif ip in seen:
                dups += 1
            else:
                seen.add(ip)
                ips.append(ip)
    return ips, bad, dups

def mk_ip(ver: int, i: int):
    return ipaddress.IPv4Address(i) if ver == 4 else ipaddress.IPv6Address(i)

def cidrs(lo: int, hi: int, ver: int) -> str:
    nets = ipaddress.summarize_address_range(mk_ip(ver, lo), mk_ip(ver, hi))
    out = [str(n) for n in nets]
    return ",".join(out[:3]) + ("…" if len(out) > 3 else "")

class Targets:
    """Vos IP, indexées par entier : « quelles IP tombent dans [lo, hi] ? » en O(log n)."""

    def __init__(self, ips):
        self.ips = ips
        self.arr = {4: [], 6: []}
        self.by_int = {}
        for s in ips:
            a = ipaddress.ip_address(s)
            self.arr[a.version].append(int(a))
            self.by_int[(a.version, int(a))] = s
        for v in (4, 6):
            self.arr[v].sort()

    def hits(self, ver, lo, hi):
        arr = self.arr[ver]
        i = bisect.bisect_left(arr, lo)
        n = len(arr)
        while i < n and arr[i] <= hi:
            yield self.by_int[(ver, arr[i])]
            i += 1

    def has(self, ver):
        return bool(self.arr[ver])

def stream_lines(path: Path, task, encoding="utf-8"):
    """Lit un fichier (éventuellement .gz) ligne à ligne ; la progression suit les octets lus."""
    size = max(path.stat().st_size, 1)
    raw = open(path, "rb")
    fh = gzip.GzipFile(fileobj=raw) if path.suffix == ".gz" else raw
    text = io.TextIOWrapper(fh, encoding=encoding, errors="replace")
    try:
        for n, line in enumerate(text):
            if n % 20000 == 0:
                task.update(raw.tell())
            yield line
        task.update(size)
    finally:
        text.close()
        raw.close()

def read_json(path: Path):
    op = gzip.open if path.suffix == ".gz" else open
    with op(path, "rt", encoding="utf-8", errors="replace") as fh:
        return json.load(fh)

def label_of(path: Path) -> str:
    return Path(path.stem).stem if path.suffix == ".gz" else path.stem

def first(d: dict, k: str):
    v = d.get(k)
    return v[0] if v else None

def parse_net(tok: str):
    try:
        return ipaddress.ip_network(tok, strict=False)
    except ValueError:
        return None

def parse_asn(x):
    if isinstance(x, int):
        return x
    if isinstance(x, str):
        m = re.fullmatch(r"(?i)(?:AS)?(\d{1,10})", x.strip())
        return int(m.group(1)) if m else None
    return None

class Ctx:
    def __init__(self, targets: Targets, data: Path, ui):
        self.t, self.data, self.ui = targets, data, ui
        self.res = {ip: {} for ip in targets.ips}
        self.best = {}       # (ip, section) -> taille de la plage retenue (la plus spécifique gagne)
        self.asn_db = {}     # asn -> {"rpsl": ..., "peeringdb": ...}
        self.org_db, self.nic_db = {}, {}

    def put_best(self, ip, section, size, value):
        k = (ip, section)
        cur = self.best.get(k)
        if cur is None or size < cur:
            self.best[k] = size
            self.res[ip][section] = value

    def stream(self, path, label, encoding="utf-8"):
        with self.ui.task(f"{label} · {path.name}", path.stat().st_size) as tk:
            yield from stream_lines(path, tk, encoding)

    def asns_of(self, r: dict) -> list[int]:
        out = []

        def add(x):
            a = parse_asn(x)
            if a and a not in out:
                out.append(a)
        for rec in (r.get("geo") or {}).values():
            add(rec.get("autonomous_system_number", rec.get("asn")))
        if r.get("iptoasn"):
            add(r["iptoasn"]["asn"])
        for o in (r.get("rpsl_route") or {}).get("origins", []):
            add(o)
        return out

    def wanted_asns(self) -> set[int]:
        return {a for r in self.res.values() for a in self.asns_of(r)}

def run_stage(ctx: Ctx, key: str, fn, section: str, per_file=True):
    title, hint = CATALOG_BY_KEY[key][3].split(" : ")[0], f"data/{CATALOG_BY_KEY[key][1]}/"
    files = find_files(ctx.data, key)
    if not files:
        ctx.ui.log("skip", f"{title:<15} aucune donnée dans {hint}")
        return
    t0 = time.time()
    try:
        if per_file:
            for f in files:
                try:
                    fn(ctx, f)
                except Exception as e:  # un fichier corrompu ne doit pas tout arrêter
                    ctx.ui.log("err", f"{title} · {f.name} : {type(e).__name__}: {e}")
        else:
            fn(ctx, files)
    except Exception as e:
        ctx.ui.log("err", f"{title} : {type(e).__name__}: {e}")
    n = sum(1 for r in ctx.res.values() if section in r)
    ctx.ui.log("ok", f"{title:<15} {len(files)} fichier(s) · {n}/{len(ctx.t.ips)} IP enrichies · {time.time() - t0:.1f}s")

# ════════════════════════════════════════════════════════════════════════════
#  Étape 0 : plages spéciales (RFC) - calcul pur, sans fichier
# ════════════════════════════════════════════════════════════════════════════
SPECIAL = [
    ("0.0.0.0/8", "Ce réseau (RFC 1122)"), ("10.0.0.0/8", "Privé RFC 1918"),
    ("100.64.0.0/10", "CGNAT (RFC 6598)"), ("127.0.0.0/8", "Loopback"),
    ("169.254.0.0/16", "Link-local (APIPA)"), ("172.16.0.0/12", "Privé RFC 1918"),
    ("192.0.0.0/24", "Protocoles IETF (RFC 6890)"), ("192.0.2.0/24", "Documentation TEST-NET-1"),
    ("192.88.99.0/24", "Relais 6to4 (obsolète)"), ("192.168.0.0/16", "Privé RFC 1918"),
    ("198.18.0.0/15", "Benchmarking (RFC 2544)"), ("198.51.100.0/24", "Documentation TEST-NET-2"),
    ("203.0.113.0/24", "Documentation TEST-NET-3"), ("224.0.0.0/4", "Multicast"),
    ("240.0.0.0/4", "Réservé (classe E)"), ("255.255.255.255/32", "Broadcast"),
    ("::/128", "Non spécifiée"), ("::1/128", "Loopback"), ("64:ff9b::/96", "NAT64"),
    ("100::/64", "Discard-only"), ("2001::/32", "Teredo"), ("2001:db8::/32", "Documentation"),
    ("2002::/16", "6to4"), ("fc00::/7", "ULA (privé IPv6)"), ("fe80::/10", "Link-local IPv6"),
    ("ff00::/8", "Multicast IPv6"),
]

def stage_special(ctx: Ctx):
    nets = [(ipaddress.ip_network(c), lab) for c, lab in SPECIAL]
    with ctx.ui.task("Plages spéciales", len(ctx.t.ips)) as tk:
        for i, s in enumerate(ctx.t.ips):
            a = ipaddress.ip_address(s)
            lab, best = None, -1
            for n, l in nets:
                if n.version == a.version and a in n and n.prefixlen > best:
                    lab, best = l, n.prefixlen
            d = {"version": a.version, "global": a.is_global, "special_range": lab,
                 "reverse_pointer": a.reverse_pointer, "integer": int(a)}
            if a.version == 6:
                if a.sixtofour:
                    d["embedded_ipv4"] = str(a.sixtofour)
                if a.teredo:
                    d["teredo"] = {"server": str(a.teredo[0]), "client": str(a.teredo[1])}
            ctx.res[s]["special"] = d
            tk.update(i + 1)
    ctx.ui.log("ok", f"{'Spéciales':<15} {len(ctx.t.ips)} IP analysées (RFC 1918, CGNAT, TEST-NET, ULA...)")

# ════════════════════════════════════════════════════════════════════════════
#  Étape 1 : fichiers MMDB (MaxMind, DB-IP, IPinfo, sapics...)
# ════════════════════════════════════════════════════════════════════════════
def _slim(o):
    """Allège un enregistrement MMDB : names{en,fr,...} -> name, supprime geoname_id."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if k == "geoname_id":
                continue
            if k == "names" and isinstance(v, dict):
                out["name"] = v.get("en") or next(iter(v.values()), None)
                continue
            out[k] = _slim(v)
        return out
    if isinstance(o, list):
        return [_slim(x) for x in o]
    return o

def stage_mmdb(ctx: Ctx, f: Path):
    if maxminddb is None:
        raise RuntimeError("module 'maxminddb' absent -> pip install maxminddb")
    with maxminddb.open_database(str(f)) as rd, ctx.ui.task(f"MMDB · {f.name}", len(ctx.t.ips)) as tk:
        md = rd.metadata()
        built = time.strftime("%Y-%m-%d", time.gmtime(md.build_epoch))
        for i, s in enumerate(ctx.t.ips):
            try:
                rec = rd.get(s)
            except ValueError:  # IPv6 dans une base IPv4 seule
                rec = None
            if isinstance(rec, dict):
                ctx.res[s].setdefault("geo", {})[f.stem] = {
                    "_db": md.database_type, "_built": built, **_slim(rec)}
            tk.update(i + 1)

# ════════════════════════════════════════════════════════════════════════════
#  Étape 2 : iptoasn  (start \t end \t asn \t cc \t description)
# ════════════════════════════════════════════════════════════════════════════
def stage_iptoasn(ctx: Ctx, f: Path):
    for line in ctx.stream(f, "iptoasn"):
        p = line.rstrip("\n").split("\t")
        if len(p) < 5 or p[2] == "0":      # 0 = non routé
            continue
        ver = 6 if ":" in p[0] else 4
        if not ctx.t.has(ver):
            continue
        try:
            lo, hi = int(ipaddress.ip_address(p[0])), int(ipaddress.ip_address(p[1]))
            asn = int(p[2])
        except ValueError:
            continue
        for s in ctx.t.hits(ver, lo, hi):
            ctx.put_best(s, "iptoasn", hi - lo, {
                "asn": asn, "country": p[3], "description": p[4], "range": cidrs(lo, hi, ver)})

# ════════════════════════════════════════════════════════════════════════════
#  Étape 3 : RIR delegated-*-extended-latest
#    registry|cc|type|start|value|date|status[|opaque-id]
# ════════════════════════════════════════════════════════════════════════════
def stage_rir(ctx: Ctx, f: Path):
    for line in ctx.stream(f, "RIR"):
        if not line or line[0] in "#\n":
            continue
        p = line.rstrip("\n").split("|")
        if len(p) < 7 or p[2] not in ("ipv4", "ipv6") or p[1] == "*":
            continue
        ver = 4 if p[2] == "ipv4" else 6
        if not ctx.t.has(ver):
            continue
        try:
            lo, n = int(ipaddress.ip_address(p[3])), int(p[4])
        except ValueError:
            continue
        size = n if ver == 4 else 1 << (128 - n)
        hi = lo + size - 1
        for s in ctx.t.hits(ver, lo, hi):
            ctx.put_best(s, "rir", size, {
                "registry": p[0], "country": p[1], "status": p[6], "date": p[5],
                "range": cidrs(lo, hi, ver), "opaque_id": p[7] if len(p) > 7 else None})

# ════════════════════════════════════════════════════════════════════════════
#  Étape 4 : RPSL (RIPE / APNIC / AFRINIC) - la mine d'or : netname, org, abuse, routes
# ════════════════════════════════════════════════════════════════════════════
def rpsl_kind(name: str):
    m = re.search(r"\.db\.(inetnum|inet6num|route6|route|aut-num|organisation|role)(?:\.|$)", name)
    return m.group(1) if m else None

def rpsl_blocks(ctx: Ctx, f: Path):
    block = []
    for line in ctx.stream(f, "RPSL", encoding="latin-1"):
        if line.strip() == "":
            if block:
                yield block
                block = []
        elif line[0] not in "#%":
            block.append(line)
    if block:
        yield block

def rpsl_attrs(block) -> dict:
    d, last = {}, None
    for ln in block:
        if ln[0] in " \t+":                      # ligne de continuation
            if last is not None:
                d[last][-1] += " " + ln[1:].strip()
            continue
        k, _, v = ln.partition(":")
        last = k.strip().lower()
        d.setdefault(last, []).append(v.strip())
    return d

def _rpsl_range(key: str, val: str):
    if key == "inetnum":
        a, _, b = val.partition("-")
        lo, hi = ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())
    else:
        net = ipaddress.ip_network(val, strict=False)
        lo, hi = net.network_address, net.broadcast_address
    return lo.version, int(lo), int(hi)

def stage_rpsl(ctx: Ctx, files: list[Path]):
    def src_of(f):
        return f.name.split(".db")[0]

    def files_for(*kinds):
        return [f for f in files if rpsl_kind(f.name) in kinds]

    def first_key(block):
        k, _, v = block[0].partition(":")
        return k.strip().lower(), v.strip()

    # -- passe 1 : inetnum / inet6num / route / route6 -------------------------------
    for f in files_for("inetnum", "inet6num", "route", "route6", None):
        src = src_of(f)
        try:
            for block in rpsl_blocks(ctx, f):
                key, val = first_key(block)
                if key not in ("inetnum", "inet6num", "route", "route6"):
                    continue
                try:
                    ver, lo, hi = _rpsl_range(key, val)
                except ValueError:
                    continue
                if not ctx.t.has(ver):
                    continue
                hitl = list(ctx.t.hits(ver, lo, hi))
                if not hitl:
                    continue
                at, size = rpsl_attrs(block), hi - lo
                if key.startswith("inet"):
                    rec = {"source": src, key: val, "netname": first(at, "netname"),
                           "descr": at.get("descr", []), "country": at.get("country", []),
                           "org": first(at, "org"), "status": first(at, "status"),
                           "abuse_mailbox": first(at, "abuse-mailbox"), "mnt_by": at.get("mnt-by", []),
                           "created": first(at, "created"), "last_modified": first(at, "last-modified")}
                    for s in hitl:
                        ctx.put_best(s, "rpsl", size, rec)
                else:
                    origin = first(at, "origin")
                    for s in hitl:
                        cur = ctx.best.get((s, "rpsl_route"))
                        if cur is None or size < cur:
                            ctx.best[(s, "rpsl_route")] = size
                            ctx.res[s]["rpsl_route"] = {"source": src, "route": val, "origins": [origin],
                                                        "descr": at.get("descr", []), "mnt_by": at.get("mnt-by", [])}
                        elif size == cur and origin not in ctx.res[s]["rpsl_route"]["origins"]:
                            ctx.res[s]["rpsl_route"]["origins"].append(origin)
        except Exception as e:
            ctx.ui.log("err", f"RPSL · {f.name} : {type(e).__name__}: {e}")

    # -- passe 2 : aut-num (nom de l'AS) -> organisation -> role (contact abuse) ------
    wanted_asn = ctx.wanted_asns()
    wanted_org = {r["rpsl"]["org"] for r in ctx.res.values() if r.get("rpsl", {}).get("org")}
    wanted_nic: set[str] = set()

    def scan(kinds, handler):
        for f in files_for(*kinds):
            try:
                for block in rpsl_blocks(ctx, f):
                    handler(src_of(f), block)
            except Exception as e:
                ctx.ui.log("err", f"RPSL · {f.name} : {type(e).__name__}: {e}")

    def h_autnum(src, block):
        key, val = first_key(block)
        if key != "aut-num" or parse_asn(val) not in wanted_asn:
            return
        at = rpsl_attrs(block)
        ctx.asn_db.setdefault(parse_asn(val), {})["rpsl"] = {
            "source": src, "as_name": first(at, "as-name"), "descr": at.get("descr", []),
            "org": first(at, "org")}
        if first(at, "org"):
            wanted_org.add(first(at, "org"))

    def h_org(src, block):
        key, val = first_key(block)
        if key != "organisation" or val not in wanted_org:
            return
        at = rpsl_attrs(block)
        ctx.org_db[val] = {"org_name": first(at, "org-name"), "org_type": first(at, "org-type"),
                           "country": first(at, "country"), "address": at.get("address", []),
                           "abuse_c": first(at, "abuse-c"), "abuse_mailbox": first(at, "abuse-mailbox")}
        if first(at, "abuse-c"):
            wanted_nic.add(first(at, "abuse-c"))

    def h_role(src, block):
        key, _ = first_key(block)
        if key != "role":
            return
        at = rpsl_attrs(block)
        nic = first(at, "nic-hdl")
        if nic in wanted_nic:
            ctx.nic_db[nic] = {"role": first(at, "role"), "abuse_mailbox": first(at, "abuse-mailbox")}

    scan(("aut-num", None), h_autnum)
    scan(("organisation", None), h_org)
    scan(("role", None), h_role)

    # -- liaison finale ---------------------------------------------------------------
    for r in ctx.res.values():
        rp = r.get("rpsl")
        if rp and rp.get("org") in ctx.org_db:
            oi = dict(ctx.org_db[rp["org"]])
            nic = ctx.nic_db.get(oi.get("abuse_c"))
            if nic and nic.get("abuse_mailbox"):
                oi["abuse_mailbox"] = nic["abuse_mailbox"]
            rp["org_info"] = oi

# ════════════════════════════════════════════════════════════════════════════
#  Étape 5 : listes de blocage (une IP ou un CIDR par ligne ; # et ; = commentaires)
# ════════════════════════════════════════════════════════════════════════════
def stage_blocklists(ctx: Ctx, f: Path):
    name = label_of(f)
    for line in ctx.stream(f, "Listes"):
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        parts = re.split(r"[\s;,|]+", line, maxsplit=1)
        net = parse_net(parts[0])
        if net is None:
            continue
        ver = net.version
        if not ctx.t.has(ver):
            continue
        for s in ctx.t.hits(ver, int(net.network_address), int(net.broadcast_address)):
            lst = ctx.res[s].setdefault("blocklists", [])
            if not any(x["list"] == name and x["entry"] == str(net) for x in lst):
                lst.append({"list": name, "entry": str(net), "detail": parts[1] if len(parts) > 1 else ""})

# ════════════════════════════════════════════════════════════════════════════
#  Étape 6 : plages taguées (cloud, CDN, Tor, VPN...) - JSON arbitraire ou texte
# ════════════════════════════════════════════════════════════════════════════
CTX_KEYS = ("service", "region", "scope", "name", "platform")

def _walk(o, ctx, key, emit):
    """Parcourt un JSON quelconque, repère les chaînes qui sont des réseaux, garde le contexte
    (service/région/nom...). Couvre AWS, GCP, Azure, Oracle, GitHub /meta sans parseur dédié."""
    if isinstance(o, dict):
        c = dict(ctx)
        for k, v in o.items():
            if isinstance(v, str) and k.lower() in CTX_KEYS:
                c[k.lower()] = v
        for k, v in o.items():
            _walk(v, c, k, emit)
    elif isinstance(o, list):
        if o and all(isinstance(x, str) for x in o) and key and key.lower() in ("tags", "labels"):
            return
        c = {**ctx, "list": key} if isinstance(key, str) else ctx
        for x in o:
            _walk(x, c, key, emit)
    elif isinstance(o, str) and ("/" in o or o.count(".") == 3 or ":" in o):
        net = parse_net(o)
        if net:
            emit(net, ctx)

def _range_label(c: dict) -> str:
    parts = [c.get("service") or c.get("name") or c.get("list"), c.get("region") or c.get("scope")]
    return "/".join(p for p in parts if p) or "-"

def stage_ranges(ctx: Ctx, f: Path):
    stem = label_of(f)

    def emit(net, c, label=None):
        ver = net.version
        if not ctx.t.has(ver):
            return
        lab = label or _range_label(c)
        for s in ctx.t.hits(ver, int(net.network_address), int(net.broadcast_address)):
            labs = ctx.res[s].setdefault("ranges", {}).setdefault(stem, [])
            if lab not in labs:
                labs.append(lab)

    name = f.name.lower()
    if name.endswith((".json", ".json.gz")):
        with ctx.ui.task(f"Plages · {f.name}", 1) as tk:
            _walk(read_json(f), {}, None, emit)
            tk.update(1)
        return
    for line in ctx.stream(f, "Plages"):
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        fields = [x.strip() for x in line.split(",")]
        if len(fields) >= 3 and parse_ip(fields[0]) and parse_ip(fields[1]):      # CSV début,fin,nom
            a, b = ipaddress.ip_address(fields[0]), ipaddress.ip_address(fields[1])
            if a.version == b.version and ctx.t.has(a.version):
                for s in ctx.t.hits(a.version, int(a), int(b)):
                    labs = ctx.res[s].setdefault("ranges", {}).setdefault(stem, [])
                    if fields[2] not in labs:
                        labs.append(fields[2])
            continue
        parts = re.split(r"[\s;,|]+", line, maxsplit=1)
        net = parse_net(parts[0])
        if net:
            emit(net, {}, parts[1] if len(parts) > 1 else "-")

# ════════════════════════════════════════════════════════════════════════════
#  Étape 7 : PeeringDB (dump de /api/net) - enrichit les ASN trouvés
# ════════════════════════════════════════════════════════════════════════════
def stage_peeringdb(ctx: Ctx, f: Path):
    wanted = ctx.wanted_asns()
    with ctx.ui.task(f"PeeringDB · {f.name}", 1) as tk:
        doc = read_json(f)
        nets = doc.get("data", []) if isinstance(doc, dict) else doc
        for n in nets:
            asn = parse_asn(n.get("asn"))
            if asn in wanted:
                ctx.asn_db.setdefault(asn, {})["peeringdb"] = {
                    "name": n.get("name"), "aka": n.get("aka"), "type": n.get("info_type"),
                    "scope": n.get("info_scope"), "policy": n.get("policy_general"),
                    "website": n.get("website"), "irr_as_set": n.get("irr_as_set"),
                    "prefixes4": n.get("info_prefixes4"), "prefixes6": n.get("info_prefixes6")}
        tk.update(1)
    link_asn_details(ctx)

def link_asn_details(ctx: Ctx):
    for r in ctx.res.values():
        det = {f"AS{a}": ctx.asn_db[a] for a in ctx.asns_of(r) if a in ctx.asn_db}
        if det:
            r["asn_details"] = det

# ════════════════════════════════════════════════════════════════════════════
#  Synthèse
# ════════════════════════════════════════════════════════════════════════════
def pick(d, *paths):
    for p in paths:
        cur = d
        for k in p.split("."):
            cur = cur.get(k) if isinstance(cur, dict) else None
            if cur is None:
                break
        if cur not in (None, "", []) and not isinstance(cur, (dict, list)):
            return cur
    return None

FLAG_KEYWORDS = [("tor", "tor"), ("vpn", "vpn"), ("proxy", "proxy"), ("anonym", "proxy")]

def summarize(ip: str, r: dict, ctx: Ctx) -> dict:
    geos = list((r.get("geo") or {}).values())

    def g(*paths):
        for rec in geos:
            v = pick(rec, *paths)
            if v is not None:
                return v
        return None

    rp, rir, ia = r.get("rpsl") or {}, r.get("rir") or {}, r.get("iptoasn") or {}
    # priorité : géoloc MMDB > RPSL > RIR > iptoasn
    country = (g("country.iso_code", "country_code", "country") or first(rp, "country")
               or rir.get("country") or ia.get("country"))
    region = g("region", "region_name")
    if region is None:
        for rec in geos:
            subs = rec.get("subdivisions")
            if subs and isinstance(subs, list) and isinstance(subs[0], dict) and subs[0].get("name"):
                region = subs[0]["name"]
                break
    asns = ctx.asns_of(r)
    asn = asns[0] if asns else None
    det = (r.get("asn_details") or {}).get(f"AS{asn}", {}) if asn else {}
    org = (det.get("peeringdb", {}).get("name") or det.get("rpsl", {}).get("as_name")
           or ia.get("description") or g("autonomous_system_organization", "as_name", "organization")
           or (rp.get("org_info") or {}).get("org_name") or rp.get("netname"))
    prefix = (r.get("rpsl_route") or {}).get("route") or rir.get("range") or ia.get("range")
    abuse = (rp.get("org_info") or {}).get("abuse_mailbox") or rp.get("abuse_mailbox")

    flags = []
    sp = r.get("special") or {}
    if not sp.get("global", True):
        flags.append(f"special:{sp.get('special_range') or 'non-global'}")
    for stem, labs in (r.get("ranges") or {}).items():
        low = stem.lower()
        kind = next((k for kw, k in FLAG_KEYWORDS if kw in low), None)
        flags.append(f"{kind}:{stem}" if kind else f"cloud:{stem}" + (f"({labs[0]})" if labs and labs[0] != "-" else ""))
    if r.get("blocklists"):
        n = len(r["blocklists"])
        flags.append(f"blocklist×{n}")
    
    summary = {
        "ip": ip, "country": country, "city": g("city.name", "city"), "region": region,
        "postal": g("postal.code", "postal_code", "zip"),
        "lat": g("location.latitude", "latitude", "lat"), "lon": g("location.longitude", "longitude", "lon", "lng"),
        "timezone": g("location.time_zone", "timezone", "time_zone"),
        "asn": asn, "org": org, "netname": rp.get("netname"), "prefix": prefix,
        "registry": rir.get("registry") or rp.get("source"), "abuse": abuse,
        "peeringdb_type": det.get("peeringdb", {}).get("type"),
        "blocklists": [b["list"] for b in r.get("blocklists", [])],
        "flags": flags, "reverse_pointer": sp.get("reverse_pointer"),
    }
    
    # Ajout du scoring de menace si disponible
    if HAVE_SCORER:
        summary["threat_assessment"] = calculate_threat_score(summary)
    
    return summary

# ════════════════════════════════════════════════════════════════════════════
#  Sorties
# ════════════════════════════════════════════════════════════════════════════
CSV_COLS = ["ip", "country", "region", "city", "postal", "lat", "lon", "timezone", "asn", "org", "netname",
            "prefix", "registry", "abuse", "peeringdb_type", "blocklists", "flags", "threat_score", "threat_level"]

def write_output(path: Path, fmt: str, results: dict, summaries: dict):
    docs = [{"ip": ip, "summary": summaries[ip], **results[ip]} for ip in results]
    if fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(CSV_COLS)
            for ip in results:
                s = summaries[ip]
                threat = s.get("threat_assessment", {})
                row = []
                for c in CSV_COLS:
                    if c == "threat_score":
                        row.append(threat.get("score", ""))
                    elif c == "threat_level":
                        row.append(threat.get("niveau", ""))
                    else:
                        val = s.get(c)
                        row.append(";".join(map(str, val)) if isinstance(val, list) else ("" if val is None else val))
                w.writerow(row)
    elif fmt == "jsonl":
        with open(path, "w", encoding="utf-8") as fh:
            for d in docs:
                fh.write(json.dumps(d, ensure_ascii=False, default=str) + "\n")
    else:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "tool": f"ipintel {VERSION}",
                       "count": len(docs), "results": docs}, fh, indent=2, ensure_ascii=False, default=str)

def show_sources(ui, data: Path):
    rows = []
    now = time.time()
    for key, sub, _, desc in CATALOG:
        files = find_files(data, key)
        size = sum(f.stat().st_size for f in files)
        age = int((now - min(f.stat().st_mtime for f in files)) / 86400) if files else None
        rows.append((desc.split(" : ")[0], f"data/{sub}/", len(files), size, age, desc.split(" : ")[1]))
    mb = lambda b: f"{b / 1e6:,.1f} Mo"
    if HAVE_RICH and isinstance(ui, RichUI):
        t = Table(box=box.SIMPLE_HEAVY, header_style="bold cyan", title=f"Bases locales · {data.resolve()}")
        for c in ("Source", "Dossier", "Fichiers", "Taille", "Âge", "Contenu"):
            t.add_column(c)
        for name, d, n, size, age, desc in rows:
            col = "red" if n == 0 else ("green" if age is not None and age <= 30 else "yellow")
            t.add_row(f"[bold]{name}[/]", d, f"[{col}]{n}[/]", mb(size) if n else "-",
                      f"[{col}]{age} j[/]" if age is not None else "-", desc)
        ui.out.print(t)
    else:
        print(ui.c("1;36", f"Bases locales · {data.resolve()}"))
        for name, d, n, size, age, desc in rows:
            col = "31" if n == 0 else ("32" if age is not None and age <= 30 else "33")
            print(f"  {ui.c(col, '●')} {name:<12} {d:<18} {n:>3} fichier(s) {mb(size) if n else '-':>10} "
                  f"{(str(age) + ' j') if age is not None else '-':>6}   {ui.c('2', desc)}")
    if maxminddb is None:
        ui.log("warn", "module 'maxminddb' absent : les .mmdb seront ignorés (pip install maxminddb)")

# ════════════════════════════════════════════════════════════════════════════
#  main
# ════════════════════════════════════════════════════════════════════════════
def main(argv=None):
    ap = argparse.ArgumentParser(description="Enrichissement 100 %% local d'adresses IP.")
    ap.add_argument("input", nargs="?", help="fichier texte : une adresse IP par ligne")
    ap.add_argument("-d", "--data", default=os.environ.get("IPINTEL_DATA", "data"), help="dossier des bases (défaut: ./data)")
    ap.add_argument("-o", "--output", help="fichier de sortie (.json, .jsonl, .csv) ; défaut: <input>.enriched.json")
    ap.add_argument("--detail", action="store_true", help="affiche toutes les données brutes de chaque IP")
    ap.add_argument("--sources", action="store_true", help="liste les bases locales détectées et quitte")
    ap.add_argument("--graph", metavar="FILE.gexf", help="Exporter le graphe au format GEXF (nécessite networkx)")
    ap.add_argument("--webui", action="store_true", help="Lancer le dashboard web Gradio (nécessite gradio, plotly, pandas)")
    ap.add_argument("--plain", action="store_true", help="n'utilise pas rich (affichage ANSI simple)")
    ap.add_argument("--no-color", action="store_true", help="désactive les couleurs")
    ap.add_argument("-q", "--quiet", action="store_true", help="aucun affichage (écrit seulement le fichier)")
    a = ap.parse_args(argv)

    if a.no_color:
        os.environ["NO_COLOR"] = "1"
    use_rich = HAVE_RICH and not a.plain
    ui = RichUI(a.quiet) if use_rich else PlainUI(a.quiet, color=not a.no_color)
    data = Path(a.data)

    if a.sources:
        show_sources(ui, data)
        return 0
    if not a.input:
        ap.error("fichier d'entrée requis (ou --sources)")
    src = Path(a.input)
    if not src.is_file():
        ap.error(f"fichier introuvable : {src}")

    t_start = time.time()
    ui.banner()
    ips, bad, dups = read_ips(src)
    if not ips:
        ui.log("err", "aucune adresse IP valide dans le fichier")
        return 1
    ui.log("info", f"{len(ips)} IP uniques lues ({len(bad)} lignes invalides, {dups} doublons ignorés)")
    for n, txt in bad[:5]:
        ui.log("warn", f"ligne {n} ignorée : {txt!r}")
    if not data.is_dir():
        ui.log("warn", f"dossier de bases introuvable : {data}  (voir fetch_dbs.py)")

    ctx = Ctx(Targets(ips), data, ui)
    with ui:
        stage_special(ctx)
        run_stage(ctx, "mmdb", stage_mmdb, "geo")
        run_stage(ctx, "iptoasn", stage_iptoasn, "iptoasn")
        run_stage(ctx, "rir", stage_rir, "rir")
        run_stage(ctx, "rpsl", stage_rpsl, "rpsl", per_file=False)
        run_stage(ctx, "blocklists", stage_blocklists, "blocklists")
        run_stage(ctx, "ranges", stage_ranges, "ranges")
        run_stage(ctx, "peeringdb", stage_peeringdb, "asn_details")
        link_asn_details(ctx)

    summaries = {ip: summarize(ip, ctx.res[ip], ctx) for ip in ips}

    out = Path(a.output) if a.output else src.with_suffix(".enriched.json")
    fmt = {".csv": "csv", ".jsonl": "jsonl"}.get(out.suffix.lower(), "json")
    write_output(out, fmt, ctx.res, summaries)

    # Export GEXF
    if a.graph:
        if not HAVE_GRAPH:
            ui.log("err", "networkx non installé pour l'export GEXF (pip install networkx)")
        else:
            try:
                gexf_path = export_gexf(summaries, a.graph)
                stats = get_graph_stats(summaries)
                ui.log("ok", f"Graphe GEXF exporté : {gexf_path} ({stats['nodes']} nœuds, {stats['edges']} arêtes)")
            except Exception as e:
                ui.log("err", f"Erreur export GEXF : {type(e).__name__}: {e}")

    if not a.quiet:
        sums = list(summaries.values())
        enriched = sum(1 for s in sums if s["country"] or s["asn"])
        stats = "\n".join([
            f"IP traitées     : {len(ips)}   (enrichies : {enriched})",
            f"Listes noires   : {sum(1 for s in sums if s['blocklists'])}",
            f"Tor/VPN/proxy   : {sum(1 for s in sums if any(f.startswith(('tor', 'vpn', 'proxy')) for f in s['flags']))}",
            f"Cloud/hébergeur : {sum(1 for s in sums if any(f.startswith('cloud') for f in s['flags']))}",
            f"Privées/spéc.   : {sum(1 for s in sums if any(f.startswith('special') for f in s['flags']))}",
            f"Durée           : {time.time() - t_start:.1f}s    ->  {out}",
        ])
        ui.table(sums, stats)
        if a.detail:
            for ip in ips:
                ui.detail(ip, {"summary": summaries[ip], **ctx.res[ip]})
    
    # Dashboard Web
    if a.webui:
        if not HAVE_WEBUI:
            ui.log("err", "gradio non installé pour le dashboard (pip install gradio plotly pandas)")
        else:
            ui.log("info", "Lancement du dashboard web sur http://127.0.0.1:7860")
            try:
                launch_dashboard(out)
            except Exception as e:
                ui.log("err", f"Erreur dashboard : {type(e).__name__}: {e}")
    
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write("\n\033[33m⚠ interrompu\033[0m\n")
        sys.exit(130)