#!/usr/bin/env python3
"""
webscan.py - Scanner de vulnérabilités web léger, pour TON site en local.

Ce qu'il teste (non destructif par défaut) :
  - En-têtes de sécurité manquants, fuite de version (Server, X-Powered-By)
  - Cookies sans HttpOnly / Secure / SameSite
  - Fichiers sensibles exposés (.git, .env, backups, phpinfo, actuator...)
  - Listing de répertoires
  - CORS permissif (Origin reflété + credentials)
  - Méthodes HTTP dangereuses (TRACE, PUT, DELETE)
  - XSS réfléchi, SQLi (par erreur), SSTI, path traversal, open redirect
    sur chaque paramètre GET découvert (et sur les formulaires POST avec --post)
  - Formulaires POST sans jeton CSRF apparent

Garde-fou : par défaut, il ne scanne QUE localhost et les IP privées.
Utilise --allow-remote uniquement sur un système que tu possèdes ou pour
lequel tu as une autorisation écrite.

Usage :
  python webscan.py http://127.0.0.1:8000
  python webscan.py http://localhost:5000 --max-pages 200 --post -o rapport.json
  python webscan.py http://localhost:8080 --cookie "session=abc123"

Dépendance : requests  (pip install requests)
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import re
import secrets
import socket
import sys
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urljoin, urldefrag, urlparse, urlunparse

try:
    import requests
    from requests.adapters import HTTPAdapter
except ImportError:  # pragma: no cover
    sys.exit("Module manquant : pip install requests")

log = logging.getLogger("webscan")

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
COLORS = {"CRITICAL": "\033[95m", "HIGH": "\033[91m", "MEDIUM": "\033[93m",
          "LOW": "\033[94m", "INFO": "\033[90m"}
RESET = "\033[0m"


# --------------------------------------------------------------------------- #
# Modèles
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    severity: str
    title: str
    url: str
    detail: str
    evidence: str = ""
    fix: str = ""


@dataclass
class Form:
    action: str
    method: str
    inputs: dict[str, str] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Parsing HTML (stdlib, pas de bs4)
# --------------------------------------------------------------------------- #
class PageParser(HTMLParser):
    """Extrait les liens et les formulaires d'une page."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: set[str] = set()
        self.forms: list[Form] = []
        self._form: Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("a", "link", "area") and a.get("href"):
            self.links.add(urljoin(self.base_url, a["href"]))
        elif tag in ("script", "iframe", "img") and a.get("src"):
            if tag != "img":
                self.links.add(urljoin(self.base_url, a["src"]))
        elif tag == "form":
            self._form = Form(
                action=urljoin(self.base_url, a.get("action") or self.base_url),
                method=(a.get("method") or "get").lower(),
            )
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = a.get("name")
            if name and a.get("type", "").lower() not in ("submit", "button", "image", "reset"):
                self._form.inputs[name] = a.get("value") or "test"

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
class Scanner:
    SENSITIVE_PATHS: dict[str, re.Pattern[str] | None] = {
        # chemin -> signature attendue dans le corps (None = code 200 suffit)
        ".git/HEAD": re.compile(r"^ref: refs/", re.M),
        ".git/config": re.compile(r"\[core\]"),
        ".env": re.compile(r"^[A-Z0-9_]+\s*=", re.M),
        ".env.bak": re.compile(r"^[A-Z0-9_]+\s*=", re.M),
        ".svn/entries": None,
        ".DS_Store": re.compile(r"Bud1"),
        ".htpasswd": re.compile(r"^\w+:\$?", re.M),
        "config.php.bak": re.compile(r"<\?php"),
        "wp-config.php.bak": re.compile(r"DB_PASSWORD"),
        "wp-config.php~": re.compile(r"DB_PASSWORD"),
        "backup.zip": None, "backup.tar.gz": None, "backup.sql": re.compile(r"(?i)insert into|create table"),
        "dump.sql": re.compile(r"(?i)insert into|create table"),
        "db.sqlite3": re.compile(r"SQLite format"),
        "phpinfo.php": re.compile(r"phpinfo\(\)|PHP Version"),
        "info.php": re.compile(r"phpinfo\(\)|PHP Version"),
        "server-status": re.compile(r"Apache Server Status"),
        "actuator/env": re.compile(r"propertySources|activeProfiles"),
        "actuator/heapdump": None,
        "swagger.json": re.compile(r'"swagger"|"openapi"'),
        "openapi.json": re.compile(r'"openapi"'),
        "api/swagger-ui.html": None,
        "phpmyadmin/": re.compile(r"(?i)phpmyadmin"),
        "adminer.php": re.compile(r"(?i)adminer"),
        "console": re.compile(r"(?i)werkzeug|debugger"),
        "debug": re.compile(r"(?i)traceback|debug"),
        "web.config": re.compile(r"<configuration"),
        "composer.json": re.compile(r'"require"'),
        "package.json": re.compile(r'"dependencies"'),
        "Dockerfile": re.compile(r"(?im)^FROM "),
        "docker-compose.yml": re.compile(r"services:"),
        "id_rsa": re.compile(r"PRIVATE KEY"),
        "robots.txt": re.compile(r"(?i)disallow"),
    }

    SQL_ERRORS = re.compile(
        r"(SQL syntax.*MySQL|Warning.*mysqli?_|MySqlException|valid MySQL result"
        r"|PostgreSQL.*ERROR|pg_query\(\)|PSQLException|unterminated quoted string"
        r"|SQLite3?::|sqlite3\.OperationalError|SQLITE_ERROR|near \".*\": syntax error"
        r"|ORA-\d{5}|Oracle error|Microsoft OLE DB|ODBC SQL Server|SQLServer JDBC"
        r"|Unclosed quotation mark|quoted string not properly terminated"
        r"|SQLSTATE\[|PDOException|syntax error at or near)",
        re.I,
    )
    TRAVERSAL_PAYLOADS = {
        "../../../../../../etc/passwd": re.compile(r"root:.*:0:0:"),
        "....//....//....//....//etc/passwd": re.compile(r"root:.*:0:0:"),
        "..\\..\\..\\..\\windows\\win.ini": re.compile(r"\[fonts\]", re.I),
    }
    REDIRECT_PARAMS = re.compile(r"(?i)^(url|next|redirect|redirect_uri|return|returnto|return_url|goto|dest|destination|continue|target|r)$")
    FILE_PARAMS = re.compile(r"(?i)(file|path|page|doc|document|template|include|dir|folder|load|read|view|img|image)")
    CSRF_NAMES = re.compile(r"(?i)(csrf|xsrf|_token|authenticity_token|nonce|__requestverificationtoken)")

    def __init__(self, target: str, *, max_pages: int, timeout: float, delay: float,
                 test_post: bool, verify_tls: bool, headers: dict[str, str]) -> None:
        self.target = target.rstrip("/") + "/"
        parsed = urlparse(self.target)
        self.origin = (parsed.scheme, parsed.netloc)
        self.max_pages = max_pages
        self.timeout = timeout
        self.delay = delay
        self.test_post = test_post
        self.findings: list[Finding] = []
        self._seen_findings: set[tuple[str, str, str]] = set()
        self.pages: set[str] = set()
        self.forms: list[Form] = []
        self.param_urls: dict[str, str] = {}  # clé normalisée -> URL avec params

        self.s = requests.Session()
        self.s.verify = verify_tls
        self.s.headers.update({"User-Agent": "webscan/1.0 (local security audit)"})
        self.s.headers.update(headers)
        self.s.mount("http://", HTTPAdapter(max_retries=1))
        self.s.mount("https://", HTTPAdapter(max_retries=1))

    # ---------------------------------------------------------------- utils
    def add(self, f: Finding) -> None:
        key = (f.title, urlparse(f.url).path, f.detail[:80])
        if key in self._seen_findings:
            return
        self._seen_findings.add(key)
        self.findings.append(f)
        c = COLORS.get(f.severity, "")
        print(f"  {c}[{f.severity}]{RESET} {f.title} -> {f.url}")

    def in_scope(self, url: str) -> bool:
        p = urlparse(url)
        return (p.scheme, p.netloc) == self.origin

    def req(self, method: str, url: str, **kw) -> requests.Response | None:
        if self.delay:
            time.sleep(self.delay)
        kw.setdefault("timeout", self.timeout)
        kw.setdefault("allow_redirects", False)
        try:
            return self.s.request(method, url, **kw)
        except requests.RequestException as e:
            log.debug("Erreur %s %s : %s", method, url, e)
            return None

    @staticmethod
    def with_param(url: str, name: str, value: str) -> str:
        p = urlparse(url)
        q = dict(parse_qsl(p.query, keep_blank_values=True))
        q[name] = value
        return urlunparse(p._replace(query=urlencode(q)))

    # --------------------------------------------------------------- crawl
    def crawl(self) -> None:
        print(f"[*] Crawl de {self.target} (max {self.max_pages} pages)")
        queue: deque[str] = deque([self.target])
        skip_ext = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|mp3|pdf|zip|css)$", re.I)
        while queue and len(self.pages) < self.max_pages:
            url = urldefrag(queue.popleft())[0]
            if url in self.pages or not self.in_scope(url) or skip_ext.search(urlparse(url).path):
                continue
            # Ne jamais suivre les liens de déconnexion (sinon on tue sa session)
            if re.search(r"(?i)log-?out|sign-?out|deconnexion", url):
                continue
            r = self.req("GET", url, allow_redirects=True)
            self.pages.add(url)
            if r is None:
                continue
            if urlparse(url).query:
                p = urlparse(url)
                key = p.path + "?" + "&".join(sorted(k for k, _ in parse_qsl(p.query)))
                self.param_urls.setdefault(key, url)
            if "html" not in r.headers.get("Content-Type", ""):
                continue
            parser = PageParser(r.url)
            try:
                parser.feed(r.text)
            except Exception as e:  # HTML cassé : on continue
                log.debug("Parse HTML %s : %s", url, e)
            for form in parser.forms:
                if self.in_scope(form.action):
                    self.forms.append(form)
            for link in parser.links:
                if self.in_scope(link) and link not in self.pages:
                    queue.append(link)
        # Les formulaires GET deviennent des URL à paramètres
        for f in self.forms:
            if f.method == "get" and f.inputs:
                u = f.action.split("?")[0] + "?" + urlencode(f.inputs)
                key = urlparse(u).path + "?" + "&".join(sorted(f.inputs))
                self.param_urls.setdefault(key, u)
        print(f"[*] {len(self.pages)} pages, {len(self.param_urls)} URL à paramètres, {len(self.forms)} formulaires")

    # ------------------------------------------------------- passive checks
    def check_headers(self) -> None:
        print("[*] En-têtes et cookies")
        r = self.req("GET", self.target, allow_redirects=True)
        if r is None:
            return
        h = {k.lower(): v for k, v in r.headers.items()}
        https = self.target.startswith("https")
        csp = h.get("content-security-policy", "")
        required = {
            "content-security-policy": ("MEDIUM", "Ajoute une CSP stricte (default-src 'self'; object-src 'none'; frame-ancestors 'none')."),
            "x-content-type-options": ("LOW", "X-Content-Type-Options: nosniff"),
            "referrer-policy": ("LOW", "Referrer-Policy: strict-origin-when-cross-origin"),
            "permissions-policy": ("INFO", "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
        }
        for name, (sev, fix) in required.items():
            if name not in h:
                self.add(Finding(sev, f"En-tête manquant : {name}", r.url, "Absent de la réponse.", fix=fix))
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            self.add(Finding("MEDIUM", "Clickjacking possible", r.url,
                             "Ni X-Frame-Options ni CSP frame-ancestors.",
                             fix="X-Frame-Options: DENY ou CSP frame-ancestors 'none'."))
        if csp and re.search(r"'unsafe-inline'|'unsafe-eval'|\*", csp):
            self.add(Finding("LOW", "CSP faible", r.url, "unsafe-inline / unsafe-eval / wildcard.", csp))
        if https and "strict-transport-security" not in h:
            self.add(Finding("MEDIUM", "HSTS absent", r.url, "Site HTTPS sans HSTS.",
                             fix="Strict-Transport-Security: max-age=31536000; includeSubDomains"))
        for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            if name in h and re.search(r"\d", h[name]):
                self.add(Finding("LOW", "Fuite de version logicielle", r.url, f"{name}: {h[name]}",
                                 fix="Masque la version (server_tokens off, expose_php Off, etc.)."))
        # Cookies : on lit les Set-Cookie bruts
        raw_cookies = r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw, "headers") else []
        for c in raw_cookies:
            name = c.split("=", 1)[0].strip()
            low = c.lower()
            missing = [flag for flag, ok in (("HttpOnly", "httponly" in low),
                                             ("Secure", "secure" in low or not https),
                                             ("SameSite", "samesite" in low)) if not ok]
            if missing:
                self.add(Finding("MEDIUM" if "HttpOnly" in missing else "LOW",
                                 f"Cookie '{name}' sans {', '.join(missing)}", r.url, c[:200],
                                 fix="Set-Cookie: ...; HttpOnly; Secure; SameSite=Lax"))

    def check_cors(self) -> None:
        print("[*] CORS")
        evil = "https://evil.example"
        for url in list(self.pages)[:20]:
            r = self.req("GET", url, headers={"Origin": evil})
            if r is None:
                continue
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
            if acao == evil or acao == "null":
                self.add(Finding("HIGH" if acac else "MEDIUM", "CORS : Origin arbitraire reflété", url,
                                 f"ACAO={acao} credentials={acac}",
                                 fix="Liste blanche stricte d'origines, jamais de reflet de l'en-tête Origin."))
                return
            if acao == "*" and acac:
                self.add(Finding("MEDIUM", "CORS : wildcard + credentials", url, "ACAO=* avec credentials."))
                return

    def check_methods(self) -> None:
        print("[*] Méthodes HTTP")
        r = self.req("OPTIONS", self.target)
        allow = (r.headers.get("Allow", "") + "," + r.headers.get("Access-Control-Allow-Methods", "")) if r else ""
        risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow.upper()]
        if risky:
            self.add(Finding("LOW", "Méthodes HTTP sensibles annoncées", self.target, f"Allow: {allow.strip(',')}",
                             fix="Désactive les méthodes inutiles au niveau du serveur."))
        token = secrets.token_hex(6)
        r = self.req("TRACE", self.target, headers={"X-Webscan": token})
        if r is not None and r.status_code == 200 and token in r.text:
            self.add(Finding("MEDIUM", "TRACE activé (Cross-Site Tracing)", self.target, "Requête renvoyée en écho.",
                             fix="TraceEnable Off (Apache) / bloquer TRACE."))

    def check_sensitive_files(self) -> None:
        print(f"[*] Fichiers sensibles ({len(self.SENSITIVE_PATHS)} chemins)")
        # Détection des soft-404 : une page bidon qui renvoie 200
        junk = self.req("GET", urljoin(self.target, f"{secrets.token_hex(8)}.txt"))
        soft404_len = len(junk.content) if junk is not None and junk.status_code == 200 else None
        for path, sig in self.SENSITIVE_PATHS.items():
            url = urljoin(self.target, path)
            r = self.req("GET", url)
            if r is None or r.status_code != 200 or not r.content:
                continue
            if soft404_len is not None and abs(len(r.content) - soft404_len) < 50:
                continue
            body = r.text[:20000] if "text" in r.headers.get("Content-Type", "text") else r.content[:2000].decode("latin-1")
            if sig is not None and not sig.search(body):
                continue
            sev = "INFO" if path == "robots.txt" else (
                "CRITICAL" if path in (".git/HEAD", ".git/config", ".env", ".env.bak", "id_rsa", "backup.sql",
                                       "dump.sql", "db.sqlite3", "wp-config.php.bak", "wp-config.php~", "actuator/env",
                                       "actuator/heapdump", "console") else "HIGH")
            if path in ("swagger.json", "openapi.json", "api/swagger-ui.html", "package.json", "composer.json"):
                sev = "LOW"
            self.add(Finding(sev, f"Fichier exposé : /{path}", url, f"HTTP 200, {len(r.content)} octets",
                             evidence=body[:150].replace("\n", "\\n"),
                             fix="Bloque l'accès (deny dans le vhost) et retire le fichier du webroot."))
        # Listing de répertoires sur les dossiers vus pendant le crawl
        dirs = {urljoin(u, ".") for u in self.pages}
        for d in list(dirs)[:30]:
            r = self.req("GET", d)
            if r is not None and r.status_code == 200 and re.search(r"(?i)<title>Index of /|Directory listing for", r.text):
                self.add(Finding("MEDIUM", "Listing de répertoire activé", d, "Index auto-généré.",
                                 fix="Options -Indexes (Apache) / autoindex off (Nginx)."))

    def check_csrf(self) -> None:
        for f in self.forms:
            if f.method == "post" and not any(self.CSRF_NAMES.search(n) for n in f.inputs):
                self.add(Finding("MEDIUM", "Formulaire POST sans jeton CSRF visible", f.action,
                                 f"Champs : {', '.join(f.inputs) or '(aucun)'}",
                                 fix="Jeton CSRF synchronisé + cookie SameSite=Lax/Strict."))

    # -------------------------------------------------------- active checks
    def _injection_points(self) -> Iterable[tuple[str, str, str, str, dict[str, str] | None]]:
        """Renvoie (méthode, url, param, valeur_originale, data_post)."""
        for url in self.param_urls.values():
            for name, value in parse_qsl(urlparse(url).query, keep_blank_values=True):
                yield "GET", url, name, value, None
        if self.test_post:
            for f in self.forms:
                if f.method == "post":
                    for name, value in f.inputs.items():
                        yield "POST", f.action, name, value, dict(f.inputs)

    def _send(self, method: str, url: str, param: str, value: str,
              data: dict[str, str] | None) -> requests.Response | None:
        if method == "GET":
            return self.req("GET", self.with_param(url, param, value))
        payload = dict(data or {})
        payload[param] = value
        return self.req("POST", url, data=payload)

    def check_injections(self) -> None:
        points = list(self._injection_points())
        print(f"[*] Tests d'injection sur {len(points)} paramètres"
              + ("" if self.test_post else " (POST ignorés, ajoute --post)"))
        for method, url, param, orig, data in points:
            label = f"{url} [{method} {param}]"
            orig = orig or "1"
            # Référence = valeur légitime, pour ne pas confondre une erreur "normale" avec une SQLi
            base = self._send(method, url, param, orig, data)
            base_text = base.text if base is not None else ""

            # XSS réfléchi : balise unique non échappée dans la réponse
            tok = secrets.token_hex(4)
            payload = f"\"'><wsx{tok}>"
            r = self._send(method, url, param, payload, data)
            if r is not None and f"<wsx{tok}>" in r.text:
                self.add(Finding("HIGH", "XSS réfléchi", label, f"Le paramètre '{param}' est renvoyé sans échappement.",
                                 evidence=payload, fix="Échappe la sortie selon le contexte (HTML/attr/JS) + CSP."))

            # SQLi par erreur
            for p in ("'", "\"", "')", "1'--"):
                r = self._send(method, url, param, orig + p, data)
                if r is None:
                    continue
                m = self.SQL_ERRORS.search(r.text)
                if m and not self.SQL_ERRORS.search(base_text):
                    self.add(Finding("CRITICAL", "Injection SQL (erreur SGBD)", label,
                                     f"Payload {orig}{p} déclenche une erreur SQL.", evidence=m.group(0)[:150],
                                     fix="Requêtes préparées / ORM, jamais de concaténation."))
                    break

            # SSTI : 1337*7 évalué côté serveur
            for p in ("{{1337*7}}", "${1337*7}", "<%= 1337*7 %>", "#{1337*7}"):
                r = self._send(method, url, param, p, data)
                if r is not None and "9359" in r.text and "9359" not in base_text:
                    self.add(Finding("CRITICAL", "Server-Side Template Injection", label,
                                     f"'{p}' évalué en 9359 : exécution de code probable.", evidence=p,
                                     fix="Ne jamais passer d'entrée utilisateur comme template ; utilise des variables."))
                    break

            # Path traversal sur les paramètres qui ressemblent à des fichiers
            if self.FILE_PARAMS.search(param):
                for p, sig in self.TRAVERSAL_PAYLOADS.items():
                    r = self._send(method, url, param, p, data)
                    if r is not None and sig.search(r.text):
                        self.add(Finding("CRITICAL", "Path traversal / LFI", label, f"Payload {p}",
                                         evidence=sig.search(r.text).group(0),
                                         fix="Liste blanche de fichiers, os.path.realpath + vérif du préfixe."))
                        break

            # Open redirect
            if self.REDIRECT_PARAMS.match(param):
                for p in ("https://evil.example/", "//evil.example/", "/\\evil.example/"):
                    r = self._send(method, url, param, p, data)
                    loc = r.headers.get("Location", "") if r is not None else ""
                    if r is not None and r.is_redirect and "evil.example" in loc:
                        self.add(Finding("MEDIUM", "Open redirect", label, f"Location: {loc}",
                                         fix="Redirections vers des chemins relatifs ou une liste blanche."))
                        break

    # ----------------------------------------------------------------- run
    def run(self) -> list[Finding]:
        t0 = time.time()
        r = self.req("GET", self.target, allow_redirects=True)
        if r is None:
            sys.exit(f"[!] Cible injoignable : {self.target}")
        self.crawl()
        self.check_headers()
        self.check_cors()
        self.check_methods()
        self.check_sensitive_files()
        self.check_csrf()
        self.check_injections()
        print(f"[*] Terminé en {time.time() - t0:.1f}s")
        return sorted(self.findings, key=lambda f: SEVERITY_ORDER[f.severity])


# --------------------------------------------------------------------------- #
# Garde-fou de périmètre
# Ajoute ici les réseaux/IP PUBLICS que tu es autorisé à scanner (ton scope
# écrit). Les IP privées et le loopback sont déjà acceptées. Exemple :
#     AUTHORIZED_NETS = [ipaddress.ip_network("203.0.113.0/24")]
# --------------------------------------------------------------------------- #
AUTHORIZED_NETS: list = [
    # ipaddress.ip_network("203.0.113.0/24"),   # <- remplace par ta cible autorisée
]


def is_local_target(url: str) -> bool:
    host = urlparse(url).hostname or ""
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        return False

    def ok(a: str) -> bool:
        ip = ipaddress.ip_address(a.split("%")[0])
        return (ip.is_private or ip.is_loopback
                or any(ip.version == n.version and ip in n for n in AUTHORIZED_NETS))

    return all(ok(a) for a in addrs)


def print_summary(findings: list[Finding]) -> None:
    print("\n" + "=" * 70)
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    print("RÉSUMÉ : " + "  ".join(f"{COLORS[s]}{s}={n}{RESET}" for s, n in counts.items()))
    print("=" * 70)
    for f in findings:
        if f.severity == "INFO":
            continue
        print(f"\n{COLORS[f.severity]}[{f.severity}] {f.title}{RESET}\n  URL     : {f.url}\n  Détail  : {f.detail}")
        if f.evidence:
            print(f"  Preuve  : {f.evidence}")
        if f.fix:
            print(f"  Correctif : {f.fix}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Scanner de vulnérabilités web pour ton site local.")
    ap.add_argument("url", help="URL de base, ex : http://127.0.0.1:8000")
    ap.add_argument("--max-pages", type=int, default=100)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--delay", type=float, default=0.0, help="Pause entre requêtes (s)")
    ap.add_argument("--post", action="store_true",
                    help="Teste aussi les formulaires POST (peut créer des données !)")
    ap.add_argument("--cookie", help="Cookie de session, ex : 'session=abc; csrftoken=xyz'")
    ap.add_argument("-H", "--header", action="append", default=[], help="En-tête additionnel 'Nom: valeur'")
    ap.add_argument("-o", "--output", help="Rapport JSON")
    ap.add_argument("-k", "--insecure", action="store_true", help="Ignore les erreurs TLS (certif auto-signé)")
    ap.add_argument("--allow-remote", action="store_true",
                    help="Autorise une cible non locale (UNIQUEMENT si tu as l'autorisation)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    if urlparse(args.url).scheme not in ("http", "https"):
        ap.error("L'URL doit commencer par http:// ou https://")
    if not args.allow_remote and not is_local_target(args.url):
        ap.error("Cible non locale. Ajoute --allow-remote seulement si tu as une autorisation écrite.")

    headers: dict[str, str] = {}
    for h in args.header:
        if ":" not in h:
            ap.error(f"En-tête invalide : {h}")
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()
    if args.cookie:
        headers["Cookie"] = args.cookie
    if args.insecure:
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]

    scanner = Scanner(args.url, max_pages=args.max_pages, timeout=args.timeout, delay=args.delay,
                      test_post=args.post, verify_tls=not args.insecure, headers=headers)
    try:
        findings = scanner.run()
    except KeyboardInterrupt:
        print("\n[!] Interrompu, rapport partiel.")
        findings = sorted(scanner.findings, key=lambda f: SEVERITY_ORDER[f.severity])

    print_summary(findings)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump({"target": args.url, "findings": [asdict(f) for f in findings]}, fh, indent=2, ensure_ascii=False)
        print(f"\n[*] Rapport JSON : {args.output}")
    # Code retour utile en CI : 1 si HIGH/CRITICAL
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
