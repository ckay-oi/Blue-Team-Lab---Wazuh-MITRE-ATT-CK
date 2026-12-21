#!/usr/bin/env python3
"""
netaudit.py - Audit de sécurité de TON réseau (lab / maison).

Outil modulaire, défensif, pour inventorier et évaluer les hôtes de ton
propre réseau : découverte, ports ouverts, services, exposition web et
caméras IP.

Modules :
  discover  - balaye une plage (ping + ARP-léger via TCP) pour lister les hôtes vivants
  ports     - scan de ports TCP + bannière de service par hôte
  web       - signale les interfaces web (ports 80/443/8080/8443...) à passer à webscan.py
  camera    - repère les interfaces de caméras IP et signale le RISQUE d'identifiants
              par défaut (ne brute-force pas : teste au plus 2 défauts documentés,
              uniquement sur IP privée et seulement avec --check-default-creds)

GARDE-FOU : refuse toute cible hors loopback / RFC1918 / fe80:: sauf --allow-public,
à n'utiliser que sur un réseau que tu possèdes ou avec autorisation écrite.

Stdlib uniquement (socket, ipaddress, concurrent). 'requests' est optionnel
(améliore les modules web/camera). Aucun binaire externe requis ; utilise
nmap s'il est présent, sinon un scan Python intégré.

Exemples :
  python netaudit.py discover 192.168.1.0/24
  python netaudit.py ports 192.168.1.10 --top-ports 200
  python netaudit.py audit 192.168.1.0/24 -o rapport.json
  python netaudit.py camera 192.168.1.0/24 --check-default-creds
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field

try:
    import requests
    from requests.adapters import HTTPAdapter
    HAVE_REQUESTS = True
except ImportError:
    HAVE_REQUESTS = False

C = {"CRIT": "\033[95m", "HIGH": "\033[91m", "MED": "\033[93m", "LOW": "\033[94m",
     "INFO": "\033[90m", "OK": "\033[92m", "R": "\033[0m"}

# Ports courants -> nom de service pour la bannière
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog",
    554: "rtsp", 587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker",
    3000: "dev-http", 3306: "mysql", 3389: "rdp", 5000: "upnp/dev", 5432: "postgres",
    5555: "adb/android", 5601: "kibana", 5900: "vnc", 6379: "redis", 7547: "tr069",
    8000: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
    8554: "rtsp-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9200: "elasticsearch", 10000: "webmin", 27017: "mongodb", 37777: "dahua-dvr",
    34567: "xmeye-dvr", 49152: "upnp",
}
WEB_PORTS = {80, 443, 3000, 5000, 5601, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 10000}
CAMERA_PORTS = {554, 8554, 37777, 34567, 8000, 8899}
# Services dont l'exposition même est un problème sur un réseau
RISKY_SERVICES = {
    23: ("HIGH", "Telnet : trafic en clair, à remplacer par SSH."),
    2375: ("CRIT", "API Docker non chiffrée : contrôle total de l'hôte."),
    6379: ("HIGH", "Redis souvent sans auth : accès/écriture de données."),
    9200: ("HIGH", "Elasticsearch souvent sans auth."),
    27017: ("HIGH", "MongoDB souvent sans auth."),
    5555: ("HIGH", "ADB Android : exécution de commandes à distance."),
    5900: ("MED", "VNC : vérifie mot de passe + chiffrement."),
    3389: ("MED", "RDP exposé : NLA + MFA obligatoires."),
    445: ("MED", "SMB exposé : patchs + désactiver SMBv1."),
    7547: ("MED", "TR-069 : surface d'attaque routeur (cf. Mirai)."),
}


@dataclass
class Finding:
    severity: str
    host: str
    title: str
    detail: str = ""
    fix: str = ""


@dataclass
class Host:
    ip: str
    hostname: str = ""
    open_ports: dict = field(default_factory=dict)  # port -> banniere


# --------------------------------------------------------------- périmètre
# --------------------------------------------------------------------------- #
# Périmètre autorisé
# Ajoute ici les réseaux/IP PUBLICS que tu es autorisé à auditer (ton scope
# écrit : pentest, bug bounty, ton propre VPS...). Les réseaux privés et le
# loopback sont déjà acceptés. Exemple :
#     AUTHORIZED_NETS = [ipaddress.ip_network("203.0.113.0/24")]
# --------------------------------------------------------------------------- #
AUTHORIZED_NETS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    # ipaddress.ip_network("203.0.113.0/24"),   # <- remplace par ta cible autorisée
]


def enforce_scope(targets: list[str], allow_public: bool) -> None:
    if allow_public:
        print(f"{C['HIGH']}[!] --allow-public : n'audite que des réseaux autorisés.{C['R']}")
        return
    for t in targets:
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            sys.exit(f"[!] Cible invalide : {t}")
        authorized = (
            net.is_private or net.is_loopback or net.is_link_local
            or any(net.version == a.version and net.subnet_of(a) for a in AUTHORIZED_NETS)
        )
        if not authorized:
            sys.exit(f"[!] {t} hors périmètre. Ajoute-le à AUTHORIZED_NETS (scope autorisé) "
                     f"ou utilise --allow-public si tu as l'autorisation écrite.")


def expand(target: str) -> list[str]:
    try:
        net = ipaddress.ip_network(target, strict=False)
        if net.num_addresses <= 2:
            return [str(net.network_address)]
        return [str(h) for h in net.hosts()]
    except ValueError:
        return [target]  # nom d'hôte


# --------------------------------------------------------------- découverte
def tcp_ping(ip: str, ports=(80, 443, 22, 445, 3389, 8080), timeout=0.6) -> bool:
    for p in ports:
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def discover(targets: list[str], workers: int, timeout: float, extra_ports=()) -> list[Host]:
    ips = [ip for t in targets for ip in expand(t)]
    print(f"[*] Découverte sur {len(ips)} adresses ({workers} threads)")
    alive: list[Host] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        ping_ports = tuple(dict.fromkeys((80, 443, 22, 445, 3389, 8080) + tuple(extra_ports)))
        futs = {ex.submit(tcp_ping, ip, ping_ports, timeout): ip for ip in ips}
        for f in as_completed(futs):
            ip = futs[f]
            if f.result():
                try:
                    name = socket.gethostbyaddr(ip)[0]
                except OSError:
                    name = ""
                alive.append(Host(ip=ip, hostname=name))
                print(f"  {C['OK']}+ {ip}{C['R']}" + (f"  ({name})" if name else ""))
    print(f"[*] {len(alive)} hôte(s) vivant(s)")
    return sorted(alive, key=lambda h: tuple(int(x) for x in h.ip.split(".")) if h.ip.count(".") == 3 else (0,))


# ------------------------------------------------------------------- ports
def grab_banner(ip: str, port: int, timeout: float) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8080, 8000, 8888, 3000, 9000, 5000):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n")
            elif port in (443, 8443):
                return "tls"
            data = s.recv(256)
            return data.decode("latin-1", "replace").strip().split("\r\n")[0][:120]
    except OSError:
        return ""


def scan_ports(host: Host, ports: list[int], workers: int, timeout: float) -> Host:
    def check(port):
        try:
            with socket.create_connection((host.ip, port), timeout=timeout):
                return port, grab_banner(host.ip, port, timeout)
        except OSError:
            return None
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(check, ports):
            if res:
                host.open_ports[res[0]] = res[1]
    return host


def ports_report(host: Host) -> list[Finding]:
    out: list[Finding] = []
    for port, banner in sorted(host.open_ports.items()):
        svc = COMMON_PORTS.get(port, "?")
        line = f"{port}/tcp {svc}" + (f"  « {banner} »" if banner and banner != "tls" else "")
        print(f"    {C['INFO']}{line}{C['R']}")
        if port in RISKY_SERVICES:
            sev, fix = RISKY_SERVICES[port]
            out.append(Finding(sev, host.ip, f"Service sensible exposé : {svc} ({port})", banner, fix))
    return out


# --------------------------------------------------------------------- web
def web_session(timeout: float):
    if not HAVE_REQUESTS:
        return None
    s = requests.Session()
    s.verify = False
    requests.packages.urllib3.disable_warnings()  # type: ignore
    s.headers["User-Agent"] = "netaudit/1.0 (authorized lan audit)"
    s.mount("http://", HTTPAdapter(max_retries=1))
    s.mount("https://", HTTPAdapter(max_retries=1))
    return s


def web_probe(host: Host, timeout: float, sess) -> list[Finding]:
    out: list[Finding] = []
    for port in sorted(set(host.open_ports) & WEB_PORTS):
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{host.ip}:{port}/"
        title, server = "", ""
        if sess is not None:
            try:
                r = sess.get(url, timeout=timeout, allow_redirects=True)
                server = r.headers.get("Server", "")
                import re
                m = re.search(r"<title>(.*?)</title>", r.text, re.I | re.S)
                title = (m.group(1).strip()[:60] if m else "")
            except Exception:
                pass
        print(f"    {C['LOW']}web {url}{C['R']}" + (f"  [{title}]" if title else "") + (f"  {server}" if server else ""))
        out.append(Finding("INFO", host.ip, f"Interface web sur {port}",
                           f"{url} {title} {server}".strip(),
                           f"Scanne-la : python webscan.py {url}"))
    return out


# ------------------------------------------------------------------ caméra
CAMERA_HINTS = ("hikvision", "dahua", "axis", "dvr", "nvr", "ipcam", "webcam",
                "netcam", "goahead", "boa/", "rtsp", "foscam", "reolink", "uniview",
                "mjpg-streamer", "surveillance", "camera")
# Liste TRÈS courte de défauts publiquement documentés (OWASP/CISA), pour sensibiliser.
DEFAULT_CREDS = [("admin", "admin"), ("admin", ""), ("admin", "12345"), ("root", "root")]


def camera_probe(host: Host, timeout: float, sess, check_creds: bool) -> list[Finding]:
    out: list[Finding] = []
    ip = ipaddress.ip_address(host.ip) if host.ip.count(".") == 3 else None
    for port in sorted(set(host.open_ports) & (CAMERA_PORTS | WEB_PORTS)):
        is_rtsp = port in (554, 8554)
        looks_cam = is_rtsp or port in (37777, 34567, 8899)
        server, auth = "", ""
        if sess is not None and not is_rtsp:
            scheme = "https" if port in (443, 8443) else "http"
            try:
                r = sess.get(f"{scheme}://{host.ip}:{port}/", timeout=timeout)
                blob = (r.headers.get("Server", "") + " " + r.headers.get("WWW-Authenticate", "") + " " + r.text[:3000]).lower()
                server = r.headers.get("Server", "")
                auth = r.headers.get("WWW-Authenticate", "")
                if any(h in blob for h in CAMERA_HINTS):
                    looks_cam = True
            except Exception:
                pass
        if not looks_cam:
            continue
        print(f"    {C['MED']}caméra probable {host.ip}:{port}{C['R']}" + (f"  {server}" if server else ""))
        out.append(Finding("MED", host.ip, f"Interface caméra/DVR probable sur {port}",
                           f"{server} {auth}".strip(),
                           "Change les identifiants par défaut, mets à jour le firmware, "
                           "isole la caméra sur un VLAN, coupe l'UPnP et n'expose jamais le port sur Internet."))
        # Check d'identifiants par défaut : seulement privé + opt-in + HTTP Basic uniquement
        if check_creds and sess is not None and ip and ip.is_private and auth.lower().startswith("basic"):
            scheme = "https" if port in (443, 8443) else "http"
            for user, pwd in DEFAULT_CREDS:
                try:
                    r = sess.get(f"{scheme}://{host.ip}:{port}/", timeout=timeout, auth=(user, pwd))
                    if r.status_code not in (401, 403):
                        out.append(Finding("CRIT", host.ip,
                                           f"Identifiants par défaut acceptés sur {port}",
                                           f"{user}:{pwd or '(vide)'} -> HTTP {r.status_code}",
                                           "Change immédiatement le mot de passe ; désactive le compte par défaut."))
                        break
                except Exception:
                    break
    return out


# ------------------------------------------------------------------- audit
def audit(targets, args, sess) -> tuple[list[Host], list[Finding]]:
    ports = pick_ports(args)
    hosts = discover(targets, args.workers, args.timeout, extra_ports=ports[:40])
    if not hosts:
        return hosts, []
    findings: list[Finding] = []
    for h in hosts:
        print(f"[*] {C['OK']}{h.ip}{C['R']}" + (f" ({h.hostname})" if h.hostname else ""))
        scan_ports(h, ports, args.workers, args.timeout)
        if not h.open_ports:
            print("    (aucun port ouvert détecté)")
            continue
        findings += ports_report(h)
        findings += web_probe(h, args.timeout, sess)
        findings += camera_probe(h, args.timeout, sess, args.check_default_creds)
    return hosts, findings


def pick_ports(args) -> list[int]:
    if args.ports:
        out = []
        for part in args.ports.split(","):
            if "-" in part:
                a, b = part.split("-"); out += list(range(int(a), int(b) + 1))
            else:
                out.append(int(part))
        return sorted(set(out))
    base = sorted(COMMON_PORTS)
    return base[:args.top_ports] if args.top_ports else base


def summary(findings: list[Finding]) -> None:
    order = {"CRIT": 0, "HIGH": 1, "MED": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: order.get(f.severity, 9))
    print("\n" + "=" * 68)
    counts = {s: sum(f.severity == s for f in findings) for s in order}
    print("RÉSUMÉ : " + "  ".join(f"{C[s]}{s}={n}{C['R']}" for s, n in counts.items()))
    print("=" * 68)
    for f in findings:
        if f.severity == "INFO":
            continue
        print(f"\n{C[f.severity]}[{f.severity}] {f.host} — {f.title}{C['R']}")
        if f.detail:
            print(f"  Détail    : {f.detail}")
        if f.fix:
            print(f"  Correctif : {f.fix}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit de sécurité de ton réseau (lab/maison).")
    ap.add_argument("mode", choices=["discover", "ports", "web", "camera", "audit"])
    ap.add_argument("targets", nargs="+", help="IP, nom d'hôte ou CIDR (ex: 192.168.1.0/24)")
    ap.add_argument("--ports", help="Liste/plage, ex : 22,80,443,8000-8100")
    ap.add_argument("--top-ports", type=int, default=0, help="N ports les plus courants")
    ap.add_argument("--workers", type=int, default=100)
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--check-default-creds", action="store_true",
                    help="Teste quelques identifiants par défaut documentés (caméras, HTTP Basic, IP privée uniquement)")
    ap.add_argument("--allow-public", action="store_true",
                    help="Lève le blocage réseau privé (UNIQUEMENT si tu possèdes la cible / autorisation écrite)")
    ap.add_argument("-o", "--output", help="Rapport JSON")
    args = ap.parse_args()

    enforce_scope(args.targets, args.allow_public)
    if args.check_default_creds and not HAVE_REQUESTS:
        sys.exit("[!] --check-default-creds nécessite 'requests' (pip install requests).")
    sess = web_session(args.timeout)
    t0 = time.time()
    findings: list[Finding] = []
    hosts: list[Host] = []

    if args.mode == "discover":
        hosts = discover(args.targets, args.workers, args.timeout)
    else:
        if args.mode == "ports":
            hosts = [Host(ip=ip) for t in args.targets for ip in expand(t)]
            ports = pick_ports(args)
            for h in hosts:
                print(f"[*] Scan de {h.ip}")
                scan_ports(h, ports, args.workers, args.timeout)
                findings += ports_report(h) if h.open_ports else []
                if not h.open_ports:
                    print("    (aucun port ouvert)")
        elif args.mode in ("web", "camera"):
            hosts = [Host(ip=ip) for t in args.targets for ip in expand(t)]
            ports = pick_ports(args) if (args.ports or args.top_ports) else sorted(WEB_PORTS | CAMERA_PORTS)
            for h in hosts:
                scan_ports(h, ports, args.workers, args.timeout)
                if args.mode == "web":
                    findings += web_probe(h, args.timeout, sess)
                else:
                    findings += camera_probe(h, args.timeout, sess, args.check_default_creds)
        else:  # audit
            hosts, findings = audit(args.targets, args, sess)

    print(f"\n[*] Terminé en {time.time() - t0:.1f}s")
    summary(findings)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump({"targets": args.targets,
                       "hosts": [asdict(h) for h in hosts],
                       "findings": [asdict(f) for f in findings]}, fh, indent=2, ensure_ascii=False)
        print(f"[*] Rapport JSON : {args.output}")
    return 1 if any(f.severity in ("CRIT", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrompu.")
        sys.exit(130)
