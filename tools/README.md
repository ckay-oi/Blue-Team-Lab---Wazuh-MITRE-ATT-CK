# Outils d'audit — Blue Team Lab

Deux scanners Python pour auditer le lab, pensés pour boucler avec les règles
de détection Wazuh (`../wazuh/rules/local_rules.xml`) : tu scannes depuis Kali,
tu vérifies que l'alerte MITRE remonte dans le dashboard.

> ⚠️ **Périmètre.** Les deux outils refusent par défaut toute cible hors
> `localhost` / réseau privé (RFC1918). À n'utiliser que sur ce lab ou un
> système que tu possèdes. L'option pour lever le blocage n'est là que pour
> une cible autorisée.

### Auditer une cible publique autorisée

N'utilise `--allow-public` / `--allow-remote` qu'en dernier recours : ça ouvre
tout. Préfère la **liste blanche**, qui garde le garde-fou actif pour le reste.

Édite la constante `AUTHORIZED_NETS` en haut de chaque fichier et ajoute ton
scope écrit (pentest, bug bounty, ton VPS) :

```python
# dans netaudit.py ET webscan.py
AUTHORIZED_NETS = [
    ipaddress.ip_network("203.0.113.0/24"),   # ta cible autorisée
]
```

Ensuite, tu lances **sans** drapeau : les IP de cette plage passent, tout le
reste est refusé. Les réseaux privés restent acceptés dans tous les cas.

## Prérequis

```bash
pip install requests
```

Python ≥ 3.10, aucun binaire externe requis.

---

## `webscan.py` — scanner de vulnérabilités web

Crawle un site et teste chaque paramètre et formulaire.

**Teste :** en-têtes de sécurité, cookies (HttpOnly/Secure/SameSite), fichiers
exposés (`.env`, `.git/`, dumps SQL, `phpinfo`...), CORS, méthodes HTTP, XSS
réfléchi, SQLi (par erreur), SSTI, path traversal/LFI, open redirect, CSRF.

```bash
python webscan.py http://127.0.0.1:8000 -o rapport.json
python webscan.py http://10.10.20.10 --cookie "session=..." --post
```

| Option | Rôle |
|--------|------|
| `--cookie "k=v"` | scanner les pages derrière login |
| `--post` | tester aussi les formulaires POST (peut créer des données) |
| `--max-pages N` | profondeur de crawl (défaut 100) |
| `--delay 0.2` | ralentir si le serveur sature |
| `-k` | ignorer un certificat TLS auto-signé |
| `-o fichier.json` | rapport JSON |

Code de sortie `1` si une faille HIGH/CRITICAL est trouvée (utile en CI).

---

## `netaudit.py` — audit réseau / serveur / caméra

**Modes :** `discover`, `ports`, `web`, `camera`, `audit`.

```bash
python netaudit.py discover 192.168.1.0/24
python netaudit.py ports 10.10.20.10 --top-ports 100
python netaudit.py audit 10.10.20.0/24 -o rapport.json
python netaudit.py camera 10.10.20.0/24 --check-default-creds
```

**Détecte :** hôtes vivants, ports ouverts + bannière, services sensibles
(Telnet, Docker API, Redis/Mongo/Elastic sans auth, ADB, RDP, SMB), interfaces
web (renvoie vers `webscan.py`), caméras IP/DVR et risque d'identifiants par
défaut.

| Option | Rôle |
|--------|------|
| `--ports 22,80,8000-8100` | ports précis |
| `--top-ports N` | N ports les plus courants |
| `--check-default-creds` | tester quelques défauts documentés (caméras, HTTP Basic, IP privée) |
| `-o fichier.json` | rapport JSON |

---

## Boucle attaque → détection

| Outil | Technique | Règle Wazuh | MITRE |
|-------|-----------|-------------|-------|
| `netaudit.py ports` | scan de ports | 100011 / 100012 | T1046 |
| `webscan.py` | scan web / fuzzing | 100021 | T1595.003 |
| `webscan.py` | accès fichier sensible | 100022 | T1595, T1083 |

Déploiement des règles : voir l'en-tête de `../wazuh/rules/local_rules.xml`.
