# Blue Team Lab — Wazuh \+ MITRE ATT\&CK

Lab de détection sur Proxmox (pve-01) : cibles Windows/Linux supervisées par Wazuh, attaques lancées depuis Kali, chaque détection mappée sur MITRE ATT\&CK.

## Architecture

Win-Server2022 ──┐

Win-11 ────────────┼──► Wazuh Agent ──► Wazuh Manager ──► Wazuh Indexer/Dashboard

Debian-13 ────────┘

pfSense ──────────────────────────► Syslog ──► Wazuh Manager

Kali (attaquant, isolé, aucun agent)

## Segmentation réseau (pfSense)

⚠️ **Point d'architecture critique** : la VM pfSense a son interface LAN (net1, `vtnet1` côté pfSense) branchée sur **vmbr1**, pas vmbr0. Toutes les VLANs (10/20/30) sont donc taggées sur vmbr1 côté pfSense. **Toutes les VMs du lab doivent être branchées sur vmbr1** avec leur tag VLAN respectif — pas vmbr0, qui est un bridge séparé (WAN de pfSense uniquement). C'est la cause de plusieurs incidents décrits dans le journal de bord plus bas.

| VLAN | Rôle | Subnet | Gateway |
| :---- | :---- | :---- | :---- |
| VLAN 10 | ADMIN / SOC | 10.10.10.0/24 | 10.10.10.1 |
| VLAN 20 | CIBLES (AD \+ endpoints) | 10.10.20.0/24 | 10.10.20.1 |
| VLAN 30 | ATTAQUANT (Kali) | 10.10.30.0/24 | 10.10.30.1 |

### Adressage par VM

⚠️ Toutes les VMs ci-dessous doivent être branchées sur **vmbr1** (pas vmbr0) avec leur tag VLAN — voir Incident 6 du journal de bord.

| VM | VLAN | IP | Rôle |
| :---- | :---- | :---- | :---- |
| Wazuh Manager | 10 | 10.10.10.10 | Manager \+ Indexer \+ Dashboard |
| Win-Server2022 | 20 | 10.10.20.10 | DC \+ agent Wazuh — enrôlé (`win-server-01`), actuellement éteinte (contrainte RAM) |
| Win-11 | 20 | 10.10.20.20 | Poste client \+ agent Wazuh — **enrôlé (`win-11-01`), Active** — remplace Win-10 prévu initialement |
| Debian-13 | 20 | 10.10.20.30 | Serveur Linux \+ agent Wazuh — **enrôlé (`debian-13-01`), Active** |
| Kali | 30 | 10.10.30.10 | Attaquant, aucun agent |
| pfSense | .1 sur chaque VLAN | — | Routeur inter-VLAN \+ syslog (net1 sur vmbr1) |
| docker-01 | 10 (optionnel) | 10.10.10.20 | GitLab/Trivy, phase ultérieure |

### Règles de firewall (implémentées)

✅ Règles définitives posées et validées (remplacent les "Pass any" temporaires de l'Incident 3).

**Interface ATTAQUANT (VLAN 30, ordre exact)** :

1\. Block  ATTAQUANT subnets → ATTAQUANT subnets   (anti-mouvement latéral, bonus)

2\. Block  ATTAQUANT subnets → ADMIN subnets       (Kali ne touche jamais le SOC)

3\. Pass   ATTAQUANT subnets → CIBLES subnets      (Kali attaque les cibles)

**Interface CIBLES (VLAN 20, ordre exact — critique, le Block doit précéder le Pass Any)** :

1\. Block      CIBLES subnets → ATTAQUANT subnets

2\. Pass TCP   CIBLES subnets → 10.10.10.10 : 1514-1515   (agent-manager \+ enrollment)

3\. Pass Any   CIBLES subnets → Any                        (Internet, MAJ Windows/apt)

⚠️ L'ancienne règle "Pass any→any" en première position de la liste a été supprimée — elle interceptait tout le trafic avant que la règle Block ne soit jamais évaluée (pfSense traite les règles dans l'ordre, premier match gagnant).

**Interface ADMIN (VLAN 10\)** :

1\. Pass Any   ADMIN subnets → Any   (le SOC garde un accès large, légitime sur cette interface)

Ports Wazuh utilisés dans la règle CIBLES :

TCP 1514  → communication agent-manager

TCP 1515  → enrollment agent

API (55000) et syslog (UDP 514\) pas encore ouverts — à ajouter si besoin plus tard.

### Tests de validation effectués

Depuis Win-11 (10.10.20.20, VLAN CIBLES) :

Test-NetConnection \-ComputerName 10.10.10.10 \-Port 1514   \# TcpTestSucceeded: True ✅

ping 10.10.10.10                                            \# 0% perte ✅ (ICMP non filtré)

ping 10.10.30.10                                            \# doit échouer (Block CIBLES→ATTAQUANT)

## Contrainte matérielle

Nœud pve-01 : 4 CPU / 13.54 GiB RAM, déjà à \~86% d'usage au repos. Pas de marge pour un Wazuh en sizing recommandé officiel (4 vCPU/8 Go).

**Sizing retenu pour le lab : 2 vCPU / 4 Go RAM**, avec heap JVM Indexer limitée :

\-Xms1g

\-Xmx1g

Conséquence pratique : pas de lab 24/7. On allume seulement ce qui est nécessaire à la session — c'est pour ça que Win-Server2022 passe régulièrement en `Disconnected` côté Wazuh quand elle est éteinte pour libérer de la RAM (comportement normal, pas un incident).

## Déploiement Wazuh (une fois)

Sur une nouvelle VM (Debian 12 ou Ubuntu 22.04, VLAN 10, IP 10.10.10.10) :

apt update && apt upgrade \-y

apt install \-y curl git ca-certificates gnupg

\# Docker

curl \-fsSL https://get.docker.com | sh

systemctl enable \--now docker

\# Prérequis OpenSearch

sysctl \-w vm.max\_map\_count=262144

echo "vm.max\_map\_count=262144" \>\> /etc/sysctl.conf

\# Déploiement stack

git clone https://github.com/wazuh/wazuh-docker.git \-b v4.9.0

cd wazuh-docker/single-node

docker compose \-f generate-indexer-certs.yml run \--rm generator

docker compose up \-d

Dashboard : `https://10.10.10.10` (identifiants par défaut à changer immédiatement — présents dans `docker-compose.yml`).

Vérification santé manager :

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control status

### Changer le mot de passe admin (dashboard/indexer)

⚠️ L'utilisateur `admin` de l'indexer est marqué `reserved: true` — impossible de le changer via l'UI ou l'API (erreur `"La ressource 'admin' est réservée"`). Procédure CLI obligatoire :

\# 1\. Déconnexion du dashboard, puis arrêt du stack

docker compose down

\# 2\. Génération du hash du nouveau mot de passe

docker run \--rm \-ti wazuh/wazuh-indexer:4.9.0 bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh

Copier le hash retourné, l'insérer dans `config/wazuh_indexer/internal_users.yml` (clé `admin.hash`, garder `reserved: true`). Mettre à jour aussi `INDEXER_PASSWORD` dans `docker-compose.yml` si besoin de cohérence (doubler tout `$` en `$$`).

\# 3\. Relancer le stack

docker compose up \-d

\# 4\. Appliquer le changement dans l'indexer

docker exec \-it single-node-wazuh.indexer-1 bash

export INSTALLATION\_DIR=/usr/share/wazuh-indexer

export CONFIG\_DIR=$INSTALLATION\_DIR/config

CACERT=$CONFIG\_DIR/certs/root-ca.pem

KEY=$CONFIG\_DIR/certs/admin-key.pem

CERT=$CONFIG\_DIR/certs/admin.pem

export JAVA\_HOME=$INSTALLATION\_DIR/jdk

\# attendre 1-5 min que l'indexer soit prêt, puis :

bash $INSTALLATION\_DIR/plugins/opensearch-security/tools/securityadmin.sh \\

  \-cd $CONFIG\_DIR/opensearch-security/ \-nhnv \\

  \-cacert $CACERT \-cert $CERT \-key $KEY \-p 9200 \-icl

### Agents

⚠️ **Point critique de compatibilité** : le manager tourne en **4.9.0**. Un agent installé via le dépôt APT `stable` récupère par défaut la **dernière version disponible** (ex. 4.14.7), ce que le manager refuse avec l'erreur `Agent version must be lower or equal to manager version`. Toujours épingler la version exacte à l'installation — voir Incident 9\.

**Windows** :

Invoke-WebRequest \-Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.0-1.msi \-OutFile $env:tmp\\wazuh-agent.msi

msiexec.exe /i $env:tmp\\wazuh-agent.msi /q WAZUH\_MANAGER="10.10.10.10" WAZUH\_AGENT\_NAME="\<nom-agent\>" WAZUH\_REGISTRATION\_SERVER="10.10.10.10"

NET START WazuhSvc

Le MSI Windows est versionné explicitement dans l'URL (`4.9.0-1`), donc pas de risque de mismatch côté Windows.

Vérification côté agent :

Get-Service \-Name WazuhSvc

Get-Content "C:\\Program Files (x86)\\ossec-agent\\ossec.log" \-Tail 20

Chercher la ligne `wazuh-agent: INFO: (4102): Connected to the server ([10.10.10.10]:1514/tcp)`.

Vérification côté manager :

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/agent\_control \-l

**Linux (Debian/Ubuntu) — méthode recommandée (dépôt APT)** :

Le téléchargement direct du `.deb` via `curl`/`wget` s'est révélé capricieux (réponses `AccessDenied` intermittentes du CDN packages.wazuh.com — voir Incident 9). Préférer le dépôt APT officiel :

apt update && apt install \-y gnupg apt-transport-https curl

curl \-s https://packages.wazuh.com/key/GPG-KEY-WAZUH \-o /tmp/wazuh.key

head \-1 /tmp/wazuh.key   \# doit afficher \-----BEGIN PGP PUBLIC KEY BLOCK-----

gpg \--no-default-keyring \--keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg \--import /tmp/wazuh.key

chmod 644 /usr/share/keyrings/wazuh.gpg

echo "deb \[signed-by=/usr/share/keyrings/wazuh.gpg\] https://packages.wazuh.com/4.x/apt/ stable main" | tee \-a /etc/apt/sources.list.d/wazuh.list

apt update

\# Vérifier que 4.9.0-1 est bien disponible avant d'installer

apt-cache madison wazuh-agent | grep 4.9.0

\# Installer la version EXACTE (pas juste "wazuh-agent")

WAZUH\_MANAGER="10.10.10.10" WAZUH\_AGENT\_NAME="\<nom-agent\>" apt-get install \-y wazuh-agent=4.9.0-1

systemctl daemon-reload

systemctl enable wazuh-agent

systemctl start wazuh-agent

Vérification :

grep \-i "connected to the server" /var/ossec/logs/ossec.log

**pfSense → syslog** : *Status \> System Logs \> Settings*, remote syslog vers 10.10.10.10:514. Côté Wazuh, configurer l'input `<remote>` dans `ossec.conf`.

## Scénarios d'attaque / MITRE ATT\&CK

| Attaque (Kali) | Technique MITRE | Détection attendue | Statut |
| :---- | :---- | :---- | :---- |
| `crackmapexec smb <cible> -u admin -p wordlist.txt` | T1110 Brute Force | Règle Wazuh sur échecs auth répétés | ✅ Testé et détecté (voir section dédiée ci-dessous) |
| `mimikatz sekurlsa::logonpasswords` | T1003 OS Credential Dumping | Sysmon Event ID 10 (accès LSASS) | À faire |
| `psexec.py` (Impacket) | T1021.002 SMB/Admin Shares | Event ID 4624 type 3 \+ création service | À faire |
| Clé de registre Run (persistence) | T1547.001 | Sysmon Event ID 13 | À faire |

Prérequis détection : Sysmon installé sur cibles Windows (config SwiftOnSecurity), règles Sysmon activées côté Wazuh (ruleset par défaut).

## Checklist de session

### Avant de commencer

- [ ] Vérifier la RAM dispo (Proxmox \> pve-01 \> Summary)  
- [ ] Vérifier l'espace disque `/srv` sur la VM Wazuh (`df -h /srv`) — voir Incident 7 et 8  
- [ ] Décider du scénario du jour et des VMs strictement nécessaires

### Démarrage (ordre)

- [ ] pfSense (si éteint) — attendre \~1 min  
- [ ] Wazuh Manager — attendre que le dashboard réponde  
- [ ] Cible(s) Windows/Linux — attendre boot complet  
- [ ] Kali en dernier  
- [ ] Vérifier statut `Active` des agents dans Dashboard Wazuh \> Endpoint security \> Endpoints

### Pendant

- [ ] Lancer le scénario depuis Kali  
- [ ] Observer Dashboard \> Threat Hunting / Security Events  
- [ ] Capturer preuve (screenshot alerte ou absence, export log)

### Fin de session

- [ ] Rédiger mini rapport : technique MITRE, commande, alerte générée (oui/non), remédiation si gap  
- [ ] Éteindre dans l'ordre inverse : Kali → cibles → Wazuh Manager (si pas de suite le lendemain) → pfSense (rarement nécessaire)  
- [ ] Vérifier RAM libérée sur Proxmox Summary

## Journal de bord — diagnostic réseau complet

Neuf incidents rencontrés, résolus dans l'ordre. Résumé rapide puis détail de chacun.

| \# | Incident | Cause | Fix |
| :---- | :---- | :---- | :---- |
| 1 | VM Wazuh refuse de démarrer | `vmbr0` pas VLAN-aware | `bridge-vlan-aware yes` sur vmbr0 |
| 2 | 2 VLANs sur pfSense mal assignés | Interface parente `vtnet0 (WAN)` au lieu de `vtnet1 (LAN)` | Réassignation sur vtnet1 |
| 3 | Aucun trafic ne passe malgré IP/gateway correctes | pfSense bloque tout par défaut sur interfaces OPT (pas de règle firewall) | Règle "Pass any" ajoutée sur ADMIN et CIBLES |
| 4 | VM Wazuh figée après reboot de pve-01 | État zombie QEMU, VM "running" mais boot bloqué | VM supprimée et recréée |
| 5 | VM Win-Server2022 refuse de démarrer | `vmbr1` pas VLAN-aware non plus (oublié, corrigé seulement vmbr0) | `bridge-vlan-aware yes` sur vmbr1 |
| 6 | Ping impossible entre VM cible et pfSense malgré tout correct | VM branchée sur `vmbr0`, alors que pfSense route ses VLANs sur `vmbr1` — deux bridges séparés qui ne communiquent jamais | VM rebranchée sur vmbr1 avec le bon tag |
| 7 | `docker compose up` échoue : "no space left on device" | Partitionnement Debian avec `/var` limité à 2,5 Go (dont Docker/containerd écrivent par défaut), alors que `/srv` (30 Go) restait quasi vide | `data-root` Docker et `root` containerd redirigés vers `/srv` |
| 8 | Indexer en crash loop ("no space left on device") après \~25h de fonctionnement, dashboard répond "server is not ready yet" | Module Vulnerability Detector : téléchargement du feed CVE interrompu (disque plein), 18 Go de fichiers `api_file.json` (\~2184 fichiers) jamais nettoyés dans `queue/vd_updater/tmp/contents`, `/srv` saturé à 100% | Purge du dossier `contents`, libération de 16 Go, redémarrage propre de l'indexer |
| 9 | Agent Debian-13 refusé par le manager : "Agent version must be lower or equal to manager version" | Installation via dépôt APT `stable` sans épingler la version → récupère la dernière (4.14.7) au lieu de 4.9.0 (version du manager) | Purge de l'agent, réinstallation avec `wazuh-agent=4.9.0-1` explicitement |

### Incident 1 — VM Wazuh ne démarre pas : "no physical interface on bridge 'vmbr0'"

**En simple :** un bridge Proxmox (`vmbr0`) c'est une multiprise qui relie les VMs à la carte réseau. Pour faire passer plusieurs VLANs sur la même carte, la multiprise doit savoir lire les étiquettes VLAN — par défaut elle ne sait pas.

**Fix**, dans `/etc/network/interfaces`, bloc `vmbr0` :

bridge-vlan-aware yes

bridge-vids 2-4094

Puis `ifreload -a` (recharge à chaud, sans couper le réseau).

### Incident 2 — VLANs pfSense créés sur la mauvaise interface parente

En créant les 3 VLANs (*Interfaces \> VLANs*), CIBLES et ATTAQUANT ont été assignés par erreur sur `vtnet0 (WAN)` au lieu de `vtnet1 (LAN)`. Un mauvais clic sur le menu déroulant. Conséquence potentielle si non corrigé : ces réseaux se seraient retrouvés exposés côté Internet au lieu de rester internes.

**Fix :** réédition de chaque VLAN, interface parente changée pour `vtnet1 (LAN)`. Toujours vérifier ce champ avant de sauvegarder.

### Incident 3 — Connectivité toujours bloquée malgré IP et gateway corrects

Après les VLANs et le DHCP configurés, la VM Wazuh avait une IP valide, une gateway qui répondait au ping, mais aucun accès Internet (miroir Debian injoignable pendant l'install).

**Cause :** contrairement à l'interface LAN d'origine de pfSense (qui a une règle "allow all" par défaut), les interfaces OPT créées manuellement (ADMIN, CIBLES, ATTAQUANT) **n'ont aucune règle de firewall par défaut** — tout le trafic entrant y est bloqué tant qu'aucune règle "Pass" n'est ajoutée.

**Fix**, sur *Firewall \> Rules*, pour ADMIN et CIBLES :

Action      : Pass

Protocol    : Any

Source      : \<interface\> subnets  (ex : CIBLES subnets)

Destination : Any

Pas de règle sur ATTAQUANT pour l'instant — reste bloqué en attendant les règles de segmentation définitives.

### Incident 4 — VM Wazuh figée après reboot de pve-01

Un reboot de l'hyperviseur a laissé la VM 103 dans un état "running" côté Proxmox, mais bloquée sur l'écran `Booting from Hard Disk...` sans jamais avancer. `qm stop`/`qm start` n'ont pas suffi à la déloger proprement.

**Fix :** VM supprimée et recréée à l'identique (mêmes specs : 2 vCPU, 4 Go RAM, 40 Go disque, VLAN 10). Plus rapide que de débugger un état zombie QEMU.

### Incident 5 — VM Win-Server2022 (200) refuse de démarrer : même erreur, autre bridge

Même message que l'incident 1, mais sur `vmbr1` cette fois : `no physical interface on bridge 'vmbr1'`. `vmbr1` avait été oublié lors du premier fix — on avait corrigé uniquement `vmbr0` en pensant que c'était le seul bridge utilisé pour les VLANs.

**Fix :** même correctif, bloc `vmbr1` dans `/etc/network/interfaces` :

bridge-vlan-aware yes

bridge-vids 2-4094

### Incident 6 — Ping impossible malgré une config apparemment correcte (le plus long à isoler)

Symptôme : VM Win-Server2022 avec IP `10.10.20.10/24`, gateway `10.10.20.1` correcte, mais `ping 10.10.20.1` retournait systématiquement *"Impossible de joindre l'hôte de destination"* — un échec ARP, pas un blocage firewall.

**Cause racine :** la VM pfSense a son interface LAN (net1) câblée sur **vmbr1**, donc tous ses VLANs (10/20/30) sont portés par vmbr1. Mais la VM Windows avait été créée avec son adaptateur réseau sur **vmbr0** — un bridge Proxmox complètement différent. Même tag VLAN (20) des deux côtés, mais sur deux "multiprises" séparées qui ne se voient jamais. Vérifié via :

qm config 300 | grep net

\# net0 (WAN) : bridge=vmbr0

\# net1 (LAN) : bridge=vmbr1   ← les VLANs sont ici

**Fix :**

qm set 200 \-net0 e1000=\<mac\_existante\>,bridge=vmbr1,tag=20

qm stop 200 && qm start 200

**Leçon retenue pour toute nouvelle VM du lab :** bridge \= **vmbr1** (pas vmbr0), tag VLAN selon le rôle (10/20/30). vmbr0 ne sert qu'au WAN de pfSense.

### Incident 7 — "no space left on device" pendant `docker compose up`

Symptôme : le pull des images Wazuh (manager 597 Mo, indexer 1,8 Go, dashboard 361 Mo) échouait en cours de route avec `no space left on device`, alors que le disque de la VM fait 40 Go.

**Cause :** l'installeur Debian avait quand même partitionné en plusieurs volumes séparés malgré le choix "tout dans une seule partition" :

/dev/sda1  6,2G  → /     (système)

/dev/sda5  2,5G  → /var  (seulement 1,2 Go libre)

/dev/sda7   30G  → /srv  (quasi vide, 28 Go libres)

Docker (`/var/lib/docker`) et containerd (`/var/lib/containerd`) écrivent par défaut dans `/var` — la partition la plus étroite, saturée par les images Wazuh à mi-téléchargement.

**Fix, en deux temps :**

Docker :

systemctl stop docker

mkdir \-p /srv/docker

echo '{"data-root": "/srv/docker"}' \> /etc/docker/daemon.json

mv /var/lib/docker/\* /srv/docker/ 2\>/dev/null

systemctl start docker

Containerd (runtime sous-jacent, stockage séparé de Docker) :

systemctl stop docker containerd

mkdir \-p /srv/containerd

\# dans /etc/containerd/config.toml, décommenter et changer :

\# root \= "/srv/containerd"

mv /var/lib/containerd/\* /srv/containerd/ 2\>/dev/null

systemctl start containerd

systemctl start docker

Vérification :

docker info | grep "Docker Root Dir"   \# doit afficher /srv/docker

df \-h | grep \-E "var|srv"

**Leçon retenue :** sur toute nouvelle VM Debian avec ce schéma de partitionnement, rediriger `data-root` Docker **et** `root` containerd vers `/srv` avant tout `docker compose up` — pas seulement Docker, les deux stockent séparément.

### Incident 8 — Indexer en crash loop, dashboard "server is not ready yet"

Symptôme, \~25h après le déploiement initial : `docker compose ps` montre `single-node-wazuh.indexer-1` en `Restarting (1)` en boucle. Le dashboard affiche `Wazuh dashboard server is not ready yet`. `docker logs` de l'indexer montre :

Exception in thread "main" java.nio.file.FileSystemException: /tmp/opensearch-... : No space left on device

**Diagnostic :** `df -h` → `/dev/sda7` (`/srv`, là où Docker/containerd avaient été redirigés en Incident 7\) de nouveau à **100% plein**, 0 Go dispo sur 30 Go.

Investigation en cascade pour trouver le vrai coupable :

du \-sh /srv/docker-data/\* 2\>/dev/null | sort \-rh | head \-10

\# → volumes \= 23G (le plus gros)

du \-sh /srv/docker-data/volumes/\* 2\>/dev/null | sort \-rh | head \-10

\# → single-node\_wazuh\_queue \= 23G (anormal, censé être léger)

docker exec \-it single-node-wazuh.manager-1 sh \-c "du \-sh /var/ossec/queue/\*/"

\# → queue/vd\_updater \= 18G, queue/vd \= 5.2G

docker exec \-it single-node-wazuh.manager-1 du \-sh /var/ossec/queue/vd\_updater/rocksdb  \# 4.1M, normal

docker exec \-it single-node-wazuh.manager-1 du \-sh /var/ossec/queue/vd\_updater/tmp      \# 18G ← coupable

docker exec \-it single-node-wazuh.manager-1 du \-sh /var/ossec/queue/vd\_updater/tmp/contents   \# 18G

docker exec \-it single-node-wazuh.manager-1 du \-sh /var/ossec/queue/vd\_updater/tmp/downloads  \# 4K

**Cause racine :** le module **Vulnerability Detector** télécharge le feed CVE (NVD) par pages via son cache `tmp/contents/`. Un téléchargement a été interrompu (disque déjà limite à ce moment), laissant **2184 fichiers `api_file.json`** numérotés séquentiellement (datés du 5 août, jamais nettoyés depuis), jamais fusionnés ni supprimés par le module.

Vérification qu'aucun process n'était en train d'écrire avant suppression :

docker exec \-it single-node-wazuh.manager-1 ps aux | grep \-i vuln   \# rien → safe

**Fix :**

docker exec \-it single-node-wazuh.manager-1 sh \-c "rm \-rf /var/ossec/queue/vd\_updater/tmp/contents/\*"

→ `/srv` repasse de 100% à 45% (16 Go libérés).

**Effet de bord découvert ensuite :** après la purge et le retour à la normale de l'indexer, l'agent `win-server-01` apparaissait `Unknown` côté manager (`agent_control -l`) et absent côté dashboard ("No agents were added to the manager"), alors que le service Windows tournait et le log agent montrait bien `Connected to the server`. Le manager avait perdu le tracking d'état pendant les \~25h de crash loop de l'indexer, même si le canal TCP restait ouvert côté agent.

**Fix :**

docker restart single-node-wazuh.manager-1

\# attendre 30-60s que wazuh-db se réinitialise complètement avant de vérifier

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/agent\_control \-l

→ agent repassé `Active`, confirmé aussi côté dashboard (Endpoint security \> Endpoints \> Agents summary : Active 1, Disconnected 0).

**Leçons retenues :**

- Le module Vulnerability Detector peut consommer beaucoup d'espace disque si un téléchargement de feed est interrompu — surveiller `/srv` régulièrement, pas seulement au moment du `docker compose up`.  
- `queue/vd_updater/tmp/contents/` est un cache de download temporaire : sûr à vider tant qu'aucun process `vuln` n'est actif (vérifier avec `ps aux | grep vuln` avant).  
- Un crash loop prolongé de l'indexer peut désynchroniser l'état "Active/Unknown" des agents côté manager même si la connexion réseau agent↔manager reste techniquement ouverte. Un simple `docker restart` du manager suffit à forcer la resync — pas besoin de retoucher à l'agent.

### Incident 9 — Agent Debian-13 refusé par le manager : mismatch de version

Symptôme : après installation via le dépôt APT Wazuh (`stable`) et démarrage du service, le log agent tournait en boucle sur :

wazuh-agentd: INFO: Requesting a key from server: 10.10.10.10

wazuh-agentd: ERROR: Agent version must be lower or equal to manager version (from manager)

wazuh-agentd: ERROR: Unable to add agent (from manager)

**Cause :** le dépôt APT `stable` de Wazuh installe par défaut la **dernière version publiée**, pas celle du reste du stack. `apt-get install -y wazuh-agent` (sans version épinglée) a récupéré la **4.14.7**, alors que le manager tourne toujours en **4.9.0** (version figée au déploiement initial). Le manager refuse catégoriquement tout agent plus récent que lui-même.

Étape annexe rencontrée avant d'arriver à cet incident : le téléchargement direct du `.deb` via `curl`/`wget` échouait de façon intermittente avec une erreur S3 `AccessDenied` (fichier de 111 octets, contenu XML au lieu du binaire) — problème passager côté CDN `packages.wazuh.com`, résolu en repassant par la méthode dépôt APT \+ clé GPG.

**Fix :**

systemctl stop wazuh-agent

apt-get remove \--purge \-y wazuh-agent

apt-cache madison wazuh-agent | grep 4.9.0   \# confirmer la dispo avant d'installer

WAZUH\_MANAGER="10.10.10.10" WAZUH\_AGENT\_NAME="debian-13-01" apt-get install \-y wazuh-agent=4.9.0-1

systemctl daemon-reload

systemctl enable wazuh-agent

systemctl start wazuh-agent

→ connexion réussie, `Connected to the server ([10.10.10.10]:1514/tcp)`, agent `Active` côté manager.

**Leçons retenues :**

- Toujours épingler la version exacte (`wazuh-agent=4.9.0-1`) lors d'une install via dépôt APT tant que le manager n'est pas mis à jour — jamais `apt-get install wazuh-agent` sans version sur ce lab.  
- `apt-cache madison wazuh-agent` permet de vérifier qu'une version précise est bien disponible avant de tenter l'install.  
- Le MSI Windows n'a pas ce problème car l'URL de téléchargement contient déjà la version exacte (`wazuh-agent-4.9.0-1.msi`) — seul le flux APT Linux est concerné.  
- En cas d'erreur `AccessDenied`/fichier anormalement petit sur un téléchargement direct depuis `packages.wazuh.com`, vérifier la taille et le contenu (`file`, `head`) avant de perdre du temps à déboguer autre chose — ça peut être un accroc CDN temporaire, pas une erreur de commande.

### Incident 10 — Récidive Incident 8 : `/srv` de nouveau saturé, indexer en crash loop, désactivation définitive du Vulnerability Detector

Symptôme, 24h après l'Incident 8 : dashboard inaccessible (`Wazuh dashboard server is not ready yet`), `docker compose ps` montrait l'indexer en `Restarting (1)` en boucle.

docker logs single-node-wazuh.indexer-1 \--tail 100

→ `java.nio.file.FileSystemException: /tmp/opensearch-... : No space left on device`

**Diagnostic :** exactement le même pattern que l'Incident 8\.

df \-h

\# /dev/sda7 (/srv) → 100% plein, 0 Go dispo sur 30 Go

du \-sh /srv/docker-data/volumes/\* 2\>/dev/null | sort \-rh | head \-5

\# → single-node\_wazuh\_queue \= 23G

docker exec \-it single-node-wazuh.manager-1 sh \-c "du \-sh /var/ossec/queue/vd\_updater/tmp/contents"

\# → 17G, même coupable qu'hier : cache de download du module Vulnerability Detector

**Cause racine :** le module Vulnerability Detector a de nouveau laissé un téléchargement de feed CVE interrompu dans son cache `tmp/contents/`, sans le nettoyer. Une purge ponctuelle (comme en Incident 8\) ne traite pas la cause — le module recommence à accumuler dès le prochain cycle de mise à jour du feed.

**Fix appliqué — purge \+ désactivation définitive du module :**

\# 1\. Vérifier qu'aucun process n'écrit avant de purger

docker exec \-it single-node-wazuh.manager-1 ps aux | grep \-i vuln   \# rien → safe

\# 2\. Purger le cache pour débloquer l'espace immédiatement

docker exec \-it single-node-wazuh.manager-1 sh \-c "rm \-rf /var/ossec/queue/vd\_updater/tmp/contents/\*"

df \-h /srv   \# /srv repasse de 100% à 46% (16G libérés)

\# 3\. Redémarrer l'indexer une fois l'espace libéré

docker restart single-node-wazuh.indexer-1

docker compose ps   \# confirmer "Up" stable, sans repartir en Restarting

Édition du fichier `ossec.conf` pour désactiver le module (copier-coller impossible en direct dans le shell du conteneur — édité via `docker cp` \+ `nano` sur l'hôte) :

\# Extraire le fichier du conteneur vers l'hôte

docker cp single-node-wazuh.manager-1:/var/ossec/etc/ossec.conf /root/ossec.conf.bak

\# Éditer avec nano : chercher "vulnerability-detection", passer enabled de yes à no

nano /root/ossec.conf.bak

\# Vérifier avant de remettre en place

grep \-A2 vulnerability-detection /root/ossec.conf.bak

\# → \<vulnerability-detection\> / \<enabled\>no\</enabled\>

\# Remettre le fichier modifié dans le conteneur

docker cp /root/ossec.conf.bak single-node-wazuh.manager-1:/var/ossec/etc/ossec.conf

docker restart single-node-wazuh.manager-1

docker compose ps   \# manager "Up", stable

**Leçons retenues :**

- Une purge ponctuelle du cache `vd_updater/tmp/contents` (comme en Incident 8\) n'est qu'un correctif temporaire — le module recommence à accumuler dès le prochain cycle de feed CVE si rien ne change côté configuration.  
- Décision prise de désactiver complètement le Vulnerability Detector (`<enabled>no</enabled>`) plutôt que de gérer des purges répétées : ce module (scan de vulnérabilités) n'apporte rien au scope actuel du lab, centré sur la détection comportementale (Sysmon, MITRE ATT\&CK). Éliminer la cause plutôt que traiter le symptôme en boucle. Complété ensuite par un agrandissement du disque (voir plus bas) en double protection.  
- Le shell minimal des conteneurs Wazuh (sh, pas bash) rend le copier-coller et certaines commandes `sed` multi-lignes peu fiables selon le client SSH utilisé — passer par `docker cp` \+ édition sur l'hôte (`nano`) est plus robuste dans ce contexte que d'éditer en direct dans le conteneur.  
- Avec `docker exec ... sh -c "..."`, bien utiliser `docker exec` (espace) et non `dockerexec` — coquille facile en tapant vite.

### Incident 11 — Manager en panne totale après édition de config : permissions Linux cassées par `docker cp`

Symptôme, suite à l'édition de `ossec.conf` (Incident 10, désactivation du Vulnerability Detector) : après `docker restart single-node-wazuh.manager-1`, presque tous les processus internes du manager restaient `not running` (`wazuh-clusterd`, `wazuh-modulesd`, `wazuh-analysisd`, `wazuh-remoted`, `wazuh-db`, etc.), y compris après plusieurs `wazuh-control restart`. Seuls `wazuh-authd` et `wazuh-apid` tournaient. Résultat : le dashboard perdait la connexion à l'API (`No API available to connect`), et les agents ne pouvaient plus s'enrôler :

uazuh-authd: ERROR: Unable to connect to socket 'queue/db/wdb'.

uazuh-authd: WARNING: Duplicate name 'debian-13-01', rejecting enrollment. Failed to get agent-info for agent '003'

**Diagnostic en cascade :**

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control status

\# → presque tout "not running", sauf authd et apid

\# Lancer wazuh-db manuellement pour voir l'erreur en direct

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-db \-d

\# → démarre sans erreur en direct (contradictoire avec le comportement automatique)

\# Vérifier les fichiers de suivi de processus

docker exec \-it single-node-wazuh.manager-1 ls \-la /var/ossec/var/run/

\# → wazuh-db.failed présent (au lieu d'un .pid normal) — signale un échec précédent

\# Consulter les vrais logs du composant

docker exec \-it single-node-wazuh.manager-1 grep wazuh-db /var/ossec/logs/ossec.log

\# → Error reading XML file 'etc/ossec.conf': (line 0\)   \[répété à chaque tentative\]

**Fausse piste explorée en premier :** le fichier XML aurait pu être corrompu par l'édition manuelle (nano via `docker cp`, copier-coller peu fiable en SSH selon le client utilisé). Vérification par `cat`/`grep` : le fichier faisait la bonne taille (8571 octets) et sa structure XML était intacte — pas de balise cassée.

**Cause racine réelle :** en sortant le fichier avec `docker cp <conteneur>:/var/ossec/etc/ossec.conf /root/ossec.conf.bak` puis en le remettant avec `docker cp /root/ossec.conf.bak <conteneur>:/var/ossec/etc/ossec.conf`, le fichier a été réécrit avec l'utilisateur `root` comme propriétaire (celui utilisé pour l'édition sur l'hôte), au lieu de l'utilisateur interne `wazuh` normalement attendu :

docker exec \-it single-node-wazuh.manager-1 ls \-la /var/ossec/etc/ossec.conf

\# → \-rw-rw---- 1 root root   (avant fix)

\# comparaison avec un fichier fonctionnel du même dossier interne

docker exec \-it single-node-wazuh.manager-1 ls \-la /var/ossec/queue/db/

\# → tous les fichiers appartiennent à wazuh:wazuh

Le composant `wazuh-db` tourne avec les droits de l'utilisateur `wazuh`, pas `root`. Sans droit de lecture sur `ossec.conf`, il le voit comme vide — d'où l'erreur "line 0" (aucune ligne lisible), pas une vraie erreur de syntaxe XML. Testé en direct avec `wazuh-db -d`, ça fonctionnait car la commande était lancée en tant que `root`, qui a accès à tout — d'où la contradiction apparente entre le test manuel (OK) et le démarrage automatique (échec).

**Fix :**

docker exec \-it single-node-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/ossec.conf

docker exec \-it single-node-wazuh.manager-1 chmod 660 /var/ossec/etc/ossec.conf

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control status

\# → tous les processus attendus repassent "is running..."

**Leçons retenues :**

- `docker cp` recopie le fichier avec le propriétaire de l'utilisateur qui exécute la commande côté hôte, pas celui attendu à l'intérieur du conteneur — après tout transfert de fichier de config vers un conteneur, toujours vérifier et restaurer le bon propriétaire (`chown`) avant de redémarrer le service.  
- Un message d'erreur comme `Error reading XML file: (line 0)` n'est pas toujours une erreur de syntaxe — ça peut aussi être un problème de permissions empêchant totalement la lecture du fichier, qui se manifeste avec le même symptôme apparent.  
- Tester un composant en le lançant manuellement (`wazuh-db -d`) peut masquer un problème de permissions si le test est fait avec un compte plus privilégié (`root`) que celui utilisé en fonctionnement normal — un test qui "marche" à la main ne garantit pas que le démarrage automatique fonctionnera.  
- Un fichier `<processus>.failed` dans `/var/ossec/var/run/` indique un échec de démarrage précédent ; le supprimer seul ne résout rien si la cause sous-jacente (ici les permissions) n'est pas traitée — il se recrée immédiatement au prochain échec.

### Incident 12 — Extension du disque de la VM Wazuh Manager (fix définitif complémentaire à l'Incident 10\)

Contexte : après deux récidives de saturation de `/srv` en 24h (Incidents 8 et 10), désactiver le Vulnerability Detector traite la cause principale, mais 30 Go reste une marge faible pour Docker \+ Wazuh sur la durée. Décision d'agrandir le disque en complément, plutôt que de compter uniquement sur la désactivation d'un module.

**Vérification de l'espace disponible côté Proxmox avant toute manipulation :**

pvesm status

\# → local-lvm (stockage des disques de VMs) : \~1.67 To disponible, largement suffisant

**Snapshot de sécurité avant de toucher au disque :**

qm list                                  \# confirmer le VMID de wazuh-manager → 103

qm snapshot 103 avant-resize-disque

qm listsnapshot 103                      \# confirmer la création

**Agrandissement du disque virtuel côté Proxmox (à chaud, sans interruption) :**

qm resize 103 scsi0 \+20G

\# → disque passé de 40G à 60G au niveau Proxmox

**Extension de la partition et du système de fichiers, à l'intérieur de la VM (SSH sur 10.10.10.10) :**

lsblk

\# → sda toujours affiché à 60G au total, mais sda7 (/srv) encore à 30.1G : l'espace

\#   ajouté n'est pas automatiquement utilisé, il faut l'étendre manuellement

apt install \-y cloud-guest-utils   \# (déjà présent dans ce cas)

growpart /dev/sda 7

Première tentative échouée :

Failed to add \#7 partition: No space left on device

FAILED: failed to resize

**Cause :** le disque utilise une table de partition MBR (`Disklabel type: dos`), pas GPT. Sous MBR, seules 4 partitions "primaires" sont possibles ; pour avoir plus de partitions, l'une d'elles (`sda2`) sert de partition étendue, qui contient à son tour des partitions logiques — dont `sda7` (`/srv`). L'espace ajouté au disque agrandit `sda` globalement, mais pas automatiquement la partition étendue `sda2` qui contient `sda7`. Résultat : `growpart` sur `sda7` échoue faute de place à l'intérieur de ce conteneur logique, même si le disque physique a bien plus d'espace au total.

**Fix — agrandir d'abord la partition étendue, puis la partition logique dedans :**

growpart /dev/sda 2        \# agrandit la partition étendue (conteneur)

growpart /dev/sda 7        \# agrandit ensuite la partition logique /srv à l'intérieur

resize2fs /dev/sda7        \# applique l'extension au système de fichiers

df \-h /srv

\# → /srv passé de 30G à 50G, 37% utilisé (17G utilisés, 30G libres)

**Leçons retenues :**

- Toujours vérifier l'espace disponible sur le storage Proxmox réel utilisé par les VMs (`pvesm status`), pas seulement sur la partition racine de l'hôte (`df -h`) — ce sont deux choses différentes.  
- `qm resize` agrandit le disque virtuel côté hyperviseur, mais ne touche à rien à l'intérieur de la VM : il faut systématiquement enchaîner avec `growpart` \+ `resize2fs` (ou l'équivalent Windows `diskpart`/`Extend-Volume`) dans l'OS invité.  
- Sur une table de partition MBR, une partition logique (numérotée 5 et plus, ici `sda7`) vit à l'intérieur d'une partition étendue — il faut agrandir la partition étendue avant de pouvoir agrandir la partition logique qu'elle contient. Une table GPT n'a pas cette contrainte.  
- Un snapshot Proxmox avant toute manipulation de disque (`qm snapshot`) prend quelques secondes et permet de tenter une opération risquée sans stress — la tentative `growpart` échouée dans cet incident n'a causé aucun dégât, mais avoir le filet de sécurité en place était la bonne pratique.

## Jalon — Wazuh Manager opérationnel

Après les 12 incidents résolus, la stack Wazuh tourne sur la VM 103 :

IP fixée en statique : 10.10.10.10

Dashboard accessible : https://10.10.10.10

Mot de passe admin par défaut changé

Accès administration : SSH activé sur la VM (`ssh root@10.10.10.10`) — nécessaire pour le confort de travail, noVNC seul rendait la config longue (pas de copier-coller fiable côté console Proxmox).

### Récap — VLANs pfSense opérationnels

| Interface pfSense | Réseau | IP | DHCP |
| :---- | :---- | :---- | :---- |
| LAN (vtnet1 natif) | 192.168.2.0/24 | 192.168.2.1 | inchangé, non utilisé pour le lab |
| ADMIN (VLAN 10\) | 10.10.10.0/24 | 10.10.10.1 | activé, range 10.10.10.100-200 |
| CIBLES (VLAN 20\) | 10.10.20.0/24 | 10.10.20.1 | activé, range 10.10.20.100-200 |
| ATTAQUANT (VLAN 30\) | 10.10.30.0/24 | 10.10.30.1 | **pas de DHCP** — Kali reste en IP statique |

#### Captures d'écran

**VLANs créés** (*Interfaces \> VLANs*) — les 3 taggés sur `vtnet1 (lan)` :

![VLANs créés]()

**Interface Assignments** (*Interfaces \> Interface Assignments*) — LAN natif conservé, VLANs 10/20/30 assignés et renommés :

![Interface Assignments]()

**DHCP activé sur ADMIN** (*Services \> DHCP Server \> ADMIN*, plage 10.10.10.100-200) :

![DHCP ADMIN activé]()

**DHCP activé sur CIBLES** (*Services \> DHCP Server \> CIBLES*, plage 10.10.20.100-200 — coquille `10.1020.100` corrigée en `10.10.20.100` au passage) :

![DHCP CIBLES activé]()

## Jalon — Agents enrôlés

Statut vérifié via `agent_control -l` côté manager et Endpoint security \> Endpoints côté dashboard :

| Agent | ID | Statut | Détail |
| :---- | :---- | :---- | :---- |
| `win-server-01` | 001 | **Active** | Sysmon déployé via GPO (`GPO-Deploy-Sysmon`), canal branché dans `ossec.conf` — voir Jalon GPO Sysmon. Repasse en `Disconnected` si la VM est éteinte pour contrainte RAM (comportement normal) |
| `win-11-01` | 002 | **Active** | Connectivité 1514/1515 validée via `Test-NetConnection` avant install ; ruleset SCA `cis_win11_enterprise.yml` chargé correctement |
| `debian-13-01` | 003 | **Active** | IP fixée en statique (10.10.20.30) avant enrôlement ; installé en version épinglée 4.9.0-1 suite à l'Incident 9 |

## Jalon — Sysmon installé sur Win-11 (première cible Windows)

Objectif : capturer des événements détaillés (création de process, connexions réseau, injections mémoire...) que les journaux Windows natifs ne loggent pas, pour alimenter Wazuh en données exploitables côté détection MITRE ATT\&CK.

**Récupération des fichiers nécessaires** (`Sysmon.zip` \+ config `sysmonconfig.xml` de SwiftOnSecurity, référence standard du milieu) :

New-Item \-Path "C:\\Temp" \-ItemType Directory \-Force

Invoke-WebRequest \-Uri "https://download.sysinternals.com/files/Sysmon.zip" \-OutFile "C:\\Temp\\Sysmon.zip"

Expand-Archive \-Path "C:\\Temp\\Sysmon.zip" \-DestinationPath "C:\\Temp\\Sysmon"

Invoke-WebRequest \-Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" \-OutFile "C:\\Temp\\sysmonconfig.xml"

### Incident 13 — Faux "404" GitHub causé par une erreur de casse dans l'URL

Symptôme : `Invoke-WebRequest` échouait avec `404: Not Found` sur l'URL du fichier de config, alors que l'adresse est correcte et accessible depuis l'extérieur.

**Diagnostic mené (par élimination) :**

\# Le fichier téléchargé faisait 14 octets au lieu de plusieurs centaines de Ko

Get-Item C:\\Temp\\sysmonconfig.xml | Select-Object Name, Length

Get-Content C:\\Temp\\sysmonconfig.xml

\# → contenu réel : "404: Not Found" (le message d'erreur avait été sauvegardé à la place du fichier)

\# Piste écartée : blocage réseau/pfSense

Resolve-DnsName raw.githubusercontent.com          \# résolution DNS correcte

Invoke-WebRequest \-Uri "https://www.google.com" \-UseBasicParsing | Select-Object StatusCode   \# 200 OK, donc pas de coupure internet générale

Vérification côté pfSense (*Firewall \> Normal View*, filtre sur l'IP de Win-11 \+ interface `CIBLES`, case *Block* cochée) : **0 entrée bloquée** → écarte définitivement la piste d'un filtrage pare-feu.

**Cause racine :** l'URL avait été tapée avec une casse différente de celle du dépôt réel (`Sysmon-config` et `Sysmonconfig-export.xml` au lieu de `sysmon-config` et `sysmonconfig-export.xml`). GitHub étant sensible à la casse dans ses chemins, l'adresse pointait vers un fichier inexistant — d'où le vrai `404` renvoyé par GitHub, pas un blocage.

**Fix :** reprendre l'URL en respectant exactement la casse du dépôt :

Invoke-WebRequest \-Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" \-OutFile "C:\\Temp\\sysmonconfig.xml"

\# → fichier de 123 257 octets, contenu valide cette fois

**Leçons retenues :**

- Un code `404` n'est pas toujours un vrai "fichier absent" — ça peut être une erreur de frappe dans le chemin, en particulier sur des plateformes sensibles à la casse comme GitHub.  
- Toujours vérifier la **taille** du fichier téléchargé avant de l'utiliser (`Get-Item ... | Select-Object Length`) — un téléchargement "réussi" en apparence peut en réalité avoir sauvegardé une page d'erreur au lieu du contenu attendu.  
- Méthode de diagnostic utile face à un blocage suspecté : tester un site de référence connu pour fonctionner (ici Google) en parallèle du site qui échoue — si le site de référence passe et pas l'autre, ça oriente vers un problème spécifique à la cible plutôt qu'une coupure réseau générale. Mais avant de conclure à un blocage pare-feu, vérifier directement les logs du pare-feu (ici pfSense, filtré par IP source \+ interface) plutôt que de deviner.

### Installation et validation sur Win-11

C:\\Temp\\Sysmon\\Sysmon.exe \-accepteula \-i C:\\Temp\\sysmonconfig.xml

→ `Configuration file validated`, `SysmonDrv started`, `Sysmon started`.

⚠️ Le service s'installe sous le nom **`Sysmon`** (pas `Sysmon64`) car l'exécutable `Sysmon.exe` (32/64 bits universel) a été utilisé plutôt que `Sysmon64.exe` — à retenir pour toute commande `Get-Service`/`Restart-Service` future.

Vérification :

Get-Service | Where-Object {$\_.Name \-like "Sysmon\*"}   \# Status: Running

Get-WinEvent \-LogName "Microsoft-Windows-Sysmon/Operational" \-MaxEvents 5

\# → events réels capturés, dont un Event ID 8 (CreateRemoteThread detected)

### Intégration à l'agent Wazuh

Ajout du canal Sysmon dans `ossec.conf` de l'agent Win-11 (`C:\Program Files (x86)\ossec-agent\ossec.conf`, juste avant `</ossec_config>`) :

\<localfile\>

  \<location\>Microsoft-Windows-Sysmon/Operational\</location\>

  \<log\_format\>eventchannel\</log\_format\>

\</localfile\>

⚠️ Coquille rencontrée au passage : balise ouvrante tapée `<localfule>` (au lieu de `<localfile>`) — balises ouvrante/fermante non identiques, aurait cassé la lecture du fichier XML par l'agent (même symptôme que l'Incident 11 côté manager). Repérée et corrigée avant redémarrage du service.

Restart-Service \-Name WazuhSvc

Vérification côté manager :

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/agent\_control \-l

\# → win-11-01 repasse Active

**Prochaine étape :** déployer Sysmon sur Win-Server2022 (DC) via GPO, pour automatiser l'installation sur tout futur poste du domaine plutôt que de répéter l'installation manuelle.

## Jalon — Sysmon déployé via GPO sur Win-Server2022 (DC)

Objectif : automatiser l'installation de Sysmon sur tout poste Windows du domaine au démarrage, sans intervention manuelle (contrairement à l'install à la main faite sur Win-11).

### Dépôt des fichiers dans SYSVOL

`SYSVOL` est répliqué automatiquement (DFSR) vers tous les DC — bon emplacement pour un déploiement fiable.

$SysvolScripts \= "C:\\Windows\\SYSVOL\\domain\\scripts\\sysmon"

New-Item \-Path $SysvolScripts \-ItemType Directory \-Force

Copy-Item "C:\\Temp\\Sysmon\\Sysmon64.exe" \-Destination $SysvolScripts

Copy-Item "C:\\Temp\\sysmonconfig.xml" \-Destination $SysvolScripts

Fichiers déposés : `Sysmon64.exe` (3 250 120 octets) et `sysmonconfig.xml` (123 257 octets, config SwiftOnSecurity — mêmes fichiers que sur Win-11).

### Script de déploiement idempotent (`Deploy-Sysmon.ps1`)

Écrit directement dans SYSVOL via here-string (`@' ... '@ | Set-Content`) pour éviter tout risque de désordre d'exécution lors du collage.

$SysvolPath   \= "\\\\IT.LOCAL\\SYSVOL\\IT.LOCAL\\scripts\\sysmon"

$SysmonExe    \= "$SysvolPath\\Sysmon64.exe"

$ConfigFile   \= "$SysvolPath\\sysmonconfig.xml"

$LogFile      \= "C:\\Windows\\Temp\\Deploy-Sysmon.log"

function Write-Log {

    param(\[string\]$Message)

    $timestamp \= Get-Date \-Format "yyyy-MM-dd HH:mm:ss"

    "$timestamp \- $Message" | Out-File \-FilePath $LogFile \-Append \-Encoding UTF8

}

try {

    $service \= Get-Service \-Name "Sysmon64" \-ErrorAction SilentlyContinue

    if ($null \-eq $service) {

        Write-Log "Sysmon non installe \- installation en cours"

        if (-not (Test-Path $SysmonExe) \-or \-not (Test-Path $ConfigFile)) {

            Write-Log "ERREUR : fichiers introuvables sur $SysvolPath"

            exit 1

        }

        Start-Process \-FilePath $SysmonExe \-ArgumentList "-accepteula \-i \`"$ConfigFile\`"" \-Wait \-NoNewWindow

        Write-Log "Installation terminee"

    }

    else {

        Write-Log "Sysmon deja installe (statut: $($service.Status))"

        if ($service.Status \-ne "Running") {

            Start-Service \-Name "Sysmon64"

            Write-Log "Service relance"

        }

    }

}

catch {

    Write-Log "ERREUR : $($\_.Exception.Message)"

    exit 1

}

Logique volontaire :

- **Idempotent** — vérifie le service avant d'agir, pas de réinstall à chaque redémarrage.  
- **Log local** (`C:\Windows\Temp`) plutôt que sur SYSVOL — évite l'écriture concurrente depuis plusieurs postes sur un partage réseau.

Nom de domaine confirmé via `$env:USERDNSDOMAIN` → `IT.LOCAL`.

### Configuration de la GPO (`GPO-Deploy-Sysmon`)

Créée et liée sur l'OU **Domain Controllers** (test initial sur le DC seul, avant extension à d'autres OU) :

1. `Computer Configuration → Policies → Windows Settings → Scripts (Startup/Shutdown) → Startup` → onglet **Scripts PowerShell** (pas l'onglet "Scripts" classique) → script ajouté :  
     
   \\\\IT.LOCAL\\SYSVOL\\IT.LOCAL\\scripts\\sysmon\\Deploy-Sysmon.ps1  
     
2. `Computer Configuration → Policies → Administrative Templates → Windows Components → Windows PowerShell → Turn on Script Execution` → **Enabled**, stratégie **Autoriser tous les scripts** (sans ça, la stratégie `Restricted` par défaut bloque le script au démarrage).  
3. `gpupdate /force` puis `Restart-Computer` — le script Startup ne se déclenche qu'au **reboot**, pas au simple refresh GPO.

### Validation post-reboot

Get-Service Sysmon64

\# → Running

Get-Content C:\\Windows\\Temp\\Deploy-Sysmon.log

\# 2026-08-08 16:07:40 \- Sysmon non installe \- installation en cours

\# 2026-08-08 16:07:47 \- Installation terminee

\# 2026-08-08 16:30:27 \- Sysmon deja installe (statut: Running)   ← confirme l'idempotence

Get-WinEvent \-LogName "Microsoft-Windows-Sysmon/Operational" \-MaxEvents 5

\# → events réels (Process Create, File created)

### Intégration à l'agent Wazuh

Ajout du canal Sysmon dans `ossec.conf` de l'agent Win-Server2022, juste avant `</ossec_config>` (même bloc que sur Win-11) :

\<localfile\>

  \<location\>Microsoft-Windows-Sysmon/Operational\</location\>

  \<log\_format\>eventchannel\</log\_format\>

\</localfile\>

Restart-Service \-Name WazuhSvc

Vérification côté manager (SSH sur `10.10.10.10`, pas depuis le DC — `docker` n'existe pas sous PowerShell) :

docker exec \-it single-node-wazuh.manager-1 /var/ossec/bin/agent\_control \-l

ID: 001, Name: win-server-01, IP: any, Active

→ boucle **GPO → Sysmon → agent Wazuh** complète et validée sur le DC.

### Incident 14 — Commandes collées en bloc exécutées dans le désordre

Symptôme : `Expand-Archive` a échoué avec `Le chemin d'accès C:\Temp\Sysmon.zip n'existe pas` alors que la commande de téléchargement précédente semblait correcte.

**Cause racine :** trois commandes collées d'un coup dans le terminal. Le téléchargement (`Invoke-WebRequest`, opération réseau qui prend du temps) n'avait pas fini que la ligne suivante (`Expand-Archive`) s'était déjà lancée sur un fichier pas encore complet/présent.

**Fix / bonne pratique retenue :** envoyer les commandes **une par une** quand l'une d'elles dépend du résultat de la précédente (téléchargement, installation, etc.) — attendre le retour au prompt avant d'envoyer la suivante. Un here-string (`@' ... '@`) reste sûr à coller en bloc car il est traité comme du texte brut, pas comme des commandes séquentielles.

### Incident 15 — Édition directe d'un fichier via chemin non guillemeté

Symptôme : `C:\Program Files (x86)\ossec-agent\ossec.conf` tapé seul comme commande → `CommandNotFoundException`, PowerShell découpe le chemin aux espaces (`C:\Program`, `Files`, `(x86)`...) et essaie de les exécuter comme des commandes séparées.

**Fix :** ouvrir le fichier via un programme, avec le chemin entre guillemets :

notepad "C:\\Program Files (x86)\\ossec-agent\\ossec.conf"

**Leçon retenue :** tout chemin contenant un espace doit systématiquement être entre guillemets en PowerShell, que ce soit en argument d'une cmdlet ou en ouverture directe.

### Incident 16 — Règle firewall ATTAQUANT bloque aussi le pare-feu lui-même

Symptôme : `ping 10.10.30.1` (gateway pfSense côté ATTAQUANT) échoue à 100% depuis Kali, alors que l'interface ATTAQUANT est up côté pfSense et que Kali a bien son IP statique.

**Cause racine :** la règle anti-mouvement-latéral déjà en place (`ATTAQUANT subnets → ATTAQUANT subnets`, Block) matche aussi les paquets à destination de la gateway elle-même — `10.10.30.1` fait partie du subnet `10.10.30.0/24`. Premier match gagnant sur pfSense : la règle bloque avant même d'évaluer les règles suivantes.

**Fix :** ajouter une règle explicite, placée **au-dessus** de la règle de blocage, qui autorise le trafic vers le pare-feu lui-même :

Action      : Pass

Protocol    : ICMP (ou Any)

Source      : ATTAQUANT subnets

Destination : This Firewall (self)

La colonne **États** des règles (`0/14 KiB` avec croix rouge) est un bon réflexe de diagnostic sur pfSense : elle montre concrètement quelle règle a bloqué le trafic testé.

**Leçon retenue :** une règle "bloquer subnet vers lui-même" bloque aussi le pare-feu lui-même si son IP appartient à ce subnet — prévoir une règle d'exception explicite pour `This Firewall (self)` dès la conception de ce type de règle anti-lateral-movement.

### Incident 17 — Récidive Incident 6 : bridge `vmbr0` au lieu de `vmbr1` sur Win-Server2022

Symptôme : `ping 10.10.20.10` (Win-Server2022) échoue à 100% depuis Kali, alors que la gateway CIBLES (`10.10.20.1`) répond parfaitement — donc le routage pfSense fonctionne, le problème est localisé entre pfSense et la VM.

**Diagnostic :** Proxmox → VM 200 (Win-Server2022) → Hardware → Network Device : `bridge=vmbr0` au lieu de `vmbr1` (le VLAN Tag `20` était correct, seul le bridge était faux) — exactement le schéma de l'Incident 6, revenu sur cette VM après une modification ou une recréation antérieure.

**Fix :**

Proxmox → VM 200 → Hardware → Network Device (net0) → Edit

Bridge : vmbr0 → vmbr1

Un changement de bridge sur une VM déjà démarrée ne s'applique pas toujours à chaud — **redémarrer la VM** pour que le changement soit pris en compte au niveau de l'hyperviseur.

**Leçon retenue :** avant tout diagnostic réseau approfondi (règles firewall, routage), vérifier d'abord le plus basique — le bridge Proxmox de la VM concernée — surtout si une seule des deux cibles CIBLES a un souci alors que l'autre fonctionne.

## Premier scénario d'attaque exécuté — T1110 Brute Force

Scénario du tableau MITRE ATT\&CK ci-dessus, mené à bien de bout en bout contre Win-Server2022 (`10.10.20.10`) depuis Kali (`10.10.30.10`).

**Prérequis réglés avant l'attaque :**

- Pare-feu Windows entrant SMB désactivé par défaut sur Win-11/Win-Server2022 — activé via :  
    
  Enable-NetFirewallRule \-DisplayGroup "Partage de fichiers et d'imprimantes"  
    
- `crackmapexec` absent de Kali de base — installé via `apt install -y crackmapexec` (règle firewall ATTAQUANT→Any temporaire ajoutée le temps de l'install, puis retirée aussitôt après pour ne pas casser l'isolation du VLAN attaquant).

**Attaque lancée :**

echo \-e "password123\\nadmin123\\nLetMeIn1\\nWelcome1" \> /tmp/wordlist.txt

crackmapexec smb 10.10.20.10 \-u admin \-p /tmp/wordlist.txt

Résultat : `STATUS_LOGON_FAILURE` — comportement attendu (wordlist volontairement bidon, l'objectif est de générer du bruit détectable, pas de casser un vrai mot de passe).

**Détection confirmée côté Wazuh** (Dashboard → Threat Hunting → Events, filtre `rule.level >= 5`) :

- `rule.id: 60122`, niveau 5, description *"Logon Failure \- Unknown user or bad password"*  
- Champs JSON confirmant l'attaque : `data.win.eventdata.ipAddress: 10.10.30.10` (Kali), `targetUserName: admin`, `authenticationPackageName: NTLM`  
- Pas de tag MITRE natif sur cette règle par défaut — corrigé ensuite avec une règle custom (section suivante)

### Ajout d'un tag MITRE ATT\&CK custom (règle 100002\)

Le ruleset Wazuh de base ne mappe pas systématiquement chaque règle à un identifiant MITRE. Ajout d'une règle custom qui hérite de `60122` et ajoute le tag `T1110` :

docker exec \-i single-node-wazuh.manager-1 sh \-c 'cat \> /var/ossec/etc/rules/local\_rules.xml' \<\< 'EOF'

\<\!-- Local rules \--\>

\<group name="local,syslog,sshd,"\>

  \<rule id="100001" level="5"\>

    \<if\_sid\>5716\</if\_sid\>

    \<srcip\>1.1.1.1\</srcip\>

    \<description\>sshd: authentication failed from IP 1.1.1.1.\</description\>

    \<group\>authentication\_failed,pci\_dss\_10.2.4,pci\_dss\_10.2.5,\</group\>

  \</rule\>

  \<rule id="100002" level="5"\>

    \<if\_sid\>60122\</if\_sid\>

    \<description\>Windows Logon Failure \- Brute Force attempt detected (T1110)\</description\>

    \<mitre\>

      \<id\>T1110\</id\>

    \</mitre\>

    \<group\>authentication\_failed,attack,\</group\>

  \</rule\>

\</group\>

EOF

⚠️ Pas de `nano`/éditeur dans le conteneur manager — édition directe via `docker exec -i ... cat > fichier << EOF`, en un seul bloc, depuis le host.

Validation syntaxe avant redémarrage (évite de casser le manager sur une erreur XML) :

docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest   \# Ctrl+C pour sortir si aucune erreur au chargement

docker restart single-node-wazuh.manager-1

**Validation en conditions réelles :** re-attaque CrackMapExec identique → `rule.id: 100002` bien déclenché dans le dashboard (niveau 5, description *"Windows Logon Failure \- Brute F..."*). Boucle complète confirmée : **Kali → Win-Server2022 → règle Wazuh 60122 → règle custom 100002 → tag MITRE T1110 visible dans le dashboard.**

### Incident 18 — 3e récidive Incident 8/10 : `/srv` saturé à 96%, ECONNREFUSED sur l'API Wazuh

Symptôme : dashboard affiche `AxiosError: Error getting the authorization token: connect ECONNREFUSED 172.19.0.4:55000` — l'API Wazuh (port 55000, côté manager) injoignable depuis le dashboard.

**Diagnostic :**

docker ps \-a   \# les 3 conteneurs "Up" mais depuis seulement \~14 min (redémarrage récent, pas depuis le déploiement)

df \-h /srv     \# 96% utilisé, 2 Go dispo sur 50 Go

Recherche du coupable via `ncdu` (plus fiable que `du` sur ce système, qui retournait des résultats vides par intermittence) :

ncdu /srv/docker-data/volumes/single-node\_wazuh\_queue/\_data

→ `vd_updater` : 29,7 Go, sous-dossier `tmp/contents` : même signature que l'Incident 8 (fichiers `api_file.json` du Vulnerability Detector jamais nettoyés).

**Fix immédiat :**

rm \-rf /srv/docker-data/volumes/single-node\_wazuh\_queue/\_data/vd\_updater/tmp/contents/\*

df \-h /srv   \# repasse à 33%, 32 Go dispo

docker restart single-node-wazuh.manager-1

**Fix permanent — cron de nettoyage préventif** (purge quotidienne avant que le dossier ne regrossisse) :

crontab \-e

\# ajouter :

0 3 \* \* \* find /srv/docker-data/volumes/single-node\_wazuh\_queue/\_data/vd\_updater/tmp/contents \-type f \-mtime \+2 \-delete

**Leçon retenue :** 3e occurrence du même problème malgré la désactivation du Vulnerability Detector à l'Incident 10 — vérifier si le module s'est réactivé (mise à jour d'image, reset de config) ou si un autre mécanisme régénère `tmp/contents`. Le cron de purge quotidienne est un filet de sécurité, pas un fix de la cause racine — à surveiller si l'incident revient une 4e fois.

## Prochaines étapes (backlog)

- [x] Config VLANs pfSense (interfaces, DHCP) — fait  
- [x] Règles firewall "Pass any" temporaires sur ADMIN et CIBLES — fait, à resserrer plus tard  
- [x] Corriger bridge-vlan-aware sur vmbr0 ET vmbr1 — fait  
- [x] Rebrancher les VMs sur vmbr1 (pas vmbr0) avec le bon tag — fait pour toutes les VMs du lab  
- [x] Installer Docker \+ déployer la stack Wazuh sur la VM 103 — **fait, Wazuh opérationnel**  
- [x] IP statique Wazuh Manager fixée (10.10.10.10) — fait  
- [x] Enrôler l'agent Wazuh sur Win-Server2022 (10.10.20.10) — fait  
- [x] Enrôler l'agent Wazuh sur Win-11 (10.10.20.20) — **fait, Active** (remplace Win-10 initialement prévu)  
- [x] Enrôler l'agent Wazuh sur Debian-13 (10.10.20.30) — **fait, Active**, IP fixée en statique  
- [x] Règles de firewall définitives pfSense (segmentation Kali ↔ SOC ↔ Cibles) — **fait**, testée depuis Win-11 (port 1514 OK, ping vers ATTAQUANT en cours de validation)  
- [x] Install Sysmon sur Win-11 — **fait** (voir Jalon Sysmon), branché sur Wazuh via canal `ossec.conf`  
- [x] Déployer Sysmon sur Win-Server2022 (DC) via GPO — **fait** (voir Jalon GPO Sysmon), agent `win-server-01` Active, canal Sysmon branché dans Wazuh  
- [ ] Étendre la GPO `GPO-Deploy-Sysmon` à l'OU couvrant les futurs postes du domaine (actuellement liée à Domain Controllers seulement, testée sur le DC)  
- [x] Premier scénario d'attaque \+ vérification détection — **fait** (T1110 Brute Force, voir section dédiée), avec bonus règle Wazuh custom \+ tag MITRE T1110 ajouté  
- [ ] Scénarios suivants : T1003 (Mimikatz), T1021.002 (psexec), T1547.001 (persistence registre)  
- [ ] Règle Sigma custom pour une technique non couverte par défaut  
- [ ] Intégration docker-01 (GitLab CE \+ Trivy) — phase ultérieure  
- [ ] Extension cloud : VPN site-to-site pfSense ↔ Azure VNet  
- [x] Surveiller régulièrement `/srv` (df \-h) et le dossier `queue/vd_updater/tmp` côté manager — **traité en Incident 10** : Vulnerability Detector désactivé définitivement (`<enabled>no</enabled>`), source du problème éliminée plutôt que surveillée  
- [ ] Garder en tête le mismatch de version manager/agent (Incident 9\) pour toute future VM ajoutée au lab — toujours épingler `wazuh-agent=4.9.0-1`

