# Ce qui sort de votre machine

*← retour au [README](../README.fr.md)*

## Par défaut, rien

Une analyse lit des fichiers et écrit un rapport. Elle n'ouvre aucune connexion
tant que la déclaration ne nomme pas d'hôtes à sonder, et le rapport qu'elle écrit
ne charge rien quand on l'ouvre. Tout le reste de cette page n'arrive que parce
qu'une commande ou une option l'a demandé, et chaque section dit laquelle, ce qui
part, vers qui et quand.

La liste a été établie en lisant, dans `src/` et `bin/sablier`, chaque appel
capable d'ouvrir une socket, de faire une requête HTTP ou de lancer un conteneur,
sur la version 0.18.1. L'interrupteur qui refuse tout cela, et les raisons pour
lesquelles un site fermé en veut un, sont dans [airgap.md](airgap.md) (en anglais).

| commande ou option | va vers | ce qui part |
|---|---|---|
| `probe`, hôtes `probe` déclarés | les hôtes que vous avez nommés | des ouvertures de protocole et des poignées de main TLS ou SSH |
| cibles `mx://` | votre résolveur DNS, le serveur web `mta-sts` du domaine | des questions DNS sur le domaine, une requête HTTPS |
| `--timestamp=<url>` | l'autorité que vous avez nommée | une empreinte SHA-256 et un nonce |
| `--anchor`, `anchor <fichier>` | les calendriers OpenTimestamps | une empreinte de l'empreinte et un nonce aléatoire |
| `verify`, `anchor` sur une preuve | calendriers, explorateurs de blocs ou votre propre nœud | un engagement, une hauteur de bloc |
| `advisories` | Docker Hub, les registres de la base de Trivy, Maven Central | une image, des téléchargements de base, les appels propres à Trivy |
| `check-declaration <hôte>` | l'hôte que vous avez nommé, votre résolveur DNS | deux requêtes HTTPS pour sa déclaration, une question TXT |
| `serve` | personne | il écoute ; il n'appelle pas |

Sablier lui-même n'a ni télémétrie, ni vérification de mise à jour, ni remontée
d'erreurs, et ne télécharge aucune dépendance : son `composer.json` demande PHP et
trois de ses extensions, rien d'autre. Le seul outil qu'il emprunte, Trivy dans
`advisories`, est une autre affaire, dite dans sa section plus bas.

## Commande par commande

### `probe`, et les hôtes qu'une déclaration nomme

`sablier probe <cible>` se connecte à cette cible. `sablier scan` fait de même
pour chaque entrée de la liste `probe` de la déclaration, sauf avec `--no-probe`
ou `--airgap`.

Pour chaque hôte, après la résolution DNS habituelle de son nom :

- **une poignée de main TLS**, avec le nom de l'hôte en SNI, pour lire le
  protocole, la suite de chiffrement, le certificat et sa chaîne. Le certificat
  est lu, pas cru : rien n'est vérifié et rien n'est authentifié ;
- **une poignée de main de plus par version de TLS**, de 1.0 à 1.3, pour voir
  celles que le serveur accepte encore ;
- **une poignée de main faite par le binaire `openssl`** (`s_client`), s'il est
  installé, parce que PHP ne donne pas le groupe d'échange de clés négocié.

Pour un service qui passe en TLS après une ouverture en clair, l'ouverture du
protocole vient d'abord : `EHLO sablier.local` puis `STARTTLS` pour SMTP,
`STARTTLS` pour IMAP, `STLS` pour POP3, la demande SSL de PostgreSQL et celle de
MySQL, la requête étendue StartTLS de LDAP. Aucun identifiant, aucune requête,
aucun message : la session s'arrête dès que la poignée de main a dit ce qu'elle
avait à dire. La poignée de main d'`openssl` salue un serveur SMTP avec le nom par
défaut d'OpenSSL.

Un hôte `ssh://`, ou toute cible sur le port 22, reçoit une connexion TCP, la
ligne `SSH-2.0-Sablier`, et est quitté dès qu'il a envoyé sa bannière et sa liste
d'algorithmes. Aucune clé n'est proposée, aucune connexion n'est tentée, mais le
nom apparaîtra dans les journaux du serveur.

### Les cibles `mx://`

`mx://example.org` désigne tous les serveurs qui reçoivent le courrier du
domaine : on commence donc par interroger le domaine avant toute connexion. Par
le résolveur de la machine :

- les enregistrements **MX** du domaine, puis chaque serveur de courrier est sondé
  sur le port 25 comme ci-dessus ;
- l'enregistrement **TXT** `_dmarc.<domaine>`, et pour chaque adresse de rapports
  DMARC située dans une autre organisation, `<domaine>._report._dmarc.<ce
  domaine>`, pour savoir s'il accepte ces rapports ;
- les enregistrements **TXT** `_mta-sts.<domaine>` et `_smtp._tls.<domaine>`
  (TLS-RPT) ;
- l'enregistrement **TLSA** `_25._tcp.<serveur de courrier>` pour chaque serveur.
  PHP ne sait pas demander ce type : la question est écrite à la main et envoyée
  en UDP sur le port 53, ou en TCP si la réponse est tronquée, au premier
  `nameserver` de `/etc/resolv.conf`, en lui demandant s'il a validé DNSSEC.

Quand `_mta-sts` annonce une politique, une requête HTTPS suit :
`https://mta-sts.<domaine>/.well-known/mta-sts.txt`, certificat vérifié, sans
suivre de redirection et en lisant 64 Kio au plus, comme la RFC 8461 l'exige de
tout expéditeur.

Ce sont des données publiques sur le domaine. Ce que le résolveur et les
serveurs DNS du domaine apprennent, c'est que quelqu'un, depuis votre adresse,
est allé voir.

### `--timestamp=<url>`

Sur `scan`, `judge` et `seal`. **Il n'y a pas d'autorité par défaut** : l'option
ne fait rien sans URL, parce que le choix de qui atteste vos dates vous
appartient, dans une juridiction que vous choisissez.

Chaque autorité nommée reçoit un POST HTTP, `application/timestamp-query` : une
requête RFC 3161 construite par `openssl ts -query`, qui contient **l'empreinte
SHA-256 des constats**, un nonce aléatoire et la demande que l'autorité joigne son
certificat. Jamais le rapport, un nom de fichier, ni rien dont on pourrait
remonter depuis l'empreinte. Une autorité qui a déjà donné un jeton pour cette
empreinte exacte n'est pas redemandée : la date la plus ancienne est celle qui
vaut d'être gardée.

### `--anchor`, et `anchor <fichier>`

Sur `scan`, `judge` et `seal`, `--anchor=opentimestamps` désigne les quatre
calendriers publics qu'utilise le client officiel :

- `https://a.pool.opentimestamps.org`
- `https://b.pool.opentimestamps.org`
- `https://a.pool.eternitywall.com`
- `https://ots.btc.catallaxy.com`

ou bien les URL de calendriers que vous donnez à la place. `sablier anchor
<fichier>` prend ces quatre-là quand aucun n'est nommé, et ancre l'empreinte
SHA-256 de ce fichier.

Chaque calendrier reçoit un POST HTTP sur `/digest` de **32 octets : le SHA-256 de
l'empreinte suivie de 16 octets aléatoires**. L'empreinte elle-même est imprimée
dans un rapport qui peut être public ; envoyée telle quelle, elle permettrait aux
journaux d'un calendrier de relier ce rapport à l'adresse qui l'a soumise. La
requête porte `User-Agent: sablier/<version>`.

Quand une preuve de la même empreinte se trouve déjà à côté du rapport, rien de
nouveau n'est soumis : la preuve est complétée, comme dans la section suivante.

### `verify` et `anchor`, sur une preuve

Une preuve encore en attente nomme les calendriers qui la détiennent. `verify`
(quand un `.ots` est posé à côté de la signature), `anchor <preuve.ots>`, et un
nouveau passage de `--anchor` sur une preuve existante leur demandent la suite :
un GET HTTP de `/timestamp/<engagement>`, où l'engagement est la valeur remise à
ce calendrier lors de la soumission, hachée plus avant. Il n'apprend au
calendrier rien qu'il n'avait déjà.

L'adresse vient d'un fichier qui peut venir de n'importe où ; elle n'est donc
suivie qu'en https, vers un hôte sous `calendar.opentimestamps.org`,
`calendar.eternitywall.com` ou `calendar.catallaxy.com`, ou vers un calendrier
nommé sur la ligne de commande (`--calendar-url=` pour `verify` et `anchor`).
Toute autre adresse est signalée et n'est pas contactée.

Une preuve qui a atteint un bloc est vérifiée contre l'en-tête de ce bloc.
L'en-tête est récupéré, **pour chaque hauteur de bloc de la preuve**, auprès de
deux explorateurs tenus par des sociétés différentes :

- `https://blockstream.info/api` : `/block-height/<hauteur>`, puis
  `/block/<hash>/header` ;
- `https://mempool.space/api` : les deux mêmes requêtes ;
- et, seulement quand les deux ne sont pas d'accord, `/blocks/tip/height` auprès
  du premier, pour distinguer un bloc récent d'une contradiction.

Les requêtes portent `User-Agent: sablier`. Ce qu'elles révèlent est une hauteur
de bloc, qui est publique ; la seule chose apprise est que quelqu'un détient une
preuve ancrée là. Un en-tête fourni à la main avec `--block-header=` est tout de
même comparé aux explorateurs quand le réseau est permis.

Avec `SABLIER_BITCOIN_RPC` pointé sur votre propre nœud
(`http://utilisateur:motdepasse@hôte:8332`), les explorateurs ne sont pas
interrogés : le nœud reçoit `getblockhash` et `getblockheader`, avec les
identifiants dans un en-tête `Authorization`. Sous `--airgap`, ni l'un ni l'autre
n'est interrogé, et seuls les en-têtes fournis à la main servent.

### `advisories`

`sablier advisories <chemin>` est la seule commande qui lance un conteneur, et la
seule qui envoie quoi que ce soit au sujet des dépendances de votre projet. Elle
lance, par `docker` :

```
aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
```

ou l'image nommée par `SABLIER_TRIVY_IMAGE`, avec votre projet monté en lecture
seule et `~/.cache/trivy` comme cache. Ensuite :

- **l'image est récupérée** sur Docker Hub, la première fois seulement ;
- **Trivy télécharge sa base de vulnérabilités** depuis
  `mirror.gcr.io/aquasec/trivy-db`, ou `ghcr.io/aquasecurity/trivy-db` si le
  premier ne répond pas, et de nouveau quand la copie en cache est périmée ; un
  projet qui contient des fichiers `.jar` reçoit aussi la base Java, depuis
  `mirror.gcr.io/aquasec/trivy-java-db` ou `ghcr.io/aquasecurity/trivy-java-db` ;
- **pour un projet Maven**, Trivy va chercher les `pom.xml` des dépendances et des
  parents sur Maven Central (`repo.maven.apache.org`) pour résoudre l'arbre, ce
  qui envoie leurs coordonnées. Les autres écosystèmes sont comparés à la base
  téléchargée, dans le conteneur ;
- **rien vers `check.trivy.dev`** : livré à lui-même, Trivy lui demande ses avis
  de version et Aqua recueille par ce biais des données d'usage anonymes (un
  identifiant, le système d'exploitation, l'architecture, la commande et ses
  options). Sablier le lance avec `--skip-version-check` et `--disable-telemetry` :
  ni l'un ni l'autre n'a lieu.

Sablier ne passe pas `--offline-scan` : il arrêterait les requêtes Maven, au prix de
la résolution de l'arbre d'un projet Maven. Un site qui ne veut aucune requête peut
pointer `SABLIER_TRIVY_IMAGE`
vers son propre miroir, ou collecter le fichier sur une machine autorisée à sortir
et le rapporter : `scan --advisories=<fichier>` le lit et n'envoie rien.

### `serve`

Le serveur d'entretien écoute sur `127.0.0.1:8765` par défaut et n'appelle
personne. Il demande au bureau d'ouvrir l'adresse locale dans votre navigateur, et
les pages qu'il sert ne chargent rien d'ailleurs. `--host`, `--expose` et
`--public` élargissent qui peut l'atteindre, avec un jeton dans l'adresse ; chaque
nouvelle analyse qu'il lance se fait avec `--no-probe`.

## Tout couper

- `--airgap`, ou `SABLIER_AIRGAP=1` pour tout un site, refuse `probe`,
  `advisories`, `--timestamp`, `--anchor` et `anchor <fichier>` ; saute les hôtes
  déclarés d'une analyse en le disant dans les angles morts ; et laisse `verify`
  et `anchor` vérifier une preuve à partir des seuls fichiers.
  [airgap.md](airgap.md) donne les messages et les commandes pour le vérifier.
- `--no-probe` saute les hôtes déclarés le temps d'une analyse.
- `SABLIER_BITCOIN_RPC` remplace les explorateurs par votre nœud, et
  `--block-header=` par un en-tête que vous avez copié vous-même.

Les rapports contiennent des liens vers les références qu'ils citent et vers le
suivi des tickets. Un navigateur ne les suit pas pour afficher la page ; un
lecteur qui clique sur l'un d'eux sort.

## Vérifier cette page

La suite de tests échoue le jour où un fichier hors de la sonde ouvre une socket :

```sh
grep -rlE "stream_socket_client|fsockopen|socket_create|curl_init" src/ bin/sablier
```

Ce grep ne voit pas une requête HTTP dont l'URL est une variable ; les deux
endroits qui en font sont donc nommés ici : `src/Timestamp.php` et
`src/Ots/Http.php`, tous deux derrière les options ci-dessus. Le seul conteneur
est lancé dans `bin/sablier`, par `advisories`, via `src/Docker.php`. Là où le
noyau le permet, la suite lance aussi une analyse complète avec la pile réseau
retirée (`unshare -rn`) et compare le rapport.
