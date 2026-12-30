# Sécurité

LilOS est un système d'exploitation pédagogique. Il n'a pas été audité et ne doit pas protéger de données réelles.

## Modèle de menace

- **Entrée distante** : le réseau (ARP, IPv4, ICMP, UDP, DNS). Tout paquet reçu est considéré comme hostile.
- **Entrée locale** : le clavier, et les programmes du mode utilisateur.
- **Hors périmètre** : l'accès physique à la machine, le firmware, le bootloader (pas de Secure Boot), les attaques matérielles.

## Ce qui est protégé

- **Ports d'E/S** : aucun port matériel n'est accessible en ring 3 (pas de table d'autorisations d'E/S, IOPL à 0). Un processus ne peut ni espionner le clavier, ni reprogrammer le PIC ou le bus PCI.
- **Isolation noyau et processus** : chaque processus a son espace d'adressage. Les pages du noyau ne sont jamais accessibles en ring 3. Les pointeurs reçus par les appels système sont validés. SMEP empêche le noyau d'exécuter des pages utilisateur.
- **W^X** : le code est en lecture seule, les données, la pile et le heap ne sont pas exécutables (NX, si le processeur le permet).
- **Pile** : page de garde, sondes de pile (`-fstack-clash-protection`), double fault sur pile dédiée.
- **Ordonnanceur** : un processus n'est préempté qu'en ring 3, jamais dans le noyau. Chacun a sa pile noyau. Un utilisateur n'arrête que ses propres processus, les comptes autres que root se partagent 4 places sur 6, et la fin d'une session arrête tout ce qui y a été lancé. Un programme en arrière-plan ne lit pas le clavier.
- **Registres** : x87 et MMX sont désactivés en ring 3, leurs registres ne peuvent pas transporter de données d'un processus à l'autre.
- **Terminal** : les textes des fichiers et des programmes sont filtrés avant affichage (caractères de contrôle C0 et C1).
- **Heap** : en-têtes avec magic, pointeurs et double libération détectés.
- **Comptes** : mots de passe salés et hachés par SHA-256 itéré, comparaison en temps constant, même travail pour un compte inconnu, temporisation après un échec, saisie sans écho.
- **Pile** : canaris aléatoires dans le noyau (`-fstack-protector-strong`), page de garde sous la pile principale et sous la pile noyau de chaque processus.
- **Adresses aléatoires** : à chaque lancement, le code, les données et la pile d'un programme sont placés au hasard entre `0x40000000` et `0x80000000`. Le noyau, lui, reste à une adresse fixe.
- **Construction** : deux compilations du même commit avec les mêmes outils donnent la même image et le même ISO, octet pour octet (`make test-repro`).
- **Disque** : LilOS n'écrit que sur un disque portant sa signature, posée uniquement sur un disque vierge et par root. Le contenu relu est vérifié avant usage (empreinte, bornes, noms, un seul root).
- **Droits** : propriétaire et droits de lecture et d'écriture sur chaque fichier, appliqués aussi aux appels système. Les commandes qui exposent ou modifient le noyau sont réservées à root. Un utilisateur ne peut pas dépasser 12 fichiers sur 32, et 8 places restent à root.
- **Pilote réseau** : le DMA de réception ne peut pas sortir de son tampon (anneau sans WRAP, les trames coupées en fin d'anneau sont recollées par le pilote). Les trames invalides ou surdimensionnées sont sautées ; une longueur qui dépasse ce que la carte a écrit réinitialise la réception. La réception se met en pause quand la file est pleine et son traitement est borné en temps.
- **Réseau** : sommes de contrôle et longueurs vérifiées, fragments ignorés, pas de réponse aux requêtes en diffusion (smurf), réponses ARP acceptées seulement si elles répondent à une requête émise, requêtes ARP reçues sans effet sur les adresses déjà connues, la passerelle et le DNS, réponses aux pings sans requête ARP, réponses DNS validées (identifiant, serveur, port source aléatoire, question, bornes).
- **Mise à jour** : `miseajour` est réservée à root et ne suit qu'un manifeste signé par la clé de release, qui fixe la version, la taille et l'empreinte SHA-256 du noyau. Une version égale ou antérieure à la plus haute déjà confirmée est refusée. Rien n'est écrit avant ces contrôles, et seul l'emplacement inactif est modifié. Le nouveau noyau n'a droit qu'à un essai : sans session ouverte, le démarrage suivant reprend l'ancien.
- **TLS** : version 1.3 seulement, une seule suite (X25519, ChaCha20-Poly1305, SHA-256), donc rien à négocier à la baisse. La chaîne de certificats doit remonter à l'une des deux racines ISRG (Let's Encrypt) embarquées dans le noyau ; nom, dates, droit de signer, longueur de chaîne et usage sont vérifiés, et toute extension critique inconnue fait refuser le certificat. Une connexion chiffrée n'est jamais redirigée vers du HTTP en clair, et un flux coupé sans annonce de fin est signalé. Aucune clé n'est créée sans aléa suffisant : RDRAND, ou au moins 48 appuis et relâchements de touches.
- **HTTP** : taille du corps bornée avant lecture, en-têtes limités à 16 Ko et 8 Ko par ligne. Les réponses ambiguës (longueurs contradictoires, `Transfer-Encoding`, en-têtes repliés, corps plus long qu'annoncé), les redirections et les réponses incomplètes sont refusées. L'adresse demandée ne peut pas injecter d'en-tête.
- **TCP** : numéro de séquence initial et port source aléatoires. Un RST n'est accepté qu'avec le numéro exact attendu, un SYN sur une connexion ouverte est refusé (RFC 5961), et les réponses à ces segments sont limitées à une par centième de seconde. Aucune connexion entrante, aucune réponse sur un port fermé.

## Tests d'attaque

- `make test-attack` : 50 attaques lancées depuis un processus utilisateur non privilégié (appels système avec pointeurs hostiles, instructions privilégiées, accès aux ports, drapeaux CPU, débordements). Chaque attaque doit être refusée ou tuer le processus, et le système doit continuer à fonctionner.
- `make test-tls` : le client TLS face à OpenSSL, une trentaine de certificats piégés, un échange rejoué avec chaque octet abîmé ou coupé à chaque position, 300 000 certificats et messages mutés, et les vecteurs des RFC 7748, 8439, 8448 et 4231.
- `make test-update` : coupure de courant simulée après chaque secteur écrit par une mise à jour, et 400 000 manifestes mutés.
- `make test-maj` : mise à jour complète dans QEMU avec une clé jetable, noyau qui ne démarre pas, fichiers modifiés, mauvaise clé, ancienne version.
- `make test-netattack` : un script joue le rôle du réseau et envoie à la VM des paquets hostiles (ARP empoisonné, ping en diffusion, fragments, sommes fausses, inondation, 6000 trames mutées, trames surdimensionnées, fausses réponses DNS, RST et données TCP forgés).
- `make test-net` : le client TCP échange des données avec un serveur simulé qui perd, double, mélange et abîme les trames, et le client HTTP lit 400 000 réponses mutées.
- Failles trouvées et corrigées par ces tests : ports d'E/S accessibles depuis le ring 3 (espionnage du clavier, arrêt du système), débordement DMA possible du tampon de réception, réinitialisation incohérente du pilote.
- Corrigé en 0.4.1 : un utilisateur pouvait remplir la table des fichiers et empêcher les autres, root compris, d'en créer.
- Corrigé en 0.4.0 : débordement de pile du noyau par un mot de passe trop long (avant connexion), gel de la machine par l'appel système `sleep`, fuite des registres x87 entre processus, empoisonnement ARP par requête forgée, séquences d'échappement C1 vers le terminal.

## Limites connues

- Le disque de données n'est pas chiffré : qui a le disque peut lire les fichiers et tenter de deviner les mots de passe à partir de leurs empreintes.
- Sans PAE (processeur ancien, ou réglage par défaut de VirtualBox), il n'y a pas de bit NX : les données et les piles sont exécutables. Cochez « Activer PAE/NX » dans VirtualBox pour l'avoir.
- Le noyau est à une adresse fixe. Les programmes utilisateur n'ont pas de canari.
- Sans RDRAND, l'aléa vient du compteur de cycles, des ticks et des frappes au clavier : avant les premières frappes, il reste faible.
- L'ARP n'authentifie pas : un attaquant sur le même réseau local peut répondre à une requête légitime avant la bonne machine.
- Mise à jour : quelqu'un placé sur le réseau peut cacher l'existence d'une nouvelle version, pas en faire accepter une fausse. La plus haute version confirmée est gardée sur le disque système : qui peut écrire sur ce disque peut la changer, comme il peut changer le noyau.
- DNS en clair, sans DNSSEC. `tcp` et `http://` ne sont pas chiffrés : quelqu'un placé sur le chemin peut lire et modifier ces échanges.
- TLS écrit pour ce projet et sans audit extérieur. Pas de vérification de révocation (CRL, OCSP), pas d'AES, et seuls les sites certifiés par Let's Encrypt sont joignables. Les dates des certificats dépendent de l'horloge de la machine, supposée en temps universel.
- TCP est un client réduit : une seule connexion, sortante, un segment en vol, fenêtre de 5840 octets sans mise à l'échelle, segments en désordre jetés puis renvoyés. Une fenêtre distante fermée plus de 30 secondes coupe la connexion.
- Sans disque préparé, les comptes vivent en RAM et se recréent à chaque démarrage.
- Les mots de passe transitent par le noyau en clair avant d'être hachés (mémoire effacée après usage).

## Signaler une faille

Utilisez le signalement privé de GitHub : [ouvrir un avis de sécurité](https://github.com/abiyeenzo/lilos/security/advisories/new). Il n'est visible que de vous et des mainteneurs.

Indiquez la version (`version`), les étapes pour reproduire et l'impact que vous constatez. Une preuve de concept qui tourne dans QEMU est idéale. Merci de ne rien publier avant la correction : nous visons une réponse sous 7 jours et nous vous créditerons dans l'avis publié, si vous le souhaitez.

Les failles trouvées sans autorisation sur des systèmes tiers ne sont pas concernées par ce dépôt.

## Releases signées

Chaque release est signée par une clé Ed25519 dont la partie publique est dans [`release/lilos-release.pub.pem`](release/lilos-release.pub.pem). La clé privée n'existe que dans un environnement GitHub protégé, qui exige l'approbation du mainteneur à chaque publication. Les releases portent aussi une attestation de provenance.

```
openssl pkeyutl -verify -pubin -inkey lilos-release.pub.pem -rawin -in lilos.img -sigfile lilos.img.sig
gh attestation verify lilos.img --repo abiyeenzo/lilos
```
