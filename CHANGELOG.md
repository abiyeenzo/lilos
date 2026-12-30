# Nouveautés

Les versions suivent [SemVer](https://semver.org/lang/fr/). Chaque image publiée est signée, voir [Vérifier une release](https://abiyeenzo.github.io/lilos/docs.html).

## 0.6.0 (30 décembre 2026)

### Ajouts

- LilOS démarre dans VirtualBox sans réglage : quand le processeur n'a pas PAE, ou que la machine virtuelle le cache, le noyau passe à la pagination 32 bits au lieu de s'arrêter. Sans PAE il n'y a pas de bit NX : les données restent exécutables, les autres protections ne changent pas.
- Réseau dans VirtualBox : pilotes Intel PRO/1000 (82540EM, 82543GC, 82545EM) et AMD PCnet (PCI II, FAST III), en plus de la RTL8139. La carte est reconnue au démarrage.
- Pavé numérique complet : chiffres, point, `+` et `-`, avec Verr. Num (actif au démarrage) et navigation quand il est désactivé ou avec Maj. Les voyants Verr. Num et Verr. Maj suivent l'état du clavier.

### Sécurité

- RTL8139 : une trame plus grande que l'anneau de réception, reçue au mauvais moment, écrasait la mémoire du noyau et pouvait figer la machine depuis le réseau local. Le contrôle ajouté en 0.5.1 venait après l'écriture. Le tampon contient maintenant la plus longue trame possible.

## 0.5.1 (30 décembre 2026)

### Sécurité

- `su` et `deconnexion` effacent l'historique : après `su root`, un utilisateur pouvait relire les commandes de root, et restait dans son dossier privé.
- L'identifiant et le port des requêtes DNS, ainsi que l'identifiant DHCP, viennent du générateur aléatoire et non plus de l'horloge du processeur.
- Page de garde sous la pile noyau de chaque processus.
- Une trame Ethernet plus grande que l'anneau de réception pouvait figer la machine depuis le réseau local : le pilote vérifie que chaque trame tient dans ce que la carte a écrit.
- Une inondation de petites trames ne bloque plus le shell.
- Des pings à source falsifiée ne peuvent plus chasser la passerelle du cache ARP ni détourner une résolution en cours.

## 0.5.0 (30 décembre 2026)

### Ajouts

- Comptes et fichiers conservés après un redémarrage, sur un disque ATA réservé à LilOS (commande `disque`). Une coupure de courant pendant l'écriture laisse la version précédente intacte.
- Dossiers (`dossier`, `aller`, `ou`) avec propriétaire et droits.
- Éditeur de texte plein écran (`editer`).
- Plusieurs programmes à la fois : `lancer <nom> &` en arrière-plan, `processus` pour les lister, `tuer` pour en arrêter un.
- Mise à jour du noyau depuis LilOS (`miseajour <adresse>`) : manifeste signé, deux emplacements, retour automatique à la version précédente si la nouvelle ne démarre pas. L'image disque change de disposition : une image 0.4.1 ou antérieure doit être remplacée une dernière fois à la main.
- HTTPS : client TLS 1.3 écrit pour LilOS, avec vérification des certificats. `http` accepte les adresses `https://` et suit les redirections.
- `miseajour officielle` : télécharge la dernière version directement depuis GitHub.
- Client HTTP et commande `http <adresse> [fichier]`.
- Client TCP et commande `tcp <nom> <port> [texte]`.
- README en anglais et en français.
- Construction reproductible de l'image et de l'ISO.

### Sécurité

- Canaris de pile dans le noyau.
- Le code, les données et la pile des programmes changent d'adresse à chaque lancement.
- Générateur aléatoire : réserve alimentée par l'instant de chaque touche et de chaque trame reçue, et par RDRAND quand le processeur en dispose. Sans RDRAND, HTTPS attend un nombre minimal de frappes au clavier avant de créer une clé.

## 0.4.1 (30 décembre 2026)

### Ajouts

- Image ISO qui démarre depuis un CD, une machine virtuelle ou une clé USB (`make iso`).

### Sécurité

- Un utilisateur pouvait occuper les 32 places du système de fichiers et empêcher tous les autres, root compris, de créer un fichier. Chacun est limité à 12 fichiers et 8 places restent réservées à root.

## 0.4.0 (30 décembre 2026)

### Sécurité

Ces failles touchent la 0.3.0 : mettez à jour.

- Un mot de passe de plus de 64 octets débordait dans la pile du noyau, dès l'écran de connexion.
- Un programme utilisateur pouvait figer toute la machine avec l'appel `sleep`.
- Les registres x87 et MMX passaient d'un processus au suivant.
- Une requête ARP forgée remplaçait l'adresse de la passerelle ; les entrées expirent maintenant après 5 minutes.
- Une réponse DNS portant sur un autre nom était acceptée.
- LilOS répondait aux pings venant d'une adresse de diffusion.
- Un fichier ou un programme pouvait envoyer des séquences d'échappement au terminal série.

### Ajouts

- Vérification de signatures Ed25519 dans le noyau, commande `verifier`.
- Ctrl droit et touches Entrée et `/` du pavé numérique.

### Corrections

- Ctrl+C fonctionne pendant une saisie et avec Verr. Maj.
- `memtest` n'échoue plus quand un fichier existe.
- `couleur` garde la couleur choisie.
- Un programme qui se termine avec le code -1 n'est plus annoncé comme inconnu.
- L'heure est juste avec une horloge matérielle au format 12 h.
- Un compte dont la session est ouverte ne peut plus être supprimé.

## 0.3.0 (22 novembre 2026)

Première version publiée : noyau protégé (W^X, NX, SMEP), mode utilisateur, comptes et droits, réseau RTL8139, client DHCP, shell en français, images signées.
