# LilOS

[English](#english) | [Français](#français)

[![Build et test](https://github.com/abiyeenzo/lilos/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/abiyeenzo/lilos/actions/workflows/build.yml) [![Version](https://img.shields.io/github/v/release/abiyeenzo/lilos?label=version)](https://github.com/abiyeenzo/lilos/releases/latest) [![MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)

![LilOS session: a program that reads kernel memory is killed, the shell keeps running](.github/demo.gif)

## English

A 32-bit x86 operating system written from scratch: NASM bootloader, C kernel, user mode, multi-user accounts, network stack and shell. It boots in BIOS mode, in QEMU or on a real PC. The system speaks French, but most commands also have an English name (`help`, `write`, `cat`, `run`).

**[Try it in your browser](https://abiyeenzo.github.io/lilos/#demo)** | [Download the ISO](https://abiyeenzo.github.io/lilos/#telecharger) | [Documentation (French)](https://abiyeenzo.github.io/lilos/docs.html) | [Changelog (French)](CHANGELOG.md)

### Features

- **Boot**: BIOS boot sector, LBA kernel loading, A20, protected mode. Boots from disk, CD or USB stick.
- **Kernel**: GDT, IDT, PIC, 100 Hz timer, AZERTY keyboard with numeric keypad, VGA text with accents, serial port, checked heap, files and directories with owners and permissions, full-screen text editor (`edit`), kept on a dedicated ATA disk.
- **Memory**: PAE paging (32-bit paging on CPUs without PAE), W^X (read-only code, NX data with PAE), SMEP, stack guard page, double fault on its own stack, `-fstack-clash-protection`.
- **User mode**: ring 3 processes in their own address space, system calls through `int 0x80`, validated pointers, Ctrl+C, preemptive scheduler and background programs (`run <name> &`, `ps`, `kill`). A process that touches the kernel is killed and the system carries on.
- **Accounts**: `root` and regular users, salted passwords (iterated SHA-256), growing delay after failed logins, `su`, file permissions.
- **Updates**: `miseajour` downloads a signed kernel into a second slot, tries it once and falls back to the previous one if it does not boot.
- **Network**: RTL8139, Intel PRO/1000 and AMD PCnet drivers (VirtualBox and QEMU), ARP, IPv4, ICMP (ping), UDP, TCP (client, one connection), TLS 1.3, HTTP(S), DNS and DHCP clients. No IPv6 yet.

### Build and run

You need `nasm`, `gcc` with 32-bit support (`gcc-multilib`), `binutils`, `qemu-system-i386`, `python3`, and `genisoimage` for the ISO.

```
make              # builds build/lilos.img
make iso          # builds build/lilos.iso (CD, virtual machine, USB stick)
make run          # runs it in QEMU, with an RTL8139 network card
make run-serial   # no window, output on the terminal
```

On first boot, LilOS asks for a `root` password, then creates a user account. It needs at least 32 MB of RAM. Without a data disk, accounts and files live in RAM and are lost at shutdown. To keep them, add a blank disk and prepare it once as root:

```
truncate -s 4M data.img
qemu-system-i386 -drive format=raw,file=build/lilos.img -drive format=raw,file=data.img -nic user,model=rtl8139
disk                     # number and size of each disk
disk preparer 2 oui      # "prepare 2 yes", blank disks only
```

LilOS never writes to a disk it has not prepared, and refuses to prepare one that already holds data.

### First steps

```
help                     # list of commands
write notes.txt hello    # create a file
cat notes.txt
chmod notes.txt 60       # read and write for the owner only
programs                 # built-in user programs
run bonjour              # runs in ring 3
run noyau                # tries to read the kernel: the process is killed
run metronome tic 20 &   # in the background, the shell stays available
ps                       # list processes, kill <number> stops one
ping 10.0.2.2            # gateway
dns example.com
tcp 10.0.2.2 8000 hello  # sends a line, prints the reply
http http://example.com page.txt   # downloads into a file
miseajour officielle               # signed kernel update from GitHub (root)
```

### Tests

```
make test-heap test-lib test-fs test-editor test-store test-sha test-ed25519 test-net   # host tests, ASan and UBSan
make test                 # QEMU: keyboard, accounts, ring 3, network
make test-attack          # 50 attacks from user mode
make test-netattack       # hostile packets sent to the VM
make test-disk            # persistence, power loss, foreign disks left alone
make test-iso             # boots the ISO as a CD and as a USB stick
make fuzz-shell SEED=1 ROUNDS=100
```

QEMU tests press real keys through the monitor and read the serial output. CI runs everything on each push.

### Contributing and security

Issues and pull requests are welcome in English or French: see [CONTRIBUTING.md](CONTRIBUTING.md), the [roadmap](ROADMAP.md) and the [good first issues](https://github.com/abiyeenzo/lilos/labels/good%20first%20issue). Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Français

Système d'exploitation x86 32 bits écrit de zéro, en français : bootloader NASM, noyau en C, mode utilisateur, comptes multi-utilisateurs, pile réseau et shell. Il démarre en mode BIOS, dans QEMU ou sur un vrai PC.

**[Essayer dans le navigateur](https://abiyeenzo.github.io/lilos/#demo)** | [Télécharger l'ISO](https://abiyeenzo.github.io/lilos/#telecharger) | [Documentation](https://abiyeenzo.github.io/lilos/docs.html) | [Nouveautés](CHANGELOG.md)

### Fonctions

- **Démarrage** : secteur de boot BIOS, lecture du noyau par LBA, A20, mode protégé.
- **Noyau** : GDT, IDT, PIC, timer 100 Hz, clavier AZERTY (AltGr et pavé numérique compris), VGA avec accents (UTF-8 vers CP437), port série, heap vérifié, fichiers et dossiers avec propriétaires et droits, éditeur de texte plein écran (`editer`), conservés sur un disque ATA dédié.
- **Mémoire** : paging PAE (32 bits sur un processeur sans PAE), W^X (code en lecture seule, données non exécutables via NX avec PAE), SMEP, page de garde de pile, double fault sur pile dédiée, `-fstack-clash-protection`.
- **Mode utilisateur** : processus en ring 3 avec leur propre espace d'adressage, appels système par `int 0x80`, pointeurs validés, Ctrl+C, ordonnanceur préemptif et programmes en arrière-plan (`lancer <nom> &`, `processus`, `tuer`). Un processus qui touche au noyau est tué sans arrêter le système.
- **Multi-utilisateur** : comptes `root` et utilisateurs, mots de passe salés (SHA-256 itéré), connexion avec temporisation après un échec, `su`, droits sur les fichiers, commandes d'administration réservées à root.
- **Mise à jour** : `miseajour` télécharge un noyau signé dans un second emplacement, l'essaie une fois et revient au précédent s'il ne démarre pas.
- **Réseau** : pilotes RTL8139, Intel PRO/1000 et AMD PCnet (VirtualBox et QEMU), ARP, IPv4, ICMP (ping), UDP, TCP (client, une connexion), clients TLS 1.3, HTTP(S), DNS et DHCP. Pas d'IPv6.
- **Shell** : commandes en français (les noms anglais restent acceptés), historique, saisie accentuée.

### Compiler et lancer

Dépendances : `nasm`, `gcc` avec support 32 bits (`gcc-multilib`), `binutils`, `qemu-system-i386`, `python3`, et `genisoimage` pour l'ISO.

```
make              # produit build/lilos.img
make iso          # produit build/lilos.iso (CD, machine virtuelle, clé USB)
make run          # lance dans QEMU (réseau RTL8139 inclus)
make run-serial   # sans fenêtre, sortie sur le terminal
```

Au premier démarrage, LilOS demande le mot de passe de `root` puis crée un compte utilisateur. Sans disque de données, les comptes et fichiers vivent en RAM et sont recréés à chaque démarrage. Il faut au moins 32 Mo de RAM.

Pour les conserver, ajoutez un disque vierge et préparez-le une fois, en root :

```
truncate -s 4M donnees.img
qemu-system-i386 -drive format=raw,file=build/lilos.img -drive format=raw,file=donnees.img -nic user,model=rtl8139
disque                        # numéro et taille de chaque disque
disque preparer 2 oui         # seulement sur un disque vierge
```

LilOS n'écrit jamais sur un disque qu'il n'a pas préparé, et refuse de préparer un disque qui contient déjà des données.

Pour le réseau, il faut une carte RTL8139, Intel PRO/1000 ou AMD PCnet : `qemu-system-i386 -drive format=raw,file=build/lilos.img -nic user,model=rtl8139`. Les adresses par défaut sont celles du réseau utilisateur de QEMU (10.0.2.15, passerelle 10.0.2.2, DNS 10.0.2.3).

### Premiers pas

```
aide                          # liste des commandes
ecrire notes.txt café à côté  # crée un fichier (accents compris)
afficher notes.txt
droits notes.txt 60           # lecture et écriture pour le propriétaire seulement
programmes                    # programmes utilisateur embarqués
lancer bonjour                # exécution en ring 3
lancer noyau                  # tente de lire le noyau : le processus est tué
lancer metronome tic 20 &     # en arrière-plan, le shell reste disponible
processus                     # liste les processus, tuer <numéro> en arrête un
ping 10.0.2.2                 # passerelle
dns example.com
```

Commandes réservées à root : `hexdump`, `memoire`, `creeruser`, `supprimeruser`, `proprietaire`, `miseajour`, `redemarrer`, `eteindre`, `proteger`, `panic`, `nulltest`, `stacktest`.

### Mise à jour

```
miseajour                        # version et emplacement actuels
miseajour officielle             # vérifie et installe la dernière version publiée
redemarrer                       # essaie la nouvelle version
```

Chaque release contient `lilos.kernel`, `lilos.maj` (le manifeste) et `lilos.maj.sig`. Pour une machine sans accès à Internet, copiez ces trois fichiers dans un dossier, servez-le avec `python3 -m http.server 8000` et donnez son adresse : `miseajour http://10.0.2.2:8000`.

La version est confirmée à l'ouverture d'une session. Si elle ne va pas jusque-là, le démarrage suivant reprend l'ancienne. Il faut démarrer sur `lilos.img` : l'ISO ne se met pas à jour.

| Secteurs du disque | Contenu |
| --- | --- |
| 0 | secteur de démarrage |
| 1 | contrôle : emplacement actif, essai en cours, tailles, plus haute version confirmée |
| 8 à 1031 | emplacement A |
| 1032 à 2055 | emplacement B |

Le manifeste tient en quatre lignes, dans cet ordre et sans rien d'autre :

```
LILOS-MAJ 1
version 0.5.0
taille 139322
sha256 <64 chiffres hexadécimaux>
```

### Organisation

| Chemin | Rôle |
| --- | --- |
| `bootloader/` | secteur de boot, disposition du disque système, ISO |
| `kernel/` | noyau : interruptions, paging, heap, fichiers, comptes, processus, réseau, shell |
| `user/` | programmes du mode utilisateur et leur bibliothèque |
| `tests/` | tests hôte, fuzzers et tests QEMU |

Mémoire physique : `0x7C00` bootloader, `0x10000` noyau, `0x90000` sommet de la pile, `0x100000` à `0x1000000` heap, `0x1000000` à `0x2000000` pages des processus. Chaque processus voit 2 Mo placés au hasard entre `0x40000000` et `0x80000000`.

### Tests

```
make test-heap test-lib test-fs test-editor test-store test-sha test-ed25519 test-net   # tests hôte avec ASan et UBSan
make test                                           # QEMU : clavier, comptes, ring 3, réseau
make test-attack                                    # 50 attaques depuis le mode utilisateur
make test-disk                                       # données conservées, coupure, disques étrangers
make test-iso                                        # démarrage de l'ISO en CD et en clé USB
make test-netattack                                  # paquets hostiles envoyés à la VM
make fuzz-shell SEED=1 ROUNDS=100                   # touches aléatoires dans le shell
```

Les tests QEMU tapent de vraies touches AZERTY via le moniteur et lisent la sortie série. Le fuzzer réseau envoie des trames valides, mutées et aléatoires à la pile. `python3 tests/qemu_test.py build/lilos.img comptes` ne lance qu'un groupe (`base`, `protections`, `fichiers`, `comptes`, `reseau`). La CI lance tout à chaque push.

### Sécurité

Voir [SECURITY.md](SECURITY.md) pour le modèle de menace, ce qui est protégé et ce qui ne l'est pas.

## Licence / License

[MIT](LICENSE)
