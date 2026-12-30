#!/usr/bin/env python3
"""Demarre l'image dans QEMU, tape des commandes au clavier PS/2 via le
moniteur QEMU et verifie la sortie sur le port serie."""
import os, re, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vm as vmmod
from vm import Vm

vmmod.IMG = sys.argv[1] if len(sys.argv) > 1 else "build/lilos.img"
VERSION = re.search(r'LILOS_VERSION "(.+?)"', open("kernel/lilos.h", encoding="utf-8").read()).group(1)

failures = []


def check(vm, cmd, pattern, timeout=30):
    since = len(vm.text())
    vm.type(cmd)
    ok = vm.wait(pattern, since, timeout)
    print(("ok     " if ok else "ECHEC  ") + f"{cmd!r} -> /{pattern}/")
    if not ok:
        failures.append(cmd)
        print("--- sortie ---\n" + vm.text()[since:] + "\n--------------")


def check_raw(vm, keys, pattern, timeout=30):
    """Tape des touches brutes (retour arriere, fleches...) sans Entree ajoutee."""
    since = len(vm.text())
    vm.type(keys, enter=False)
    ok = vm.wait(pattern, since, timeout)
    print(("ok     " if ok else "ECHEC  ") + f"{keys!r} -> /{pattern}/")
    if not ok:
        failures.append(keys)
        print("--- sortie ---\n" + vm.text()[since:] + "\n--------------")


def boot(cpu=None, user="root", pw=vmmod.ROOT_PW, net=False):
    vm = Vm(cpu, net)
    if not vm.wait(r"LilOS prêt", 0, 60):
        print("ECHEC  demarrage\n" + vm.text())
        vm.close()
        sys.exit(1)
    vmmod.provision(vm)
    vmmod.login(vm, user, pw)
    return vm


def fresh(cpu, cmd, pattern, timeout=15):
    """Un test par demarrage : les exceptions arretent la machine."""
    vm = boot(cpu)
    print(f"[cpu={cpu or 'defaut'}]", end=" ")
    check(vm, cmd, pattern, timeout)
    vm.close()


def ask(vm, cmd, secret_prompt, secret, final, timeout=15):
    """Lance une commande qui demande un mot de passe, le tape, verifie la sortie finale."""
    since = len(vm.text())
    vm.type(cmd)
    ok = vm.wait(secret_prompt, since, 10)
    if ok:
        vm.type(secret, delay=0.03)
        ok = vm.wait(final, since, timeout)
    print(("ok     " if ok else "ECHEC  ") + f"{cmd!r} + secret -> /{final}/")
    if not ok:
        failures.append(cmd)
        print("--- sortie ---\n" + vm.text()[since:] + "\n--------------")


def groupe_base():
    vm = boot()
    assert "PANIC" not in vm.text() and "EXCEPTION" not in vm.text()
    check(vm, "version", rf"LilOS {re.escape(VERSION)} \(x86")
    check(vm, "echo salut a tous", r"\nsalut a tous\r?\n")
    check(vm, "memtest", r"memtest : OK")
    check(vm, "aide", r"ecrire[\s\S]*calculer")
    check(vm, "help", r"ecrire[\s\S]*calculer")   # alias anglais
    check(vm, "aide calculer", r"calculer : calcule")
    check(vm, "ls", r"0 fichier\(s\), 0 octets")
    check(vm, "write notes.txt bonjour le monde", vmmod.PROMPT)
    check(vm, "append notes.txt seconde ligne", vmmod.PROMPT)
    check(vm, "cat notes.txt", r"bonjour le monde\r?\nseconde ligne")
    check(vm, "ls", r"notes.txt\s+31 octets[\s\S]*1 fichier\(s\), 31 octets")
    check(vm, "memtest", r"memtest : OK")                # meme avec des fichiers sur le heap
    check(vm, "cp notes.txt copie_2.txt", vmmod.PROMPT)
    check(vm, "cat copie_2.txt", r"seconde ligne")
    check(vm, "rm notes.txt", vmmod.PROMPT)
    check(vm, "cat notes.txt", r"erreur : fichier introuvable")
    check(vm, "rm notes.txt", r"erreur : fichier introuvable")
    check(vm, "write bad+name x", r"erreur : nom invalide")
    check(vm, "write " + "a" * 24 + " x", r"erreur : nom invalide")
    check(vm, "write vide", vmmod.PROMPT)
    check(vm, "cat vide", vmmod.PROMPT)
    check(vm, "calc 6 * 7", r"\n42\r?\n")
    check(vm, "calc -5 - 10", r"\n-15\r?\n")
    check(vm, "calc 17 % 5", r"\n2\r?\n")
    check(vm, "calc 1 / 0", r"division par zéro")
    check(vm, "calc 5 % 0", r"division par zéro")
    check(vm, "calc 2147483647 + 1", r"débordement")
    check(vm, "calc -2147483648 - 1", r"débordement")
    check(vm, "calc 65536 * 65536", r"débordement")
    check(vm, "calc -2147483648 / -1", r"débordement")
    check(vm, "calc 2147483648 + 0", r"usage : calculer")
    check(vm, "calc 1 x 2", r"opérateur inconnu")
    check(vm, "calc 1 ++ 2", r"usage : calculer")
    check(vm, "mem", r"heap\s+: \d+ Ko utilisés")
    check(vm, "hexdump 0x10000 16", r"00010000  ")
    check(vm, "hexdump 0x0 16", r"hors de la zone mappée")
    check(vm, "hexdump 0xfffffff0 64", r"hors de la zone mappée")
    check(vm, "hexdump 0x7ffff 4", r"hors de la zone mappée")     # page de garde de la pile
    check(vm, "hexdump 0x7efff 2", r"hors de la zone mappée")     # chevauche la garde
    base = next(int(l.split()[0], 16) for l in subprocess.check_output(["nm", "build/kernel.elf"], text=True).splitlines()
                if l.endswith(" kstacks"))
    for i in (0, 5):                                              # sous la pile noyau de chaque processus
        check(vm, f"hexdump {base + i * 0x3000 + 0xfff:#x} 1", r"hors de la zone mappée")
    check(vm, "hexdump 0x1fffff0 32", r"hors de la zone mappée")  # depasse 32 Mo
    check(vm, "hexdump 0x80000 16", r"00080000  ")                # pile mappée
    check(vm, "hexdump zzz", r"usage : hexdump")
    check(vm, "uptime", r"\d+ h \d+ min \d+ s")
    check(vm, "date", r"20\d\d-\d\d-\d\d \d\d:\d\d:\d\d")
    check(vm, "cpuid", r"fabricant : \w+")
    check(vm, "echo azerty qsdf wxcvbn", r"\nazerty qsdf wxcvbn\r?\n")
    check(vm, "echo éèàçù", r"\néèàçù\r?\n")
    check(vm, "echo 1234567890 &\"'(-_)=", r"\n1234567890 &\"'\(-_\)=\r?\n")
    check(vm, "echo ABCDEF °+£¨%µ§?./", r"\nABCDEF °\+£¨%µ§\?\./\r?\n")
    check(vm, "echo @#{[|`\\^]}~", r"\n@#\{\[\|`\\\^\]\}~\r?\n")
    check(vm, "ecrire accents.txt café crème à côté".replace("ô", "o"), vmmod.PROMPT)
    check(vm, "afficher accents.txt", r"café crème à coté")
    check_raw(vm, "echo aé\bb\n", r"\nab\r?\n")        # retour arriere sur un caractere accentue
    check_raw(vm, "echo éé\b\bx\n", r"\nx\r?\n")
    check(vm, "echo hé", r"\nhé\r?\n")
    check_raw(vm, "\x01\n", r"\nhé\r?\n")             # fleche haut : historique avec accent
    def pave(texte, touches, attendu):                # pave numerique, Verr. Num actif au demarrage
        since = len(vm.text())
        vm.type(texte, enter=False)
        vm.keys(*touches, "kp_enter")
        ok = vm.wait(attendu, since)
        print(("ok     " if ok else "ECHEC  ") + f"pavé numérique {' '.join(touches)}")
        if not ok:
            failures.append("pavé numérique " + " ".join(touches))
    chiffres = [f"kp_{i}" for i in range(10)]
    pave("echo ", chiffres + ["kp_decimal", "kp_add", "kp_subtract", "kp_multiply", "kp_divide"], r"\n0123456789\.\+-\*/\r?\n")
    pave("", ["shift-kp_8"], r"\n0123456789\.\+-\*/\r?\n")                   # Maj : fleche haut, historique
    pave("", ["num_lock", "kp_8", "num_lock", "kp_5"], r"\n0123456789\.\+-\*/5\r?\n")
    pave("echo ", ["pause", "kp_7", "x"], r"\n7x\r?\n")                      # Pause ne touche pas a Verr. Num
    pave("echo ", ["caps_lock", "q", "caps_lock", "q"], r"\nAa\r?\n")
    check(vm, "pasunecommande", r"commande inconnue : pasunecommande")
    check(vm, "mem", r"PAE, identité sur 32 Mo, NX (actif|indisponible), W\^X actif")
    vm.close()


def groupe_protections():
    fault = r"EXCEPTION 14 : Défaut de page[\s\S]*accès : "
    fresh(None, "nulltest", fault + r"page absente, lecture")
    fresh(None, "stacktest", r"DOUBLE FAULT")
    fresh(None, "panic", r"KERNEL PANIC : déclenché depuis le shell")

    # W^X sans NX (Pentium III : PAE mais pas de bit NX)
    fresh("pentium3", "protect text", fault + r"protection, écriture")
    fresh("pentium3", "protect rodata", fault + r"protection, écriture")
    fresh("pentium3", "protect stack", r"NX indisponible")
    fresh("pentium3", "mem", r"NX indisponible")

    # W^X complet avec NX
    # sans PAE : pagination 32 bits, memes droits en ecriture
    fresh(vmmod.SANS_PAE, "mem", r"paging : 32 bits.*NX indisponible")
    fresh(vmmod.SANS_PAE, "nulltest", fault + r"page absente, lecture")
    fresh(vmmod.SANS_PAE, "protect text", fault + r"protection, écriture")
    fresh(vmmod.SANS_PAE, "protect rodata", fault + r"protection, écriture")
    fresh(vmmod.SANS_PAE, "stacktest", r"DOUBLE FAULT")
    fresh("max", "mem", r"PAE.*NX actif")
    fresh("max", "protect text", fault + r"protection, écriture")
    fresh("max", "protect rodata", fault + r"protection, écriture")
    fresh("max", "protect stack", fault + r"protection, exécution")
    fresh("max", "protect heap", fault + r"protection, exécution")
    fresh("max", "protect data", fault + r"protection, exécution")
    fresh("max", "stacktest", r"DOUBLE FAULT")
    fresh("max", "protect canari", r"PANIC : débordement de tampon")


def groupe_comptes():
    # comptes : alice (utilisateur) cree au premier demarrage, root
    vm = boot(user="alice", pw=vmmod.USER_PW)
    check(vm, "id", r"uid=1000\(alice\)")
    check(vm, "utilisateurs", r"root\s+uid 0[\s\S]*alice\s+uid 1000")
    # privileges : un utilisateur normal ne touche ni au noyau ni aux comptes
    check(vm, "hexdump 0x10000 16", r"permission refusée")
    check(vm, "creeruser eve", r"permission refusée")
    check(vm, "eteindre", r"permission refusée")
    check(vm, "stacktest", r"permission refusée")
    check(vm, "memoire", r"permission refusée")
    check(vm, "supprimeruser alice", r"permission refusée")
    ask(vm, "su", r"Mot de passe", "mauvais", r"su : mot de passe incorrect")
    check(vm, "id", r"uid=1000\(alice\)")                       # toujours alice
    # fichiers : proprietaire et droits
    check(vm, "ecrire prive.txt contenu secret", vmmod.PROMPT)
    check(vm, "ls", r"rw-r--\s+alice\s+prive\.txt")
    check(vm, "droits prive.txt 60", vmmod.PROMPT)
    check(vm, "ls", r"rw----\s+alice\s+prive\.txt")
    check(vm, "droits prive.txt 9", r"usage : droits")
    # programmes en mode utilisateur
    check(vm, "programmes", r"bonjour[\s\S]*saisie")
    check(vm, "lancer bonjour", r"Bonjour depuis le mode utilisateur \(ring 3\) !")
    check(vm, "lancer moi un deux", r"uid=1000 pid=\d+ pile=\d+ arguments=2 \[un\] \[deux\]")
    for _ in range(3):
        check(vm, "lancer moi", r"pile=\d+ arguments=0")
    piles = set(re.findall(r"pile=(\d+)", vm.text()))
    print(("ok     " if len(piles) >= 3 else "ECHEC  ") + f"adresse de pile aleatoire : {sorted(piles)}")
    if len(piles) < 3:
        failures.append("pile aleatoire")
    check(vm, "lancer lire prive.txt", r"contenu secret")           # son propre fichier
    check(vm, "lancer noter note.txt bonjour", r"écrit")
    check(vm, "afficher note.txt", r"bonjour")
    check(vm, "lancer lire absent.txt", r"lire : erreur -2")
    check(vm, "lancer inconnu", r"programme inconnu")
    # isolation : le processus ne peut ni lire le noyau ni ecrire dans son code
    check(vm, "lancer noyau", r"processus noyau \(pid \d+\) tué : Défaut de page à l'adresse 00010000")
    ecrase = r"processus ecrase \(pid \d+\) tué : Défaut de page à l'adresse ([4-7][0-9a-f]{7})"
    for _ in range(4):
        check(vm, "lancer ecrase", ecrase)
    codes = set(re.findall(ecrase, vm.text()))
    print(("ok     " if len(codes) >= 3 else "ECHEC  ") + f"adresse du code aleatoire : {sorted(codes)}")
    if len(codes) < 3:
        failures.append("code aleatoire")
    check(vm, "lancer moi", r"uid=1000")                             # le systeme tient toujours
    since = len(vm.text())
    vm.type("lancer saisie")
    if vm.wait(r"Votre nom \? ", since, 10):
        vm.type("Zoé")
    ok = vm.wait(r"Bonjour, Zoé !", since, 10)
    print(("ok     " if ok else "ECHEC  ") + "'lancer saisie' (lecture clavier en mode utilisateur)")
    if not ok: failures.append("saisie")
    # Ctrl+C interrompt un processus qui boucle
    since = len(vm.text())
    vm.type("lancer boucle")
    vm.wait(r"boucle infinie", since, 10)
    vm.type("\x03", enter=False)
    ok = vm.wait(r"processus interrompu \(Ctrl\+C\)", since, 10)
    print(("ok     " if ok else "ECHEC  ") + "Ctrl+C sur un processus en boucle")
    if not ok: failures.append("ctrl-c")
    # Ctrl+C interrompt aussi un processus qui attend une ligne
    since = len(vm.text())
    vm.type("lancer saisie")
    vm.wait(r"Votre nom \? ", since, 10)
    vm.type("\x03", enter=False)
    ok = vm.wait(r"processus interrompu \(Ctrl\+C\)", since, 10)
    print(("ok     " if ok else "ECHEC  ") + "Ctrl+C sur un processus en lecture")
    if not ok: failures.append("ctrl-c lecture")
    # mot de passe plus long que le maximum : refuse, sans deborder
    ask(vm, "su", r"Mot de passe", "a" * 71, r"su : mot de passe incorrect")
    check(vm, "lancer moi", r"uid=1000")
    vm.close()

    # root : tout est permis, et su vers un autre compte
    vm = boot()
    check(vm, "id", r"uid=0\(root\)")
    check(vm, "hexdump 0x10000 16", r"00010000  ")
    ask(vm, "creeruser eve", r"Nouveau mot de passe", "evepass1", r"Confirmez")
    vm.type("evepass1", delay=0.03)
    check(vm, "utilisateurs", r"eve\s+uid 1001")
    check(vm, "creeruser eve", r"ce compte existe déjà")
    check(vm, "ecrire prive.txt confidentiel", vmmod.PROMPT)
    check(vm, "droits prive.txt 60", vmmod.PROMPT)
    check(vm, "su eve", vmmod.PROMPT)                                # root passe sans mot de passe
    check(vm, "id", r"uid=1001\(eve\)")
    check(vm, "historique", r"historique\r?\n\s+1  id\r?\n\s+2  historique")    # rien de root
    check(vm, "su root", r"Mot de passe")
    vm.type(vmmod.ROOT_PW, delay=0.03)
    check(vm, "dossier coffre", vmmod.PROMPT)
    check(vm, "droits coffre 60", vmmod.PROMPT)
    check(vm, "aller coffre", vmmod.PROMPT)
    check(vm, "supprimeruser eve", r"session ouverte")               # eve est encore dans la pile de su
    check(vm, "deconnexion", vmmod.PROMPT)
    check(vm, "historique", r"historique\r?\n\s+1  historique")       # ni apres le retour
    check(vm, "ou", r"ou\r?\n/\r?\n")                                # ni dans son dossier prive
    check(vm, "aller /", vmmod.PROMPT)
    check(vm, "afficher prive.txt", r"permission refusée")           # eve ne lit pas le fichier de root
    check(vm, "lancer lire prive.txt", r"lire : erreur -6")          # meme depuis le mode utilisateur
    check(vm, "ecrire prive.txt piratage", r"permission refusée")
    check(vm, "supprimer prive.txt", r"permission refusée")
    check(vm, "droits prive.txt 66", r"permission refusée")
    check(vm, "proprietaire prive.txt eve", r"permission refusée")
    check(vm, "deconnexion", vmmod.PROMPT)                            # retour a root
    check(vm, "id", r"uid=0\(root\)")
    check(vm, "supprimer coffre", vmmod.PROMPT)
    check(vm, "afficher prive.txt", r"confidentiel")
    check(vm, "proprietaire prive.txt eve", vmmod.PROMPT)
    check(vm, "ls", r"rw----\s+eve\s+prive\.txt")
    check(vm, "supprimeruser eve", r"compte supprimé")
    check(vm, "ls", r"0 fichier\(s\)")                                # ses fichiers partent avec lui
    check(vm, "supprimeruser root", r"suppression impossible")
    vm.close()

    # connexion : mauvais mot de passe refuse, bon mot de passe accepte, session fermee
    vm = Vm()
    vm.wait(r"LilOS prêt", 0, 60)
    vmmod.provision(vm)
    vmmod.login(vm, "root", "pasbon1", expect_prompt=False)
    ok = vm.wait(r"Identifiant ou mot de passe incorrect", 0, 10)
    vmmod.login(vm, "inconnu", "nimportequoi", expect_prompt=False)
    vmmod.login(vm, "root", vmmod.ROOT_PW)
    ok = ok and vm.wait(r"root# ", 0, 5)
    print(("ok     " if ok else "ECHEC  ") + "connexion : refus puis acces")
    if not ok: failures.append("login")
    check(vm, "deconnexion", r"lilos login :")
    vm.close()


def groupe_fichiers():
    vm = boot()
    check(vm, "dossier prive", r"root# ")
    check(vm, "droits prive 60", r"root# ")
    check(vm, "ecrire prive/secret.txt code", r"root# ")
    vm.type("deconnexion")
    vmmod.login(vm, vmmod.USER, vmmod.USER_PW)
    check(vm, "afficher prive/secret.txt", r"permission refusée")
    check(vm, "ls prive", r"permission refusée")
    check(vm, "aller prive", r"permission refusée")
    check(vm, "dossier docs", r"alice\$ ")
    check(vm, "dossier docs", r"existe déjà")
    check(vm, "aller docs", r"alice docs\$ ")
    check(vm, "ecrire note.txt bonjour", r"docs\$ ")
    check(vm, "ls", r"alice +note.txt +8 octets\n1 fichier")
    check(vm, "ou", r"/docs\n")
    check(vm, "lancer noter prog.txt ring3", r"docs\$ ")
    check(vm, "afficher /docs/prog.txt", r"\nring3\n")
    check(vm, "aller ..", r"alice\$ ")
    check(vm, "ls", r"docs/\n0 fichier|docs/\n.*prive/\n0 fichier|prive/\n.*docs/\n0 fichier")
    check(vm, "supprimer docs", r"pas vide")
    check(vm, "afficher docs", r"c'est un dossier")
    check(vm, "editer docs", r"c'est un dossier")

    # editeur : creation, enregistrement, relecture, puis abandon
    check(vm, "editer docs/e.txt", r"édition de docs/e.txt")
    vm.type("été\nfin\x13\x11", enter=False)
    print(("ok     " if vm.wait(r"édition terminée\s+alice\$ ", 0, 10) else "ECHEC  ") + "quitter l'editeur")
    check(vm, "afficher docs/e.txt", r"été\nfin\n")
    n = len(vm.text())
    check(vm, "editer docs/e.txt", r"édition de docs/e.txt")
    vm.type("perdu\x11\x11", enter=False)
    if not vm.wait(r"édition terminée\s+alice\$ ", n, 10):
        failures.append("editeur")
        print("ECHEC  abandon dans l'editeur")
    check(vm, "afficher docs/e.txt", r"docs/e.txt\r?\nété\nfin\n")
    vm.close()


def groupe_processus():
    vm = boot()
    check(vm, "lancer boucle &", r"\[\d+\] boucle\n")            # ne rend jamais la main
    check(vm, "echo toujours la", r"\ntoujours la\n")
    check(vm, "ps", r"root +boucle +prêt\n1 processus")
    n = len(vm.text())
    vm.type("lancer metronome tic 30 &")
    vm.type("lancer metronome tac 30 &")
    for _ in range(30):                                  # le shell annonce les fins a chaque invite
        time.sleep(2)
        vm.type("")
        if len(re.findall(r"metronome terminé \(code 0\)", vm.text()[n:])) == 2:
            break
    vm.wait(r"(?s)(metronome terminé \(code 0\).*){2}", n, 10)
    sortie = re.findall(r"(tic|tac)\r?\n", vm.text()[n:])
    melange = "tac" in sortie and "tic" in sortie[sortie.index("tac"):]
    ok = sortie.count("tic") == 30 and sortie.count("tac") == 30 and melange
    print(("ok     " if ok else "ECHEC  ") + f"deux programmes en alternance : {sortie.count('tic')} tic, {sortie.count('tac')} tac")
    if not ok:
        failures.append("alternance")
    check(vm, "lancer bonjour", r"(?s)onjour.*root# ")                # premier plan avec boucle en fond
    check(vm, "lancer noyau &", r"(?s)\[\d+\] noyau\n.*noyau \(pid \d+\) tué")
    check(vm, "", r"\] noyau tué")
    check(vm, "ps", r"\n1 processus")
    check(vm, "lancer saisie &", r"\[\d+\] saisie\n")               # pas de clavier en arriere-plan
    check(vm, "echo clavier au shell", r"\nclavier au shell\n")

    # droits, quota et fin de session
    pid = re.findall(r"\[(\d+)\] boucle", vm.text())[0]
    check(vm, "su alice", r"alice\$ ")
    check(vm, f"tuer {pid}", r"permission refusée")
    check(vm, "tuer 99999", r"introuvable")
    for _ in range(4):
        check(vm, "lancer boucle &", r"\[\d+\] boucle\n", 20)
    check(vm, "lancer boucle &", r"trop de processus", 20)
    check(vm, "deconnexion", r"root# ", 20)
    check(vm, "ps", r"root +boucle +prêt\n1 processus")
    check(vm, f"tuer {pid}", r"root# ")
    check(vm, "ps", r"\n0 processus")

    # un programme garde son dossier de lancement ; Ctrl+C ne touche que le premier plan
    check(vm, "dossier d", r"root# ")
    check(vm, "lancer metronome fond 100 &", r"\[\d+\] metronome")
    pos = len(vm.text())
    vm.type("lancer boucle")
    time.sleep(1)
    vm.type("\x03", enter=False)
    fini = vm.wait(r"interrompu", pos, 10)
    print(("ok     " if fini else "ECHEC  ") + "Ctrl+C au premier plan")
    if not fini:
        failures.append("Ctrl+C")
    check(vm, "ps", r"root +metronome +en attente\n1 processus|root +metronome +prêt\n1 processus")
    vm.type("deconnexion")
    vmmod.login(vm)
    check(vm, "ps", r"\n0 processus")
    vm.close()


def groupe_reseau():
    for carte in ("rtl8139", "e1000", "pcnet"):
        print(f"[carte={carte}]")
        reseau_carte(carte)
    reseau_reste()


def reseau_carte(carte):
    vm = boot(net=carte)
    check(vm, "reseau", rf"carte\s+: {vmmod.CARTES[carte]}, MAC [0-9a-f:]{{17}}[\s\S]*adresse\s+: 10\.0\.2\.15")
    check(vm, "arp", r"cache ARP vide")
    check(vm, "ping 10.0.2.2", r"réponse de 10\.0\.2\.2 : temps=\d+ ms[\s\S]*4 envoyé\(s\), 4 reçu\(s\)", 30)
    check(vm, "arp", r"10\.0\.2\.2\s+[0-9a-f]{2}(:[0-9a-f]{2}){5}")   # l'adresse MAC a ete apprise par ARP
    check(vm, "ping 10.0.2.2 extra", r"usage : ping")
    check(vm, "ping a.b.c", r"impossible de résoudre|nom d'hôte invalide", 90)
    check(vm, "reseau config 1.2.3.4", r"usage : reseau")
    check(vm, "dns .toto", r"impossible de résoudre|nom d'hôte invalide")
    check(vm, "dns " + "a" * 70 + ".com", r"nom d'hôte invalide")
    # TCP : vrai serveur sur l'hote, vu du guest en 10.0.2.2
    import socket, threading
    recu = []
    srv = socket.create_server(("127.0.0.1", 0))
    gros = "".join(f"ligne {i:05d}\n" for i in range(2500)).encode()

    def sert():
        for reponse in (b"bien recu\n", gros):
            c, _ = srv.accept()
            recu.append(c.recv(200))
            c.sendall(reponse)
            c.close()
    threading.Thread(target=sert, daemon=True).start()
    port = srv.getsockname()[1]
    check(vm, f"tcp 10.0.2.2 {port} salut le monde", r"connecté à 10\.0\.2\.2 port \d+\s+bien recu\s+10 octet\(s\) reçu\(s\)", 20)
    debut = len(vm.text())
    check(vm, f"tcp 10.0.2.2 {port} encore", rf"\n{len(gros)} octet\(s\) reçu\(s\)", 120)
    lignes = re.findall(r"ligne (\d{5})\r?\n", vm.text()[debut:])
    ok = recu == [b"salut le monde\r\n", b"encore\r\n"] and lignes == [f"{i:05d}" for i in range(2500)]
    print(("ok     " if ok else "ECHEC  ") + f"TCP : {len(gros)} octets recus dans l'ordre")
    if not ok:
        failures.append("tcp")
    srv.close()
    check(vm, f"tcp 10.0.2.2 {port} trop tard", r"tcp : (connexion refusée|connexion coupée)", 20)
    check(vm, "tcp 10.0.2.2 70000", r"usage : tcp")
    # HTTP : serveur ordinaire, puis reponses hostiles
    import http.server, tempfile
    with tempfile.TemporaryDirectory() as td:
        open(os.path.join(td, "petit.txt"), "w").write("page servie\n")
        open(os.path.join(td, "gros.txt"), "wb").write(gros)
        open(os.path.join(td, "geant.bin"), "wb").write(b"x" * 70000)
        class Muet(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a): super().__init__(*a, directory=td)
            def log_message(self, *a): pass
        web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Muet)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        base = f"10.0.2.2:{web.server_address[1]}"
        check(vm, f"http http://{base}/petit.txt", r"page servie\s+12 octet\(s\) reçu\(s\)", 20)
        debut = len(vm.text())
        check(vm, f"http {base}/gros.txt", rf"\n{len(gros)} octet\(s\) reçu\(s\)", 120)
        if re.findall(r"ligne (\d{5})\r?\n", vm.text()[debut:]) != [f"{i:05d}" for i in range(2500)]:
            failures.append("http gros"); print("ECHEC  HTTP : contenu different")
        check(vm, f"http {base}/petit.txt page.txt", r"12 octet\(s\) dans page\.txt", 20)
        check(vm, "cat page.txt", r"\npage servie\r?\n")
        check(vm, f"http {base}/gros.txt page.txt", r"http : réponse trop longue", 20)
        check(vm, f"http {base}/geant.bin", r"http : réponse trop longue", 20)
        check(vm, f"http {base}/absent", r"http : le serveur répond 404", 20)
        web.shutdown()
        web.server_close()
    check(vm, "http ftp://exemple.test/", r"http : adresse invalide")

    hostiles = [(b"HTTP/1.0 302 x\r\nLocation: file:///x\r\n\r\n", "redirection refusée"),
                (b"HTTP/1.0 200 OK\r\nContent-Length: 50\r\n\r\ncourt", "réponse incomplète"),
                (b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\ntrop long", "réponse invalide"),
                (b"HTTP/1.0 200 OK\r\n" + b"A: b\r\n" * 5000, "réponse invalide|connexion coupée")]
    srv = socket.create_server(("127.0.0.1", 0))

    def piege():
        for reponse, _ in hostiles:
            c, _ = srv.accept()
            c.recv(1000)
            try:
                c.sendall(reponse)
                c.shutdown(socket.SHUT_WR)
                c.settimeout(5)
                c.recv(10)
            except OSError:
                pass
            c.close()
    threading.Thread(target=piege, daemon=True).start()
    for _, message in hostiles:
        check(vm, f"http 10.0.2.2:{srv.getsockname()[1]}/", rf"http : ({message})", 20)
    srv.close()
    if os.environ.get("LILOS_TEST_DNS"):                  # depend de la resolution du poste hote
        check(vm, "dns example.com", r"example\.com : \d+\.\d+\.\d+\.\d+", 20)
    vm.close()


def reseau_reste():
    vm = boot()                                          # sans carte
    check(vm, "reseau", r"aucune carte réseau")
    check(vm, "ping 10.0.2.2", r"aucune carte réseau")
    vm.close()

    # les utilisateurs normaux ne reconfigurent pas le reseau
    vm = boot(user="alice", pw=vmmod.USER_PW, net=True)
    check(vm, "reseau config 10.0.2.20 10.0.2.2 10.0.2.3", r"permission refusée")
    check(vm, "ping 10.0.2.2", r"réponse de 10\.0\.2\.2", 30)      # mais peuvent pinguer
    vm.close()

    # verification de signature Ed25519 par le noyau : paire de cles jetable generee par openssl
    import shutil, subprocess, tempfile
    if shutil.which("openssl"):
        with tempfile.TemporaryDirectory() as td:
            key, msg, sigf = (os.path.join(td, n) for n in ("k.pem", "m", "m.sig"))
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key], check=True, capture_output=True)
            open(msg, "wb").write(b"bonjour\n")                 # ce que produit "write m bonjour"
            subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", msg, "-out", sigf], check=True, capture_output=True)
            pub = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout[-32:]
            sig = open(sigf, "rb").read().hex()
            bad = sig[:-1] + ("1" if sig[-1] == "0" else "0")
        vm = boot()
        check(vm, "write m bonjour", vmmod.PROMPT)
        check(vm, "write sig " + sig[:64], vmmod.PROMPT, 15)
        check(vm, "append sig " + sig[64:], vmmod.PROMPT, 15)
        check(vm, "write mauvaise " + bad[:64], vmmod.PROMPT, 15)
        check(vm, "append mauvaise " + bad[64:], vmmod.PROMPT, 15)
        check(vm, "write cle " + pub.hex(), vmmod.PROMPT, 15)
        check(vm, "verifier m sig cle", r"signature valide \(\d+ ms\), clé fournie", 30)
        check(vm, "verifier m mauvaise cle", r"signature INVALIDE", 30)
        check(vm, "verifier m sig", r"signature INVALIDE", 30)             # la cle de release n'a pas signe ce fichier
        check(vm, "verifier m cle", r"64 octets bruts ou 128 chiffres hexadécimaux attendus")
        check(vm, "verifier absent sig cle", r"erreur : fichier introuvable")
        check(vm, "verifier m", r"usage : verifier")
        vm.close()


GROUPES = {"base": groupe_base, "fichiers": groupe_fichiers, "processus": groupe_processus, "protections": groupe_protections,
           "comptes": groupe_comptes, "reseau": groupe_reseau}
choisis = sys.argv[2:] or list(GROUPES)
inconnus = [g for g in choisis if g not in GROUPES]
if inconnus:
    sys.exit(f"groupe inconnu : {', '.join(inconnus)} (choix : {', '.join(GROUPES)})")
for nom in choisis:
    print(f"== {nom}")
    GROUPES[nom]()

if failures:
    print(f"{len(failures)} test(s) en echec")
    sys.exit(1)
print("tous les tests passent")
