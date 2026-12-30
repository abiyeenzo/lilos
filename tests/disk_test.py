"""Comptes et fichiers conserves sur un disque, y compris apres une coupure.
Usage : disk_test.py build/lilos.img"""
import hashlib, os, random, shutil, sys, tempfile
import vm as vmmod

tmp = tempfile.TemporaryDirectory()
boot, data, autre = (os.path.join(tmp.name, n) for n in ("boot.img", "data.img", "autre.img"))
shutil.copy(sys.argv[1], boot)
os.truncate(boot, 2 << 20)
with open(data, "wb") as f:
    f.truncate(4 << 20)
with open(autre, "wb") as f:
    f.write(random.Random(3).randbytes(2 << 20))

echecs = []


def empreinte(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


avant = {p: empreinte(p) for p in (boot, autre)}


def demarrer():
    # disque 1 : systeme, disque 2 : disque etranger, disque 3 : donnees
    args = []
    for i, p in enumerate((boot, autre, data)):
        args += ["-drive", f"format=raw,if=ide,index={i},file={p}"]
    return vmmod.Vm(disk=args)


def check(vm, cmd, attendu, timeout=15):
    pos = len(vm.text())
    vm.type(cmd)
    ok = vm.wait(attendu + r"[\s\S]*" + vmmod.PROMPT, pos, timeout)
    print(("ok     " if ok else "ECHEC  ") + f"{cmd!r} -> /{attendu}/")
    if not ok:
        echecs.append(cmd)
        print(vm.text()[pos:])


vm = demarrer()
vmmod.provision(vm)
vmmod.login(vm, vmmod.USER, vmmod.USER_PW)
check(vm, "disque preparer 3 oui", "permission refusée")
vm.type("deconnexion")
vmmod.login(vm)
check(vm, "disque", r"1 +QEMU[\s\S]*2 +QEMU[\s\S]*3 +QEMU[\s\S]*en RAM")
check(vm, "disque preparer 1 oui", "contient déjà des données")
check(vm, "disque preparer 2 oui", "contient déjà des données")
check(vm, "disque preparer 4 oui", "disque introuvable")
check(vm, "disque preparer 3", "Pour confirmer")
check(vm, "disque", "en RAM")
check(vm, "disque preparer 3 oui", "disque prêt")
check(vm, "disque", r"utilisé par LilOS[\s\S]*conservés")
check(vm, "ecrire garde.txt café à emporter", "")
check(vm, "droits garde.txt 60", "")
check(vm, "ecrire efface.txt x", "")
check(vm, "supprimer efface.txt", "")
vm.close()                                          # coupure, sans eteindre

vm = demarrer()
if not vm.wait(r"disque LilOS : comptes et fichiers chargés[\s\S]*lilos login :", 0, 30) or "Première utilisation" in vm.text():
    print("ECHEC  etat non recharge\n" + vm.text())
    sys.exit(1)
print("ok     redemarrage sans recreer les comptes")
vmmod.login(vm, vmmod.USER, vmmod.USER_PW)
check(vm, "afficher garde.txt", "permission refusée")
check(vm, "lancer noter alice.txt depuis le ring 3", "")
check(vm, "ls", r"garde.txt[\s\S]*2 fichier")
vm.type("deconnexion")
vmmod.login(vm)
check(vm, "afficher garde.txt", "café à emporter")
check(vm, "supprimeruser alice", "")
vm.close()

vm = demarrer()
vmmod.login(vm)
check(vm, "ls", r"garde.txt[\s\S]*1 fichier")
check(vm, "utilisateurs", r"root +uid 0")
if "alice" in vm.text():
    echecs.append("compte supprime encore present")
    print("ECHEC  compte supprime encore present")
vm.close()

for p, h in avant.items():
    ok = empreinte(p) == h
    print(("ok     " if ok else "ECHEC  ") + f"disque non LilOS intact : {os.path.basename(p)}")
    if not ok:
        echecs.append(p)
sys.exit(1 if echecs else 0)
