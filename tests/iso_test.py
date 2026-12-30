"""Demarre l'ISO comme CD, comme cle USB et comme disque, puis ouvre une session.
Usage : iso_test.py build/lilos.iso"""
import os, shutil, sys, tempfile
import vm as vmmod

iso = sys.argv[1]
# l'ISO copiee sur une cle de 16 Mo (SeaBIOS ignore un disque USB plus petit que l'ISO seule)
tmp = tempfile.TemporaryDirectory()
cle = os.path.join(tmp.name, "cle.img")
shutil.copy(iso, cle)
os.truncate(cle, 16 << 20)
MODES = {
    "CD": ["-boot", "d", "-cdrom", iso],
    "cle USB": ["-device", "qemu-xhci", "-drive", f"id=cle,if=none,format=raw,file={cle}",
                "-device", "usb-storage,drive=cle,bootindex=0"],
    "disque": ["-snapshot", "-drive", f"format=raw,file={iso}"],
}
echecs = 0
# les reglages par defaut de VirtualBox pour un systeme inconnu : ni PAE, ni RTL8139
MODES["CD, comme dans VirtualBox"] = MODES["CD"] + ["-nic", "user,model=pcnet"]
for nom, args in MODES.items():
    vm = vmmod.Vm(cpu=vmmod.SANS_PAE if "VirtualBox" in nom else None, disk=args)
    try:
        ok = vm.wait(r"LilOS prêt", 0, 60)
        if ok:
            vmmod.provision(vm)
            vmmod.login(vm)
            pos = len(vm.text())
            vm.type("version")
            ok = vm.wait(r"LilOS \d+\.\d+\.\d+", pos, 10)
    except RuntimeError as e:
        print(e)
        ok = False
    print(("ok     " if ok else "ECHEC  ") + f"demarrage depuis : {nom}")
    if not ok:
        print(vm.text()[-1500:])
        echecs += 1
    vm.close()
sys.exit(1 if echecs else 0)
