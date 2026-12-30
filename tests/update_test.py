"""Mise a jour de bout en bout dans QEMU, avec une cle jetable et des serveurs pieges.
Usage : update_test.py   (depuis la racine du depot)"""
import functools, hashlib, http.server, os, re, shutil, ssl, subprocess, sys, tempfile, threading
import vm as vmmod

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tmp = tempfile.TemporaryDirectory()
T = tmp.name
echecs = []


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, **kw).stdout


def ok(nom, cond, detail=""):
    print(("ok     " if cond else "ECHEC  ") + nom)
    if not cond:
        echecs.append(nom)
        print(detail)


def cle(nom):
    sh("openssl", "genpkey", "-algorithm", "ed25519", "-out", f"{T}/{nom}.pem")
    sh("openssl", "pkey", "-in", f"{T}/{nom}.pem", "-pubout", "-out", f"{T}/{nom}.pub")


def compiler(version):
    """Copie des sources avec la cle jetable et un autre numero de version."""
    d = f"{T}/src-{version}"
    for n in ("kernel", "user", "bootloader", "tests"):
        shutil.copytree(f"{RACINE}/{n}", f"{d}/{n}")
    for n in ("Makefile", "linker.ld"):
        shutil.copy(f"{RACINE}/{n}", d)
    with open(f"{d}/kernel/release_key.h", "wb") as f:
        f.write(sh("sh", "tests/gen_release_key.sh", f"{T}/bonne.pub", cwd=d))
    sh(sys.executable, "tests/gen_tls.py", f"{T}/racines", "kernel", cwd=d)
    p = f"{d}/kernel/lilos.h"
    s, n = re.subn(r'(#define LILOS_VERSION )"[^"]*"', rf'\1"{version}"', open(p, encoding="utf-8").read())
    assert n == 1
    open(p, "w", encoding="utf-8").write(s)
    return d, subprocess.Popen(["make", "-j2", "all"], cwd=d, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def publier(nom, version, noyau, avec="bonne", servi=None, manifeste=None, apres=b""):
    d = f"{T}/www/{nom}"
    os.makedirs(d)
    m = manifeste or (f"LILOS-MAJ 1\nversion {version}\ntaille {len(noyau)}\n"
                      f"sha256 {hashlib.sha256(noyau).hexdigest()}\n").encode()
    open(f"{T}/m", "wb").write(m)
    sh("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", f"{T}/{avec}.pem", "-in", f"{T}/m", "-out", f"{d}/lilos.maj.sig")
    open(f"{d}/lilos.maj", "wb").write(m + apres)
    open(f"{d}/lilos.kernel", "wb").write(noyau if servi is None else servi)


def certificat(nom, ext, par=None):
    sh("openssl", "genpkey", "-algorithm", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", f"{T}/{nom}.key")
    sh("openssl", "req", "-new", "-key", f"{T}/{nom}.key", "-subj", f"/CN={nom}", "-out", f"{T}/{nom}.csr")
    open(f"{T}/{nom}.ext", "w").write(ext)
    signe = ["-CA", f"{T}/{par}.crt", "-CAkey", f"{T}/{par}.key"] if par else ["-signkey", f"{T}/{nom}.key"]
    sh("openssl", "x509", "-req", "-in", f"{T}/{nom}.csr", *signe, "-extfile", f"{T}/{nom}.ext", "-days", "30", "-out", f"{T}/{nom}.crt")


CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
os.mkdir(f"{T}/racines")
certificat("racine", CA)
certificat("inconnue", CA)
shutil.copy(f"{T}/racine.crt", f"{T}/racines/racine.pem")
certificat("serveur", "subjectAltName=IP:10.0.2.2\n", "racine")
certificat("nom", "subjectAltName=DNS:exemple.test\n", "racine")
certificat("pirate", "subjectAltName=IP:10.0.2.2\n", "inconnue")
cle("bonne")
cle("autre")
constructions = {v: compiler(v) for v in ("0.4.1", "0.5.0")}
for v, (d, p) in constructions.items():
    err = p.communicate()[1]
    if p.returncode:
        sys.exit(f"compilation {v} :\n" + err.decode()[-2000:])
k050 = open(constructions["0.5.0"][0] + "/build/kernel.bin", "rb").read()
casse = b"\xfa\xf4\xeb\xfd" + bytes(8188)                 # cli ; hlt ; boucle
disque = f"{T}/lilos.img"
shutil.copy(constructions["0.4.1"][0] + "/build/lilos.img", disque)

abime = bytearray(k050)
abime[70000] ^= 1
publier("bon", "0.5.0", k050)
publier("casse", "0.5.1", casse)
publier("cle", "0.5.0", k050, avec="autre")
publier("modifie", "0.5.0", k050, apres=b"\n")
publier("ancien", "0.4.0", k050)
publier("meme", "0.4.1", k050)
publier("abime", "0.5.0", k050, servi=bytes(abime))
publier("court", "0.5.0", k050, servi=k050[:-1])
publier("long", "0.5.0", k050, servi=k050 + b"x")
publier("coupe", "0.5.0", k050)
publier("forme", "", k050, manifeste=b"LILOS-MAJ 1\nversion 0.5.0\ntaille 999999\nsha256 " + b"0" * 64 + b"\n")


class Muet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def saut(self, vers):
        self.send_response(302)
        self.send_header("Content-Security-Policy", "x" * 4200)
        self.send_header("Location", vers)
        self.end_headers()

    def do_GET(self):
        for nom in ("lilos.maj", "lilos.maj.sig", "lilos.kernel"):
            if self.path == f"/saut/{nom}":               # comme GitHub : ailleurs, avec une longue adresse
                return self.saut(f"{SUR}bon/{nom}?sig=" + "a" * 900)
            if self.path == f"/clair/{nom}":
                return self.saut(f"{URL}bon/{nom}")
            if self.path == f"/boucle/{nom}":
                return self.saut(f"/boucle/{nom}")
        if self.path != "/coupe/lilos.kernel":
            return super().do_GET()
        self.send_response(200)                           # connexion coupee au milieu du noyau
        self.send_header("Content-Length", str(len(k050)))
        self.end_headers()
        self.wfile.write(k050[:len(k050) // 2])


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Muet, directory=f"{T}/www"))
threading.Thread(target=srv.serve_forever, daemon=True).start()
URL = f"http://10.0.2.2:{srv.server_port}/"


def https(nom):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Muet, directory=f"{T}/www"))
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.load_cert_chain(f"{T}/{nom}.crt", f"{T}/{nom}.key")
    s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"https://10.0.2.2:{s.server_port}/"


SUR, NOM, PIRATE = https("serveur"), https("nom"), https("pirate")


def demarrer(attendu=None, session=True):
    vm = vmmod.Vm(net=True, disk=["-drive", f"format=raw,file={disque}"])
    if not session:
        return vm
    if not vm.wait(r"LilOS prêt", 0, 60):
        raise RuntimeError("pas de démarrage :\n" + vm.text())
    if attendu:
        ok(f"au démarrage : {attendu}", re.search(attendu, vm.text()) is not None, vm.text())
    vmmod.provision(vm)
    vmmod.login(vm)
    return vm


def check(vm, cmd, attendu, timeout=90):
    pos = len(vm.text())
    vm.type(cmd)
    ok(f"{cmd!r} -> /{attendu}/", vm.wait(re.escape(cmd) + r"\r?\n[\s\S]*?" + attendu, pos, timeout), vm.text()[pos:])
    vm.wait(vmmod.PROMPT + "$", pos, 20)


def redemarrer(vm):
    vm.type("redemarrer")
    try:
        vm.proc.wait(30)                                  # -no-reboot : QEMU se ferme
        ok("redémarrage", True)
    except subprocess.TimeoutExpired:
        ok("redémarrage", False, vm.text()[-500:])
    vm.close()


def controle():
    with open(disque, "rb") as f:
        f.seek(512)
        s = f.read(16)
    return s[4], s[5]                                     # actif, essai


avant = open(disque, "rb").read()
vm = demarrer()
check(vm, "miseajour", r"version 0\.4\.1, emplacement A\r?\n")
for nom, attendu in (("cle", "signature invalide"), ("modifie", "signature invalide"),
                     ("ancien", "plus ancienne"), ("meme", "déjà installée"), ("forme", "manifeste invalide"),
                     ("abime", "ne correspond pas"), ("court", "ne correspond pas"), ("long", "lilos.kernel : "),
                     ("coupe", "lilos.kernel : "),
                     ("absent", "le serveur répond 404")):
    check(vm, "miseajour " + URL + nom, attendu)
for adresse, attendu in ((PIRATE + "bon", "certificat refusé"), (NOM + "bon", "un autre serveur"),
                         (SUR + "clair", "redirection refusée"), (SUR + "boucle", "redirection refusée"),
                         (SUR + "cle", "signature invalide"), (SUR + "ancien", "plus ancienne")):
    check(vm, "miseajour " + adresse, attendu)
check(vm, "su " + vmmod.USER, r"\$ ")
check(vm, "miseajour " + URL + "bon", "permission refusée")
check(vm, "deconnexion", "# ")
ok("aucun refus n'écrit sur le disque", open(disque, "rb").read() == avant)

check(vm, "miseajour " + URL + "casse", r"version 0\.5\.1 installée")
check(vm, "miseajour", "sera essayée au prochain démarrage")
redemarrer(vm)
vm = demarrer(session=False)
ok("le noyau cassé ne démarre pas", not vm.wait(r"LilOS", 0, 6))
vm.close()
ok("essai consommé", controle() == (0, 2), str(controle()))

vm = demarrer(r"retour à la version précédente")
check(vm, "version", r"LilOS 0\.4\.1")
check(vm, "miseajour " + SUR + "saut", r"version 0\.5\.0 installée")
redemarrer(vm)
vm = demarrer(r"nouvelle version à l'essai")
ok("mise à jour confirmée", vm.wait("mise à jour confirmée", 0, 10), vm.text()[-500:])
check(vm, "miseajour", r"version 0\.5\.0, emplacement B\r?\n")
check(vm, "miseajour " + URL + "bon", "déjà installée")
check(vm, "miseajour " + URL + "meme", "plus ancienne")
redemarrer(vm)
ok("emplacement B actif", controle() == (1, 0), str(controle()))
vm = demarrer()
ok("0.5.0 redémarre sans essai", "LilOS 0.5.0" in vm.text() and "à l'essai" not in vm.text(), vm.text())
vm.close()

with open(disque, "r+b") as f:                            # secteur de contrôle perdu
    f.seek(512)
    f.write(bytes(512))
vm = demarrer()
check(vm, "miseajour", "ne se met pas à jour")
vm.close()

print("tous les tests passent" if not echecs else f"{len(echecs)} test(s) en echec")
sys.exit(bool(echecs))
