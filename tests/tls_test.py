"""Client TLS du noyau, compile pour l'hote, face a OpenSSL et a des certificats pieges."""
import os, shutil, socket, subprocess, sys, tempfile, time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tmp = tempfile.TemporaryDirectory()
T = tmp.name
os.environ["ASAN_OPTIONS"] = "detect_leaks=0"          # le programme de test ne libere pas ses fichiers
NOW = "20270115120000"
ECERT, ENAME, EDATE, EPROTO, EALERT, ECUT = -42, -43, -44, -40, -41, -46
echecs = 0


def sh(*c, **k):
    r = subprocess.run(c, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **k)
    if r.returncode:
        sys.exit(f"{' '.join(c)}\n{r.stderr.decode()}")
    return r.stdout


def ok(nom, cond, detail=""):
    global echecs
    if not cond:
        echecs += 1
    print(("ok     " if cond else "ECHEC  ") + nom + ("" if cond else f"  {detail}"))


CLES = {"rsa": ["rsa", "-pkeyopt", "rsa_keygen_bits:2048"], "rsa4": ["rsa", "-pkeyopt", "rsa_keygen_bits:4096"],
        "rsa1": ["rsa", "-pkeyopt", "rsa_keygen_bits:1024"], "p256": ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
        "p384": ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"], "p521": ["ec", "-pkeyopt", "ec_paramgen_curve:P-521"]}
CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
SRV = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
SAN = "subjectAltName=DNS:a.exemple.test,DNS:*.joker.test,IP:10.0.2.2\n"


def cert(nom, cle, par=None, ext=None, sujet=None, md="sha256", debut="20270101000000Z", fin="20270401000000Z"):
    sh("openssl", "genpkey", "-algorithm", *CLES[cle], "-out", f"{T}/{nom}.key")
    with open(f"{T}/{nom}.ext", "w") as f:
        f.write(ext if ext is not None else SRV + SAN)
    sh("openssl", "req", "-new", "-key", f"{T}/{nom}.key", "-subj", f"/CN={sujet or nom}", "-out", f"{T}/{nom}.csr")
    signe = ["-cert", f"{T}/{par}.pem", "-keyfile", f"{T}/{par}.key"] if par else ["-selfsign", "-keyfile", f"{T}/{nom}.key"]
    open(f"{T}/index", "w").close()
    sh("openssl", "ca", "-batch", "-notext", "-config", f"{T}/ca.cnf", "-in", f"{T}/{nom}.csr", *signe, "-extfile", f"{T}/{nom}.ext",
       "-md", md, "-startdate", debut, "-enddate", fin, "-out", f"{T}/{nom}.pem")
    sh("openssl", "x509", "-in", f"{T}/{nom}.pem", "-outform", "DER", "-out", f"{T}/{nom}.der")


with open(f"{T}/ca.cnf", "w") as f:                       # « x509 -not_before » demande OpenSSL 3.4
    f.write(f"[ca]\ndefault_ca=d\n[d]\ndatabase={T}/index\nnew_certs_dir={T}\nrand_serial=yes\nunique_subject=no\n"
            "policy=p\nemail_in_dn=no\n[p]\ncommonName=supplied\n")

cert("rac-rsa", "rsa4", ext=CA)
cert("rac-ec", "p384", ext=CA, md="sha384")
cert("autre", "p256", ext=CA)
cert("int-rsa", "rsa", "rac-rsa", CA)
cert("int-ec", "p384", "rac-ec", CA, md="sha384")
cert("int-p256", "p256", "int-ec", CA, md="sha384")
cert("int-croise", "p384", "rac-rsa", CA, md="sha384")
cert("s-rsa", "rsa", "int-rsa")
cert("s-ec", "p256", "int-ec", md="sha384")
cert("s-p384", "p384", "int-p256")
cert("s-croise", "p256", "int-croise", md="sha384")
cert("s-direct", "p256", "rac-ec")
cert("s-long", "p256", "int-p256")

os.mkdir(f"{T}/racines")
for n in ("rac-rsa", "rac-ec"):
    shutil.copy(f"{T}/{n}.pem", f"{T}/racines")
shutil.copytree(f"{RACINE}/kernel", f"{T}/kernel")
shutil.copytree(f"{RACINE}/tests", f"{T}/tests")
sh(sys.executable, "tests/gen_tls.py", f"{RACINE}/release/racines", "kernel", cwd=T)
for n in ("roots.h", "curves.h"):
    ok(f"kernel/{n} correspond aux sources", open(f"{T}/kernel/{n}").read() == open(f"{RACINE}/kernel/{n}").read())
sh(sys.executable, "tests/gen_tls.py", f"{T}/racines", "kernel", cwd=T)
B, VITE = f"{T}/tls_test", f"{T}/tls_vite"               # VITE : sans ASan, pour les milliers de rejeux
for sortie, options in ((B, ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]), (VITE, [])):
    sh("gcc", "-O2", "-g", "-w", "-Ikernel", *options, "tests/tls_test.c",
       *(f"kernel/{n}.c" for n in ("x509", "pubkey", "bignum", "aead", "hkdf", "sha256", "sha512", "ed25519")), "-o", sortie, cwd=T)
print(sh(B, "vecteurs").decode().strip())


def chaine(nom, attendu, *certs, hote="a.exemple.test", date=NOW):
    r = int(sh(B, "chaine", hote, date, *(f"{T}/{c}.der" for c in certs)))
    ok(nom, r == attendu, f"{r} au lieu de {attendu}")


chaine("RSA, un intermédiaire", 0, "s-rsa", "int-rsa")
chaine("ECDSA P-256 signé par P-384", 0, "s-ec", "int-ec")
chaine("ECDSA P-384 signé par P-256", 0, "s-p384", "int-p256", "int-ec")
chaine("intermédiaire P-384 signé par RSA", 0, "s-croise", "int-croise")
chaine("intermédiaires en désordre, avec un intrus", 0, "s-long", "autre", "int-ec", "int-rsa", "int-p256")
chaine("signé par la racine", 0, "s-direct")
chaine("joker", 0, "s-direct", hote="x.joker.test")
chaine("nom en majuscules", 0, "s-direct", hote="A.Exemple.TEST")
chaine("adresse IP", 0, "s-direct", hote="10.0.2.2")
for h in ("exemple.test", "b.exemple.test", "joker.test", "x.y.joker.test", ".joker.test", "a.exemple.test.", "10.0.2.3", "xa.exemple.test"):
    chaine(f"mauvais nom : {h}", ENAME, "s-direct", hote=h)
chaine("pas encore valable", EDATE, "s-direct", date="20261231235959")
chaine("périmé", EDATE, "s-direct", date="20270401000001")
chaine("dernière seconde", 0, "s-direct", date="20270401000000")
chaine("intermédiaire absent", ECERT, "s-rsa")
chaine("intermédiaire d'une autre chaîne", ECERT, "s-rsa", "int-ec")

cert("x-seul", "p256")
chaine("auto-signé", ECERT, "x-seul")
cert("x-inconnu", "p256", "autre")
chaine("autorité inconnue", ECERT, "x-inconnu", "autre")
cert("x-imite", "p384", ext=CA, sujet="rac-ec", md="sha384")
cert("x-sous", "p256", "x-imite")
chaine("fausse racine du même nom", ECERT, "x-sous", "x-imite")
cert("x-sous2", "p256", "s-direct")
chaine("signé par un simple serveur", ECERT, "x-sous2", "s-direct")
cert("i-usage", "p256", "rac-ec", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n")
cert("x-usage", "p256", "i-usage")
chaine("autorité sans droit de signer des certificats", ECERT, "x-usage", "i-usage")
cert("i-long0", "p256", "rac-ec", "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n")
cert("i-long1", "p256", "i-long0", CA)
cert("x-long1", "p256", "i-long1")
cert("x-long0", "p256", "i-long0")
chaine("longueur de chaîne respectée", 0, "x-long0", "i-long0")
chaine("chaîne plus longue que permis", ECERT, "x-long1", "i-long1", "i-long0")
cert("i-noms", "p256", "rac-ec", CA + "nameConstraints=permitted;DNS:autre.test\n")
cert("x-noms", "p256", "i-noms")
chaine("contraintes de noms", ECERT, "x-noms", "i-noms")
cert("i-vieux", "p256", "rac-ec", CA, fin="20270110000000Z")
cert("x-vieux", "p256", "i-vieux")
chaine("intermédiaire périmé", ECERT, "x-vieux", "i-vieux")
cert("x-client", "p256", "rac-ec", SRV.replace("serverAuth", "clientAuth") + SAN)
chaine("certificat de client", ECERT, "x-client")
cert("x-critique", "p256", "rac-ec", SRV + SAN + "1.2.3.4=critical,ASN1:NULL\n")
chaine("extension critique inconnue", ECERT, "x-critique")
cert("x-toléré", "p256", "rac-ec", SRV + SAN + "1.2.3.4=ASN1:NULL\n")
chaine("extension inconnue non critique", 0, "x-toléré")
cert("x-sansnom", "p256", "rac-ec", SRV, sujet="a.exemple.test")
chaine("nom seulement dans le sujet", ENAME, "x-sansnom")
cert("x-large", "p256", "rac-ec", SRV + "subjectAltName=DNS:*.test,DNS:*,DNS:a.*.test\n")
chaine("joker trop large", ENAME, "x-large", hote="exemple.test")
cert("x-sha1", "p256", "rac-ec", md="sha1")
chaine("signature SHA-1", ECERT, "x-sha1")
cert("i-court", "rsa1", "rac-ec", CA)
cert("x-court", "p256", "i-court")
chaine("autorité RSA 1024 bits", ECERT, "x-court", "i-court")
for n in ("s-rsa", "s-ec"):
    d = bytearray(open(f"{T}/{n}.der", "rb").read())
    for nom, pos in (("signature", -1), ("contenu", d.find(b"exemple"))):
        m = bytearray(d)
        m[pos] ^= 1
        open(f"{T}/x-abime.der", "wb").write(m)
        chaine(f"{n}, {nom} modifié", ENAME if nom == "contenu" else ECERT, "x-abime", "int-rsa", "int-ec")

print(sh(B, "mutations", "5", *(f"{T}/{n}.der" for n in ("s-rsa", "s-ec", "rac-rsa", "int-croise", "x-noms"))).decode().strip())

# --- echanges avec OpenSSL ---


def serveur(cert_, inter, *args):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    open(f"{T}/chaine.pem", "w").write("".join(open(f"{T}/{i}.pem").read() for i in inter))
    p = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", f"{T}/{cert_}.pem", "-key", f"{T}/{cert_}.key",
                          "-cert_chain", f"{T}/chaine.pem", *args], cwd=f"{T}/www", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            break
        except OSError:
            time.sleep(0.05)
    return p, str(port)


os.mkdir(f"{T}/www")
gros = os.urandom(300000)
open(f"{T}/www/gros", "wb").write(gros)
open(f"{T}/www/petit", "wb").write(b"bonjour\n")


def va(port, chemin, *trace):
    r = subprocess.run([B, "va", "127.0.0.1", port, "a.exemple.test", NOW, chemin, *trace], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    try:
        return int(r.stderr), r.stdout
    except ValueError:
        return r.stderr.decode()[-600:], b""


for nom, c, inter in (("RSA-PSS", "s-rsa", ["int-rsa"]), ("ECDSA P-256", "s-ec", ["int-ec"]), ("ECDSA P-384", "s-p384", ["int-p256", "int-ec"])):
    p, port = serveur(c, inter, "-WWW", "-tls1_3")
    code, corps = va(port, "/gros")
    ok(f"{nom}, 300 Ko", code in (0, ECUT) and corps.endswith(gros), f"{code}, {len(corps)} octets")
    if c != "s-p384":
        code, corps = va(port, "/petit", f"{T}/trace-{c}")
        ok(f"{nom}, petit fichier", corps.endswith(b"bonjour\n"), code)
    p.kill()
for nom, attendu, c, args in (("TLS 1.2 seulement", (EALERT, EPROTO), "s-ec", ["-tls1_2"]),
                              ("AES seulement", (EALERT,), "s-ec", ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]),
                              ("groupe P-256 imposé", (EALERT, EPROTO), "s-ec", ["-tls1_3", "-groups", "P-256"]),
                              ("certificat client exigé", (EPROTO,), "s-ec", ["-tls1_3", "-Verify", "1"]),
                              ("autorité inconnue", (ECERT,), "x-seul", ["-tls1_3"])):
    p, port = serveur(c, ["int-ec"], "-WWW", *args)
    code, corps = va(port, "/petit")
    ok(nom, code in attendu and not corps, code)
    p.kill()

# serveur Python : fin annoncee, puis connexion coupee sans prevenir
import ssl, threading
open(f"{T}/plein.pem", "w").write(open(f"{T}/s-ec.pem").read() + open(f"{T}/int-ec.pem").read())
ecoute = socket.create_server(("127.0.0.1", 0))


def sert():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(f"{T}/plein.pem", f"{T}/s-ec.key")
    for propre in (True, False):
        c, _ = ecoute.accept()
        s = ctx.wrap_socket(c, server_side=True)
        s.recv(1000)
        s.sendall(b"abc" * 100)
        try:
            if propre:
                s.unwrap()
        except (ssl.SSLError, OSError):
            pass
        s.close()                                         # sans unwrap : pas d'annonce de fin


threading.Thread(target=sert, daemon=True).start()
port = str(ecoute.getsockname()[1])
code, corps = va(port, "/", f"{T}/trace-py")
ok("fin annoncée", code == 0 and corps == b"abc" * 100, code)
code, corps = va(port, "/")
ok("coupure sans annonce", code == ECUT, code)
parts = min(4, os.cpu_count() or 1)
rejeux = [subprocess.Popen([VITE, "rejoue", f"{T}/trace-py", "a.exemple.test", NOW, str(i), str(parts)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for i in range(parts)]
for p in rejeux:
    sortie = p.communicate()[0].decode().strip()
    ok("octets abîmés et coupures, " + sortie[:80], p.returncode == 0, sortie[-900:])

print("tous les tests passent" if not echecs else f"{echecs} test(s) en echec")
sys.exit(bool(echecs))
