"""Ecrit kernel/curves.h (parametres d'OpenSSL, verifies ici) et kernel/roots.h (racines de release/racines).
Usage : python3 tests/gen_tls.py [dossier des racines] [dossier de sortie]"""
import glob, os, re, subprocess, sys

racines = sys.argv[1] if len(sys.argv) > 1 else "release/racines"
sortie = sys.argv[2] if len(sys.argv) > 2 else "kernel"


def octets(b, ind="    "):
    return "\n".join(ind + " ".join(f"0x{x:02x}," for x in b[i:i + 16]) for i in range(0, len(b), 16))


def courbe(nom):
    t = subprocess.run(["openssl", "ecparam", "-name", nom, "-param_enc", "explicit", "-conv_form", "uncompressed",
                        "-text", "-noout"], check=True, capture_output=True, text=True).stdout
    def champ(titre):
        return int(re.search(titre + r":.*?\n((?:    [0-9a-f:]+\n)+)", t).group(1).replace(":", "").replace("\n", "").replace(" ", ""), 16)
    p, a, b, n = champ("Prime"), champ("A"), champ("B"), champ("Order")
    g = champ(r"Generator \(uncompressed\)")
    l = (p.bit_length() + 7) // 8
    gx, gy = g >> (8 * l) & (1 << 8 * l) - 1, g & (1 << 8 * l) - 1
    assert a == p - 3 and (gy * gy - gx ** 3 + 3 * gx - b) % p == 0 and "Cofactor:  1" in t
    return l, p, n, b, gx, gy


with open(f"{sortie}/curves.h", "w") as f:
    f.write("/* Genere par tests/gen_tls.py : ne pas editer. */\n"
            "struct curve { uint32_t len; uint8_t p[48], n[48], b[48], g[96]; };\n")
    for nom, c in (("prime256v1", "p256"), ("secp384r1", "p384")):
        l, p, n, b, gx, gy = courbe(nom)
        f.write(f"static const struct curve {c} = {{ {l},\n")
        for v in (p.to_bytes(l, "big"), n.to_bytes(l, "big"), b.to_bytes(l, "big"),
                  gx.to_bytes(l, "big") + gy.to_bytes(l, "big")):
            f.write("  {\n" + octets(v) + " },\n")
        f.write("};\n")

noms = sorted(glob.glob(racines + "/*.pem"))
assert noms
with open(f"{sortie}/roots.h", "w") as f:
    f.write("/* Genere par tests/gen_tls.py depuis les certificats racines : ne pas editer. */\n")
    for i, nom in enumerate(noms):
        der = subprocess.run(["openssl", "x509", "-in", nom, "-outform", "DER"], check=True, capture_output=True).stdout
        f.write(f"/* {os.path.basename(nom)} */\nstatic const uint8_t root{i}[] = {{\n{octets(der)}\n}};\n")
    f.write("static const struct span roots[] = {\n" + "".join(f"    {{ root{i}, sizeof(root{i}) }},\n" for i in range(len(noms))) + "};\n")
