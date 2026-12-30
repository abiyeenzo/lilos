#!/usr/bin/env python3
"""Genere la carte memoire affichee en 3D sur l'accueil, a partir du noyau compile.
Usage : python3 site/gen-memoire.py [sortie]   (apres make ; site/memoire.js par defaut)"""
import json, os, re, subprocess, sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
elf = os.path.join(root, "build/kernel.elf")
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, "site/memoire.js")

header = open(os.path.join(root, "kernel/lilos.h"), encoding="utf-8").read()
version = re.search(r'LILOS_VERSION\s+"([^"]+)"', header).group(1)
const = lambda n: int(re.search(rf"#define {n}\s+(0x[0-9A-Fa-f]+)", header).group(1), 16)

sym, sizes = {}, []
for line in subprocess.check_output(["nm", "-S", "-n", elf], text=True).splitlines():
    f = line.split()
    if len(f) == 4:
        sizes.append((int(f[0], 16), int(f[1], 16), f[3]))
    sym[f[-1]] = int(f[0], 16)

image = open(os.path.join(root, "build/kernel.bin"), "rb").read()
base = sym["_start"]

def kind(a):
    if a in (0, const("STACK_GUARD")): return "g"
    if a == 0x7000: return "b"
    if sym["__text_start"] <= a < sym["__text_end"]: return "t"
    if sym["__rodata_start"] <= a < sym["__rodata_end"]: return "r"
    if sym["__rodata_end"] <= a < sym["__bss_start"]: return "d"
    if sym["__bss_start"] <= a < sym["_end"]: return "s"
    if const("STACK_GUARD") < a < const("STACK_TOP"): return "p"
    if a == 0xB8000: return "v"
    if a >= 0xA0000: return "m"
    return "f"

kinds, fill, names = "", [], {}
for i in range(256):
    a = i * 4096
    k = kind(a)
    kinds += k
    page = image[a - base:a - base + 4096] if a >= base else b""
    fill.append(round(100 * sum(1 for o in page if o) / 4096) if k in "trd" else 0)
    if k in "trds":
        inside = [(s, n) for (p, s, n) in sizes if p < a + 4096 and p + s > a]
        top = [n for _, n in sorted(inside, reverse=True)[:4]]
        if top:
            names[i] = top

data = {"version": version, "taille": len(image), "pages": kinds, "remplissage": fill, "noms": names}
with open(out, "w", encoding="utf-8") as f:
    f.write("// Genere par site/gen-memoire.py : ne pas modifier a la main.\n")
    f.write("window.LILOS_MEMOIRE = " + json.dumps(data, separators=(",", ":")) + ";\n")
print(f"{out} : LilOS {version}, {len(image)} octets, " + ", ".join(f"{k}={kinds.count(k)}" for k in "btrdspgvmf"))
