#!/bin/sh
# Construit une image ISO qui démarre depuis un CD et, copiée telle quelle, depuis une clé USB.
#   sh bootloader/iso.sh build/kernel.bin build/lilos.iso
set -eu
export LC_ALL=C

kernel="$1"
iso="$2"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
asm="$(dirname "$0")/bootloader.asm"
size="$(stat -c %s "$kernel")"

# CD : un secteur de 2048 octets chargé par le BIOS, puis le noyau
mkdir -p "$tmp/cd/racine"
nasm -i "$(dirname "$0")/" -f bin -DCD -DKERNEL_SECTORS=$(( (size + 2047) / 2048 )) "$asm" -o "$tmp/cd/racine/lilos.bin"
cat "$kernel" >> "$tmp/cd/racine/lilos.bin"
truncate -s %2048 "$tmp/cd/racine/lilos.bin"
cp "$(dirname "$0")/../LICENSE" "$tmp/cd/racine/LICENSE"
# Dates fixes (celle du dernier commit) : la meme source donne le meme ISO
export TZ=UTC
date="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
find "$tmp/cd" -exec touch -d "@$date" {} +
genisoimage -quiet -V LILOS -o "$tmp/lilos.iso" \
  -b lilos.bin -no-emul-boot -boot-load-size 4 -boot-info-table \
  -hide boot.catalog "$tmp/cd/racine"

jour="$(date -d "@$date" +%Y%m%d%H%M%S00)"
for position in 813 830 864; do
  printf '%s\000' "$jour" | dd of="$tmp/lilos.iso" bs=1 seek=$(( 16 * 2048 + position )) conv=notrunc status=none
done

# Clé USB : le BIOS lit le secteur 0, laissé libre par ISO 9660. On y met le
# secteur de démarrage du disque, qui va chercher le noyau à sa place dans l'ISO.
u32() { od -An -tu4 -j "$1" -N 4 "$tmp/lilos.iso" | tr -d ' '; }

# genisoimage peut dater l'entrée « .. » de la racine de l'heure courante : on
# reprend la date de l'entrée « . »
racine=$(( $(u32 $(( 16 * 2048 + 158 ))) * 2048 ))
dd if="$tmp/lilos.iso" of="$tmp/date" bs=1 skip=$(( racine + 18 )) count=7 status=none
dd if="$tmp/date" of="$tmp/lilos.iso" bs=1 seek=$(( racine + 52 )) conv=notrunc status=none
catalogue="$(u32 $(( 17 * 2048 + 71 )))"
fichier="$(u32 $(( catalogue * 2048 + 40 )))"
nasm -i "$(dirname "$0")/" -f bin -DKERNEL_LBA=$(( (fichier + 1) * 4 )) -DKERNEL_SECTORS=$(( (size + 511) / 512 )) "$asm" -o "$tmp/usb.bin"
dd if="$tmp/usb.bin" of="$tmp/lilos.iso" conv=notrunc status=none

mv "$tmp/lilos.iso" "$iso"
chmod 644 "$iso"
