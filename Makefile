CC      := gcc
AS      := nasm
LD      := ld
OBJCOPY := objcopy

BUILD := build
SEED ?= $(shell date +%s)
ROUNDS ?= 60

CFLAGS := -m32 -std=gnu11 -O2 -Wall -Wextra -Ikernel \
          -ffreestanding -fno-pic -fno-pie -fstack-protector-strong -mstack-protector-guard=global \
          -fno-asynchronous-unwind-tables -fstack-clash-protection -mno-sse -mno-mmx -nostdlib
LDFLAGS := -m elf_i386 -T linker.ld -nostdlib -z noexecstack --build-id=none

C_SRC := $(wildcard kernel/*.c)

# Programmes du mode utilisateur : compiles a part, embarques dans le noyau
USER_PROGS := bonjour moi lire noter noyau ecrase boucle saisie metronome attaque
USER_OBJS  := $(patsubst %,$(BUILD)/user/%.bin.o,$(USER_PROGS))
UCFLAGS := -m32 -std=gnu11 -O2 -Wall -Wextra -Iuser -ffreestanding -fno-pic -fno-pie \
           -fno-stack-protector -fno-asynchronous-unwind-tables -mno-sse -mno-mmx -nostdlib

OBJS  := $(BUILD)/entry.o $(patsubst kernel/%.c,$(BUILD)/%.o,$(C_SRC)) $(USER_OBJS)

QEMU      := qemu-system-i386
QEMU_DISK := -drive format=raw,file=$(BUILD)/lilos.img -nic user,model=rtl8139

.PHONY: all iso test-iso test-repro test-editor run run-serial test-heap test-lib test-fs test-store test-disk test-update test-maj test-sha test-ed25519 test-net test-tls test-attack test-netattack fuzz-shell test clean

all: $(BUILD)/lilos.img

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/entry.o: kernel/entry.asm | $(BUILD)
	$(AS) -f elf32 $< -o $@

$(BUILD)/%.o: kernel/%.c kernel/lilos.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/release.o: kernel/release_key.h
$(BUILD)/net.o $(BUILD)/tcp.o: kernel/net_wire.h

$(BUILD)/user:
	mkdir -p $(BUILD)/user

$(BUILD)/user/crt0.o: user/crt0.asm | $(BUILD)/user
	$(AS) -f elf32 $< -o $@

$(BUILD)/user/%.o: user/%.c user/ulib.h | $(BUILD)/user
	$(CC) $(UCFLAGS) -c $< -o $@

$(BUILD)/user/%.elf: $(BUILD)/user/crt0.o $(BUILD)/user/%.o user/user.ld
	$(LD) -m elf_i386 -T user/user.ld -nostdlib -pie --no-dynamic-linker -z notext -z noexecstack --build-id=none -o $@ $(BUILD)/user/crt0.o $(BUILD)/user/$*.o

$(BUILD)/user/%.bin: $(BUILD)/user/%.elf
	$(OBJCOPY) -O binary $< $@

# le nom des symboles _binary_build_user_<prog>_bin_* vient du chemin relatif
$(BUILD)/user/%.bin.o: $(BUILD)/user/%.bin
	$(OBJCOPY) -I binary -O elf32-i386 -B i386 $< $@

$(BUILD)/kernel.elf: $(OBJS) linker.ld
	$(LD) $(LDFLAGS) -o $@ $(OBJS)

$(BUILD)/kernel.bin: $(BUILD)/kernel.elf
	$(OBJCOPY) -O binary $< $@

$(BUILD)/boot.bin: bootloader/bootloader.asm bootloader/layout.inc | $(BUILD)
	$(AS) -i bootloader/ -f bin $< -o $@

$(BUILD)/control.bin: bootloader/control.asm bootloader/layout.inc $(BUILD)/kernel.bin
	$(AS) -i bootloader/ -f bin -DKERNEL_SECTORS=$$(( ($$(stat -c %s $(BUILD)/kernel.bin) + 511) / 512 )) $< -o $@

# deux emplacements de 512 Ko, le second vide (voir bootloader/layout.inc)
$(BUILD)/lilos.img: $(BUILD)/boot.bin $(BUILD)/control.bin $(BUILD)/kernel.bin
	cat $^ > $@
	truncate -s $$(( (8 + 2 * 1024) * 512 )) $@

$(BUILD)/lilos.iso: bootloader/iso.sh bootloader/bootloader.asm bootloader/layout.inc $(BUILD)/kernel.bin
	sh bootloader/iso.sh $(BUILD)/kernel.bin $@

iso: $(BUILD)/lilos.iso

# deux compilations doivent donner exactement les memes fichiers
test-repro:
	rm -rf $(BUILD)/repro && mkdir -p $(BUILD)/repro
	$(MAKE) -B all iso >/dev/null && cp $(BUILD)/lilos.img $(BUILD)/lilos.iso $(BUILD)/repro/
	sleep 2
	$(MAKE) -B all iso >/dev/null
	cmp $(BUILD)/lilos.img $(BUILD)/repro/lilos.img
	cmp $(BUILD)/lilos.iso $(BUILD)/repro/lilos.iso

test-iso: iso
	python3 tests/iso_test.py $(BUILD)/lilos.iso

run: $(BUILD)/lilos.img
	$(QEMU) $(QEMU_DISK)

run-serial: $(BUILD)/lilos.img
	$(QEMU) $(QEMU_DISK) -display none -serial stdio

test-heap: | $(BUILD)
	$(CC) -m32 -O1 -g -DHOST_TEST -Ikernel -fsanitize=undefined \
		tests/heap_fuzz.c kernel/heap.c kernel/string.c -o $(BUILD)/heap_fuzz
	$(BUILD)/heap_fuzz

test-lib: | $(BUILD)
	gcc -O1 -g -w -Ikernel -fsanitize=address,undefined tests/lib_fuzz.c -o $(BUILD)/lib_fuzz
	$(BUILD)/lib_fuzz

test-fs: | $(BUILD)
	gcc -O1 -g -w -DHOST_TEST -Ikernel -fsanitize=address,undefined \
		tests/fs_fuzz.c kernel/fs.c kernel/heap.c kernel/string.c -o $(BUILD)/fs_fuzz
	$(BUILD)/fs_fuzz

test-editor: | $(BUILD)
	gcc -O2 -g -w -DHOST_TEST -Ikernel -fsanitize=address,undefined tests/editor_fuzz.c kernel/editor.c \
		kernel/fs.c kernel/heap.c kernel/string.c -o $(BUILD)/editor_fuzz
	$(BUILD)/editor_fuzz

test-store: | $(BUILD)
	gcc -O2 -g -w -DHOST_TEST -Ikernel -fsanitize=address,undefined tests/store_fuzz.c kernel/store.c \
		kernel/fs.c kernel/users.c kernel/sha256.c kernel/heap.c kernel/string.c -o $(BUILD)/store_fuzz
	$(BUILD)/store_fuzz

test-disk: all
	python3 tests/disk_test.py $(BUILD)/lilos.img

test-update: | $(BUILD)
	gcc -O1 -g -w -Ikernel -fsanitize=address,undefined tests/update_fuzz.c kernel/sha256.c kernel/string.c -o $(BUILD)/update_fuzz
	$(BUILD)/update_fuzz

test-maj:
	python3 tests/update_test.py

test-sha: | $(BUILD)
	gcc -O1 -g -w -Ikernel -fsanitize=address,undefined tests/sha_test.c kernel/sha256.c kernel/string.c -o $(BUILD)/sha_test
	$(BUILD)/sha_test

test-ed25519: | $(BUILD)
	sh tests/gen_release_key.sh | diff -u kernel/release_key.h - || { echo "kernel/release_key.h ne correspond pas a release/lilos-release.pub.pem : sh tests/gen_release_key.sh > kernel/release_key.h"; exit 1; }
	python3 tests/gen_ed25519.py > $(BUILD)/ed25519.vec
	gcc -O2 -g -w -Ikernel -fsanitize=address,undefined tests/ed25519_test.c kernel/ed25519.c kernel/sha512.c kernel/string.c -o $(BUILD)/ed25519_test
	$(BUILD)/ed25519_test $(BUILD)/ed25519.vec

test-net: | $(BUILD)
	gcc -O1 -g -w -Ikernel -fsanitize=address,undefined tests/net_fuzz.c kernel/net.c kernel/tcp.c kernel/string.c -o $(BUILD)/net_fuzz
	$(BUILD)/net_fuzz
	gcc -O1 -g -w -Ikernel -fsanitize=address,undefined tests/tcp_fuzz.c kernel/net.c kernel/tcp.c kernel/string.c -o $(BUILD)/tcp_fuzz
	$(BUILD)/tcp_fuzz
	gcc -O1 -g -w -Ikernel -fsanitize=address,undefined tests/slow_test.c kernel/net_app.c kernel/net.c kernel/tcp.c kernel/http.c kernel/string.c -o $(BUILD)/slow_test
	$(BUILD)/slow_test
	gcc -O1 -g -w -Ikernel -fsanitize=address,undefined tests/http_fuzz.c kernel/http.c kernel/string.c -o $(BUILD)/http_fuzz
	$(BUILD)/http_fuzz

test-tls:
	python3 tests/tls_test.py

test-attack: all
	python3 tests/attack_test.py $(BUILD)/lilos.img
	python3 tests/attack_test.py $(BUILD)/lilos.img sans-pae

test-netattack: all
	for c in rtl8139 e1000 pcnet; do python3 tests/net_attack.py $(BUILD)/lilos.img $$c || exit 1; done

fuzz-shell: all
	python3 tests/shell_fuzz.py $(SEED) $(ROUNDS) $(BUILD)/lilos.img

test: all
	python3 tests/qemu_test.py $(BUILD)/lilos.img

clean:
	rm -rf $(BUILD)
