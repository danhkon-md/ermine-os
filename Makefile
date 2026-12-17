KERNEL_BIN   := target/x86_64-unknown-none/release/nest-boot
ISO_ROOT     := target/iso_root
ISO_OUT      := nest.iso
COM2_OUT     := target/oriel-com2.bin
LIMINE_DIR   := ./limine
QEMU_TIMEOUT ?= 15s
BUDGET_BYTES := 32768

.PHONY: build iso run size size-check clean

build:
	cargo +nightly build --release -p nest-boot

iso: build
	@if [ ! -d "$(LIMINE_DIR)" ]; then \
		echo "[ISO] ERROR: falta '$(LIMINE_DIR)'. En un clon limpio ejecuta primero: ./scripts/fetch-limine.sh" >&2; \
		exit 1; \
	fi
	@LIMINE_DIR="$(LIMINE_DIR)" ./scripts/fetch-limine.sh --verify-only || { \
		echo "[ISO] ERROR: verificación fail-closed de '$(LIMINE_DIR)' falló. Ejecuta: ./scripts/fetch-limine.sh" >&2; \
		exit 1; \
	}
	mkdir -p "$(ISO_ROOT)/boot/limine" "$(ISO_ROOT)/EFI/BOOT"
	cp -- "$(KERNEL_BIN)" "$(ISO_ROOT)/boot/nest-boot"
	cp -- limine.conf "$(ISO_ROOT)/boot/limine/limine.conf"
	cp -- "$(LIMINE_DIR)/limine-bios.sys" "$(ISO_ROOT)/boot/limine/"
	cp -- "$(LIMINE_DIR)/limine-bios-cd.bin" "$(ISO_ROOT)/boot/limine/"
	cp -- "$(LIMINE_DIR)/limine-uefi-cd.bin" "$(ISO_ROOT)/boot/limine/"
	cp -- "$(LIMINE_DIR)/BOOTX64.EFI" "$(ISO_ROOT)/EFI/BOOT/"
	xorriso -as mkisofs -R -r -J \
		-b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table -hfsplus \
		-apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		"$(ISO_ROOT)" -o "$(ISO_OUT)"
	"$(LIMINE_DIR)/limine" bios-install "$(ISO_OUT)"

run: iso
	rm -f -- "$(COM2_OUT)"
	timeout $(QEMU_TIMEOUT) qemu-system-x86_64 -M q35 -m 256M -enable-kvm -cpu host \
		-cdrom "$(ISO_OUT)" -serial stdio -serial file:"$(COM2_OUT)" \
		-display none -no-reboot

size: build
	cargo +nightly size --release -p nest-boot

size-check: build
	@cargo +nightly size --release -p nest-boot -- -A | awk -v limit=$(BUDGET_BYTES) '\
		$$1 == ".text"   { t = $$2 } \
		$$1 == ".rodata" { r = $$2 } \
		END { \
			total = t + r; \
			printf "[SIZE-CHECK] .text=%d B, .rodata=%d B, total=%d B (budget=%d B)\n", t, r, total, limit; \
			if (total == 0 || total > limit) { \
				printf "[SIZE-CHECK] FAIL: .text + .rodata (%d B) excede %d B\n", total, limit; \
				exit 1; \
			} \
			printf "[SIZE-CHECK] PASS (%.1f%% del presupuesto de 32 KiB)\n", (total * 100.0) / limit; \
		}'

clean:
	cargo clean
	rm -f -- "$(ISO_OUT)"
