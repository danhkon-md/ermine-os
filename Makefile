KERNEL_BIN := target/x86_64-unknown-none/release/nest-boot
ISO_ROOT   := target/iso_root
ISO_OUT    := nest.iso
COM2_OUT   := target/oriel-com2.bin
LIMINE_DIR := ./limine

.PHONY: build iso run size clean

build:
	cargo +nightly build --release -p nest-boot

iso: build
	mkdir -p $(ISO_ROOT)/boot/limine $(ISO_ROOT)/EFI/BOOT
	cp $(KERNEL_BIN) $(ISO_ROOT)/boot/nest-boot
	cp limine.conf $(ISO_ROOT)/boot/limine/limine.conf
	cp $(LIMINE_DIR)/limine-bios.sys $(ISO_ROOT)/boot/limine/
	cp $(LIMINE_DIR)/limine-bios-cd.bin $(ISO_ROOT)/boot/limine/
	cp $(LIMINE_DIR)/limine-uefi-cd.bin $(ISO_ROOT)/boot/limine/
	cp $(LIMINE_DIR)/BOOTX64.EFI $(ISO_ROOT)/EFI/BOOT/
	xorriso -as mkisofs -R -r -J \
		-b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table -hfsplus \
		-apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		$(ISO_ROOT) -o $(ISO_OUT)
	$(LIMINE_DIR)/limine bios-install $(ISO_OUT)

run: iso
	rm -f $(COM2_OUT)
	qemu-system-x86_64 -M q35 -m 256M -enable-kvm -cpu host \
		-cdrom $(ISO_OUT) -serial stdio -serial file:$(COM2_OUT) \
		-display none -no-reboot

size: build
	cargo +nightly size --release -p nest-boot

clean:
	cargo clean
	rm -f $(ISO_OUT)
