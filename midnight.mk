# Midnight image for the Nitrokey 3A NFC Hacker (LPC55).  See docs/midnight.md.
#
# Kept apart from the upstream Makefiles so that rebasing onto upstream stays simple.
#   make -f midnight.mk test       host tests of the app and the host client
#   make -f midnight.mk build      firmware image -> artifacts/midnight-nk3xn.bin
#   make -f midnight.mk provision  first flash of a blank board (bootloader 1fc9:0021)
#   make -f midnight.mk flash      update a board that already runs this firmware

TARGET := thumbv8m.main-none-eabi
FEATURES ?= develop
BUILD_FEATURES := alloc,midnight,board-nk3xn,no-delog,$(FEATURES)
ARTIFACTS := artifacts
ELF := target/$(TARGET)/release/lpc55_runner
BIN := $(ARTIFACTS)/midnight-nk3xn.bin
BUILDER := utils/lpc55-builder

.PHONY: test
test:
	cargo test -p midnight-app -p nitrokey-midnight-cli
	cargo clippy -p midnight-app -p nitrokey-midnight-cli --all-targets -- -D warnings
	cargo fmt -p midnight-app -p nitrokey-midnight-cli -- --check

.PHONY: build
build:
	mkdir -p $(ARTIFACTS)
	cd runners/embedded && cargo build --release --target $(TARGET) \
		--no-default-features --features $(BUILD_FEATURES)
	cp $(ELF) $(ARTIFACTS)/midnight-nk3xn.elf
	arm-none-eabi-objcopy -O binary $(ELF) $(BIN)
	arm-none-eabi-size $(ELF)
	sha256sum $(BIN)

# Development configuration only: no secure boot, nothing sealed, undone by `reset`.
.PHONY: provision
provision: build
	$(MAKE) -C $(BUILDER) bl-config-cmpa-empty
	$(MAKE) -C $(BUILDER) bl-erase-all
	lpc55 reboot
	$(BUILDER)/scripts/usbwait.sh 1fc9:0021
	$(MAKE) -C $(BUILDER) bl-provision-keystore
	lpc55 reboot
	$(BUILDER)/scripts/usbwait.sh 1fc9:0021
	$(MAKE) -C $(BUILDER) bl-config-cmpa-develop
	lpc55 reboot
	$(BUILDER)/scripts/usbwait.sh 20a0:42dd
	lpc55 write-flash $(BIN)
	lpc55 reboot
	$(BUILDER)/scripts/usbwait.sh 20a0:42b2

.PHONY: flash
flash: build
	cd $(BUILDER) && ./scripts/boot-to-bootrom.sh
	$(BUILDER)/scripts/usbwait.sh 1fc9:0021 20a0:42dd
	$(MAKE) -C $(BUILDER) bl-erase-firmware
	lpc55 write-flash $(BIN)
	lpc55 reboot

.PHONY: reset
reset:
	$(MAKE) -C $(BUILDER) reset
