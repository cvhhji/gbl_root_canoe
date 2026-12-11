PLATFORM := canoe
PYTHON ?= python3
NDK_PATH ?= $(ANDROID_HOME)/ndk/29.0.14206865

.PHONY: export
export:
	git -C ../.. diff --no-ext-diff --no-textconv --ignore-cr-at-eol --quiet HEAD
	$(MAKE) -C ../../submodules/uefi build tools securefastboot
	$(MAKE) -C ../../submodules/hawi_image build_android NDK_PATH="$(NDK_PATH)"
	$(MAKE) -C ../../targets/magisk_module build NDK_PATH="$(NDK_PATH)" USE_PREBUILT_EFI=1
	$(PYTHON) export_payload.py --platform $(PLATFORM) --source ../.. --module ../../targets/magisk_module/build/module_android.zip --wrapper ../../submodules/uefi/build/SecureFastboot.efi --output build/$(PLATFORM)-payload.zip
