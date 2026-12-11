BOOTMENU_DIR ?= ../../submodules/uefi/build
USE_PREBUILT_EFI ?= 0

clean:
	rm -rf build || true
copy_resources:
	rm -rf build/toolkit build/toolkit_windows.zip
	mkdir -p build/toolkit
	mkdir -p build/toolkit/bin
	cp -r resources/* build/toolkit/
submodule_uefi: copy_resources
	if [ "$(USE_PREBUILT_EFI)" != 1 ]; then $(MAKE) -C ../../submodules/uefi build tools; fi
	cp "$(BOOTMENU_DIR)/BDS.efi" ./build/toolkit/BDS.efi
	cp "$(BOOTMENU_DIR)/ArbTools.efi" ./build/toolkit/efisp/tools/ArbTools.efi
	cp "$(BOOTMENU_DIR)/BLTools.efi" ./build/toolkit/efisp/tools/BLTools.efi
	cp "$(BOOTMENU_DIR)/RebootTools.efi" ./build/toolkit/efisp/tools/RebootTools.efi
submodule_patcher: copy_resources
	cd ../../submodules/patcher && make build_windows
	cp ../../submodules/patcher/build/patch_abl.exe ./build/toolkit/bin/patch_abl.exe
submodule_ablfvextractor: copy_resources
	cd ../../submodules/ablfvextractor && make build_windows
	cp ../../submodules/ablfvextractor/build/extractfv.exe ./build/toolkit/bin/extractfv.exe
submodule_settings: copy_resources
	$(MAKE) -C ../../submodules/hawi_image build_windows
	cp ../../submodules/hawi_image/build/hawi_image.exe ./build/toolkit/bin/hawi_image.exe
	$(MAKE) -C ../../submodules/hawi_image build
	../../submodules/hawi_image/build/hawi_image settings ./build/toolkit/efisp/settings.fat
	printf '%s\n' canoe-menu-v1 > ./build/toolkit/efisp/MENU.ID
build: submodule_uefi submodule_patcher submodule_ablfvextractor submodule_settings
	python3 ../../tools/strip_comments.py build/toolkit

	cd build/toolkit && zip -r ../toolkit_windows.zip ./

.PHONY: clean copy_resources submodule_uefi submodule_patcher submodule_ablfvextractor build
