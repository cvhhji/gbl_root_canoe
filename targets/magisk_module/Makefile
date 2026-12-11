BOOTMENU_DIR ?= ../../submodules/uefi/build
USE_PREBUILT_EFI ?= 0

clean:
	rm -rf build || true
copy_resources:
	rm -rf build/module build/module_android.zip
	mkdir -p build/module
	cp -r module/* build/module/
	set -a; . ../../VERSION; set +a; \
		sed -e "s/@VERSION@/$$VERSION/" -e "s/@VERSION_CODE@/$$VERSION_CODE/" \
		module/module.prop.in > build/module/module.prop
	rm build/module/module.prop.in
	set -e; \
	for image in ../../ablrepo/*/abl.img; do \
		[ -f "$$image" ] || continue; \
		product_dir=$$(dirname "$$image"); \
		destination="build/module/ablrepo/$$(basename "$$product_dir")"; \
		mkdir -p "$$destination"; \
		cp "$$image" "$$product_dir/abl.sha256" "$$destination/"; \
	done
submodule_uefi: copy_resources
	if [ "$(USE_PREBUILT_EFI)" != 1 ]; then $(MAKE) -C ../../submodules/uefi build tools; fi
	cp "$(BOOTMENU_DIR)/BDS.efi" ./build/module/BDS.efi
	cp "$(BOOTMENU_DIR)/ArbTools.efi" ./build/module/efisp/tools/ArbTools.efi
	cp "$(BOOTMENU_DIR)/BLTools.efi" ./build/module/efisp/tools/BLTools.efi
	cp "$(BOOTMENU_DIR)/RebootTools.efi" ./build/module/efisp/tools/RebootTools.efi
submodule_patcher: copy_resources
	cd ../../submodules/patcher && make build_android
	cp ../../submodules/patcher/build/patch_abl_android ./build/module/bin/patch_abl
submodule_ablfvextractor: copy_resources
	cd ../../submodules/ablfvextractor && make build_android
	cp ../../submodules/ablfvextractor/build/extractfv_android ./build/module/bin/extractfv
submodule_magisk_tools: copy_resources
	cd ../../submodules/magisk_tools && make build_android
	cp ../../submodules/magisk_tools/build/patch_tools ./build/module/bin/patch_tools
submodule_settings: copy_resources
	$(MAKE) -C ../../submodules/hawi_image build_android
	cp ../../submodules/hawi_image/build/hawi_image_android ./build/module/bin/hawi_image
build: submodule_uefi submodule_patcher submodule_ablfvextractor submodule_magisk_tools submodule_settings
	python3 ../../tools/strip_comments.py build/module
	cd build/module && find . -type f ! -path './META-INF/*' ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
	cd build/module && zip -r ../module_android.zip ./

.PHONY: clean copy_resources submodule_uefi submodule_patcher submodule_ablfvextractor submodule_magisk_tools build
