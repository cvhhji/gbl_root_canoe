clean:
	rm -rf build || true
copy_resources:
	rm -rf build/toolkit build/toolkit_android.zip
	mkdir -p build/toolkit
	mkdir -p build/toolkit/bin
	cp -r resources/* build/toolkit/
submodule_uefi: copy_resources
	cd ../../submodules/uefi && make build && make tools
	cp ../../submodules/uefi/build/BDS.efi ./build/toolkit/BDS.efi
	cp ../../submodules/uefi/build/ArbTools.efi ./build/toolkit/efisp/tools/ArbTools.efi
	cp ../../submodules/uefi/build/BLTools.efi ./build/toolkit/efisp/tools/BLTools.efi
	cp ../../submodules/uefi/build/RebootTools.efi ./build/toolkit/efisp/tools/RebootTools.efi
submodule_patcher: copy_resources
	cd ../../submodules/patcher && make build_android
	cp ../../submodules/patcher/build/patch_abl_android ./build/toolkit/bin/patch_abl
submodule_ablfvextractor: copy_resources
	cd ../../submodules/ablfvextractor && make build_android
	cp ../../submodules/ablfvextractor/build/extractfv_android ./build/toolkit/bin/extractfv
submodule_settings: copy_resources
	$(MAKE) -C ../../submodules/hawi_image build_android
	cp ../../submodules/hawi_image/build/hawi_image_android ./build/toolkit/bin/hawi_image
	$(MAKE) -C ../../submodules/hawi_image build
	../../submodules/hawi_image/build/hawi_image settings ./build/toolkit/efisp/settings.fat
	printf '%s\n' canoe-menu-v1 > ./build/toolkit/efisp/MENU.ID
build: submodule_uefi submodule_patcher submodule_ablfvextractor submodule_settings
	python3 ../../tools/strip_comments.py build/toolkit

	cd build/toolkit && zip -r ../toolkit_android.zip ./

.PHONY: clean copy_resources submodule_uefi submodule_patcher submodule_ablfvextractor build
