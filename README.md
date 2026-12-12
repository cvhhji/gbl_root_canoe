# GBL Root Canoe

[中文](README_zh.md) · [Downloads](https://github.com/cvhhji/gbl_root_canoe/releases/latest) · [Wiki](https://github.com/cvhhji/gbl_root_canoe/wiki) · [Android app](https://github.com/cvhhji/gbl_root_manager)

Bootloader patches, a BDS boot menu, and image tools for Canoe. Based on [SuperTurtleDev/gbl_root_canoe](https://github.com/SuperTurtleDev/gbl_root_canoe), with the existing ABL entry point and `persist/efisp` layout. Maintained by zaomi.

A compatible ABL loads BDS from the **raw efisp partition**. BDS then starts `persist/efisp/boot.efi`, generated from the device firmware's LinuxLoader. An older ABL may be needed for the entry point; it does not need to match the version used to generate `boot.efi`.

## Compatibility

The companion app identifies Canoe by `SM8845`, `SM8850`, or `SM8850P`. Root, writable target partitions, and compatible firmware are required. Baseband Guard in the kernel can block writes. An unlocked bootloader is recommended. Keep a way to restore your current firmware.

A matching SoC alone does not establish firmware compatibility. Unrecognized images are rejected. For Hawi, use [gbl_root_hawi](https://github.com/cvhhji/gbl_root_hawi).

## Downloads

| Asset | Use |
| --- | --- |
| `magisk_module.zip` | Module installer and WebUI for KernelSU, Magisk, or APatch |
| `toolkit_windows.zip` | Windows image tools |
| `toolkit_linux.zip` | Linux image tools |
| `toolkit_android.zip` | Standalone Android arm64 tools |

Get the files from [Releases](https://github.com/cvhhji/gbl_root_canoe/releases/latest). [EFI Manager](https://github.com/cvhhji/gbl_root_manager/releases/latest) can deploy and manage the components on a rooted phone without installing the module first.

The module asks for a language, optional first-stage and vendor_boot patches, confirmation that the current ABL is an official stock image, and an installation mode. For an existing installation, choose the module update mode, then update BDS and tools in the WebUI. Read the [installation guide](https://github.com/cvhhji/gbl_root_canoe/wiki/Installation) before a first deployment, including its stock-ABL and data-formatting requirements.

## Image tools

Extract the entire toolkit and put your device's `abl.img` in `images/`. Double-click `build.bat` on Windows, run `bash build.sh` on Linux, or execute `build.sh` with an Android file manager that supports scripts. No image-path arguments are needed.

```text
images/abl.img       Input
efisp/boot.efi       Patched Android loader
ABL_original.efi    Extracted original loader
patch_log.txt       Patch log
BDS.efi             Bundled boot menu
```

The toolkit generates files for manual installation. Copy the `efisp/` contents to the phone's `persist/efisp/` and write `BDS.efi` to the **efisp partition**. Do not write the original loader there. See [Toolkits](https://github.com/cvhhji/gbl_root_canoe/wiki/Toolkits).

## Partition patches and OTA

The first-stage patch changes initial mount verification in `init_boot`, allowing modified checked partitions to be mounted. It supports stock `init` and the `init.real` saved by root patchers, preserves the other ramdisk files, and rejects ambiguous layouts.

The vendor_boot patch is **for OnePlus devices only** and changes how `oplus_secure_guard_new` is loaded. Both patches are optional. The module does not keep partition-image backups. EFI Manager has an optional backup switch, off by default.

After installing an OTA and before rebooting, process the other slot. Slot A targets B, and B targets A. Canoe checks the target ABL entry point, retains the working old ABL when needed, and builds `boot.efi` from the target slot. Select first-stage and vendor_boot again if they are needed on the new firmware. See [OTA](https://github.com/cvhhji/gbl_root_canoe/wiki/OTA).

## Boot menu and files

After partition discovery, BDS clears the input queue and checks Volume Up for two seconds. Earlier queued keys are discarded. Use volume keys to select and the power key to confirm. Android Tools includes Reboot Tools, BL Tools, and ARB Tools. The last Superfastboot item, Return, goes back to the boot menu without rebooting.

| File | Location |
| --- | --- |
| BDS | Raw `efisp` partition |
| Android loader | `/mnt/vendor/persist/efisp/boot.efi` |
| Previous-loader entry | `persist/efisp/boot_backup.efi`, retained when replacing different content |
| Entries and tools | `persist/efisp/BOOTENTRIES`, `persist/efisp/tools/` |
| Menu settings | `persist/efisp/settings.fat` |
| Module log | `tmp/flash.log` inside the module |

Updates retain menu settings. Uninstalling the module removes management files but does not restore partitions or remove the deployed boot files.

## Building

Use Linux with GCC, Clang, LLD, LLVM, Make, ZIP, Python 3, `uuid-dev`, `liblzma-dev`, and `libssl-dev`. Windows tools require MinGW-w64; Android targets require the NDK. Device images are not needed to build distribution packages.

```sh
export NDK_PATH=/path/to/android-ndk
python3 -m pip install tree-sitter-language-pack==0.11.0 tree-sitter==0.25.2
make -C submodules/uefi build tools
make target_magisk_module USE_PREBUILT_EFI=1
```

Other targets: `target_toolkit_windows`, `target_toolkit_linux`, `target_toolkit_android`, and `target_android_app_payload`. See [Building](https://github.com/cvhhji/gbl_root_canoe/wiki/Building). Firmware components remain in the platform repositories; the app repository packages them.

[Contributors](Contributors.md) · [License](LICENSE) · [Upstream](https://github.com/SuperTurtleDev/gbl_root_canoe)
