# GBL Root Canoe

[English](README.md) · [下载](https://github.com/cvhhji/gbl_root_canoe/releases/latest) · [使用文档](https://github.com/cvhhji/gbl_root_canoe/wiki) · [Android 应用](https://github.com/cvhhji/gbl_root_manager)

Canoe 平台的伪回锁模块、BDS 启动菜单和镜像修补工具。项目基于 [SuperTurtleDev/gbl_root_canoe](https://github.com/SuperTurtleDev/gbl_root_canoe)，保留原有 ABL 入口和 `persist/efisp` 布局。作者：zaomi。

启动时，兼容的 ABL 从 **efisp 分区**加载 BDS，再由菜单启动 `persist/efisp/boot.efi`。`boot.efi` 使用本机固件里的 LinuxLoader 生成；需要旧版 ABL 时，只替换入口所需的 ABL，两者不必同版本。

## 适用范围

面向 Canoe 平台，应用按 `SM8845`、`SM8850`、`SM8850P` 识别。手机需要 root、可写入的目标分区，以及兼容的 ABL 和加载器。内核中的 Baseband Guard 可能阻止操作。请尽量在已解锁设备上使用，并保留能恢复当前固件的途径。

同一芯片的不同机型、固件不一定使用相同入口。工具会检查镜像特征；不能识别时应先查看日志。Hawi 平台请使用 [gbl_root_hawi](https://github.com/cvhhji/gbl_root_hawi)。

## 下载与安装

| 文件 | 用途 |
| --- | --- |
| `magisk_module.zip` | 在 KernelSU、Magisk 或 APatch 中安装，提供安装脚本和 WebUI |
| `toolkit_windows.zip` | Windows 一键生成启动文件 |
| `toolkit_linux.zip` | Linux 工具包 |
| `toolkit_android.zip` | Android arm64 独立工具包 |

这些文件在 [Release](https://github.com/cvhhji/gbl_root_canoe/releases/latest) 下载。想在手机上完成安装、管理启动项和修补镜像，可以使用 [EFI Manager](https://github.com/cvhhji/gbl_root_manager/releases/latest)，无需先装模块。

模块安装依次选择语言、first-stage、vendor_boot，确认当前 ABL 为官方原厂镜像后，再选择首次安装或仅更新模块。**已有启动环境时选择仅更新模块**，随后在 WebUI 更新 BDS 和工具。首次部署前请读 [安装指南](https://github.com/cvhhji/gbl_root_canoe/wiki/Installation)，其中说明了旧 ABL 的使用条件和首次安装的数据处理提示。

## 一键修补工具

解压完整工具包，把本机固件的 `abl.img` 放进 `images/`。Windows 双击 `build.bat`；Linux 运行 `bash build.sh`；Android 用支持执行脚本的文件管理器运行 `build.sh`。无需填写镜像路径。

```text
images/abl.img       输入
efisp/boot.efi       修补后的 Android 启动文件
ABL_original.efi    提取出的原加载器
patch_log.txt       修补日志
BDS.efi             启动菜单，随工具包提供
```

工具包只生成文件。`efisp/` 目录内容应放到手机的 `persist/efisp/`，`BDS.efi` 刷入 **efisp 分区**；原始加载器不能当作 BDS 刷入。具体步骤见 [工具包](https://github.com/cvhhji/gbl_root_canoe/wiki/Toolkits)。

## 分区修补与 OTA

first-stage 修补 `init_boot` 中 Android 首次挂载阶段的校验，使修改过、受校验的分区也能挂载。支持官方 `init` 和 root 保存的 `init.real`，保留其他 ramdisk 内容；无法确认的布局会停止处理。

vendor_boot 修补**仅限一加设备**，用于处理 `oplus_secure_guard_new` 的加载。两项都可单独选择，模块不保存分区镜像备份。EFI Manager 可在设置中开启“备份修补前镜像”，默认关闭。

OTA 安装完成、重启前，处理另一槽位。当前为 A 时目标是 B，当前为 B 时目标是 A。Canoe 会检查目标 ABL 的入口能力，必要时保留当前可用旧 ABL，并从目标槽位生成新的 `boot.efi`。需要保留 first-stage 或 vendor_boot 修补时，要在本次操作中勾选。见 [OTA 更新](https://github.com/cvhhji/gbl_root_canoe/wiki/OTA)。

## 启动菜单

分区枚举完成后清空输入队列，检测音量上键 2 秒。提前松开的按键不会保留到检测阶段。进入菜单后用音量键选择、电源键确认。

Android Tools 包含 Reboot Tools、BL Tools、ARB Tools。Superfastboot 的“返回”位于最下面，可直接回到启动菜单。用法见 [菜单与工具](https://github.com/cvhhji/gbl_root_canoe/wiki/Boot-Menu)。

## 文件位置

| 内容 | 位置 |
| --- | --- |
| BDS | 原始 `efisp` 分区 |
| Android 加载器 | `/mnt/vendor/persist/efisp/boot.efi` |
| 旧加载器回退项 | `persist/efisp/boot_backup.efi`，替换内容时保留 |
| 启动项与工具 | `persist/efisp/BOOTENTRIES`、`persist/efisp/tools/` |
| 菜单设置 | `persist/efisp/settings.fat` |
| 模块日志 | 模块目录的 `tmp/flash.log` |

更新会保留已有菜单设置。卸载模块只移除管理程序，已写入的分区和启动文件仍保留。

## 从源码构建

使用 Linux，安装 GCC、Clang、LLD、LLVM、Make、ZIP、Python 3、`uuid-dev`、`liblzma-dev` 和 `libssl-dev`。Windows 目标需要 MinGW-w64；Android 目标需要 NDK。构建分发包不需要提供手机镜像。

```sh
export NDK_PATH=/path/to/android-ndk
python3 -m pip install tree-sitter-language-pack==0.11.0 tree-sitter==0.25.2
make -C submodules/uefi build tools
make target_magisk_module USE_PREBUILT_EFI=1
```

其他目标为 `target_toolkit_windows`、`target_toolkit_linux`、`target_toolkit_android` 和 `target_android_app_payload`。完整说明见 [构建指南](https://github.com/cvhhji/gbl_root_canoe/wiki/Building)。应用仓库只封装两平台组件，固件源码在各自仓库维护。

[贡献者](Contributors.md) · [许可证](LICENSE) · [上游](https://github.com/SuperTurtleDev/gbl_root_canoe)
