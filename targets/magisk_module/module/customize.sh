#!/system/bin/sh

umask 077
. "$MODPATH/bin/operation_lock.sh" || abort "Missing operation lock"
. "$MODPATH/bin/device_check.sh" || abort "Missing device checks"
gbl_platform canoe >/dev/null || abort "Unsupported chipset platform"
efi_operation_acquire || abort "Another boot component operation is running"
trap efi_operation_release EXIT

export KSU_MODULE=${KSU_MODULE:-fake_bl_efisp}

run_install_step() {
  : >"$RUNTIME_DIR/flash.log"
  "$@" >>"$RUNTIME_DIR/install.log" 2>&1
  install_result=$?
  [ ! -s "$RUNTIME_DIR/flash.log" ] || cat "$RUNTIME_DIR/flash.log" >>"$RUNTIME_DIR/install.log"
  return "$install_result"
}

prepare_menu_settings() (
  [ ! -L "$EFISP_DIR/settings.fat" ] || exit 1
  stage="$EFISP_DIR/settings.fat.new-$$"
  [ ! -e "$stage" ] && [ ! -L "$stage" ] || exit 1
  trap 'rm -f "$stage"' EXIT
  if [ -e "$EFISP_DIR/settings.fat" ]; then
    "$MODPATH/bin/hawi_image" check-settings "$EFISP_DIR/settings.fat" && exit 0
    "$MODPATH/bin/hawi_image" repair-settings "$EFISP_DIR/settings.fat" "$stage" || exit 1
  else
    "$MODPATH/bin/hawi_image" settings "$stage" || exit 1
  fi
  "$MODPATH/bin/hawi_image" check-settings "$stage" && mv "$stage" "$EFISP_DIR/settings.fat"
)

read_volume_key() {
  case "$(timeout 0.5 getevent -l 2>/dev/null)" in
    *KEY_VOLUMEUP*) echo up ;;
    *KEY_VOLUMEDOWN*) echo down ;;
  esac
}

detect_default_language() {
  saved_language=$(ksud module config get user_lang 2>/dev/null)
  case "$saved_language" in
    zh|en) echo "$saved_language"; return ;;
  esac
  case "$(sed -n 's/^name=//p' /data/adb/modules/fake_bl_efisp/module.prop 2>/dev/null)" in
    '假回锁') echo zh; return ;;
    'Fake BL EFISP') echo en; return ;;
  esac
  system_locale=$(getprop persist.sys.locale 2>/dev/null)
  [ -n "$system_locale" ] || system_locale=$(getprop ro.product.locale 2>/dev/null)
  case "$system_locale" in
    zh*) echo zh ;;
    *) echo en ;;
  esac
}

LANG=$(detect_default_language)
ui_print "============================================="
ui_print "  Please select language / 请选择语言"
ui_print "  Vol+ = Chinese  |  Vol- = English"
ui_print "  10s keep current / 10秒后保持当前: $LANG"
ui_print "============================================="

language_start=$(date +%s)
while [ "$(($(date +%s) - language_start))" -lt 10 ]; do
  keyevent=$(read_volume_key)
  if [ "$keyevent" = "up" ]; then
    LANG=zh
    break
  elif [ "$keyevent" = "down" ]; then
    LANG=en
    break
  fi
done

if [ "$LANG" = "zh" ]; then
  ui_print "[已选择中文 / Chinese selected]"
  module_name="假回锁"
  module_description="自动刷新bl相关分区到非活动槽位"
else
  ui_print "[English selected / 已选择英文]"
  module_name="Fake BL EFISP"
  module_description="Automatically flash BL-related partitions to inactive slot"
fi

ksud module config set user_lang "$LANG" 2>/dev/null || true
sed -i "s|^name=.*|name=$module_name|" "$MODPATH/module.prop"
sed -i "s|^description=.*|description=$module_description|" "$MODPATH/module.prop"

if [ "$LANG" = "zh" ]; then
  T_OPT_MENU="====================================="
  T_FIRST_STAGE_ASK="是否修补 first-stage（init_boot）？"
  T_FIRST_STAGE_RUN="- 正在修补当前槽位 first-stage..."
  T_FIRST_STAGE_DONE="first-stage 修补完成"
  T_OPT_ASK="是否启用 oplus_secure_guard_new（vendor_boot）？仅限一加设备。"
  T_OPT_UP_YES="音量上 = 启用修补"
  T_OPT_DOWN_SKIP="音量下 = 跳过修补"
  T_OPT_RUN_VB="- 开始屏蔽 oplus_secure_guard_new（vendor_boot）..."
  T_OPT_FINISH_VB="oplus_secure_guard_new（vendor_boot）屏蔽完成"
  T_OPT_SKIP="已跳过额外修补步骤"
  T_BIN_FAIL="执行失败！"
  T_STOCK_ABL_ASK="请确认当前槽位的 ABL 是否为官方原厂 ABL"
  T_STOCK_ABL_YES="音量上 = 是，继续安装"
  T_STOCK_ABL_NO="音量下 = 否，终止安装"
  T_STOCK_ABL_ABORT="已终止安装，请先刷回当前槽位的官方原厂 ABL，再刷此模块"

  T_VERIFY="- 正在验证设备型号"
  T_DEVICE_OK="- 设备验证完成："
  T_PERM="- 正在设置权限"
  T_EFISP_TITLE="确保你的内核没有Baseband Guard，设备BL锁已经解锁"
  T_SOC="确保你的设备是8gen5/8elitegen5"
  T_CHECK_EXP="检测漏洞中..."
  T_INSTALL_CHOICE="请选择是否第一次安装假回锁"
  T_VOL_UP="音量上为是（全新安装，需要格式化）"
  T_VOL_DOWN="音量下为否（如果之前安装过一次假回锁或者刚刚首次安装并格式化，建议选否）"
  T_TIP_YES="如果选择是，将会布置 efisp 启动项到 persist 并将 BDS 刷入 efisp 分区，然后重启recovery 进行格式化，格式化后请安装一次这个模块来完成安装，这时选否"
  T_TIP_NO="如果选择否，将会安装OTA更新补丁，每次OTA更新后都需要打开这个模块来安装补丁，来保留BL版本，安装完成后重启系统即可"
  T_SEL_YES="选择了是，正在安装包含补丁的efisp"
  T_NO_SLOT="无法识别当前槽位，已中止安装"
  T_PATCH_FAIL="补丁应用失败，已中止安装"
  T_NO_GBL="检测到当前 ABL 没有 GBL 漏洞"
  T_ABLREPO_CONFIRM="ABL repo 中有带漏洞的旧版 ABL，是否下载并降级 abl 分区？"
  T_ABLREPO_CONFIRM_YES="音量上 = 下载并降级"
  T_ABLREPO_CONFIRM_NO="音量下 = 取消"
  T_ABLREPO_DECLINED="已取消降级，中止安装"
  T_ABLREPO_LOCAL="已从本地模块找到 ABL"
  T_ABLREPO_LOCAL_BAD="本地 ABL 校验失败，尝试云端"
  T_ABLREPO_CLOUD="正在从云端下载 ABL..."
  T_ABLREPO_CLOUD_BAD="云端 ABL 校验失败"
  T_ABLREPO_FAIL="ABL repo 查找失败，请手动刷写带 GBL 漏洞的旧版本 ABL 到 abl 分区后重试"
  T_ABLREPO_DOWNGRADE="正在降级 abl 分区..."
  T_ABLREPO_OK="abl 分区已降级"
  T_ABL_SETRW_FAIL="abl 分区设置可写失败"
  T_ABL_FLASH_FAIL="abl 分区降级刷写失败"
  T_SETRW_FAIL="efisp 分区设置可写失败"
  T_FLASH_FAIL="efisp 分区刷写失败"
  T_PERSIST_NOT_MOUNTED="persist 分区未挂载到 /mnt/vendor/persist"
  T_EFISP_DIR_FAIL="创建 efisp 启动目录失败"
  T_EFISP_WRITE_FAIL="写入 efisp 启动文件失败"
  T_PLACE_BOOT="正在布置 efisp 启动项到 persist"
  T_FLASH_BDS="正在将 BDS 刷入 efisp 分区"
  T_DONE_YES="安装完成，请重启到recovery进行格式化，格式化后请安装一次这个模块来完成安装，这时选否"
  T_SEL_NO="选择了否，正在安装OTA更新模块"
  T_DONE_NO="安装完成，请重启系统即可"
else
  T_OPT_MENU="====================================="
  T_FIRST_STAGE_ASK="Patch first-stage (init_boot)?"
  T_FIRST_STAGE_RUN="- Patching first-stage in the current slot..."
  T_FIRST_STAGE_DONE="First-stage patch completed"
  T_OPT_ASK="Enable oplus_secure_guard_new (vendor_boot)? OnePlus devices only."
  T_OPT_UP_YES="Vol+ = Enable patches"
  T_OPT_DOWN_SKIP="Vol‑ = Skip patches"
  T_OPT_RUN_VB="- Blocking oplus_secure_guard_new (vendor_boot)..."
  T_OPT_FINISH_VB="oplus_secure_guard_new (vendor_boot) blocked"
  T_OPT_SKIP="Extra patch skipped"
  T_BIN_FAIL="Binary execution failed!"
  T_STOCK_ABL_ASK="Is the ABL in the current slot an official stock image?"
  T_STOCK_ABL_YES="Vol+ = Yes, continue"
  T_STOCK_ABL_NO="Vol- = No, abort"
  T_STOCK_ABL_ABORT="Installation aborted. Restore the official stock ABL to the current slot, then install this module again"

  T_VERIFY="- Verifying device model"
  T_DEVICE_OK="- Device verified:"
  T_PERM="- Setting permissions"
  T_EFISP_TITLE="Ensure kernel has no Baseband Guard and BL bootloader is unlocked"
  T_SOC="Ensure device is 8gen5 / 8elitegen5"
  T_CHECK_EXP="Detecting exploit..."
  T_INSTALL_CHOICE="Is this your first time installing Fake BL EFISP?"
  T_VOL_UP="Vol+ = YES (Fresh install, requires format)"
  T_VOL_DOWN="Vol‑ = NO (If installed before or just formatted)"
  T_TIP_YES="If YES: efisp boot entries placed on persist and BDS flashed to efisp, reboot to recovery and format data, then reinstall this module and select NO"
  T_TIP_NO="If NO: OTA patch will be installed, after each OTA, flash this module again to keep BL version"
  T_SEL_YES="Selected YES, installing patched efisp"
  T_NO_SLOT="Failed to detect current slot, abort"
  T_PATCH_FAIL="Failed to apply patch, abort"
  T_NO_GBL="Current ABL lacks the GBL vulnerability"
  T_ABLREPO_CONFIRM="An older ABL with the GBL vuln is available in the ABL repo. Download and downgrade the abl partition?"
  T_ABLREPO_CONFIRM_YES="Vol+ = download and downgrade"
  T_ABLREPO_CONFIRM_NO="Vol‑ = cancel"
  T_ABLREPO_DECLINED="Downgrade cancelled, aborting"
  T_ABLREPO_LOCAL="Found ABL in local module"
  T_ABLREPO_LOCAL_BAD="Local ABL verification failed, trying cloud"
  T_ABLREPO_CLOUD="Downloading ABL from cloud..."
  T_ABLREPO_CLOUD_BAD="Cloud ABL verification failed"
  T_ABLREPO_FAIL="ABL repo lookup failed. Manually flash an older ABL with the GBL vulnerability to the abl partition, then retry"
  T_ABLREPO_DOWNGRADE="Downgrading the abl partition..."
  T_ABLREPO_OK="abl partition downgraded"
  T_ABL_SETRW_FAIL="Failed to set abl to read‑write"
  T_ABL_FLASH_FAIL="Failed to flash abl partition"
  T_SETRW_FAIL="Failed to set efisp to read‑write"
  T_FLASH_FAIL="Failed to flash efisp"
  T_PERSIST_NOT_MOUNTED="persist is not mounted at /mnt/vendor/persist"
  T_EFISP_DIR_FAIL="efisp boot dir create failed"
  T_EFISP_WRITE_FAIL="efisp boot file write failed"
  T_PLACE_BOOT="Placing efisp boot entries on persist"
  T_FLASH_BDS="Flashing BDS to the efisp partition"
  T_DONE_YES="Install complete. Reboot to recovery and format data, then reinstall module and choose NO"
  T_SEL_NO="Selected NO, installing OTA update patch"
  T_DONE_NO="Install complete, please reboot"
fi

ui_print "$T_VERIFY"
_model=$(getprop ro.product.model 2>/dev/null)
ui_print "$T_DEVICE_OK $_model"
ui_print "$T_PERM"

set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644
set_perm "$MODPATH/module.prop" 0 0 0644
set_perm "$MODPATH/customize.sh" 0 0 0755

BY_NAME_DIR=/dev/block/by-name
RUNTIME_DIR=$MODPATH/tmp
PERSIST_MNT=/mnt/vendor/persist
EFISP_DIR=$PERSIST_MNT/efisp
mkdir -p "$RUNTIME_DIR" || abort "Cannot create module runtime directory"
: >"$RUNTIME_DIR/install.log"


ui_print ""
ui_print "$T_FIRST_STAGE_ASK"
ui_print "$T_OPT_UP_YES"
ui_print "$T_OPT_DOWN_SKIP"
while true; do
  first_stage_key=$(read_volume_key)
  case "$first_stage_key" in
  up)
    ui_print "$T_FIRST_STAGE_RUN"
    run_install_step sh "$MODPATH/bin/bl_flasher.sh" patch first_stage=1 || abort "$T_PATCH_FAIL"
    ui_print "$T_FIRST_STAGE_DONE"
    break
    ;;
  down) break ;;
  esac
done

detect_current_slot() {
  case "$(getprop ro.boot.slot_suffix 2>/dev/null)" in
    _a) echo _a ;;
    _b) echo _b ;;
    *) return 1 ;;
  esac
}

ui_print ""
ui_print "$T_OPT_MENU"
ui_print "$T_OPT_ASK"
ui_print "$T_OPT_UP_YES"
ui_print "$T_OPT_DOWN_SKIP"

EXTRA_PATCH_MODE=""
while true; do
  keyevent=$(read_volume_key)
  if [ "$keyevent" = up ]; then
    EXTRA_PATCH_MODE=vendor_boot
    break
  elif [ "$keyevent" = down ]; then
    EXTRA_PATCH_MODE=skip
    ui_print "$T_OPT_SKIP"
    break
  fi
done

current_slot_suffix=$(detect_current_slot)
if [ -z "$current_slot_suffix" ]; then
  ui_print "$T_NO_SLOT"
  abort "slot detection failed"
fi
slot_letter=${current_slot_suffix#_}

if [ "$EXTRA_PATCH_MODE" = "vendor_boot" ]; then
  gbl_vendor_boot_supported || abort "vendor_boot patch is only available on OnePlus devices"
  ui_print "$T_OPT_RUN_VB"
  ui_print "- 当前槽位: $slot_letter"
  if [ ! -x "$MODPATH/bin/patch_tools" ]; then
    ui_print "$T_BIN_FAIL: patch_tools binary not found!"
    abort "patch_tools missing"
  fi
  run_install_step "$MODPATH/bin/patch_tools" patch_vendor "$slot_letter"
  ret=$?
  if [ "$ret" -ne 0 ]; then
    ui_print "$T_BIN_FAIL (vendor_boot ret:$ret)"
    abort "oplus_secure_guard_new (vendor_boot) patch failed"
  fi
  ui_print "$T_OPT_FINISH_VB"

fi

ui_print ""
ui_print "$T_OPT_MENU"
ui_print "$T_STOCK_ABL_ASK (abl$current_slot_suffix)"
ui_print "$T_STOCK_ABL_YES"
ui_print "$T_STOCK_ABL_NO"
while true; do
  keyevent=$(read_volume_key)
  if [ "$keyevent" = "up" ]; then
    break
  elif [ "$keyevent" = "down" ]; then
    abort "$T_STOCK_ABL_ABORT"
  fi
done

ABLREPO_URL="https://raw.githubusercontent.com/cvhhji/gbl_root_canoe/main/ablrepo"
. "$MODPATH/bin/abl_repo.sh" || abort "Missing ABL repository helper"

fetch_abl_from_repo() {
  repo_source=$(abl_repo_fetch "$MODPATH" "$RUNTIME_DIR/repo_abl.img" "$ABLREPO_URL") || return 1
  case "$repo_source" in bundled) ui_print "$T_ABLREPO_LOCAL" ;; cloud) ui_print "$T_ABLREPO_CLOUD" ;; esac
  probe_dir=$RUNTIME_DIR/repo-probe
  mkdir -p "$probe_dir" || return 1
  "$MODPATH/bin/extractfv" -o "$probe_dir" "$RUNTIME_DIR/repo_abl.img" >"$RUNTIME_DIR/repo-probe.log" 2>&1 &&
    "$MODPATH/bin/patch_abl" "$probe_dir/LinuxLoader.efi" "$probe_dir/patched.efi" >>"$RUNTIME_DIR/repo-probe.log" 2>&1 &&
    [ -s "$probe_dir/patched.efi" ] &&
    ! grep -q 'Warning: Failed to patch ABL GBL' "$RUNTIME_DIR/repo-probe.log"
}

ui_print "$T_EFISP_TITLE"
ui_print "$T_SOC"
ui_print "$T_CHECK_EXP"
current_slot=$(detect_current_slot)

ui_print "$T_INSTALL_CHOICE"
ui_print "$T_VOL_UP"
ui_print "$T_VOL_DOWN"
ui_print "$T_TIP_YES"
ui_print "$T_TIP_NO"

while true; do
  keyevent=$(read_volume_key)
  if [ "$keyevent" = "up" ]; then
    ui_print "$T_SEL_YES"
    if [ -z "$current_slot" ]; then
      ui_print "$T_NO_SLOT"
      abort "slot detection failed"
    fi
    grep -q " $PERSIST_MNT " /proc/mounts || abort "$T_PERSIST_NOT_MOUNTED"
    mkdir -p "$EFISP_DIR" || abort "$T_EFISP_DIR_FAIL"
    run_install_step prepare_menu_settings || abort "$T_PATCH_FAIL: settings.fat"
    abl_part="$BY_NAME_DIR/abl$current_slot"
    rm -f "$RUNTIME_DIR/LinuxLoader.efi" "$RUNTIME_DIR/patched.efi"
    if ! "$MODPATH/bin/extractfv" -o "$RUNTIME_DIR" -v "$abl_part" >> "$RUNTIME_DIR/extract.log" 2>&1 ||
       ! "$MODPATH/bin/patch_abl" "$RUNTIME_DIR/LinuxLoader.efi" "$RUNTIME_DIR/patched.efi" >> "$RUNTIME_DIR/patch.log" 2>&1 ||
       [ ! -s "$RUNTIME_DIR/patched.efi" ]; then
      ui_print "$T_PATCH_FAIL"
      abort "patch failed"
    fi
    if grep -q "Warning: Failed to patch ABL GBL" $RUNTIME_DIR/patch.log; then
      ui_print "$T_NO_GBL"
      ui_print "$T_ABLREPO_CONFIRM"
      ui_print "$T_ABLREPO_CONFIRM_YES"
      ui_print "$T_ABLREPO_CONFIRM_NO"
      repo_confirm=""
      while [ -z "$repo_confirm" ]; do
        keyevent=$(read_volume_key)
        if [ "$keyevent" = "up" ]; then
          repo_confirm=yes
        elif [ "$keyevent" = "down" ]; then
          repo_confirm=no
        fi
      done
      if [ "$repo_confirm" = "no" ]; then
        ui_print "$T_ABLREPO_DECLINED"
        abort "downgrade declined"
      fi
      if ! fetch_abl_from_repo; then
        ui_print "$T_ABLREPO_FAIL"
        abort "abl repo lookup failed"
      fi
      ui_print "$T_ABLREPO_DOWNGRADE"
      model_product=$(abl_repo_match "$MODPATH" "$RUNTIME_DIR/repo_abl.img" "$ABLREPO_URL") || abort "ABL does not match this device model"
      ui_print "- ABL: $model_product"
      abl_size=$(stat -c %s "$RUNTIME_DIR/repo_abl.img") || abort "Cannot read ABL size"
      [ "$abl_size" -gt 0 ] && [ "$abl_size" -le "$(blockdev --getsize64 "$abl_part")" ] || abort "ABL exceeds partition size"
      if ! blockdev --setrw "$abl_part" >> "$RUNTIME_DIR/flash.log" 2>&1; then
        ui_print "$T_ABL_SETRW_FAIL"
        abort "setrw abl failed"
      fi
      if ! dd if="$RUNTIME_DIR/repo_abl.img" of="$abl_part" bs=4M conv=fsync >> "$RUNTIME_DIR/flash.log" 2>&1; then
        ui_print "$T_ABL_FLASH_FAIL"
        abort "downgrade abl failed"
      fi
      sync
      dd if="$abl_part" of="$RUNTIME_DIR/abl-readback.img" bs=4096 count=$(( (abl_size + 4095) / 4096 )) 2>/dev/null || abort "Cannot read back ABL"
      head -c "$abl_size" "$RUNTIME_DIR/abl-readback.img" >"$RUNTIME_DIR/abl-prefix.img" || abort "Cannot verify ABL"
      cmp -s "$RUNTIME_DIR/repo_abl.img" "$RUNTIME_DIR/abl-prefix.img" || abort "ABL readback mismatch"
      ui_print "$T_ABLREPO_OK"
    fi

    ui_print "$T_PLACE_BOOT"
    if ! grep -q " $PERSIST_MNT " /proc/mounts; then
      ui_print "$T_PERSIST_NOT_MOUNTED"
      abort "persist not mounted"
    fi
    mkdir -p "$EFISP_DIR" || { ui_print "$T_EFISP_DIR_FAIL"; abort "efisp mkdir failed"; }
    [ -f "$EFISP_DIR/boot.efi" ] && mv "$EFISP_DIR/boot.efi" "$EFISP_DIR/boot_backup.efi"
    if ! cp "$RUNTIME_DIR/patched.efi" "$EFISP_DIR/boot.efi"; then
      ui_print "$T_EFISP_WRITE_FAIL"
      abort "efisp write failed"
    fi
    cp -r "$MODPATH/efisp/." "$EFISP_DIR/" || { ui_print "$T_EFISP_WRITE_FAIL"; abort "efisp write failed"; }
    if [ ! -s "$EFISP_DIR/MENU.ID" ]; then
      cat /proc/sys/kernel/random/uuid > "$EFISP_DIR/MENU.ID" || abort "menu settings init failed"
    fi
    sync

    ui_print "$T_FLASH_BDS"
    if ! blockdev --setrw "$BY_NAME_DIR/efisp" >> "$RUNTIME_DIR/flash.log" 2>&1; then
      ui_print "$T_SETRW_FAIL"
      abort "setrw failed"
    fi
    if ! dd if="$MODPATH/BDS.efi" of="$BY_NAME_DIR/efisp" bs=4M conv=fsync >> "$RUNTIME_DIR/flash.log" 2>&1; then
      ui_print "$T_FLASH_FAIL"
      abort "flash failed"
    fi
    sync
    ui_print "$T_DONE_YES"
    rm -f "$RUNTIME_DIR/LinuxLoader.efi" "$RUNTIME_DIR/patched.efi"
    break
  elif [ "$keyevent" = "down" ]; then
    if [ -d "$EFISP_DIR" ] && [ ! -s "$EFISP_DIR/MENU.ID" ]; then
      cat /proc/sys/kernel/random/uuid > "$EFISP_DIR/MENU.ID" || abort "menu settings init failed"
    fi
    ui_print "$T_SEL_NO"
    ui_print "$T_DONE_NO"
    rm -f "$RUNTIME_DIR/LinuxLoader.efi" "$RUNTIME_DIR/patched.efi"
    break
  fi
done


rm -rf "$MODPATH/ablrepo"
