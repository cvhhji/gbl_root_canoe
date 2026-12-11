#!/system/bin/sh
efi_operation_acquire() {
  EFI_OPERATION_LOCK=/data/adb/efi-manager/operation.lock
  mkdir -p /data/adb/efi-manager || return 1
  if [ -n "${EFI_MANAGER_TOKEN:-}" ]; then
    [ -f "$EFI_OPERATION_LOCK/token" ] &&
      [ "$(cat "$EFI_OPERATION_LOCK/token")" = "$EFI_MANAGER_TOKEN" ] &&
      kill -0 "$(cat "$EFI_OPERATION_LOCK/pid")" 2>/dev/null || return 1
    return 0
  fi
  mkdir "$EFI_OPERATION_LOCK" 2>/dev/null || return 1
  EFI_OPERATION_OWNED=1
  EFI_MANAGER_TOKEN=$(cat /proc/sys/kernel/random/uuid) || return 1
  export EFI_MANAGER_TOKEN
  printf '%s\n' "$$" >"$EFI_OPERATION_LOCK/pid" &&
    printf '%s\n' "$EFI_MANAGER_TOKEN" >"$EFI_OPERATION_LOCK/token"
}
efi_operation_release() {
  if [ "${EFI_OPERATION_OWNED:-0}" = 1 ]; then
    rm -f "$EFI_OPERATION_LOCK/pid" "$EFI_OPERATION_LOCK/token"
    rmdir "$EFI_OPERATION_LOCK"
  fi
}
