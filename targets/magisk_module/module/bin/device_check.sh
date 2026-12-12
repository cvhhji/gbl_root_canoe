#!/system/bin/sh

gbl_platform() (
  expected=$1
  soc=$(getprop ro.soc.model 2>/dev/null | tr '[:lower:]' '[:upper:]')
  soc=${soc%%-*}
  [ -n "$soc" ] || soc=$(getprop ro.board.platform 2>/dev/null | tr '[:lower:]' '[:upper:]')
  case "$soc" in
  SM8845 | SM8850 | SM8850P | CANOE) detected=canoe ;;
  SM8950 | SM8975 | HAWI) detected=hawi ;;
  *) return 1 ;;
  esac
  [ "$detected" = "$expected" ] || return 1
  printf '%s\n' "$soc"
  return 0
)

gbl_vendor_boot_supported() {
  for property in ro.product.manufacturer ro.product.brand ro.product.vendor.manufacturer ro.product.vendor.brand; do
    case "$(getprop "$property" 2>/dev/null | tr '[:upper:]' '[:lower:]')" in oneplus) return 0 ;; esac
  done
  return 1
}
