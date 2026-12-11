#!/system/bin/sh

MODDIR=${MODDIR:-$(CDPATH= cd -- "$(dirname "$0")/.." 2>/dev/null && pwd)}
case "$1" in _a | _b) slot=$1 ;; *) echo 'Invalid first-stage slot' >&2; exit 1 ;; esac
case "$2" in apply | debug) mode=$2 ;; *) echo 'Invalid first-stage mode' >&2; exit 1 ;; esac
[ "$#" = 2 ] && [ -n "$MODDIR" ] && [ "$(id -u)" = 0 ] || exit 1
node=/dev/block/by-name/init_boot$slot
[ -b "$node" ] && [ -x "$MODDIR/bin/patch_tools" ] || { echo 'init_boot or patch_tools missing' >&2; exit 1; }
umask 077
mkdir -p "$MODDIR/tmp" || exit 1
work=$(mktemp -d "$MODDIR/tmp/first-stage$slot.XXXXXX") || exit 1
writing=0 committed=0 original_ro= backup_stage=
first_stage_hash() { sha256sum "$1" | awk '{print $1}'; }
finish() {
  result=$?
  trap - EXIT INT TERM HUP
  if [ "$writing" = 1 ] && [ "$committed" != 1 ]; then
    if blockdev --setrw "$node" && dd if="$backup" of="$node" bs=4M conv=fsync && sync &&
      [ "$(first_stage_hash "$node")" = "$before" ]; then
      echo "Restored init_boot$slot after write failure"
    else
      echo "Restore failed; recovery image: $backup" >&2
    fi
    result=1
  fi
  if [ "$original_ro" = 1 ]; then
    blockdev --setro "$node" || result=1
  fi
  [ -z "$backup_stage" ] || rm -f "$backup_stage"
  rm -rf "$work"
  exit "$result"
}
trap finish EXIT
trap 'exit 1' INT TERM HUP
size=$(blockdev --getsize64 "$node") || exit 1
case "$size" in '' | *[!0-9]*) exit 1 ;; esac
[ "$size" -ge 8192 ] && [ "$size" -le 67108864 ] || exit 1
before=$(first_stage_hash "$node") || exit 1
[ "${#before}" = 64 ] || exit 1
case "$before" in *[!0-9a-f]*) exit 1 ;; esac
dd if="$node" of="$work/input.img" bs=4M || exit 1
[ "$(stat -c %s "$work/input.img")" = "$size" ] && [ "$(first_stage_hash "$work/input.img")" = "$before" ] || exit 1
cd "$work" || exit 1
"$MODDIR/bin/patch_tools" patch_first_stage "$work/input.img" "$work/output.img" || exit 1
[ "$(stat -c %s "$work/output.img")" = "$size" ] || exit 1
after=$(first_stage_hash "$work/output.img") || exit 1
if [ "$mode" = debug ]; then
  output="$MODDIR/tmp/first_stage$slot.img"
  [ ! -L "$output" ] || exit 1
  mv -f "$work/output.img" "$output" || exit 1
  echo "First-stage image: $output"
  exit 0
fi
if [ "$after" = "$before" ]; then
  echo "First-stage already patched: init_boot$slot"
  exit 0
fi
[ ! -L "$MODDIR/backup" ] || exit 1
mkdir -p "$MODDIR/backup" || exit 1
chmod 0700 "$MODDIR/backup" || exit 1
backup="$MODDIR/backup/init_boot$slot-$before.img"
[ ! -L "$backup" ] || exit 1
if [ -e "$backup" ]; then
  [ -f "$backup" ] && [ "$(first_stage_hash "$backup")" = "$before" ] || exit 1
else
  backup_stage="$backup.$$.tmp"
  [ ! -e "$backup_stage" ] && [ ! -L "$backup_stage" ] || exit 1
  cp "$work/input.img" "$backup_stage" && [ "$(first_stage_hash "$backup_stage")" = "$before" ] &&
    mv "$backup_stage" "$backup" || exit 1
  backup_stage=
fi
chmod 0600 "$backup" && sync || exit 1
echo "First-stage backup: $backup"
[ "$(first_stage_hash "$node")" = "$before" ] || { echo 'init_boot changed during preparation' >&2; exit 1; }
original_ro=$(blockdev --getro "$node") || exit 1
case "$original_ro" in 0 | 1) ;; *) exit 1 ;; esac
blockdev --setrw "$node" || exit 1
writing=1
dd if="$work/output.img" of="$node" bs=4M conv=fsync && sync || exit 1
[ "$(first_stage_hash "$node")" = "$after" ] || { echo 'init_boot readback mismatch' >&2; exit 1; }
committed=1
echo "First-stage patched: init_boot$slot"
