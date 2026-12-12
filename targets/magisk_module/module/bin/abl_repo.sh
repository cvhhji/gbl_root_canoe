#!/system/bin/sh
abl_repo_verify() (
  [ -s "$1" ] && [ -f "$2" ] || return 1
  expected=$(awk 'NR == 1 { print tolower($1) }' "$2")
  case "$expected" in '' | *[!0-9a-f]*) return 1 ;; esac
  [ "${#expected}" = 64 ] || return 1
  [ "$expected" = "$(sha256sum "$1" | awk '{print $1}')" ]
)

abl_repo_download() {
  if command -v curl >/dev/null 2>&1; then
    timeout 60 curl -fL -o "$2" "$1" >/dev/null 2>&1 && return 0
  fi
  if command -v wget >/dev/null 2>&1; then
    timeout 60 wget -O "$2" "$1" >/dev/null 2>&1 && return 0
  fi
  return 1
}

abl_repo_product() (
  product=$(getprop ro.product.name 2>/dev/null)
  case "$product" in '' | . | .. | *[!A-Za-z0-9_.-]*) return 1 ;; esac
  matched=0
  for property in ro.product.vendor.name ro.product.odm.name ro.product.bootimage.name; do
    value=$(getprop "$property" 2>/dev/null)
    [ -n "$value" ] || continue
    [ "$value" = "$product" ] || return 1
    matched=1
  done
  case "$product" in
  [A-Z]*)
    for property in ro.product.model ro.product.vendor.model ro.product.odm.model; do
      value=$(getprop "$property" 2>/dev/null)
      [ -n "$value" ] || continue
      [ "$value" = "$product" ] || return 1
      matched=1
    done
    ;;
  esac
  [ "$matched" = 1 ] || return 1
  printf '%s\n' "$product"
)

abl_repo_match() (
  source_root=$1 image=$2 repo_url=$3
  product=$(abl_repo_product) || return 1
  [ -f "$image" ] && [ -s "$image" ] && [ ! -L "$image" ] || return 1
  local_dir=$source_root/ablrepo/$product
  if abl_repo_verify "$local_dir/abl.img" "$local_dir/abl.sha256" &&
     abl_repo_verify "$image" "$local_dir/abl.sha256"; then
    printf '%s\n' "$product"
    return 0
  fi
  stage=$(mktemp -d "${image%/*}/abl-model.XXXXXX") || return 1
  trap 'rm -rf "$stage"' EXIT
  trap 'exit 1' HUP INT TERM
  abl_repo_download "$repo_url/$product/abl.sha256" "$stage/abl.sha256" &&
    abl_repo_verify "$image" "$stage/abl.sha256" || return 1
  printf '%s\n' "$product"
)

abl_repo_fetch() (
  source_root=$1
  output=$2
  repo_url=$3
  mode=${4:-auto}
  case "$mode" in auto | bundled) ;; *) return 1 ;; esac
  product=$(abl_repo_product) || return 1
  local_dir=$source_root/ablrepo/$product
  if abl_repo_verify "$local_dir/abl.img" "$local_dir/abl.sha256"; then
    cp "$local_dir/abl.img" "$output" || return 1
    abl_repo_verify "$output" "$local_dir/abl.sha256" || return 1
    printf 'bundled\n'
    return 0
  fi
  [ "$mode" = auto ] || return 1
  stage=$(mktemp -d "${output%/*}/ablrepo.XXXXXX") || return 1
  trap 'rm -rf "$stage"' EXIT
  trap 'exit 1' HUP INT TERM
  abl_repo_download "$repo_url/$product/abl.sha256" "$stage/abl.sha256" &&
    abl_repo_download "$repo_url/$product/abl.img" "$stage/abl.img" &&
    abl_repo_verify "$stage/abl.img" "$stage/abl.sha256" || return 1
  cp "$stage/abl.img" "$output" || return 1
  abl_repo_verify "$output" "$stage/abl.sha256" || return 1
  printf 'cloud\n'
)
