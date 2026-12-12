# ABL repo

Older ABL images that still carry the GBL vulnerability, used to downgrade the
`abl` partition on devices whose current ABL no longer has the exploit.

## Layout

```
ablrepo/
  <product>/
    abl.img       # raw ABL image with the GBL vulnerability
    abl.sha256    # sha256 of abl.img (sha256sum output format)
```

`<product>` is the exact value of `getprop ro.product.name`. The installer also
checks the vendor, ODM and boot-image product properties. Model-number products
must agree with the available model properties. Conflicting or missing identity
information stops ABL replacement; there is no fallback to another model.

## Lookup order

On first install, when the current ABL lacks the GBL vulnerability,
`customize.sh` looks for an older ABL in this order:

1. **Local** — bundled inside the module ZIP at `$MODPATH/ablrepo/<product>/`
2. **Cloud** — `https://raw.githubusercontent.com/cvhhji/gbl_root_canoe/main/ablrepo/<product>/`

Both locations use the same layout. The image is verified against the checksum
from the matching product directory. The loader feature is checked separately.
Before writing, the installer checks the device identity and image again, then
verifies the written bytes by reading them back.

The standalone application bundles the same images and uses the module's
`bin/abl_repo.sh` helper. It selects only the exact product name, tries the bundled
image first, and falls back to the same cloud repository when requested. Imported
replacement images must also match the verified checksum for this device; a
working loader feature alone is insufficient. This check runs again in the
backend immediately before replacement. A current
ABL that already supports efisp does not need to be replaced. The system loader
is generated from the current firmware image before the older ABL is installed.

## Adding a device

1. Obtain an older ABL for the device that still has the GBL vulnerability.
2. Name it `abl.img` and place it under `ablrepo/<product>/`.
3. Generate the checksum: `sha256sum abl.img > abl.sha256`.
4. Commit locally (bundled into the module) and push to `main` (cloud).
