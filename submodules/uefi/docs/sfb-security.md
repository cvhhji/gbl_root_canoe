# EFI image signatures

The optional image-signature policy reads X.509 DER certificates from
BOOT_CERTS/*.cer in the configuration container. With no certificates,
this policy is disabled. With certificates installed, BDS verifies each
EFI image it launches against those keys.

tools/sfbsec/gen_certs.sh outdir/ creates a signing key and certificate.
Keep boot.key private and install boot.cer in BOOT_CERTS. Use
tools/sfbsec/sign_efi.py <boot.cer> <boot.key> <app.efi> to sign an image.
The signature format is the SFB PKCS#7 profile over its PE canonical hash.

The Android application can manage this policy and sign files using its
hardware-backed key. Android entries launch the selected loader directly.
