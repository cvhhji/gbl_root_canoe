#!/bin/sh














set -e
out="${1:-.}"
mkdir -p "$out"

openssl genrsa -out "$out/boot.key" 2048
openssl req -new -x509 -key "$out/boot.key" -out "$out/boot.cer" \
  -outform DER -days 3650 -subj "/CN=sfb boot (EFI signing)"

echo "Certificates written to $out"
echo "  BOOT_CERTS <- $out/boot.cer   (enables EFI image verification)"
echo "Keep the .key files private; the device never needs them."
