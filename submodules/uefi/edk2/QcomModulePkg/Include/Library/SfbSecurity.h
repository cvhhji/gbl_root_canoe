/*
 * Security state for the super-fastboot BDS: certificate classes stored in the
 * efisp config container, the fastboot challenge-response authorization and
 * the PE image signature verification policy.
 *
 * Certificates are X.509 DER files in the config container, classified by
 * directory at the container root:
 *
 *   AUTH_CERTS\*.cer   class A - fastboot authorization; presence of at
 *                      least one puts the device in locked mode
 *   BOOT_CERTS\*.cer   class B - EFI code signing; presence of at least one
 *                      enables image verification
 *
 * Locked mode gates the mutating fastboot commands and the Advanced menu to
 * the authorization interface only. A successful challenge response grants
 * temporary privilege for the rest of the boot. Privilege and EFI signature
 * verification are independent: BOOT_CERTS verification always runs, with
 * or without privilege. With no AUTH_CERTS the menu is entered privileged
 * directly - there is nothing to authorize against.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __SFB_SECURITY_H__
#define __SFB_SECURITY_H__

#include <Uefi.h>


#define SFB_SECURITY_AUTH_DIR   L"AUTH_CERTS"
#define SFB_SECURITY_BOOT_DIR   L"BOOT_CERTS"


#define SFB_SECURITY_CERT_EXT   L".cer"


#define SFB_SECURITY_MAX_CERTS  8


#define SFB_SECURITY_CHALLENGE_SIZE  32








VOID
SfbSecurityLoadCerts (
  VOID
  );


BOOLEAN
SfbSecurityAuthEnabled (
  VOID
  );


BOOLEAN
SfbSecurityVerifyEnabled (
  VOID
  );


BOOLEAN
SfbSecurityLocked (
  VOID
  );


BOOLEAN
SfbSecurityIsPrivileged (
  VOID
  );


VOID
SfbSecurityGrantPrivilege (
  VOID
  );


VOID
SfbSecurityReset (
  VOID
  );






CONST UINT8 *
SfbSecurityChallenge (
  VOID
  );


VOID
SfbSecurityNewChallenge (
  VOID
  );







EFI_STATUS
SfbSecurityVerifyChallenge (
  IN CONST UINT8  *Signature,
  IN UINTN        SignatureSize
  );








EFI_STATUS
SfbSecurityVerifyImage (
  IN CONST VOID  *PeImage,
  IN UINTN       PeSize
  );






EFI_STATUS
SfbSecurityInstallProtocol (
  VOID
  );

#endif
