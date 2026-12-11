/*
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __SFB_SECURITY_H__
#define __SFB_SECURITY_H__

#include <Uefi.h>

#define SFB_SECURITY_BOOT_DIR   L"BOOT_CERTS"
#define SFB_SECURITY_CERT_EXT   L".cer"
#define SFB_SECURITY_MAX_CERTS  8

VOID SfbSecurityLoadCerts (VOID);
EFI_STATUS SfbSecurityVerifyImage (IN CONST VOID *PeImage, IN UINTN PeSize);

#endif
