/*
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __SFB_MEM_FIXUP_H__
#define __SFB_MEM_FIXUP_H__

#include <Uefi.h>

EFI_STATUS
SfbMemFixupUninstall (VOID);

EFI_STATUS
SfbMemFixupUninstallMemoryAttribute (VOID);

EFI_STATUS
SfbMemFixupUninstallMemmapMerge (VOID);

EFI_STATUS
SfbMemFixupInstall (
  VOID
  );


EFI_STATUS
SfbMemFixupInstallMemoryAttribute (
  VOID
  );

EFI_STATUS
SfbMemFixupInstallMemmapMerge (
  VOID
  );

EFI_STATUS
SfbMemFixupLoadConfig (
  VOID
  );

#endif
