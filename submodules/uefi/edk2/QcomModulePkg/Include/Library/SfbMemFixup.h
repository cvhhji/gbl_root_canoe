/*
 * Memory fix-ups the super-fastboot BDS applies to the platform firmware so
 * that a Linux kernel started through its EFI stub (or any UEFI 2.10 aware
 * loader) boots on this platform. Both are platform features of the canoe
 * tree: always installed, no configuration.
 *
 * 1. EFI_MEMORY_ATTRIBUTE_PROTOCOL
 *    The firmware maps freshly allocated EfiLoaderCode pages execute-never
 *    and does not publish the UEFI 2.10 protocol a loader needs to change
 *    that. The arm64 EFI stub relocates the kernel into such pages and
 *    enters it with the MMU still on, so the first kernel instruction faults
 *    right after ExitBootServices (no console, no panic, a silent reset).
 *    The BDS publishes the protocol itself with standard semantics: the
 *    live stage-1 translation tables are read for the current attributes,
 *    changes go through the firmware's EFI_CPU_ARCH_PROTOCOL (combined with
 *    the GCD cache type, as the DXE core's own image protection does) and
 *    are read back from the tables before success is reported.
 *
 * 2. GetMemoryMap merge
 *    The firmware memory map omits most of the DDR the TZ RAM partition
 *    table marks as AP-usable (it only describes what the boot firmware
 *    itself touched) and keeps TZ-usable ranges as RESERVED. An EFI-booted
 *    kernel builds its memblock from the UEFI map, not from the DT /memory
 *    node, so without this the kernel runs on a fraction of the installed
 *    RAM. gBS->GetMemoryMap is wrapped so every caller sees the TZ-usable
 *    additions as CONVENTIONAL entries and in-TZ RESERVED pieces released.
 *    The firmware allocator never hands these ranges out (it does not know
 *    them), so the view is stable across later allocations and the MapKey
 *    contract is untouched.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __SFB_MEM_FIXUP_H__
#define __SFB_MEM_FIXUP_H__

#include <Uefi.h>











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
