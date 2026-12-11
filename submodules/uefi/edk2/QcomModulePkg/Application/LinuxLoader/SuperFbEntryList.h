/*
 * Boot entry records and the ENTRIES.CFG line format.
 *
 * One entry per line, line order is boot order:
 *
 *   <name>:[(<disk>,<partition>)]<absolute path on the volume> [args...]
 *
 *   Android Tools\Reboot Tools:(1,1)\efisp\tools\RebootTools.efi
 *   Android Tools\Reboot Tools:\efisp\tools\RebootTools.efi
 *
 * '\' in the name nests the entry in menus ("Android Tools" > "Reboot
 * Tools"). A name component starting with '$' marks a hidden entry: it stays
 * a normal entry in the boot order and is launched like any other, but the
 * boot menu does not list it. (d,p) names the p-th partition of the d-th
 * whole disk the firmware enumerates, both 0-based; without it the path is on
 * the volume that holds the ENTRIES.CFG being read. '/' is accepted for '\'
 * in the path. Anything after the first blank following the path is passed to
 * the image as its LoadOptions. Blank lines and lines starting with '#' are
 * ignored.
 *
 * Nothing in this file touches firmware services, so it builds on the host
 * for the unit tests.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __SUPER_FB_ENTRY_LIST_H__
#define __SUPER_FB_ENTRY_LIST_H__

#include <Uefi.h>
#include <Protocol/DevicePath.h>

#define SFB_NAME_CHARS         96
#define SFB_PATH_CHARS         256
#define SFB_ARGS_CHARS         128
#define SFB_MAX_ENTRIES        64


#define SFB_ENTRIES_MAX_BYTES  32768
#define SFB_ENTRY_LINE_BYTES   (SFB_NAME_CHARS + SFB_PATH_CHARS + SFB_ARGS_CHARS + 32)

#define SFB_NO_INDEX           ((UINTN)-1)






#define SFB_HIDDEN_PREFIX      L'$'


typedef struct {
  CHAR16   Name[SFB_NAME_CHARS];
  CHAR16   Path[SFB_PATH_CHARS];
  CHAR16   Args[SFB_ARGS_CHARS];
  BOOLEAN  HasAddress;
  UINT32   Disk;
  UINT32   Part;
} SFB_ENTRY_SPEC;


typedef struct {
  SFB_ENTRY_SPEC            Spec;
  EFI_HANDLE                Volume;
  EFI_DEVICE_PATH_PROTOCOL  *DevicePath;
} SFB_BOOT_ENTRY;

typedef struct {
  SFB_BOOT_ENTRY  Entry[SFB_MAX_ENTRIES];
  UINTN           Count;
} SFB_ENTRY_LIST;





BOOLEAN
SfbEntryNextLine (
  IN OUT CONST CHAR8  **Cursor,
  OUT    CHAR8        *Line,
  IN     UINTN        LineBytes
  );


BOOLEAN
SfbEntryParseLine (
  IN  CONST CHAR8     *Line,
  OUT SFB_ENTRY_SPEC  *Spec
  );


BOOLEAN
SfbEntryFormatLine (
  IN  CONST SFB_ENTRY_SPEC  *Spec,
  OUT CHAR8                 *Out,
  IN  UINTN                 OutBytes
  );


BOOLEAN
SfbEntryPathEqual (
  IN CONST CHAR16  *A,
  IN CONST CHAR16  *B
  );





BOOLEAN
SfbEntrySameTarget (
  IN CONST SFB_ENTRY_SPEC  *A,
  IN CONST SFB_ENTRY_SPEC  *B
  );


UINTN
SfbEntryListFind (
  IN CONST SFB_ENTRY_LIST  *List,
  IN CONST SFB_ENTRY_SPEC  *Spec
  );






BOOLEAN
SfbEntryListAppend (
  IN OUT SFB_ENTRY_LIST  *List,
  IN OUT SFB_BOOT_ENTRY  *Entry
  );


VOID
SfbEntryListRemove (
  IN OUT SFB_ENTRY_LIST  *List,
  IN     UINTN           Index
  );


VOID
SfbEntryListMove (
  IN OUT SFB_ENTRY_LIST  *List,
  IN     UINTN           From,
  IN     UINTN           To
  );







BOOLEAN
SfbEntryListSync (
  IN OUT SFB_ENTRY_LIST  *List,
  IN     CONST BOOLEAN   *Valid,
  IN OUT SFB_ENTRY_LIST  *Discovered
  );

VOID
SfbEntryListFree (
  IN OUT SFB_ENTRY_LIST  *List
  );





typedef
EFI_STATUS
(*SFB_ENTRY_LAUNCH) (
  IN  CONST SFB_BOOT_ENTRY  *Entry,
  OUT BOOLEAN               *NotPeImage,
  IN  VOID                  *Context
  );


typedef
EFI_STATUS
(*SFB_ENTRY_STORE) (
  IN CONST SFB_ENTRY_LIST  *List,
  IN VOID                  *Context
  );







VOID
SfbEntryListBootInOrder (
  IN OUT SFB_ENTRY_LIST    *List,
  IN     SFB_ENTRY_LAUNCH  Launch,
  IN     SFB_ENTRY_STORE   Store,
  IN     VOID              *Context
  );







BOOLEAN
SfbEntryNameChild (
  IN  CONST CHAR16  *Name,
  IN  CONST CHAR16  *Prefix,
  OUT CHAR16        *Child,
  IN  UINTN         ChildChars,
  OUT BOOLEAN       *IsFolder
  );






BOOLEAN
SfbEntryNameHidden (
  IN CONST CHAR16  *Name
  );

#endif
