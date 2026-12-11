/*
 * Boot menu for the "super fastboot only" (TEST_ADAPTER) product.
 *
 * The loader carries its own FAT stack, so it can enumerate FAT32 volumes and
 * offer whatever removable/ESP boot loaders it finds there even on platforms
 * whose firmware exposes nothing but Block I/O.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __SUPER_FB_MENU_H__
#define __SUPER_FB_MENU_H__

#include <Uefi.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include <Protocol/SimpleFileSystem.h>

#include "SuperFbEntryList.h"


#define SFB_BOOT_FILE_PATH  L"\\EFI\\BOOT\\BOOTAA64.EFI"



#define SFB_VOLUME_ENTRIES_PATH  L"\\ENTRIES.CFG"



#define SFB_STORE_DIR_PATH       L"\\CONFIG"
#define SFB_STORE_ENTRIES_PATH   L"\\CONFIG\\ENTRIES.CFG"
#define SFB_STORE_TEMP_PATH      L"\\CONFIG\\ENTRIES.TMP"

#define SFB_DESC_CHARS       48
#define SFB_MAX_DIR_ENTRIES  128


#define SFB_MAX_MENU_DEPTH   8

typedef enum {
  SfbKeyTimeout = 0,
  SfbKeyUp,
  SfbKeyDown,
  SfbKeySelect
} SFB_KEY;









EFI_STATUS
SfbStartFatStack (VOID);









EFI_STATUS
SfbLocateVolumes (OUT EFI_HANDLE **Handles, OUT UINTN *Count);


BOOLEAN
SfbIsFatVolume (IN EFI_HANDLE Volume);


BOOLEAN
SfbIsExt4Volume (IN EFI_HANDLE Volume);

EFI_STATUS
SfbOpenVolumeRoot (IN EFI_HANDLE Volume, OUT EFI_FILE_PROTOCOL **Root);


BOOLEAN
SfbFileExists (IN EFI_FILE_PROTOCOL *Root, IN CONST CHAR16 *Path);






EFI_STATUS
SfbReadFileBytes (IN EFI_FILE_PROTOCOL *Root,
                  IN CONST CHAR16      *Path,
                  OUT VOID             *Buffer,
                  IN UINTN             MaxBytes,
                  OUT UINTN            *BytesRead);






BOOLEAN
SfbIsEfiDriverFile (IN EFI_FILE_PROTOCOL *Root, IN CONST CHAR16 *Path);





VOID
SfbConnectAll (VOID);


VOID
SfbGetVolumeLabel (IN EFI_FILE_PROTOCOL *Root,
                   OUT CHAR16           *Out,
                   IN UINTN             OutChars);








EFI_STATUS
SfbGetVolumeAddress (IN EFI_HANDLE Volume, OUT UINT32 *Disk, OUT UINT32 *Part);


EFI_HANDLE
SfbFindVolumeByAddress (IN UINT32 Disk, IN UINT32 Part);




SFB_ENTRY_LIST *
SfbEntries (VOID);






EFI_STATUS
SfbLoadStoredEntries (IN OUT SFB_ENTRY_LIST *List);






EFI_STATUS
SfbUpdateEntries (IN OUT SFB_ENTRY_LIST *List, OUT BOOLEAN *Changed OPTIONAL);






EFI_STATUS
SfbWriteStoredEntries (IN CONST SFB_ENTRY_LIST *List);








VOID
SfbRunStartup (IN BOOLEAN MenuRequested);


EFI_STATUS
SfbMakeFileEntry (IN EFI_HANDLE        Volume,
                  IN CONST CHAR16      *PathOnVolume,
                  IN CONST CHAR16      *Name,
                  OUT SFB_BOOT_ENTRY   *Entry);











EFI_STATUS
SfbLaunchEntry (IN CONST SFB_BOOT_ENTRY *Entry,
                IN BOOLEAN              ClearScreen,
                OUT BOOLEAN             *NotPeImage OPTIONAL);






EFI_STATUS
SfbLoadDriver (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path);










BOOLEAN
SfbRunBootMenu (VOID);


VOID
SfbRunFileBrowser (VOID);





BOOLEAN
SfbBrowseVolume (IN EFI_HANDLE   Volume,
                 IN CONST CHAR16 *VolumeLabel,
                 IN CONST CHAR16 *BrowseRoot);






VOID
SfbShowFastbootMode (VOID);







VOID
SfbShowEnteringMenu (VOID);








VOID
SfbShowBootingScreen (IN CONST CHAR16 *Name, IN CONST CHAR16 *FilePath, IN BOOLEAN ClearScreen);







VOID
SfbShowEnteringScreen (IN CONST CHAR16 *What);





VOID
SfbDebounceMenuExit (VOID);


SFB_KEY
SfbWaitForKey (IN UINT32 TimeoutMs);




#define SFB_VISIBLE_ROWS  12

VOID
SfbBeginScreen (IN CONST CHAR16 *Title, IN CONST CHAR16 *Subtitle OPTIONAL);

VOID
SfbEndScreen (IN CONST CHAR16 *Footer);

VOID EFIAPI
SfbDrawRow (IN BOOLEAN      Selected,
            IN CONST CHAR16 *Marker,
            IN CONST CHAR16 *Text);


UINTN
SfbWindowStart (IN UINTN Cursor, IN UINTN Count, IN UINTN Rows);

VOID
SfbMoveCursor (IN OUT UINTN *Cursor, IN UINTN Count, IN SFB_KEY Key);


VOID
SfbReportStatus (IN CONST CHAR16 *What, IN EFI_STATUS Status);

VOID
SfbInitializeText (VOID);

BOOLEAN
SfbChineseAvailable (VOID);

BOOLEAN
SfbIsChinese (VOID);

UINTN
SfbTextColumns (VOID);

UINTN EFIAPI
SfbTextLines (IN CONST CHAR16 *Text);

EFI_STATUS
SfbSetChinese (IN BOOLEAN Chinese);

CONST CHAR16 * EFIAPI
SfbText (IN CONST CHAR16 *Text);

VOID EFIAPI
SfbClearScreen (IN UINTN Rows);

UINTN EFIAPI
SfbPrint (IN CONST CHAR16 *Format, ...);

UINTN EFIAPI
SfbFormat (OUT CHAR16 *Buffer, IN UINTN BufferSize, IN CONST CHAR16 *Format, ...);


VOID SfbRunLanguageMenu (VOID);
BOOLEAN SfbIsSettingsVolume (EFI_HANDLE Volume);
CONST CHAR16 *SfbVolumeRootPrefix (EFI_HANDLE Volume);

#define SFB_STORE_LANGUAGE 0
#define SFB_STORE_DEFAULT 1
#define SFB_STORE_SLOT_BYTES 1024
#define SFB_STORE_SLOTS 3
#define SFB_STORE_CUSTOM 2
EFI_STATUS SfbStoreRead (UINTN Slot, CHAR8 *Out, UINTN OutBytes);
EFI_STATUS SfbStoreWrite (UINTN Slot, CONST CHAR8 *Text);

#endif
