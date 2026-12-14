/*
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "SuperFbMenu.h"

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/SfbConfigStore.h>
#include <Library/SfbMemFixup.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Guid/FileInfo.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/Security.h>
#include <Protocol/Security2.h>


CONST CHAR8 *gSfbEntriesModuleTag = "SuperFbEntries";

STATIC SFB_ENTRY_LIST  *mSfbEntries = NULL;

SFB_ENTRY_LIST *
SfbEntries (VOID)
{
  if (mSfbEntries == NULL) {
    mSfbEntries = AllocateZeroPool (sizeof (*mSfbEntries));
  }
  return mSfbEntries;
}





STATIC
EFI_HANDLE
SfbStoreVolume (VOID)
{
  EFI_HANDLE  Volume = NULL;

  (VOID)SfbConfigStoreGetFs (NULL, &Volume);
  return Volume;
}





STATIC
VOID
SfbResolveEntry (IN OUT SFB_BOOT_ENTRY *Entry, IN EFI_HANDLE Home)
{
  if (Entry->DevicePath != NULL) {
    FreePool (Entry->DevicePath);
    Entry->DevicePath = NULL;
  }

  Entry->Volume = Entry->Spec.HasAddress
                    ? SfbFindVolumeByAddress (Entry->Spec.Disk, Entry->Spec.Part)
                    : Home;
  if (Entry->Volume != NULL) {
    Entry->DevicePath = FileDevicePath (Entry->Volume, Entry->Spec.Path);
    if (Entry->DevicePath == NULL) {
      Entry->Volume = NULL;
    }
  }
}

STATIC
BOOLEAN
SfbVolumeHasFile (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path)
{
  EFI_FILE_PROTOCOL  *Root = NULL;
  BOOLEAN            Present;

  if (Volume == NULL || EFI_ERROR (SfbOpenVolumeRoot (Volume, &Root)) ||
      Root == NULL) {
    return FALSE;
  }
  Present = SfbFileExists (Root, Path);
  Root->Close (Root);
  return Present;
}






STATIC
BOOLEAN
SfbIsRunningImage (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path)
{
  EFI_LOADED_IMAGE_PROTOCOL  *Self = NULL;
  EFI_DEVICE_PATH_PROTOCOL   *Node;

  if (EFI_ERROR (gBS->HandleProtocol (gImageHandle, &gEfiLoadedImageProtocolGuid,
                                      (VOID **)&Self)) ||
      Self == NULL || Self->DeviceHandle != Volume || Self->FilePath == NULL) {
    return FALSE;
  }
  Node = Self->FilePath;
  return (BOOLEAN)(DevicePathType (Node) == MEDIA_DEVICE_PATH &&
                   DevicePathSubType (Node) == MEDIA_FILEPATH_DP &&
                   SfbEntryPathEqual (((FILEPATH_DEVICE_PATH *)Node)->PathName,
                                      Path));
}


STATIC
BOOLEAN
SfbEntryPresent (IN CONST SFB_BOOT_ENTRY *Entry)
{
  return (BOOLEAN)(Entry->DevicePath != NULL &&
                   SfbVolumeHasFile (Entry->Volume, Entry->Spec.Path));
}

EFI_STATUS
SfbMakeFileEntry (IN EFI_HANDLE      Volume,
                  IN CONST CHAR16    *PathOnVolume,
                  IN CONST CHAR16    *Name,
                  OUT SFB_BOOT_ENTRY *Entry)
{
  ZeroMem (Entry, sizeof (*Entry));

  StrnCpyS (Entry->Spec.Name, SFB_NAME_CHARS, Name, SFB_NAME_CHARS - 1);
  StrnCpyS (Entry->Spec.Path, SFB_PATH_CHARS, PathOnVolume, SFB_PATH_CHARS - 1);



  if (EFI_ERROR (SfbGetVolumeAddress (Volume, &Entry->Spec.Disk,
                                      &Entry->Spec.Part))) {
    return EFI_UNSUPPORTED;
  }
  Entry->Spec.HasAddress = TRUE;

  SfbResolveEntry (Entry, Volume);
  return (Entry->DevicePath != NULL) ? EFI_SUCCESS : EFI_OUT_OF_RESOURCES;
}




STATIC
EFI_STATUS
SfbReadEntriesText (IN EFI_FILE_PROTOCOL *Root,
                    IN CONST CHAR16      *Path,
                    OUT CHAR8            **Text)
{
  EFI_STATUS  Status;
  UINTN       Size = 0;

  *Text = AllocateZeroPool (SFB_ENTRIES_MAX_BYTES + 1);
  if (*Text == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Status = SfbReadFileBytes (Root, Path, *Text, SFB_ENTRIES_MAX_BYTES, &Size);
  if (EFI_ERROR (Status)) {
    FreePool (*Text);
    *Text = NULL;
    return Status;
  }
  (*Text)[Size] = '\0';
  return EFI_SUCCESS;
}








STATIC
VOID
SfbAppendEntryLines (IN OUT SFB_ENTRY_LIST *List,
                     IN CONST CHAR8        *Text,
                     IN EFI_HANDLE         Home,
                     IN BOOLEAN            HomeHasAddress,
                     IN UINT32             HomeDisk,
                     IN UINT32             HomePart,
                     IN BOOLEAN            RequirePresent)
{
  CONST CHAR8     *Cursor = Text;
  CHAR8           Line[SFB_ENTRY_LINE_BYTES];
  SFB_BOOT_ENTRY  Entry;

  while (SfbEntryNextLine (&Cursor, Line, sizeof (Line))) {
    ZeroMem (&Entry, sizeof (Entry));
    if (!SfbEntryParseLine (Line, &Entry.Spec)) {
      continue;
    }
    if (!Entry.Spec.HasAddress && HomeHasAddress) {
      Entry.Spec.HasAddress = TRUE;
      Entry.Spec.Disk = HomeDisk;
      Entry.Spec.Part = HomePart;
    }

    SfbResolveEntry (&Entry, Home);
    if (RequirePresent &&
        (!SfbEntryPresent (&Entry) ||
         SfbIsRunningImage (Entry.Volume, Entry.Spec.Path))) {
      DEBUG ((EFI_D_INFO, "SFB: entry '%s' -> '%s' not present\n",
              Entry.Spec.Name, Entry.Spec.Path));
      if (Entry.DevicePath != NULL) {
        FreePool (Entry.DevicePath);
      }
      continue;
    }
    if (!SfbEntryListAppend (List, &Entry)) {
      DEBUG ((EFI_D_INFO, "SFB: entry '%s' duplicate or list full\n",
              Entry.Spec.Name));
    }
  }
}

EFI_STATUS
SfbLoadStoredEntries (IN OUT SFB_ENTRY_LIST *List)
{
  EFI_STATUS                       Status;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs = NULL;
  EFI_HANDLE                       Home = NULL;
  EFI_FILE_PROTOCOL                *Root = NULL;
  CHAR8                            *Text = NULL;

  SfbEntryListFree (List);

  Status = SfbConfigStoreGetFs (&Fs, &Home);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status) || Root == NULL) {
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }



  Status = SfbReadEntriesText (Root, SFB_STORE_ENTRIES_PATH, &Text);
  if (EFI_ERROR (Status)) {
    Status = SfbReadEntriesText (Root, SFB_STORE_TEMP_PATH, &Text);
  }
  Root->Close (Root);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  {
    UINT32  HomeDisk;
    UINT32  HomePart;
    BOOLEAN HomeHasAddress =
      (BOOLEAN)(!EFI_ERROR (SfbGetVolumeAddress (Home, &HomeDisk, &HomePart)));



    SfbAppendEntryLines (List, Text, Home, HomeHasAddress,
                         HomeHasAddress ? HomeDisk : 0,
                         HomeHasAddress ? HomePart : 0, FALSE);
  }
  FreePool (Text);

  DEBUG ((EFI_D_INFO, "SFB: %u stored entries\n", (UINT32)List->Count));
  return EFI_SUCCESS;
}



STATIC VOID SfbImportLegacy (SFB_ENTRY_LIST *List, EFI_HANDLE Volume,
                             EFI_FILE_PROTOCOL *Root, CONST CHAR16 *FilePath,
                             CONST CHAR16 *Prefix, UINTN Depth)
{
  CHAR8 *Text = NULL;
  CONST CHAR8 *Cursor;
  CHAR8 Line[SFB_ENTRY_LINE_BYTES];
  CHAR16 Base[SFB_PATH_CHARS];
  UINTN Index;
  if (Depth >= SFB_MAX_MENU_DEPTH || EFI_ERROR (SfbReadEntriesText (Root, FilePath, &Text))) return;
  StrCpyS (Base, ARRAY_SIZE (Base), L"\\efisp\\");
  Cursor = Text;
  while (SfbEntryNextLine (&Cursor, Line, sizeof (Line))) {
    CHAR8 *Name = Line, *Colon, *Target;
    CHAR16 Path[SFB_PATH_CHARS], Title[SFB_NAME_CHARS];
    SFB_BOOT_ENTRY Entry;
    BOOLEAN Submenu;
    while (*Name == ' ' || *Name == '\t') Name++;
    if (*Name == '#' || *Name == ';' || *Name == '\0') continue;
    Submenu = (*Name == '%');
    if (*Name == '%' || *Name == '$') Name++;
    Colon = Name;
    while (*Colon != '\0' && *Colon != ':') Colon++;
    if (*Colon != ':') continue;
    *Colon = '\0';
    Target = Colon + 1;
    while (*Target == ' ' || *Target == '\t') Target++;
    ZeroMem (&Entry, sizeof (Entry));
    Title[0] = L'\0';
    if (Prefix[0] != L'\0') {
      StrCpyS (Title, ARRAY_SIZE (Title), Prefix);
      StrCatS (Title, ARRAY_SIZE (Title), L"\\");
    }
    Index = StrLen (Title);
    while (*Name != '\0' && Index + 1 < ARRAY_SIZE (Title)) Title[Index++] = (UINT8)*Name++;
    Title[Index] = L'\0';
    Path[0] = L'\0';
    if (*Target != '\\' && *Target != '/') StrCpyS (Path, ARRAY_SIZE (Path), Base);
    Index = StrLen (Path);
    while (*Target != '\0' && Index + 1 < ARRAY_SIZE (Path)) {
      Path[Index++] = *Target == '/' ? L'\\' : (UINT8)*Target;
      Target++;
    }
    Path[Index] = L'\0';
    if (Submenu) {
      SfbImportLegacy (List, Volume, Root, Path, Title, Depth + 1);
    } else if (!EFI_ERROR (SfbMakeFileEntry (Volume, Path, Title, &Entry))) {
      if (!SfbEntryPresent (&Entry) || SfbIsRunningImage (Volume, Path)) {
        if (Entry.DevicePath != NULL) FreePool (Entry.DevicePath);
      } else {
        (VOID)SfbEntryListAppend (List, &Entry);
      }
    }
  }
  FreePool (Text);
}

STATIC
VOID
SfbScanVolume (IN OUT SFB_ENTRY_LIST *Found, IN EFI_HANDLE Volume)
{
  EFI_FILE_PROTOCOL  *Root = NULL;
  UINT32             Disk;
  UINT32             Part;
  CHAR16             Label[SFB_DESC_CHARS];
  CHAR8              *Text = NULL;
  SFB_BOOT_ENTRY     Entry;



  if (EFI_ERROR (SfbGetVolumeAddress (Volume, &Disk, &Part)) ||
      EFI_ERROR (SfbOpenVolumeRoot (Volume, &Root)) || Root == NULL) {
    return;
  }

  if (SfbFileExists (Root, SFB_BOOT_FILE_PATH) &&
      !SfbIsRunningImage (Volume, SFB_BOOT_FILE_PATH)) {
    ZeroMem (&Entry, sizeof (Entry));
    SfbGetVolumeLabel (Root, Label, ARRAY_SIZE (Label));
    UnicodeSPrint (Entry.Spec.Name, sizeof (Entry.Spec.Name), L"%s (%u,%u)",
                   (Label[0] != L'\0') ? Label : L"Volume", Disk, Part);
    StrCpyS (Entry.Spec.Path, SFB_PATH_CHARS, SFB_BOOT_FILE_PATH);
    Entry.Spec.HasAddress = TRUE;
    Entry.Spec.Disk = Disk;
    Entry.Spec.Part = Part;
    SfbResolveEntry (&Entry, Volume);
    (VOID)SfbEntryListAppend (Found, &Entry);
  }

  if (!EFI_ERROR (SfbReadEntriesText (Root, SFB_VOLUME_ENTRIES_PATH, &Text))) {
    SfbAppendEntryLines (Found, Text, Volume, TRUE, Disk, Part, TRUE);
    FreePool (Text);
  }

  SfbImportLegacy (Found, Volume, Root, L"\\efisp\\BOOTENTRIES", L"", 0);
  Root->Close (Root);
}

EFI_STATUS
SfbUpdateEntries (IN OUT SFB_ENTRY_LIST *List, OUT BOOLEAN *Changed OPTIONAL)
{
  EFI_STATUS      Status;
  SFB_ENTRY_LIST  *Found;
  BOOLEAN         Valid[SFB_MAX_ENTRIES];
  EFI_HANDLE      *Volumes = NULL;
  UINTN           VolumeCount = 0;
  UINTN           Index;
  EFI_HANDLE      Home;
  BOOLEAN         Moved;

  if (Changed != NULL) {
    *Changed = FALSE;
  }

  Found = AllocateZeroPool (sizeof (*Found));
  if (Found == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }


  Status = SfbLocateVolumes (&Volumes, &VolumeCount);
  if (!EFI_ERROR (Status) && Volumes != NULL) {
    for (Index = 0; Index < VolumeCount; Index++) {
      SfbScanVolume (Found, Volumes[Index]);
    }
    FreePool (Volumes);
  }


  Home = SfbStoreVolume ();
  for (Index = 0; Index < List->Count; Index++) {
    SfbResolveEntry (&List->Entry[Index], Home);
    Valid[Index] = SfbEntryPresent (&List->Entry[Index]);
  }

  Moved = SfbEntryListSync (List, Valid, Found);
  FreePool (Found);

  DEBUG ((EFI_D_INFO, "SFB: %u entries after scan (changed=%u)\n",
          (UINT32)List->Count, (UINT32)Moved));
  if (Changed != NULL) {
    *Changed = Moved;
  }
  return EFI_SUCCESS;
}




STATIC
EFI_STATUS
SfbDeleteFile (IN EFI_FILE_PROTOCOL *Root, IN CONST CHAR16 *Path)
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *File = NULL;

  Status = Root->Open (Root, &File, (CHAR16 *)Path,
                       EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
  if (Status == EFI_NOT_FOUND) {
    return EFI_SUCCESS;
  }
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return File->Delete (File);
}

STATIC
EFI_STATUS
SfbWriteNewFile (IN EFI_FILE_PROTOCOL *Root,
                 IN CONST CHAR16      *Path,
                 IN VOID              *Data,
                 IN UINTN             Size)
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *File = NULL;
  UINTN              Written = Size;

  Status = Root->Open (Root, &File, (CHAR16 *)Path,
                       EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE |
                         EFI_FILE_MODE_CREATE, 0);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = File->Write (File, &Written, Data);
  if (!EFI_ERROR (Status) && Written != Size) {
    Status = EFI_VOLUME_FULL;
  }
  if (!EFI_ERROR (Status)) {
    Status = File->Flush (File);
  }
  File->Close (File);
  return Status;
}


STATIC
EFI_STATUS
SfbRenameFile (IN EFI_FILE_PROTOCOL *Root,
               IN CONST CHAR16      *From,
               IN CONST CHAR16      *To)
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *File = NULL;
  EFI_FILE_INFO      *Info = NULL;
  EFI_FILE_INFO      *Renamed;
  UINTN              InfoSize = 0;
  UINTN              NewSize;

  Status = Root->Open (Root, &File, (CHAR16 *)From,
                       EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, NULL);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    Info = AllocateZeroPool (InfoSize);
    Status = (Info == NULL) ? EFI_OUT_OF_RESOURCES
                            : File->GetInfo (File, &gEfiFileInfoGuid,
                                             &InfoSize, Info);
  }
  if (!EFI_ERROR (Status)) {
    NewSize = SIZE_OF_EFI_FILE_INFO + StrSize (To);
    Renamed = AllocateZeroPool (NewSize);
    if (Renamed == NULL) {
      Status = EFI_OUT_OF_RESOURCES;
    } else {
      CopyMem (Renamed, Info, SIZE_OF_EFI_FILE_INFO);
      Renamed->Size = NewSize;
      StrCpyS (Renamed->FileName, StrLen (To) + 1, To);
      Status = File->SetInfo (File, &gEfiFileInfoGuid, NewSize, Renamed);
      FreePool (Renamed);
    }
  }
  if (!EFI_ERROR (Status)) {
    Status = File->Flush (File);
  }

  if (Info != NULL) {
    FreePool (Info);
  }
  File->Close (File);
  return Status;
}

EFI_STATUS
SfbWriteStoredEntries (IN CONST SFB_ENTRY_LIST *List)
{
  EFI_STATUS                       Status;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs = NULL;
  EFI_HANDLE                       Volume = NULL;
  EFI_FILE_PROTOCOL                *Root = NULL;
  EFI_FILE_PROTOCOL                *Dir = NULL;
  EFI_BLOCK_IO_PROTOCOL            *BlockIo = NULL;
  CHAR8                            *Text;
  UINTN                            Size = 0;
  UINTN                            Index;

  Status = SfbConfigStoreGetFs (&Fs, &Volume);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: entries not stored: %r\n", Status));
    return Status;
  }

  Text = AllocateZeroPool (SFB_ENTRIES_MAX_BYTES + 1);
  if (Text == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  for (Index = 0; Index < List->Count; Index++) {
    if (!SfbEntryFormatLine (&List->Entry[Index].Spec, Text + Size,
                             SFB_ENTRIES_MAX_BYTES + 1 - Size)) {
      FreePool (Text);
      return EFI_BUFFER_TOO_SMALL;
    }
    Size += AsciiStrLen (Text + Size);
  }

  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status) || Root == NULL) {
    FreePool (Text);
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  Status = Root->Open (Root, &Dir, SFB_STORE_DIR_PATH,
                       EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE |
                         EFI_FILE_MODE_CREATE, EFI_FILE_DIRECTORY);
  if (!EFI_ERROR (Status)) {
    Dir->Close (Dir);


    Status = SfbDeleteFile (Root, SFB_STORE_TEMP_PATH);
  }
  if (!EFI_ERROR (Status)) {
    Status = SfbWriteNewFile (Root, SFB_STORE_TEMP_PATH, Text, Size);
  }
  if (!EFI_ERROR (Status)) {
    Status = SfbDeleteFile (Root, SFB_STORE_ENTRIES_PATH);
  }
  if (!EFI_ERROR (Status)) {
    Status = SfbRenameFile (Root, SFB_STORE_TEMP_PATH, SFB_STORE_ENTRIES_PATH);
  }
  if (!EFI_ERROR (Status)) {
    Status = Root->Flush (Root);
  }
  Root->Close (Root);
  FreePool (Text);


  if (!EFI_ERROR (gBS->HandleProtocol (Volume, &gEfiBlockIoProtocolGuid,
                                       (VOID **)&BlockIo)) &&
      BlockIo != NULL) {
    (VOID)BlockIo->FlushBlocks (BlockIo);
  }

  DEBUG ((EFI_D_INFO, "SFB: stored %u entries: %r\n", (UINT32)List->Count,
          Status));
  return Status;
}









STATIC EFI_SECURITY_ARCH_PROTOCOL          *mSfbSec      = NULL;
STATIC EFI_SECURITY2_ARCH_PROTOCOL         *mSfbSec2     = NULL;

STATIC
EFI_STATUS
EFIAPI
SfbAllowState (IN CONST EFI_SECURITY_ARCH_PROTOCOL *This,
               IN UINT32                           AuthenticationStatus,
               IN CONST EFI_DEVICE_PATH_PROTOCOL   *File)
{
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
SfbAllowAuth (IN CONST EFI_SECURITY2_ARCH_PROTOCOL *This,
              IN CONST EFI_DEVICE_PATH_PROTOCOL    *DevicePath,
              IN VOID                              *FileBuffer,
              IN UINTN                             FileSize,
              IN BOOLEAN                           BootPolicy)
{
  return EFI_SUCCESS;
}

STATIC
VOID
SfbLoadSecurityPolicy (VOID)
{
  mSfbSec = NULL;
  mSfbSec2 = NULL;
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiSecurityArchProtocolGuid, NULL,
                                       (VOID **)&mSfbSec)) && mSfbSec != NULL) {
    mSfbSec->FileAuthenticationState = SfbAllowState;
  }

  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiSecurity2ArchProtocolGuid, NULL,
                                       (VOID **)&mSfbSec2)) && mSfbSec2 != NULL) {
    mSfbSec2->FileAuthentication = SfbAllowAuth;
  }
}

EFI_STATUS
SfbLoadDriver (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path)
{
  EFI_STATUS                Status;
  EFI_DEVICE_PATH_PROTOCOL  *DevicePath;
  EFI_HANDLE                ImageHandle = NULL;

  if (Volume == NULL || Path == NULL || Path[0] == L'\0') {
    return EFI_INVALID_PARAMETER;
  }

  DevicePath = FileDevicePath (Volume, Path);
  if (DevicePath == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }


  SfbLoadSecurityPolicy ();
  Status = gBS->LoadImage (FALSE, gImageHandle, DevicePath, NULL, 0,
                           &ImageHandle);
  FreePool (DevicePath);

  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: driver LoadImage '%s' failed: %r\n",
            Path, Status));
    return Status;
  }



  Status = gBS->StartImage (ImageHandle, NULL, NULL);
  DEBUG ((EFI_D_INFO, "SFB: driver '%s' start: %r\n", Path, Status));

  return Status;
}

STATIC
BOOLEAN
SfbNativeBootEntry (IN CONST SFB_BOOT_ENTRY *Entry)
{
  CHAR16 Prefix[14];

  if (StrLen (Entry->Spec.Path) >= 13) {
    CopyMem (Prefix, Entry->Spec.Path, 13 * sizeof (CHAR16));
    Prefix[13] = L'\0';
    if (SfbEntryPathEqual (Prefix, L"\\efisp\\tools\\")) {
      return TRUE;
    }
  }
  return (BOOLEAN)(
    SfbEntryPathEqual (Entry->Spec.Path, L"\\efisp\\boot.efi") ||
    SfbEntryPathEqual (Entry->Spec.Path, L"\\efisp\\boot_backup.efi") ||
    SfbEntryPathEqual (Entry->Spec.Path, L"\\boot.efi") ||
    SfbEntryPathEqual (Entry->Spec.Path, L"\\boot_backup.efi"));
}

EFI_STATUS
SfbLaunchEntry (IN CONST SFB_BOOT_ENTRY *Entry,
                IN BOOLEAN              ClearScreen,
                OUT BOOLEAN             *NotPeImage OPTIONAL)
{
  EFI_STATUS  Status;
  EFI_HANDLE  ImageHandle = NULL;
  CHAR16      *ExitData = NULL;
  UINTN       ExitDataSize = 0;
  BOOLEAN     Fixups;

  if (NotPeImage != NULL) {
    *NotPeImage = FALSE;
  }
  if (Entry->DevicePath == NULL || Entry->Volume == NULL) {
    return EFI_NOT_FOUND;
  }






  SfbShowBootingScreen (Entry->Spec.Name, Entry->Spec.Path, ClearScreen);

  Fixups = (BOOLEAN)!SfbNativeBootEntry (Entry);
  Status = SfbMemFixupUninstall ();
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: firmware memory services not restored: %r\n", Status));
    return Status;
  }
  if (Fixups) {
    Status = SfbMemFixupInstall ();
    if (EFI_ERROR (Status)) {
      DEBUG ((EFI_D_ERROR, "SFB: external loader memory setup: %r\n", Status));
    }
    (VOID)SfbMemFixupLoadConfig ();
  }
  SfbLoadSecurityPolicy ();
  Status = gBS->LoadImage (FALSE, gImageHandle, Entry->DevicePath,
                           NULL, 0, &ImageHandle);

  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: LoadImage '%s' failed: %r\n",
            Entry->Spec.Path, Status));


    if (NotPeImage != NULL && Status == EFI_UNSUPPORTED) {
      *NotPeImage = TRUE;
    }
    if (Fixups) {
      EFI_STATUS Restore = SfbMemFixupUninstall ();
      if (EFI_ERROR (Restore)) {
        DEBUG ((EFI_D_ERROR, "SFB: memory cleanup failed: %r\n", Restore));
      }
    }
    return Status;
  }







  if (Entry->Spec.Args[0] != L'\0') {
    EFI_LOADED_IMAGE_PROTOCOL  *Loaded = NULL;

    if (!EFI_ERROR (gBS->OpenProtocol (ImageHandle,
                                       &gEfiLoadedImageProtocolGuid,
                                       (VOID **)&Loaded,
                                       gImageHandle, NULL,
                                       EFI_OPEN_PROTOCOL_GET_PROTOCOL))) {
      Loaded->LoadOptions = (VOID *)(UINTN)Entry->Spec.Args;
      Loaded->LoadOptionsSize =
        (UINT32)((StrLen (Entry->Spec.Args) + 1) * sizeof (CHAR16));
    }
  }

  Status = gBS->StartImage (ImageHandle, &ExitDataSize, &ExitData);
  if (Fixups) {
    EFI_STATUS Restore = SfbMemFixupUninstall ();
    if (EFI_ERROR (Restore)) {
      DEBUG ((EFI_D_ERROR, "SFB: memory cleanup failed: %r\n", Restore));
      if (!EFI_ERROR (Status)) {
        Status = Restore;
      }
    }
  }
  DEBUG ((EFI_D_INFO, "SFB: '%s' returned: %r\n", Entry->Spec.Path, Status));



  if (ExitData != NULL) {
    FreePool (ExitData);
  }

  return Status;
}




typedef struct {
  SFB_BOOT_ENTRY Entry;
  BOOLEAN Tried;
  BOOLEAN NotPeImage;
  EFI_STATUS Status;
} SFB_STARTUP_ATTEMPT;

STATIC VOID SfbTryAndroid (SFB_STARTUP_ATTEMPT *Attempt)
{
  CHAR8 *Text = AllocateZeroPool (SFB_ENTRIES_MAX_BYTES + 1);
  CONST CHAR8 *Cursor = Text;
  CHAR8 Line[SFB_ENTRY_LINE_BYTES];
  EFI_HANDLE Source = NULL;
  SFB_BOOT_ENTRY *Entry = &Attempt->Entry;
  UINTN Size = SFB_ENTRIES_MAX_BYTES;
  EFI_STATUS Status;

  if (Text == NULL) return;
  Status = SfbConfigReadStartup (SFB_STORE_ENTRIES_PATH, Text, &Size, &Source);
  if (!EFI_ERROR (Status) && Size > 0 && Size < SFB_ENTRIES_MAX_BYTES &&
      SfbEntryNextLine (&Cursor, Line, sizeof (Line)) &&
      SfbEntryParseLine (Line, &Entry->Spec) && Entry->Spec.HasAddress &&
      Entry->Spec.Disk == 0x7ffffffe && Entry->Spec.Part == 0 &&
      Entry->Spec.Args[0] == L'\0' &&
      SfbEntryPathEqual (Entry->Spec.Path, L"\\efisp\\boot.efi")) {
    SfbResolveEntry (Entry, NULL);
  }
  FreePool (Text);
  if (Entry->DevicePath == NULL) return;
  if (Entry->Volume == Source && SfbEntryPresent (Entry) &&
      !SfbIsRunningImage (Source, Entry->Spec.Path)) {
    DEBUG ((EFI_D_INFO, "SFB: Android startup without publishing settings disk\n"));
    Attempt->Tried = TRUE;
    Attempt->Status = SfbLaunchEntry (Entry, FALSE, &Attempt->NotPeImage);
  }
  FreePool (Entry->DevicePath);
  Entry->DevicePath = NULL;
}

STATIC
EFI_STATUS
SfbStartupLaunch (IN  CONST SFB_BOOT_ENTRY *Entry,
                  OUT BOOLEAN              *NotPeImage,
                  IN  VOID                 *Context)
{
  EFI_STATUS Status;
  SFB_STARTUP_ATTEMPT *Attempt = Context;

  if (Attempt->Tried && SfbEntrySameTarget (&Attempt->Entry.Spec, &Entry->Spec)) {
    *NotPeImage = Attempt->NotPeImage;
    return Attempt->Status;
  }
  Status = SfbLaunchEntry (Entry, FALSE, NotPeImage);
  if (*NotPeImage) {
    DEBUG ((EFI_D_ERROR, "SFB: dropping '%s': not a PE/COFF image\n",
            Entry->Spec.Name));
  }
  return Status;
}

STATIC
EFI_STATUS
SfbStartupStore (IN CONST SFB_ENTRY_LIST *List, IN VOID *Context)
{
  (VOID)Context;
  return SfbWriteStoredEntries (List);
}


STATIC VOID SfbImportSavedRecord (SFB_ENTRY_LIST *List, UINTN Slot, BOOLEAN First)
{
  CHAR8 Record[SFB_STORE_SLOT_BYTES], *Field[4];
  CHAR16 Label[SFB_DESC_CHARS], Path[SFB_PATH_CHARS], Name[SFB_NAME_CHARS];
  EFI_HANDLE *Volumes = NULL, Chosen = NULL, Fallback = NULL;
  UINTN Count = 0, Index, At, Fields = 1, Matches = 0, Fallbacks = 0;
  SFB_BOOT_ENTRY Entry;
  if (EFI_ERROR (SfbStoreRead (Slot, Record, sizeof (Record)))) return;
  Field[0] = Record;
  for (Index = 0; Record[Index] != '\0'; Index++) {
    if (Record[Index] == '|') {
      if (Fields == ARRAY_SIZE (Field)) return;
      Record[Index] = '\0';
      Field[Fields++] = &Record[Index + 1];
    }
  }
  if (Fields != 4 || AsciiStrCmp (Field[0], "SFB1") != 0 || Field[2][0] != '\\') return;
  if (AsciiStrLen (Field[1]) >= ARRAY_SIZE (Label) ||
      AsciiStrLen (Field[2]) >= ARRAY_SIZE (Path) ||
      AsciiStrLen (Field[3]) >= ARRAY_SIZE (Name)) return;
  for (Index = 0; (Label[Index] = (UINT8)Field[1][Index]) != 0; Index++);
  for (Index = 0; (Path[Index] = (UINT8)Field[2][Index]) != 0; Index++);
  for (Index = 0; (Name[Index] = (UINT8)Field[3][Index]) != 0; Index++);
  if (EFI_ERROR (SfbLocateVolumes (&Volumes, &Count))) return;
  for (Index = 0; Index < Count; Index++) {
    EFI_FILE_PROTOCOL *Root = NULL;
    CHAR16 Actual[SFB_DESC_CHARS];
    if (EFI_ERROR (SfbOpenVolumeRoot (Volumes[Index], &Root))) continue;
    if (SfbFileExists (Root, Path)) {
      Fallback = Volumes[Index]; Fallbacks++;
      SfbGetVolumeLabel (Root, Actual, ARRAY_SIZE (Actual));
      if (Label[0] != 0 && StrCmp (Label, Actual) == 0) { Chosen = Volumes[Index]; Matches++; }
    }
    Root->Close (Root);
  }
  FreePool (Volumes);
  if (Matches > 1 || (Matches == 0 && Fallbacks != 1)) return;
  if (Matches == 0) Chosen = Fallback;
  if (Chosen == NULL || SfbIsRunningImage (Chosen, Path) ||
      EFI_ERROR (SfbMakeFileEntry (Chosen, Path, Name, &Entry))) return;
  for (At = 0; At < List->Count; At++) {
    if (SfbEntrySameTarget (&List->Entry[At].Spec, &Entry.Spec)) break;
  }
  if (At == List->Count) {
    if (!SfbEntryListAppend (List, &Entry)) return;
  } else if (Entry.DevicePath != NULL) FreePool (Entry.DevicePath);
  if (First && At > 0) {
    Entry = List->Entry[At];
    for (Index = At; Index > 0; Index--) List->Entry[Index] = List->Entry[Index - 1];
    List->Entry[0] = Entry;
  }
}

VOID
SfbRunStartup (IN BOOLEAN MenuRequested)
{
  SFB_ENTRY_LIST *List = SfbEntries ();
  SFB_STARTUP_ATTEMPT Attempt;
  EFI_STATUS Status;

  ZeroMem (&Attempt, sizeof (Attempt));
  if (!MenuRequested && List != NULL) SfbTryAndroid (&Attempt);
  Status = SfbConfigStoreMount ();
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "Booting without a config store: %r\n", Status));
  }
  SfbInitializeText ();
  if (List == NULL) return;
  (VOID)SfbLoadStoredEntries (List);
  if (List->Count == 0) {
    (VOID)SfbUpdateEntries (List, NULL);
    SfbImportSavedRecord (List, SFB_STORE_CUSTOM, FALSE);
    SfbImportSavedRecord (List, SFB_STORE_DEFAULT, TRUE);
    (VOID)SfbWriteStoredEntries (List);
  }
  if (List->Count == 0) return;
  if (MenuRequested) {
    (VOID)SfbUpdateEntries (List, NULL);
    (VOID)SfbWriteStoredEntries (List);
    return;
  }
  SfbEntryListBootInOrder (List, SfbStartupLaunch, SfbStartupStore, &Attempt);
}
