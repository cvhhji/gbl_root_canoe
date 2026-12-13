/*
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "SuperFbMenu.h"
#include <Library/SfbConfigStore.h>
#include <Library/PartitionTableUpdate.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/DevicePathLib.h>
#include <Guid/FileInfo.h>
#include <Guid/FileSystemVolumeLabelInfo.h>
#include <IndustryStandard/PeImage.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include <Protocol/PciIo.h>
#include <Protocol/Usb2HostController.h>
#include <Protocol/UsbIo.h>

CONST CHAR8 *gSfbFatModuleTag = "SuperFbFat";

EFI_STATUS
EFIAPI
InitializeUnicodeCollationEng (IN EFI_HANDLE       ImageHandle,
                               IN EFI_SYSTEM_TABLE *SystemTable);

EFI_STATUS
EFIAPI
InitializeDiskIo (IN EFI_HANDLE       ImageHandle,
                  IN EFI_SYSTEM_TABLE *SystemTable);

EFI_STATUS
EFIAPI
FatEntryPoint (IN EFI_HANDLE       ImageHandle,
               IN EFI_SYSTEM_TABLE *SystemTable);

EFI_STATUS
EFIAPI
Ext4EntryPoint (IN EFI_HANDLE       ImageHandle,
                IN EFI_SYSTEM_TABLE *SystemTable);

STATIC EFI_GUID mSfbDriverTagGuid = {
  0x7b41c0de, 0x2f95, 0x4a18,
  { 0x9c, 0x6d, 0x3e, 0x08, 0xb7, 0x52, 0xd1, 0x64 }
};

STATIC BOOLEAN mSfbFatStackStarted = FALSE;

STATIC
EFI_STATUS
SfbCreateDriverHandle (OUT EFI_HANDLE *Handle)
{
  *Handle = NULL;
  return gBS->InstallProtocolInterface (Handle,
                                        &mSfbDriverTagGuid,
                                        EFI_NATIVE_INTERFACE,
                                        NULL);
}

STATIC
BOOLEAN
SfbStorageController (IN EFI_HANDLE Handle)
{
  EFI_PCI_IO_PROTOCOL         *PciIo = NULL;
  EFI_USB_IO_PROTOCOL         *UsbIo = NULL;
  EFI_USB_INTERFACE_DESCRIPTOR Interface;
  UINT8                        Class[3];
  VOID                         *Protocol = NULL;

  if (!EFI_ERROR (gBS->HandleProtocol (Handle, &gEfiBlockIoProtocolGuid,
                                       &Protocol)) ||
      !EFI_ERROR (gBS->HandleProtocol (Handle, &gEfiUsb2HcProtocolGuid,
                                       &Protocol))) {
    return TRUE;
  }
  if (!EFI_ERROR (gBS->HandleProtocol (Handle, &gEfiUsbIoProtocolGuid,
                                       (VOID **)&UsbIo)) &&
      UsbIo != NULL && UsbIo->UsbGetInterfaceDescriptor != NULL &&
      !EFI_ERROR (UsbIo->UsbGetInterfaceDescriptor (UsbIo, &Interface))) {
    return (BOOLEAN)(Interface.InterfaceClass == 8 ||
                     Interface.InterfaceClass == 9);
  }
  if (!EFI_ERROR (gBS->HandleProtocol (Handle, &gEfiPciIoProtocolGuid,
                                       (VOID **)&PciIo)) &&
      PciIo != NULL &&
      !EFI_ERROR (PciIo->Pci.Read (PciIo, EfiPciIoWidthUint8, 9, 3, Class))) {
    return (BOOLEAN)(Class[2] == 1 ||
                     (Class[2] == 12 && Class[1] == 3) ||
                     (Class[2] == 6 && Class[1] == 4));
  }
  return FALSE;
}

STATIC
VOID
SfbConnectStorage (VOID)
{
  EFI_STATUS  Status;
  EFI_HANDLE  *Handles;
  EFI_HANDLE  *Visited = NULL;
  EFI_HANDLE  *Expanded;
  UINTN       Count;
  UINTN       Index;
  UINTN       Previous;
  UINTN       VisitedCount = 0;
  UINTN       Connected;

  do {
    Handles = NULL;
    Count = 0;
    Connected = 0;
    Status = gBS->LocateHandleBuffer (AllHandles, NULL, NULL, &Count, &Handles);
    if (EFI_ERROR (Status) || Handles == NULL) {
      break;
    }
    for (Index = 0; Index < Count; Index++) {
      for (Previous = 0; Previous < VisitedCount; Previous++) {
        if (Visited[Previous] == Handles[Index]) {
          break;
        }
      }
      if (Previous != VisitedCount || !SfbStorageController (Handles[Index])) {
        continue;
      }
      Expanded = ReallocatePool (VisitedCount * sizeof (EFI_HANDLE),
                                 (VisitedCount + 1) * sizeof (EFI_HANDLE),
                                 Visited);
      if (Expanded == NULL) {
        FreePool (Handles);
        if (Visited != NULL) {
          FreePool (Visited);
        }
        return;
      }
      Visited = Expanded;
      Visited[VisitedCount++] = Handles[Index];
      gBS->ConnectController (Handles[Index], NULL, NULL, FALSE);
      Connected++;
    }
    FreePool (Handles);
  } while (Connected != 0);
  if (Visited != NULL) {
    FreePool (Visited);
  }
  DEBUG ((EFI_D_INFO, "SFB: connected storage controllers\n"));
}

VOID
SfbConnectAll (VOID)
{
  EFI_STATUS  Status;
  EFI_HANDLE  *Handles = NULL;
  UINTN       Count = 0;
  UINTN       Index;

  Status = gBS->LocateHandleBuffer (AllHandles, NULL, NULL, &Count, &Handles);
  if (EFI_ERROR (Status) || Handles == NULL) {
    DEBUG ((EFI_D_ERROR, "SFB: no handles to connect: %r\n", Status));
    return;
  }

  for (Index = 0; Index < Count; Index++) {
    Status = gBS->ConnectController (Handles[Index], NULL, NULL, TRUE);
  }

  DEBUG ((EFI_D_INFO, "SFB: connected controllers\n"));

  FreePool (Handles);
}

EFI_STATUS
SfbStartFatStack (VOID)
{
  EFI_STATUS  Status;
  EFI_HANDLE  DiskIoHandle = NULL;
  EFI_HANDLE  FatHandle = NULL;

  if (mSfbFatStackStarted) {

    SfbConnectStorage ();
    return EFI_SUCCESS;
  }

  Status = InitializeUnicodeCollationEng (gImageHandle, gST);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: Unicode Collation init failed: %r\n", Status));
    return Status;
  }

  Status = SfbCreateDriverHandle (&DiskIoHandle);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: Disk I/O handle alloc failed: %r\n", Status));
    return Status;
  }

  Status = InitializeDiskIo (DiskIoHandle, gST);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: Disk I/O driver init failed: %r\n", Status));
    return Status;
  }

  Status = SfbCreateDriverHandle (&FatHandle);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: FAT handle alloc failed: %r\n", Status));
    return Status;
  }

  Status = FatEntryPoint (FatHandle, gST);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: FAT driver init failed: %r\n", Status));
    return Status;
  }

  Status = SfbCreateDriverHandle (&FatHandle);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: Ext4 handle alloc failed: %r\n", Status));
  } else {
    Status = Ext4EntryPoint (FatHandle, gST);
    if (EFI_ERROR (Status)) {
      DEBUG ((EFI_D_ERROR, "SFB: Ext4 driver init failed: %r\n", Status));
    }
  }

  mSfbFatStackStarted = TRUE;

  SfbConnectStorage ();

  return EFI_SUCCESS;
}

#define SFB_BPB_BYTES_PER_SEC   11
#define SFB_BPB_ROOT_ENT_CNT    17
#define SFB_BPB_TOT_SEC_16      19
#define SFB_BPB_FAT_SZ_16       22
#define SFB_BPB_FAT_SZ_32       36
#define SFB_BPB_SIGNATURE       510

STATIC
UINT16
SfbLe16 (IN CONST UINT8 *Sector, IN UINTN Offset)
{
  return (UINT16)(Sector[Offset] | ((UINT16)Sector[Offset + 1] << 8));
}

STATIC
UINT32
SfbLe32 (IN CONST UINT8 *Sector, IN UINTN Offset)
{
  return (UINT32)Sector[Offset] |
         ((UINT32)Sector[Offset + 1] << 8) |
         ((UINT32)Sector[Offset + 2] << 16) |
         ((UINT32)Sector[Offset + 3] << 24);
}

BOOLEAN
SfbIsFatVolume (IN EFI_HANDLE Volume)
{
  EFI_STATUS             Status;
  EFI_BLOCK_IO_PROTOCOL  *BlockIo = NULL;
  UINT8                  *Sector;
  UINTN                  SectorSize;
  UINT16                 BytesPerSec;
  UINT32                 SectorsPerCluster;
  UINT32                 Reserved;
  UINT32                 FatCount;
  UINT32                 RootEntries;
  UINT32                 Total;
  UINT32                 FatSize;
  UINT32                 RootSectors;
  UINT64                 Metadata;
  UINT64                 Clusters;
  UINT64                 Required;
  BOOLEAN                Fat32;
  BOOLEAN                IsFat = FALSE;

  Status = gBS->HandleProtocol (Volume, &gEfiBlockIoProtocolGuid,
                                (VOID **)&BlockIo);
  if (EFI_ERROR (Status) || BlockIo == NULL || BlockIo->Media == NULL) {

    return FALSE;
  }

  if (!BlockIo->Media->MediaPresent) {
    return FALSE;
  }

  SectorSize = BlockIo->Media->BlockSize;
  if (SectorSize < 512 || SectorSize > 4096 ||
      (SectorSize & (SectorSize - 1)) != 0) {
    return FALSE;
  }

  Sector = AllocateAlignedPages (EFI_SIZE_TO_PAGES (SectorSize),
                                 BlockIo->Media->IoAlign > 1 ?
                                   BlockIo->Media->IoAlign : 8);
  if (Sector == NULL) {
    return FALSE;
  }

  Status = BlockIo->ReadBlocks (BlockIo, BlockIo->Media->MediaId, 0,
                                SectorSize, Sector);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_VERBOSE, "SFB: boot sector read failed: %r\n", Status));
    goto Done;
  }

  if (Sector[SFB_BPB_SIGNATURE] != 0x55 ||
      Sector[SFB_BPB_SIGNATURE + 1] != 0xAA) {
    goto Done;
  }

  BytesPerSec = SfbLe16 (Sector, SFB_BPB_BYTES_PER_SEC);
  if (BytesPerSec != SectorSize) {
    goto Done;
  }

  SectorsPerCluster = Sector[13];
  Reserved = SfbLe16 (Sector, 14);
  FatCount = Sector[16];
  RootEntries = SfbLe16 (Sector, SFB_BPB_ROOT_ENT_CNT);
  Total = SfbLe16 (Sector, SFB_BPB_TOT_SEC_16);
  if (Total != 0 && SfbLe32 (Sector, 32) != 0) {
    goto Done;
  }
  if (Total == 0) {
    Total = SfbLe32 (Sector, 32);
  }
  FatSize = SfbLe16 (Sector, SFB_BPB_FAT_SZ_16);
  Fat32 = (BOOLEAN)(FatSize == 0);
  if (Fat32) {
    FatSize = SfbLe32 (Sector, SFB_BPB_FAT_SZ_32);
  }
  if (SectorsPerCluster == 0 || SectorsPerCluster > 128 ||
      (SectorsPerCluster & (SectorsPerCluster - 1)) != 0 ||
      SectorsPerCluster * BytesPerSec > 65536 || Reserved == 0 ||
      FatCount == 0 || FatCount > 2 || Total == 0 || FatSize == 0 ||
      Total - 1 > BlockIo->Media->LastBlock) {
    goto Done;
  }
  RootSectors = (RootEntries * 32 + BytesPerSec - 1) / BytesPerSec;
  Metadata = (UINT64)Reserved + (UINT64)FatCount * FatSize + RootSectors;
  if (Metadata >= Total) {
    goto Done;
  }
  Clusters = (Total - Metadata) / SectorsPerCluster;
  if (Clusters == 0 || Clusters >= 0x0FFFFFF5) {
    goto Done;
  }
  if (Fat32) {
    UINT32 RootCluster = SfbLe32 (Sector, 44);
    if (RootEntries != 0 || SfbLe16 (Sector, SFB_BPB_TOT_SEC_16) != 0 ||
        SfbLe16 (Sector, 42) != 0 || Clusters < 65525 ||
        RootCluster < 2 || RootCluster >= Clusters + 2) {
      goto Done;
    }
    Required = (Clusters + 2) * 4;
  } else {
    if (RootEntries == 0 || Clusters >= 65525 ||
        RootEntries * 32 % BytesPerSec != 0) {
      goto Done;
    }
    Required = Clusters < 4085 ? ((Clusters + 2) * 3 + 1) / 2 :
                                 (Clusters + 2) * 2;
  }
  if (Required <= (UINT64)FatSize * BytesPerSec) {
    IsFat = TRUE;
    goto Done;
  }

Done:
  FreeAlignedPages (Sector, EFI_SIZE_TO_PAGES (SectorSize));

  return IsFat;
}

BOOLEAN
SfbIsExt4Volume (IN EFI_HANDLE Volume)
{
  EFI_STATUS             Status;
  EFI_BLOCK_IO_PROTOCOL  *BlockIo = NULL;
  UINT8                  *Sector;
  UINTN                  SectorSize;
  UINTN                  Bytes;
  UINTN                  Blocks;
  BOOLEAN                IsExt4 = FALSE;

  Status = gBS->HandleProtocol (Volume, &gEfiBlockIoProtocolGuid,
                                (VOID **)&BlockIo);
  if (EFI_ERROR (Status) || BlockIo == NULL || BlockIo->Media == NULL) {
    return FALSE;
  }

  if (!BlockIo->Media->MediaPresent) {
    return FALSE;
  }

  SectorSize = BlockIo->Media->BlockSize;
  if (SectorSize < 512) {
    return FALSE;
  }

  Bytes = 4096;
  Blocks = (Bytes + SectorSize - 1) / SectorSize;
  Bytes = Blocks * SectorSize;

  Sector = AllocateAlignedPages (EFI_SIZE_TO_PAGES (Bytes),
                                 BlockIo->Media->IoAlign > 1 ?
                                   BlockIo->Media->IoAlign : 8);
  if (Sector == NULL) {
    return FALSE;
  }

  Status = BlockIo->ReadBlocks (BlockIo, BlockIo->Media->MediaId, 0,
                                Bytes, Sector);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_VERBOSE, "SFB: ext4 superblock read failed: %r\n", Status));
    goto Done;
  }

  if (SfbLe16 (Sector, 1080) == 0xEF53) {
    IsExt4 = TRUE;
  }

Done:
  FreeAlignedPages (Sector, EFI_SIZE_TO_PAGES (Bytes));

  return IsExt4;
}

CONST CHAR16 *
SfbVolumeRootPrefix (IN EFI_HANDLE Volume)
{
  return SfbIsExt4Volume (Volume) ? L"\\efisp" : L"";
}

STATIC
BOOLEAN
SfbVolumeHasDir (IN EFI_HANDLE Volume, IN CONST CHAR16 *Path)
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *Root = NULL;
  EFI_FILE_PROTOCOL  *Dir = NULL;
  EFI_FILE_INFO      *Info;
  UINTN              InfoSize;
  BOOLEAN            IsDir = FALSE;

  if (EFI_ERROR (SfbOpenVolumeRoot (Volume, &Root)) || Root == NULL) {
    return FALSE;
  }

  Status = Root->Open (Root, &Dir, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status) || Dir == NULL) {
    Root->Close (Root);
    return FALSE;
  }

  InfoSize = 0;
  Status = Dir->GetInfo (Dir, &gEfiFileInfoGuid, &InfoSize, NULL);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    Info = AllocateZeroPool (InfoSize);
    if (Info != NULL) {
      Status = Dir->GetInfo (Dir, &gEfiFileInfoGuid, &InfoSize, Info);
      if (!EFI_ERROR (Status)) {
        IsDir = (BOOLEAN)((Info->Attribute & EFI_FILE_DIRECTORY) != 0);
      }
      FreePool (Info);
    }
  }

  Dir->Close (Dir);
  Root->Close (Root);

  return IsDir;
}

EFI_STATUS
SfbOpenVolumeRoot (IN EFI_HANDLE Volume, OUT EFI_FILE_PROTOCOL **Root)
{
  EFI_STATUS                       Status;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs = NULL;

  if (Volume == NULL || Root == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *Root = NULL;

  Status = gBS->HandleProtocol (Volume,
                                &gEfiSimpleFileSystemProtocolGuid,
                                (VOID **)&Fs);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (Fs == NULL) {
    return EFI_DEVICE_ERROR;
  }

  return Fs->OpenVolume (Fs, Root);
}

EFI_STATUS
SfbLocateVolumes (OUT EFI_HANDLE **Handles, OUT UINTN *Count)
{
  EFI_STATUS  Status;
  EFI_HANDLE  *All = NULL;
  UINTN       AllCount = 0;
  UINTN       Kept = 0;
  UINTN       Index;

  *Handles = NULL;
  *Count = 0;


  Status = gBS->LocateHandleBuffer (ByProtocol,
                                    &gEfiSimpleFileSystemProtocolGuid,
                                    NULL,
                                    &AllCount,
                                    &All);
  if (EFI_ERROR (Status) || All == NULL) {
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  for (Index = 0; Index < AllCount; Index++) {
    if (SfbIsSettingsVolume (All[Index]) || SfbIsFatVolume (All[Index]) ||
        (SfbIsExt4Volume (All[Index]) &&
         SfbVolumeHasDir (All[Index], L"\\efisp"))) {
      All[Kept++] = All[Index];
    }
  }

  DEBUG ((EFI_D_INFO, "SFB: %u of %u file systems are FAT/ext4 boot media\n",
          (UINT32)Kept, (UINT32)AllCount));

  if (Kept == 0) {
    FreePool (All);
    return EFI_NOT_FOUND;
  }

  *Handles = All;
  *Count = Kept;

  return EFI_SUCCESS;
}

BOOLEAN SfbIsSettingsVolume (EFI_HANDLE Volume)
{
  EFI_HANDLE Config = NULL;
  (VOID)SfbConfigStoreGetFs (NULL, &Config);
  return Volume != NULL && Volume == Config;
}

BOOLEAN
SfbFileExists (IN EFI_FILE_PROTOCOL *Root, IN CONST CHAR16 *Path)
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *File = NULL;
  EFI_FILE_INFO      *Info;
  UINTN              InfoSize;
  BOOLEAN            IsFile = FALSE;

  Status = Root->Open (Root, &File, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status) || File == NULL) {
    return FALSE;
  }

  InfoSize = 0;
  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, NULL);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    Info = AllocateZeroPool (InfoSize);
    if (Info != NULL) {
      Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, Info);
      if (!EFI_ERROR (Status)) {
        IsFile = (BOOLEAN)((Info->Attribute & EFI_FILE_DIRECTORY) == 0);
      }
      FreePool (Info);
    }
  }

  File->Close (File);

  return IsFile;
}

EFI_STATUS
SfbReadFileBytes (IN EFI_FILE_PROTOCOL *Root,
                  IN CONST CHAR16      *Path,
                  OUT VOID             *Buffer,
                  IN UINTN             MaxBytes,
                  OUT UINTN            *BytesRead)
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *File = NULL;
  UINTN              ReadSize = MaxBytes;

  *BytesRead = 0;

  Status = Root->Open (Root, &File, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status) || File == NULL) {
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  Status = File->Read (File, &ReadSize, Buffer);
  File->Close (File);

  if (EFI_ERROR (Status)) {
    return Status;
  }

  *BytesRead = ReadSize;

  return EFI_SUCCESS;
}

BOOLEAN
SfbIsEfiDriverFile (IN EFI_FILE_PROTOCOL *Root, IN CONST CHAR16 *Path)
{

  UINT8   Header[8192];
  UINTN   Read = 0;
  UINT32  PeOffset;
  UINTN   SubsystemAt;
  UINT16  Subsystem;

  if (EFI_ERROR (SfbReadFileBytes (Root, Path, Header, sizeof (Header), &Read))) {
    return FALSE;
  }

  if (Read < 0x40) {
    return FALSE;
  }
  if (SfbLe16 (Header, 0) != EFI_IMAGE_DOS_SIGNATURE) {
    return FALSE;
  }

  PeOffset = SfbLe32 (Header, 0x3C);

  SubsystemAt = (UINTN)PeOffset + 4 + 20 + 68;
  if (SubsystemAt + sizeof (UINT16) > Read) {
    return FALSE;
  }
  if (SfbLe32 (Header, PeOffset) != EFI_IMAGE_NT_SIGNATURE) {
    return FALSE;
  }

  Subsystem = SfbLe16 (Header, SubsystemAt);

  return (BOOLEAN)(Subsystem == EFI_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER ||
                   Subsystem == EFI_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER);
}

VOID
SfbReadAnsiDescription (IN EFI_FILE_PROTOCOL *Root,
                        IN CONST CHAR16      *Path,
                        OUT CHAR16           *Out,
                        IN UINTN             OutChars)
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *File = NULL;
  CHAR8              Buffer[256];
  UINTN              ReadSize;
  UINTN              Index;

  if (OutChars == 0) {
    return;
  }

  Status = Root->Open (Root, &File, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status) || File == NULL) {
    return;
  }

  ReadSize = sizeof (Buffer);
  Status = File->Read (File, &ReadSize, Buffer);
  File->Close (File);

  if (EFI_ERROR (Status) || ReadSize == 0) {
    return;
  }

  for (Index = 0; Index < ReadSize && Index < OutChars - 1; Index++) {
    CHAR8 Ch = Buffer[Index];

    if (Ch == '\0' || Ch == '\r' || Ch == '\n') {
      break;
    }
    if (Ch < 0x20 || (UINT8)Ch > 0x7e) {
      Ch = ' ';
    }
    Out[Index] = (CHAR16)Ch;
  }

  if (Index > 0) {
    Out[Index] = L'\0';
  }
}

VOID
SfbGetVolumeLabel (IN EFI_FILE_PROTOCOL *Root,
                   OUT CHAR16           *Out,
                   IN UINTN             OutChars)
{
  EFI_STATUS                       Status;
  EFI_FILE_SYSTEM_VOLUME_LABEL     *Label;
  UINTN                            InfoSize;

  if (OutChars == 0) {
    return;
  }
  Out[0] = L'\0';

  InfoSize = 0;
  Status = Root->GetInfo (Root,
                          &gEfiFileSystemVolumeLabelInfoIdGuid,
                          &InfoSize,
                          NULL);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    return;
  }

  Label = AllocateZeroPool (InfoSize);
  if (Label == NULL) {
    return;
  }

  Status = Root->GetInfo (Root,
                          &gEfiFileSystemVolumeLabelInfoIdGuid,
                          &InfoSize,
                          Label);
  if (!EFI_ERROR (Status)) {
    StrnCpyS (Out, OutChars, Label->VolumeLabel, OutChars - 1);
  }

  FreePool (Label);
}

typedef struct { EFI_HANDLE Handle; UINT32 Disk; UINT32 Part; } SFB_VOLUME;
STATIC
EFI_STATUS
SfbListVolumes (OUT SFB_VOLUME **Table, OUT UINTN *Count)
{
  SFB_VOLUME  *Vols;
  UINT32      Lun;
  UINT32      MaxLuns = GetMaxLuns ();
  UINTN       Used = 0;
  UINTN       j;
  EFI_HANDLE  Config = NULL;

  *Table = NULL;
  *Count = 0;
  Vols = AllocateZeroPool ((MAX_LUNS * MAX_NUM_PARTITIONS + 1) * sizeof (*Vols));
  if (Vols == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  for (Lun = 0; Lun < MaxLuns && Lun < MAX_LUNS; Lun++) {
    for (j = 0; j < Ptable[Lun].MaxHandles && j < MAX_NUM_PARTITIONS; j++) {
      if (Ptable[Lun].HandleInfoList[j].Handle != NULL) {
        Vols[Used].Handle = Ptable[Lun].HandleInfoList[j].Handle;
        Vols[Used].Disk = Lun;
        Vols[Used].Part = (UINT32)j;
        Used++;
      }
    }
  }

  (VOID)SfbConfigStoreGetFs (NULL, &Config);
  if (Config != NULL) {
    Vols[Used].Handle = Config;
    Vols[Used].Disk = 0x7fffffff;
    Vols[Used].Part = 0;
    Used++;
  }

  *Table = Vols;
  *Count = Used;
  return EFI_SUCCESS;
}

EFI_STATUS
SfbGetVolumeAddress (IN EFI_HANDLE Volume, OUT UINT32 *Disk, OUT UINT32 *Part)
{
  SFB_VOLUME  *Vols = NULL;
  UINTN       Count = 0;
  UINTN       Index;
  EFI_STATUS  Status = EFI_NOT_FOUND;

  if (SfbIsExt4Volume (Volume)) {
    EFI_FILE_PROTOCOL *Root = NULL;
    if (!EFI_ERROR (SfbOpenVolumeRoot (Volume, &Root))) {
      BOOLEAN Persist = SfbFileExists (Root, L"\\efisp\\MENU.ID");
      Root->Close (Root);
      if (Persist) { *Disk = 0x7ffffffe; *Part = 0; return EFI_SUCCESS; }
    }
  }
  if (EFI_ERROR (SfbListVolumes (&Vols, &Count))) {
    return EFI_OUT_OF_RESOURCES;
  }
  for (Index = 0; Index < Count; Index++) {
    if (Vols[Index].Handle == Volume) {
      *Disk = Vols[Index].Disk;
      *Part = Vols[Index].Part;
      Status = EFI_SUCCESS;
      break;
    }
  }
  FreePool (Vols);
  if (EFI_ERROR (Status)) {
    EFI_DEVICE_PATH_PROTOCOL *Path = DevicePathFromHandle (Volume);
    UINT32 Crc;
    if (Path != NULL && !EFI_ERROR (gBS->CalculateCrc32 (Path, GetDevicePathSize (Path), &Crc))) {
      *Disk = Crc | 0x80000000U;
      *Part = 0;
      Status = EFI_SUCCESS;
    }
  }
  return Status;
}

EFI_HANDLE
SfbFindVolumeByAddress (IN UINT32 Disk, IN UINT32 Part)
{
  SFB_VOLUME  *Vols = NULL;
  UINTN       Count = 0;
  UINTN       Index;
  EFI_HANDLE  Found = NULL;

  if (EFI_ERROR (SfbListVolumes (&Vols, &Count))) {
    return NULL;
  }
  for (Index = 0; Index < Count; Index++) {
    if (Vols[Index].Disk == Disk && Vols[Index].Part == Part) {
      Found = Vols[Index].Handle;
      break;
    }
  }
  FreePool (Vols);
  if (Found == NULL && ((Disk & 0x80000000U) != 0 || Disk == 0x7ffffffe)) {
    EFI_HANDLE *Handles = NULL;
    UINTN HandleCount = 0;
    if (!EFI_ERROR (SfbLocateVolumes (&Handles, &HandleCount))) {
      for (Index = 0; Index < HandleCount; Index++) {
        UINT32 D, P;
        if (!EFI_ERROR (SfbGetVolumeAddress (Handles[Index], &D, &P)) && D == Disk && P == Part) {
          if (Found != NULL) { Found = NULL; break; }
          Found = Handles[Index];
        }
      }
      FreePool (Handles);
    }
  }
  return Found;
}
