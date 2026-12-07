/*
 * Embedded FAT stack for the super-fastboot boot menu.
 *
 * EnhancedFatDxe, DiskIoDxe and the English Unicode Collation driver are linked
 * into this application as static libraries. Their entry points are invoked
 * here by hand rather than by the DXE dispatcher, then a connection pass lets
 * them bind to whatever Block I/O handles the platform published.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "SuperFbMenu.h"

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

/* Keeps the translation unit legal when the feature is compiled out. */
CONST CHAR8 *gSfbFatModuleTag = "SuperFbFat";

/*
 * Entry points of the statically linked drivers. Declared locally because the
 * headers that carry them are module-private to their own packages.
 */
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

/*
 * Both driver entry points install their EFI_DRIVER_BINDING_PROTOCOL onto the
 * handle they are handed, and a handle can only carry one of those. They also
 * ASSERT on failure, and this product builds with ASSERT_DEADLOOP enabled, so
 * each driver has to be given a private handle of its own.
 */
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

/*
 * Recursively connect every controller in the system.
 *
 * The fastboot-only boot path skips the BDS "connect all" pass, so on this
 * platform whole device stacks are left dispatched-but-unconnected. Most of
 * them do not matter here, but the USB host storage chain does: this platform's
 * firmware carries the Qualcomm USB host bring-up (UsbConfigDxe), the XHCI
 * PCI-emulation shim, XhciDxe, UsbBusDxe and UsbMassStorageDxe, but nothing in
 * the fastboot path ever connects them, so an attached USB drive never appears.
 */
VOID
SfbConnectAll (VOID)
{
  EFI_STATUS  Status;
  EFI_HANDLE  *Handles = NULL;
  UINTN       Count = 0;
  UINTN       Index;
  UINTN       Connected = 0;

  Status = gBS->LocateHandleBuffer (AllHandles, NULL, NULL, &Count, &Handles);
  if (EFI_ERROR (Status) || Handles == NULL) {
    DEBUG ((EFI_D_ERROR, "SFB: no handles to connect: %r\n", Status));
    return;
  }

  for (Index = 0; Index < Count; Index++) {
    Status = gBS->ConnectController (Handles[Index], NULL, NULL, TRUE);
    if (!EFI_ERROR (Status)) {
      Connected++;
    }
  }

  DEBUG ((EFI_D_INFO, "SFB: connected %u of %u handles\n",
          (UINT32)Connected, (UINT32)Count));

  FreePool (Handles);
}

EFI_STATUS
SfbStartFatStack (VOID)
{
  EFI_STATUS  Status;
  EFI_HANDLE  DiskIoHandle = NULL;
  EFI_HANDLE  FatHandle = NULL;

  if (mSfbFatStackStarted) {
    /* Re-run the connection pass only: media may have appeared since, and a USB
     * drive may have just been inserted (or a host cable attached). */
    SfbConnectAll ();
    return EFI_SUCCESS;
  }

  /*
   * EnhancedFatDxe refuses to mount a volume without a Unicode Collation
   * producer. This installs onto a handle of its own making, and a second
   * producer alongside a platform-supplied one is harmless: the FAT driver
   * picks whichever matches the platform language.
   */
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

  /*
   * The read-only EXT4 driver mounts the ext4 persist partition so its \efisp
   * directory can be scanned and browsed like a FAT32 volume. Same pattern as
   * FAT above: a private handle carries its driver binding, and the connect
   * pass at the end binds it to the Disk I/O handles of any ext4 partitions.
   * Failure here is non-fatal to the FAT stack already up, but the persist
   * volume simply will not appear.
   */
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

  SfbConnectAll ();

  return EFI_SUCCESS;
}

/*
 * Byte offsets into the FAT boot sector. Named here rather than pulled from
 * EnhancedFatDxe's FatFileSystem.h, which is module-private to its package.
 */
#define SFB_BPB_BYTES_PER_SEC   11
#define SFB_BPB_ROOT_ENT_CNT    17
#define SFB_BPB_TOT_SEC_16      19
#define SFB_BPB_FAT_SZ_16       22
#define SFB_BPB_FAT_SZ_32       36
#define SFB_BPB_FS_TYPE_32      82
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

/*
 * Decide from the boot sector alone. The FAT type is defined by the geometry
 * rather than by the "FAT32" text at offset 82, which is documented as
 * informational only, so the geometry is what is checked; the text is accepted
 * as a second opinion for images that fill it in but lay out the BPB oddly.
 */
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

/*
 * The ext4 superblock sits 1024 bytes into the partition and carries the
 * 0xEF53 signature at offset 56 within it (byte 1080). FAT32 volumes answer
 * FALSE here: their first few KiB are a boot sector and FATs, never an ext4
 * superblock, so this and SfbIsFatVolume () partition the volume set
 * cleanly and a handle is never both.
 */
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

  /* The magic is at byte 1080; read at least that far from the start. */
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

/*
 * The subdirectory that plays the role of a FAT32 volume root on a given
 * volume: empty for genuine FAT32 (its root already is the scan root) and
 * \efisp for the ext4 persist partition, whose boot files live there. The
 * entry scanner and the browser prepend this to the well-known boot file
 * paths and use it as the browse floor respectively.
 */
CONST CHAR16 *
SfbVolumeRootPrefix (IN EFI_HANDLE Volume)
{
  return SfbIsExt4Volume (Volume) ? L"\\efisp" : L"";
}

/*
 * TRUE when Path names an existing directory on Volume. Ext4 volumes are only
 * treated as boot volumes when they carry \efisp, so an ext4 partition whose
 * \efisp directory has not been created is never scanned or offered in the
 * browser. FAT32 volumes are never gated on this: their root is the boot root.
 */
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

  /* Filter in place: the buffer is ours, and the survivors keep their order.
   * FAT32 volumes are the menu's traditional boot media; ext4 volumes are the
   * persist partition, whose \efisp directory the scanner treats as a volume
   * root via SfbVolumeRootPrefix (). An ext4 volume without \efisp is dropped:
   * it has no boot root to scan and nothing to browse, so it would only clutter
   * the menu. Anything else is dropped too. */
  for (Index = 0; Index < AllCount; Index++) {
    if (SfbIsFatVolume (All[Index]) ||
        (SfbIsExt4Volume (All[Index]) &&
         SfbVolumeHasDir (All[Index], L"\\efisp"))) {
      All[Kept++] = All[Index];
    }
  }

  DEBUG ((EFI_D_INFO, "SFB: %u of %u file systems are FAT32/ext4\n",
          (UINT32)Kept, (UINT32)AllCount));

  if (Kept == 0) {
    FreePool (All);
    return EFI_NOT_FOUND;
  }

  *Handles = All;
  *Count = Kept;

  return EFI_SUCCESS;
}

EFI_STATUS
SfbOpenVolumeRoot (IN EFI_HANDLE Volume, OUT EFI_FILE_PROTOCOL **Root)
{
  EFI_STATUS                       Status;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs = NULL;

  *Root = NULL;

  Status = gBS->HandleProtocol (Volume,
                                &gEfiSimpleFileSystemProtocolGuid,
                                (VOID **)&Fs);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return Fs->OpenVolume (Fs, Root);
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

/*
 * Decide application vs driver from the PE image's subsystem field. The layout
 * checked here is fixed for both PE32 and PE32+: a DOS "MZ" header carries the
 * offset of the PE signature at 0x3C, the COFF header follows the 4-byte
 * signature, and the optional header's 16-bit Subsystem sits 68 bytes into it.
 * Reading a header-sized prefix is enough; anything that does not parse as a PE
 * image is reported as "not a driver" so the caller falls back to app handling.
 */
BOOLEAN
SfbIsEfiDriverFile (IN EFI_FILE_PROTOCOL *Root, IN CONST CHAR16 *Path)
{
  /*
   * Must be large enough to contain the PE optional header's Subsystem field.
   * EDK2/GCC/CLANG images place the PE signature well past the classic 0x40-ish
   * offset (typically e_lfanew ~= 0xE58 for AARCH64 output), so a 512-byte
   * prefix stops short of Subsystem (which lands near file offset 0xEB4) and the
   * bounds check below would wrongly report every such image as "not a driver".
   * 8 KiB comfortably covers e_lfanew for all images this menu launches.
   */
  UINT8   Header[8192];
  UINTN   Read = 0;
  UINT32  PeOffset;
  UINTN   SubsystemAt;
  UINT16  Subsystem;

  if (EFI_ERROR (SfbReadFileBytes (Root, Path, Header, sizeof (Header), &Read))) {
    return FALSE;
  }

  /* Need at least the DOS header and its e_lfanew field. */
  if (Read < 0x40) {
    return FALSE;
  }
  if (SfbLe16 (Header, 0) != EFI_IMAGE_DOS_SIGNATURE) {   /* 'MZ' */
    return FALSE;
  }

  PeOffset = SfbLe32 (Header, 0x3C);

  /* Optional header starts after the 4-byte PE signature and 20-byte COFF
   * header; Subsystem is 68 bytes into it. */
  SubsystemAt = (UINTN)PeOffset + 4 + 20 + 68;
  if (SubsystemAt + sizeof (UINT16) > Read) {
    return FALSE;
  }
  if (SfbLe32 (Header, PeOffset) != EFI_IMAGE_NT_SIGNATURE) {  /* 'PE\0\0' */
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

  /* First line only, and only printable 7-bit characters: the console cannot
   * render anything else usefully and the file is specified as ANSI. */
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

  /* Leave the caller's fallback in place rather than blanking it. */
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

