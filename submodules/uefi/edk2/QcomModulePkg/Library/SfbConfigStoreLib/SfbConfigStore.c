/* Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause */
#include <Library/SfbConfigStore.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include "SuperFbImageDisk.h"
#include <Protocol/DriverBinding.h>

STATIC CONST CHAR16 *mConfigStage;

CONST CHAR16 *SfbConfigStoreErrorStage (VOID)
{
  return mConfigStage;
}

extern EFI_DRIVER_BINDING_PROTOCOL gDiskIoDriverBinding;
extern EFI_DRIVER_BINDING_PROTOCOL gFatDriverBinding;
EFI_STATUS EFIAPI FatOpenVolume (EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This,
                                 EFI_FILE_PROTOCOL **Root);

STATIC EFI_STATUS SfbConfigStartDriver (EFI_HANDLE Disk,
                                        EFI_DRIVER_BINDING_PROTOCOL *Driver,
                                        CONST CHAR16 *Stage)
{
  EFI_STATUS Status;

  mConfigStage = Stage;
  Status = Driver->Supported (Driver, Disk, NULL);
  if (Status == EFI_ALREADY_STARTED) return EFI_SUCCESS;
  if (EFI_ERROR (Status)) return Status;
  return Driver->Start (Driver, Disk, NULL);
}

STATIC EFI_STATUS SfbConfigConnectDisk (EFI_HANDLE Disk)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs = NULL;
  EFI_STATUS Status;

  mConfigStage = L"settings.fat: filesystem probe";
  Status = gBS->HandleProtocol (Disk, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);
  if (!EFI_ERROR (Status) && Fs != NULL && Fs->OpenVolume == FatOpenVolume) {
    mConfigStage = NULL;
    return EFI_SUCCESS;
  }
  if (EFI_ERROR (Status) && Status != EFI_NOT_FOUND && Status != EFI_UNSUPPORTED)
    return Status;
  mConfigStage = L"settings.fat: driver registration";
  if (gDiskIoDriverBinding.DriverBindingHandle == NULL ||
      gFatDriverBinding.DriverBindingHandle == NULL ||
      gDiskIoDriverBinding.Supported == NULL || gDiskIoDriverBinding.Start == NULL ||
      gFatDriverBinding.Supported == NULL || gFatDriverBinding.Start == NULL)
    return EFI_NOT_READY;
  mConfigStage = L"settings.fat: disconnect filesystem";
  Status = gBS->DisconnectController (Disk, NULL, NULL);
  if (EFI_ERROR (Status) && Status != EFI_NOT_FOUND) return Status;

  Status = SfbConfigStartDriver (Disk, &gDiskIoDriverBinding,
                                L"settings.fat: Disk I/O start");
  if (EFI_ERROR (Status) && Status != EFI_ALREADY_STARTED) return Status;
  Status = SfbConfigStartDriver (Disk, &gFatDriverBinding,
                                L"settings.fat: FAT start");
  if (EFI_ERROR (Status) && Status != EFI_ALREADY_STARTED) return Status;
  mConfigStage = L"settings.fat: filesystem verify";
  Status = gBS->HandleProtocol (Disk, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);
  if (EFI_ERROR (Status)) return Status;
  if (Fs == NULL || Fs->OpenVolume != FatOpenVolume) return EFI_UNSUPPORTED;
  mConfigStage = NULL;
  return EFI_SUCCESS;
}


STATIC CONST EFI_GUID mSfbConfigNodeGuid = {
  0xf1086281, 0xc184, 0x47f7, { 0xbb, 0xae, 0x30, 0x61, 0x1f, 0x90, 0xe2, 0xa4 }
};

typedef struct {
  EFI_HANDLE                Source;
  EFI_HANDLE                Disk;
  EFI_DEVICE_PATH_PROTOCOL  *Path;
  EXT4_IMAGE_MAP            *Map;
  SFB_IMAGE_DISK            ImageDisk;
} SFB_FAT_BLOB_MOUNT;


STATIC
EFI_STATUS
SfbConfigBlobUnpublish (IN OUT SFB_FAT_BLOB_MOUNT *Mount)
{
  EFI_STATUS  Status;

  if (Mount->Disk == NULL) {
    return EFI_SUCCESS;
  }
  Status = gBS->DisconnectController (Mount->Disk, NULL, NULL);
  if (EFI_ERROR (Status) && Status != EFI_NOT_FOUND) {
    return Status;
  }
  if (Mount->ImageDisk.Active && Mount->ImageDisk.Block.FlushBlocks != NULL) {
    Status = Mount->ImageDisk.Block.FlushBlocks (&Mount->ImageDisk.Block);
    if (EFI_ERROR (Status)) {
      return Status;
    }
  }
  Status = gBS->UninstallMultipleProtocolInterfaces (
             Mount->Disk,
             &gEfiBlockIoProtocolGuid, &Mount->ImageDisk.Block,
             &gEfiDevicePathProtocolGuid, Mount->Path,
             NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Mount->Disk = NULL;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
SfbConfigBlobUnmount (IN OUT SFB_FAT_BLOB_MOUNT *Mount)
{
  EFI_STATUS  Status;

  Status = SfbConfigBlobUnpublish (Mount);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (Mount->Map != NULL) {
    SfbImageDiskDestroy (&Mount->ImageDisk);
    FreePool (Mount->Map);
    Mount->Map = NULL;
  }
  if (Mount->Path != NULL) {
    FreePool (Mount->Path);
    Mount->Path = NULL;
  }
  if (Mount->Source != NULL) {
    Status = Ext4ReleaseImageFileSystem (Mount->Source);
    if (EFI_ERROR (Status) && Status != EFI_NOT_FOUND) {
      DEBUG ((EFI_D_ERROR, "SFB: blob ext4 release: %r\n", Status));
    }
    if (EFI_ERROR (Status)) {
      return Status;
    }
    Mount->Source = NULL;
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
SfbConfigMountOnVolume (IN EFI_HANDLE Volume, IN OUT SFB_FAT_BLOB_MOUNT *Mount)
{
  EFI_STATUS                       Status;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs = NULL;
  EFI_FILE_PROTOCOL                *Root = NULL;
  EFI_FILE_PROTOCOL                *File = NULL;
  EFI_DEVICE_PATH_PROTOCOL         *ParentPath;
  VENDOR_DEVICE_PATH               Node;

  Mount->Source = Volume;

  mConfigStage = L"settings.fat: ext4 mount";
  Status = Ext4OpenImageFileSystem (Volume, &Fs);
  if (EFI_ERROR (Status) || Fs == NULL) {
    Status = EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
    goto Failed;
  }

  mConfigStage = L"settings.fat: ext4 root";
  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status) || Root == NULL) {
    Status = EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
    goto Failed;
  }

  mConfigStage = L"settings.fat: open";
  Status = Root->Open (Root, &File, (CHAR16 *)L"\\efisp\\settings.fat",
                       EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status) || File == NULL) {
    Status = EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
    Root->Close (Root);
    Root = NULL;
    goto Failed;
  }

  Status = Ext4MapImage (File, &Mount->Map);
  File->Close (File);
  Root->Close (Root);
  if (EFI_ERROR (Status)) {
    mConfigStage = Ext4ImageMapStage ();
    Mount->Map = NULL;
    goto Failed;
  }

  mConfigStage = L"settings.fat: block device";
  Status = SfbImageDiskInit (&Mount->ImageDisk, Mount->Map);
  if (EFI_ERROR (Status)) {
    goto Failed;
  }

  mConfigStage = L"settings.fat: device path";
  ParentPath = DevicePathFromHandle (Volume);
  if (ParentPath == NULL) {
    Status = EFI_NOT_READY;
    goto Failed;
  }
  ZeroMem (&Node, sizeof (Node));
  Node.Header.Type = MEDIA_DEVICE_PATH;
  Node.Header.SubType = MEDIA_VENDOR_DP;
  SetDevicePathNodeLength (&Node.Header, sizeof (Node));
  CopyMem (&Node.Guid, &mSfbConfigNodeGuid, sizeof (Node.Guid));
  Mount->Path = AppendDevicePathNode (ParentPath, &Node.Header);
  if (Mount->Path == NULL) {
    Status = EFI_OUT_OF_RESOURCES;
    goto Failed;
  }

  mConfigStage = L"settings.fat: publish";
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &Mount->Disk,
                  &gEfiBlockIoProtocolGuid, &Mount->ImageDisk.Block,
                  &gEfiDevicePathProtocolGuid, Mount->Path,
                  NULL);
  if (EFI_ERROR (Status)) {
    Mount->Disk = NULL;
    goto Failed;
  }

  mConfigStage = L"settings.fat: FAT driver";
  Status = SfbConfigConnectDisk (Mount->Disk);
  if (!EFI_ERROR (Status)) {
    Fs = NULL;
    Status = gBS->HandleProtocol (Mount->Disk,
                                  &gEfiSimpleFileSystemProtocolGuid,
                                  (VOID **)&Fs);
    if (!EFI_ERROR (Status) && Fs == NULL) {
      Status = EFI_DEVICE_ERROR;
    }
  }
  if (EFI_ERROR (Status)) {
    goto Failed;
  }

  mConfigStage = NULL;
  DEBUG ((EFI_D_INFO, "SFB: settings.fat mounted: %Lu bytes\n", Mount->Map->Bytes));
  return EFI_SUCCESS;

Failed:
  DEBUG ((EFI_D_ERROR, "SFB: settings.fat mount failed: %r stage=%s\n", Status, mConfigStage));
  {
    EFI_STATUS Cleanup = SfbConfigBlobUnmount (Mount);
    if (EFI_ERROR (Cleanup)) {
      DEBUG ((EFI_D_ERROR, "SFB: blob cleanup deferred: %r\n", Cleanup));
    }
  }
  return Status;
}


STATIC SFB_FAT_BLOB_MOUNT mConfig;
STATIC BOOLEAN mBorrowed;

STATIC BOOLEAN SfbConfigHandle (EFI_HANDLE Handle)
{
  EFI_DEVICE_PATH_PROTOCOL *Node = DevicePathFromHandle (Handle);
  if (Node == NULL) return FALSE;
  while (!IsDevicePathEnd (Node)) {
    if (DevicePathType (Node) == MEDIA_DEVICE_PATH &&
        DevicePathSubType (Node) == MEDIA_VENDOR_DP &&
        DevicePathNodeLength (Node) == sizeof (VENDOR_DEVICE_PATH) &&
        CompareGuid (&((VENDOR_DEVICE_PATH *)Node)->Guid, &mSfbConfigNodeGuid)) return TRUE;
    Node = NextDevicePathNode (Node);
  }
  return FALSE;
}

STATIC EFI_STATUS SfbConfigFind (EFI_HANDLE *Found, BOOLEAN *Borrowed)
{
  EFI_HANDLE *Handles = NULL, Existing = NULL, Candidate = NULL;
  UINTN Count = 0, Index;
  EFI_STATUS Status;
  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiSimpleFileSystemProtocolGuid,
                                    NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) return Status;
  for (Index = 0; Index < Count; Index++) {
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs = NULL;
    EFI_FILE_PROTOCOL *Root = NULL, *File = NULL;
    if (SfbConfigHandle (Handles[Index])) {
      if (Existing != NULL) { FreePool (Handles); return EFI_VOLUME_CORRUPTED; }
      Existing = Handles[Index];
      continue;
    }
    if (EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs)) ||
        Fs == NULL || EFI_ERROR (Fs->OpenVolume (Fs, &Root)) || Root == NULL) continue;
    Status = Root->Open (Root, &File, L"\\efisp\\MENU.ID", EFI_FILE_MODE_READ, 0);
    if (!EFI_ERROR (Status) && File != NULL) {
      File->Close (File); File = NULL;
      Status = Root->Open (Root, &File, L"\\efisp\\settings.fat", EFI_FILE_MODE_READ, 0);
      if (!EFI_ERROR (Status) && File != NULL) {
        File->Close (File);
        if (Candidate != NULL) { Root->Close (Root); FreePool (Handles); return EFI_VOLUME_CORRUPTED; }
        Candidate = Handles[Index];
      }
    }
    Root->Close (Root);
  }
  FreePool (Handles);
  *Borrowed = (BOOLEAN)(Existing != NULL);
  *Found = Existing != NULL ? Existing : Candidate;
  return *Found == NULL ? EFI_NOT_FOUND : EFI_SUCCESS;
}

EFI_STATUS FatReadImageFile (EFI_FILE_PROTOCOL *Image, UINT64 Bytes, CHAR16 *Path,
                             VOID *Buffer, UINTN *Size);

EFI_STATUS SfbConfigReadStartup (CHAR16 *Path, VOID *Buffer, UINTN *Size, EFI_HANDLE *Source)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs = NULL;
  EFI_FILE_PROTOCOL *Root = NULL, *Image = NULL;
  BOOLEAN Borrowed;
  UINT64 Bytes = 0;
  EFI_STATUS Status;

  if (mConfig.Disk != NULL) return EFI_ALREADY_STARTED;
  Status = SfbConfigFind (Source, &Borrowed);
  if (EFI_ERROR (Status)) return Status;
  if (Borrowed) return EFI_ALREADY_STARTED;
  Status = gBS->HandleProtocol (*Source, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);
  if (EFI_ERROR (Status) || Fs == NULL) return EFI_NOT_FOUND;
  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status) || Root == NULL) return EFI_NOT_FOUND;
  Status = Root->Open (Root, &Image, L"\\efisp\\settings.fat", EFI_FILE_MODE_READ, 0);
  Root->Close (Root);
  if (EFI_ERROR (Status) || Image == NULL) return EFI_NOT_FOUND;
  Status = Image->SetPosition (Image, MAX_UINT64);
  if (!EFI_ERROR (Status)) Status = Image->GetPosition (Image, &Bytes);
  if (!EFI_ERROR (Status) && !Ext4ImageSizeValid (Bytes)) Status = EFI_UNSUPPORTED;
  if (!EFI_ERROR (Status)) Status = FatReadImageFile (Image, Bytes, Path, Buffer, Size);
  Image->Close (Image);
  return Status;
}

EFI_STATUS SfbConfigStoreMount (VOID)
{
  EFI_HANDLE Volume;
  BOOLEAN Borrowed;
  EFI_STATUS Status;
  mConfigStage = L"settings.fat: scan";
  if (mConfig.Disk != NULL) return SfbConfigConnectDisk (mConfig.Disk);
  Status = SfbConfigFind (&Volume, &Borrowed);
  if (EFI_ERROR (Status)) return Status;
  if (!Borrowed) return SfbConfigMountOnVolume (Volume, &mConfig);
  Status = SfbConfigConnectDisk (Volume);
  if (EFI_ERROR (Status)) return Status;
  mConfig.Disk = Volume;
  mBorrowed = TRUE;
  mConfigStage = NULL;
  return EFI_SUCCESS;
}

VOID SfbConfigStoreUnmount (VOID)
{
  if (mBorrowed) {
    ZeroMem (&mConfig, sizeof (mConfig));
    mBorrowed = FALSE;
  } else {
    (VOID)SfbConfigBlobUnmount (&mConfig);
  }
}

EFI_STATUS SfbConfigStoreGetFs (EFI_SIMPLE_FILE_SYSTEM_PROTOCOL **Fs, EFI_HANDLE *Volume)
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Found = NULL;
  EFI_STATUS Status;
  if (Fs != NULL) *Fs = NULL;
  if (Volume != NULL) *Volume = NULL;
  if (mConfig.Disk == NULL) return EFI_NOT_FOUND;
  Status = gBS->HandleProtocol (mConfig.Disk, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Found);
  if (EFI_ERROR (Status) || Found == NULL) return EFI_NOT_FOUND;
  if (Fs != NULL) *Fs = Found;
  if (Volume != NULL) *Volume = mConfig.Disk;
  return EFI_SUCCESS;
}

EFI_STATUS SfbConfigStoreExportUsb (SFB_CONFIG_EXPORT_SINK Sink, VOID *Context)
{
  EFI_STATUS Status, Restore;
  if (Sink == NULL) return EFI_INVALID_PARAMETER;
  Status = SfbConfigStoreMount ();
  if (EFI_ERROR (Status)) return Status;
  if (mBorrowed) return EFI_ACCESS_DENIED;
  Status = SfbConfigBlobUnpublish (&mConfig);
  if (EFI_ERROR (Status)) return Status;
  Status = Sink (&mConfig.ImageDisk.Block, Context);
  (VOID)mConfig.ImageDisk.Block.FlushBlocks (&mConfig.ImageDisk.Block);
  Restore = gBS->InstallMultipleProtocolInterfaces (&mConfig.Disk,
                &gEfiBlockIoProtocolGuid, &mConfig.ImageDisk.Block,
                &gEfiDevicePathProtocolGuid, mConfig.Path, NULL);
  if (!EFI_ERROR (Restore)) {
    Restore = SfbConfigConnectDisk (mConfig.Disk);
  }
  return EFI_ERROR (Status) ? Status : Restore;
}
