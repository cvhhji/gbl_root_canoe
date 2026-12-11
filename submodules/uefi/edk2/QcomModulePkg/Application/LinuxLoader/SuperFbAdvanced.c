/*
 * Advanced submenu: USB mass-storage export of UFS LUNs, partitions and the
 * config store, the grouped volume browser, and boot entry order/deletion.
 *
 *   Advanced
 *    |- USB Mass Storage
 *    |   |- Export a partition   -> LUN picker -> partition picker -> mode
 *    |   |- Export a LUN         -> LUN picker -> mode
 *    |   `- Export Config Store  -> mode
 *    |- Volumes
 *    |- Boot Entries Priority
 *    `- Boot Entries Management
 *
 * A partition is exported behind a RAM-backed fake GPT so the host sees a
 * valid one-partition disk instead of an uninitialized one; the fake tables
 * are write-protected in both mount modes. A whole LUN is exported
 * one-to-one, optionally forced read-only. The mount mode chooser runs before
 * every export.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <Uefi.h>
#include "SuperFbAdvanced.h"
#include "SuperFbMenu.h"
#include "SuperFbSynthDisk.h"
#include "SuperFbUsbMsd.h"

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PartitionTableUpdate.h>
#include <Library/PrintLib.h>
#include <Library/SfbConfigStore.h>
#include <Library/SfbSecurity.h>
#include <Library/UefiBootServicesTableLib.h>
extern EFI_GUID gEfiPartitionRecordGuid;
#include <Library/UefiLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include <Guid/Gpt.h>
#include <Uefi/UefiGpt.h>

#define SFB_ADV_ROW_CHARS  80

typedef CHAR16  SFB_ADV_ROW[SFB_ADV_ROW_CHARS];
#define SFB_ADV_MAX_LUNS   MAX_LUNS





typedef struct {
  EFI_PARTITION_ENTRY  *Entry;
  EFI_BLOCK_IO_PROTOCOL *BlkIo;
  UINT64               Bytes;
  UINT32               Lun;
} SFB_ADV_PARTITION;

typedef struct {
  EFI_BLOCK_IO_PROTOCOL *BlkIo;
  UINT64               Bytes;
  UINT32               Lun;
} SFB_ADV_LUN;








STATIC
INTN
SfbAdvChoose (IN CONST CHAR16 *Title,
              IN CONST CHAR16 *Subtitle,
              IN CONST CHAR16 (*Rows)[SFB_ADV_ROW_CHARS],
              IN UINTN        Count,
              IN UINTN        StartCursor)
{
  UINTN   Cursor = (StartCursor < Count) ? StartCursor : 0;
  UINTN   Total = Count + 1;
  UINTN   Start;
  UINTN   Index;
  UINTN   Last;
  SFB_KEY Key;

  while (TRUE) {
    SfbBeginScreen (Title, Subtitle);

    Start = SfbWindowStart (Cursor, Total, SFB_VISIBLE_ROWS);
    Last = Start + SFB_VISIBLE_ROWS;
    if (Last > Total) {
      Last = Total;
    }

    for (Index = Start; Index < Last; Index++) {
      if (Index < Count) {
        SfbDrawRow ((BOOLEAN)(Index == Cursor), L" ", Rows[Index]);
      } else {
        SfbDrawRow ((BOOLEAN)(Index == Cursor), L" ", L"Back");
      }
    }
    if (Last < Total) {
      SfbPrint (L"    ... %u more\r\n", (UINT32)(Total - Last));
    }
    SfbEndScreen (L"Vol Up/Down: move   Power: select");

    Key = SfbWaitForKey (0);
    if (Key == SfbKeyUp || Key == SfbKeyDown) {
      SfbMoveCursor (&Cursor, Total, Key);
      continue;
    }
    if (Cursor < Count) {
      return (INTN)Cursor;
    }

    SfbDebounceMenuExit ();
    return -1;
  }
}







STATIC
BOOLEAN
SfbAdvChooseMountMode (IN CONST CHAR16 *Target,
                       OUT BOOLEAN     *ReadOnly)
{
  STATIC CONST CHAR16 Rows[2][SFB_ADV_ROW_CHARS] = {
    L"Read only",
    L"Read Write"
  };
  CHAR16 Subtitle[96];
  INTN   Chosen;

  SfbFormat (Subtitle, sizeof (Subtitle), L"Mount %s how?", Target);
  Chosen = SfbAdvChoose (L"USB Mass Storage", Subtitle, Rows, 2, 0);
  if (Chosen < 0) {
    return FALSE;
  }
  *ReadOnly = (BOOLEAN)(Chosen == 0);
  return TRUE;
}








STATIC
EFI_STATUS
SfbAdvLunBlkIoFromPartition (IN EFI_HANDLE             PartHandle,
                             OUT EFI_BLOCK_IO_PROTOCOL **BlkIo)
{
  EFI_STATUS               Status;
  EFI_DEVICE_PATH_PROTOCOL *Dp = NULL;
  EFI_DEVICE_PATH_PROTOCOL *Node;
  EFI_DEVICE_PATH_PROTOCOL *Last = NULL;
  EFI_DEVICE_PATH_PROTOCOL *Trunc;
  EFI_DEVICE_PATH_PROTOCOL *Remaining;
  EFI_HANDLE               Parent = NULL;
  EFI_BLOCK_IO_PROTOCOL    *ParentBlkIo = NULL;
  UINTN                    Len;

  *BlkIo = NULL;

  Status = gBS->HandleProtocol (PartHandle, &gEfiDevicePathProtocolGuid,
                                (VOID **)&Dp);
  if (EFI_ERROR (Status) || Dp == NULL) {
    return EFI_NOT_FOUND;
  }

  Node = Dp;
  while (!IsDevicePathEnd (Node)) {
    Last = Node;
    Node = NextDevicePathNode (Node);
  }
  if (Last == NULL || Last == Dp) {
    return EFI_NOT_FOUND;
  }

  Len = (UINTN)((UINT8 *)Last - (UINT8 *)Dp);
  Trunc = AllocatePool (Len + sizeof (EFI_DEVICE_PATH_PROTOCOL));
  if (Trunc == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  CopyMem (Trunc, Dp, Len);
  SetDevicePathEndNode ((UINT8 *)Trunc + Len);

  Remaining = Trunc;
  Status = gBS->LocateDevicePath (&gEfiBlockIoProtocolGuid, &Remaining,
                                  &Parent);
  FreePool (Trunc);
  if (EFI_ERROR (Status) || Parent == NULL) {
    return EFI_NOT_FOUND;
  }

  Status = gBS->HandleProtocol (Parent, &gEfiBlockIoProtocolGuid,
                                (VOID **)&ParentBlkIo);
  if (EFI_ERROR (Status) || ParentBlkIo == NULL || ParentBlkIo->Media == NULL ||
      ParentBlkIo->Media->LogicalPartition) {
    return EFI_NOT_FOUND;
  }

  *BlkIo = ParentBlkIo;
  return EFI_SUCCESS;
}






STATIC
UINTN
SfbAdvCollectLuns (OUT SFB_ADV_LUN *Luns)
{
  UINTN  Count = 0;
  UINT32 Lun;
  UINT32 MaxLuns = GetMaxLuns ();
  UINTN  j;

  if (MaxLuns > SFB_ADV_MAX_LUNS) {
    MaxLuns = SFB_ADV_MAX_LUNS;
  }



  (VOID)EnumeratePartitions ();

  for (Lun = 0; Lun < MaxLuns; Lun++) {
    EFI_BLOCK_IO_PROTOCOL *BlkIo = NULL;

    if (Ptable[Lun].MaxHandles == 0) {
      continue;
    }
    for (j = 0; j < Ptable[Lun].MaxHandles; j++) {
      if (Ptable[Lun].HandleInfoList[j].Handle != NULL &&
          !EFI_ERROR (SfbAdvLunBlkIoFromPartition (
                          Ptable[Lun].HandleInfoList[j].Handle, &BlkIo))) {
        break;
      }
      BlkIo = NULL;
    }
    if (BlkIo == NULL || BlkIo->Media == NULL) {
      continue;
    }
    Luns[Count].BlkIo = BlkIo;
    Luns[Count].Lun = Lun;
    Luns[Count].Bytes =
      (BlkIo->Media->LastBlock + 1) * (UINT64)BlkIo->Media->BlockSize;
    Count++;
  }

  return Count;
}







STATIC
VOID
SfbAdvExportPartition (IN CONST SFB_ADV_PARTITION *Part)
{
  BOOLEAN        ReadOnly = TRUE;
  SFB_SYNTH_DISK *Disk = NULL;
  CHAR16         Target[48];
  CHAR16         Detail[96];
  UINT64         Bytes;
  EFI_STATUS     Status;

  StrnCpyS (Target, ARRAY_SIZE (Target), Part->Entry->PartitionName,
            ARRAY_SIZE (Target) - 1);
  if (!SfbAdvChooseMountMode (Target, &ReadOnly)) {
    return;
  }

  Bytes = (Part->BlkIo->Media->LastBlock + 1) *
          (UINT64)Part->BlkIo->Media->BlockSize;

  Status = SfbSynthDiskCreate (Part->BlkIo,
                               0,
                               Part->BlkIo->Media->LastBlock + 1,
                               &Part->Entry->PartitionTypeGUID,
                               Part->Entry->PartitionName,
                               ReadOnly,
                               &Disk);
  if (EFI_ERROR (Status)) {
    SfbReportStatus (L"Could not wrap partition", Status);
    return;
  }

  SfbFormat (Detail, sizeof (Detail),
                 L"Partition: %s (%a)", Target,
                 ReadOnly ? "read-only" : "read-write");
  Status = SfbUsbMsdExportBlkIo (&Disk->BlockIo, L"USB Mass Storage",
                                 Detail, Bytes);
  SfbSynthDiskDestroy (Disk);

  if (EFI_ERROR (Status) && Status != EFI_ABORTED &&
      Status != EFI_MEDIA_CHANGED) {
    SfbReportStatus (L"Could not start mass storage", Status);
  }
}


STATIC
VOID
SfbAdvExportLun (IN CONST SFB_ADV_LUN *Lun)
{
  BOOLEAN        ReadOnly = TRUE;
  SFB_SYNTH_DISK *Disk = NULL;
  CHAR16         Target[48];
  CHAR16         Detail[96];
  EFI_STATUS     Status;

  SfbFormat (Target, sizeof (Target), L"LUN %u", Lun->Lun);
  if (!SfbAdvChooseMountMode (Target, &ReadOnly)) {
    return;
  }

  Status = SfbPassDiskCreate (Lun->BlkIo, ReadOnly, &Disk);
  if (EFI_ERROR (Status)) {
    SfbReportStatus (L"Could not wrap LUN", Status);
    return;
  }

  SfbFormat (Detail, sizeof (Detail),
                 L"Whole LUN %u (%a)", Lun->Lun,
                 ReadOnly ? "read-only" : "read-write");
  Status = SfbUsbMsdExportBlkIo (&Disk->BlockIo, L"USB Mass Storage",
                                 Detail, Lun->Bytes);
  SfbSynthDiskDestroy (Disk);

  if (EFI_ERROR (Status) && Status != EFI_ABORTED &&
      Status != EFI_MEDIA_CHANGED) {
    SfbReportStatus (L"Could not start mass storage", Status);
  }
}




STATIC
UINTN
SfbAdvCollectPartitions (IN UINT32 Lun, OUT SFB_ADV_PARTITION **Out)
{
  SFB_ADV_PARTITION *Parts;
  UINTN             Count = 0;
  UINTN             j;
  EFI_PARTITION_ENTRY *Entry;
  EFI_STATUS        Status;

  *Out = NULL;
  if (Ptable[Lun].MaxHandles == 0) {
    return 0;
  }

  Parts = AllocateZeroPool (Ptable[Lun].MaxHandles * sizeof (*Parts));
  if (Parts == NULL) {
    return 0;
  }

  for (j = 0; j < Ptable[Lun].MaxHandles; j++) {
    Entry = NULL;
    Status = gBS->HandleProtocol (Ptable[Lun].HandleInfoList[j].Handle,
                                  &gEfiPartitionRecordGuid,
                                  (VOID **)&Entry);
    if (EFI_ERROR (Status) || Entry == NULL) {
      continue;
    }
    if (Ptable[Lun].HandleInfoList[j].BlkIo == NULL ||
        Ptable[Lun].HandleInfoList[j].BlkIo->Media == NULL) {
      continue;
    }
    Parts[Count].Entry = Entry;
    Parts[Count].BlkIo = Ptable[Lun].HandleInfoList[j].BlkIo;
    Parts[Count].Lun = Lun;
    Parts[Count].Bytes =
      (Entry->EndingLBA - Entry->StartingLBA + 1) * 512ULL;
    Count++;
  }

  if (Count == 0) {
    FreePool (Parts);
    return 0;
  }
  *Out = Parts;
  return Count;
}


STATIC
VOID
SfbAdvExportPartitionFlow (VOID)
{
  SFB_ADV_LUN Luns[SFB_ADV_MAX_LUNS];
  CHAR16      (*Rows)[SFB_ADV_ROW_CHARS];
  UINTN       LunCount;
  UINTN       Index;
  INTN        Chosen;
  UINT32      Lun;
  SFB_ADV_PARTITION *Parts;
  UINTN       PartCount;

  SfbShowEnteringScreen (L"Export a partition");

  while (TRUE) {
    LunCount = SfbAdvCollectLuns (Luns);
    if (LunCount == 0) {
      SfbReportStatus (L"No storage LUNs found", EFI_NOT_FOUND);
      return;
    }

    Rows = AllocateZeroPool (LunCount * sizeof (*Rows));
    if (Rows == NULL) {
      return;
    }
    for (Index = 0; Index < LunCount; Index++) {
      SfbFormat (Rows[Index], sizeof (Rows[Index]), L"LUN %u (%Lu MiB)",
                     Luns[Index].Lun,
                     Luns[Index].Bytes / (1024 * 1024));
    }

    Chosen = SfbAdvChoose (L"Export a partition",
                           L"Pick the LUN holding the partition.",
                           Rows, LunCount, 0);
    FreePool (Rows);
    if (Chosen < 0) {
      return;
    }
    Lun = Luns[Chosen].Lun;


    while (TRUE) {
      SfbShowEnteringScreen (L"Partition Picker");

      PartCount = SfbAdvCollectPartitions (Lun, &Parts);
      if (PartCount == 0) {
        SfbReportStatus (L"No partitions on this LUN", EFI_NOT_FOUND);
        break;
      }

      Rows = AllocateZeroPool (PartCount * sizeof (*Rows));
      if (Rows == NULL) {
        FreePool (Parts);
        break;
      }
      for (Index = 0; Index < PartCount; Index++) {
        SfbFormat (Rows[Index], sizeof (Rows[Index]), L"%s (%Lu MiB)",
                       Parts[Index].Entry->PartitionName,
                       Parts[Index].Bytes / (1024 * 1024));
      }

      Chosen = SfbAdvChoose (L"Export a partition",
                             L"Pick the partition to export.",
                             Rows, PartCount, 0);
      FreePool (Rows);
      if (Chosen < 0) {
        FreePool (Parts);
        break;
      }
      SfbAdvExportPartition (&Parts[Chosen]);
      FreePool (Parts);

    }

  }
}


STATIC
VOID
SfbAdvExportLunFlow (VOID)
{
  SFB_ADV_LUN Luns[SFB_ADV_MAX_LUNS];
  CHAR16      (*Rows)[SFB_ADV_ROW_CHARS];
  UINTN       LunCount;
  UINTN       Index;
  INTN        Chosen;

  SfbShowEnteringScreen (L"Export a LUN");

  while (TRUE) {
    LunCount = SfbAdvCollectLuns (Luns);
    if (LunCount == 0) {
      SfbReportStatus (L"No storage LUNs found", EFI_NOT_FOUND);
      return;
    }

    Rows = AllocateZeroPool (LunCount * sizeof (*Rows));
    if (Rows == NULL) {
      return;
    }
    for (Index = 0; Index < LunCount; Index++) {
      SfbFormat (Rows[Index], sizeof (Rows[Index]), L"LUN %u (%Lu MiB)",
                     Luns[Index].Lun,
                     Luns[Index].Bytes / (1024 * 1024));
    }

    Chosen = SfbAdvChoose (L"Export a LUN",
                           L"Pick the LUN to export whole.",
                           Rows, LunCount, 0);
    FreePool (Rows);
    if (Chosen < 0) {
      return;
    }
    SfbAdvExportLun (&Luns[Chosen]);
  }
}



typedef struct {
  BOOLEAN  ReadOnly;
} SFB_ADV_CONFIG_EXPORT;






STATIC
EFI_STATUS
SfbAdvExportConfigSink (IN EFI_BLOCK_IO_PROTOCOL *Container, IN VOID *Context)
{
  SFB_ADV_CONFIG_EXPORT  *Export = Context;
  SFB_SYNTH_DISK         *Disk = NULL;
  CHAR16                 Detail[96];
  UINT64                 Bytes;
  EFI_STATUS             Status;

  Bytes = (Container->Media->LastBlock + 1) *
          (UINT64)Container->Media->BlockSize;

  Status = SfbSynthDiskCreate (Container, 0, Container->Media->LastBlock + 1,
                               &gEfiPartTypeSystemPartGuid,
                               L"settings", Export->ReadOnly,
                               &Disk);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  SfbFormat (Detail, sizeof (Detail), L"Config store (%a)",
                 Export->ReadOnly ? "read-only" : "read-write");
  Status = SfbUsbMsdExportBlkIo (&Disk->BlockIo, L"USB Mass Storage", Detail,
                                 Bytes);
  SfbSynthDiskDestroy (Disk);
  return Status;
}

STATIC
VOID
SfbAdvExportConfigFlow (VOID)
{
  SFB_ADV_CONFIG_EXPORT  Export;
  EFI_STATUS             Status;
  SFB_ENTRY_LIST         *List;

  SfbShowEnteringScreen (L"Export Config Store");

  Export.ReadOnly = TRUE;
  if (!SfbAdvChooseMountMode (L"the config store", &Export.ReadOnly)) {
    return;
  }

  Status = SfbConfigStoreExportUsb (SfbAdvExportConfigSink, &Export);
  if (EFI_ERROR (Status) && Status != EFI_ABORTED &&
      Status != EFI_MEDIA_CHANGED) {
    SfbReportStatus (L"Could not export the config store", Status);
  }


  List = SfbEntries ();
  if (List != NULL) {
    (VOID)SfbLoadStoredEntries (List);
  }
}




STATIC
SFB_ADV_ROW *
SfbAdvEntryRows (IN CONST SFB_ENTRY_LIST *List)
{
  SFB_ADV_ROW  *Rows;
  UINTN   Index;

  if (List->Count == 0) {
    return NULL;
  }
  Rows = AllocateZeroPool (List->Count * sizeof (*Rows));
  if (Rows == NULL) {
    return NULL;
  }
  for (Index = 0; Index < List->Count; Index++) {
    StrnCpyS (Rows[Index], SFB_ADV_ROW_CHARS, List->Entry[Index].Spec.Name,
              SFB_ADV_ROW_CHARS - 1);
  }
  return Rows;
}

STATIC
VOID
SfbAdvStore (IN CONST SFB_ENTRY_LIST *List)
{
  EFI_STATUS  Status;

  Status = SfbWriteStoredEntries (List);
  if (EFI_ERROR (Status)) {
    SfbReportStatus (L"Could not store the boot entries", Status);
  }
}





STATIC
VOID
SfbRunPriorityMenu (VOID)
{
  SFB_ENTRY_LIST  *List = SfbEntries ();
  CHAR16          (*Rows)[SFB_ADV_ROW_CHARS];
  INTN            Chosen;
  UINTN           Pos;
  UINTN           Index;
  UINTN           Start;
  UINTN           Last;
  BOOLEAN         Moved;
  SFB_KEY         Key;

  SfbShowEnteringScreen (L"Boot Entries Priority");
  if (List == NULL) {
    return;
  }

  Pos = 0;
  while (TRUE) {
    Rows = SfbAdvEntryRows (List);
    if (Rows == NULL) {
      SfbReportStatus (L"No boot entries", EFI_NOT_FOUND);
      return;
    }
    Chosen = SfbAdvChoose (L"Boot Entries Priority",
                           L"Boot order, first is tried first. Pick one to move.",
                           Rows, List->Count, Pos);
    FreePool (Rows);
    if (Chosen < 0) {
      return;
    }

    Pos = (UINTN)Chosen;
    Moved = FALSE;
    while (TRUE) {
      SfbBeginScreen (L"Boot Entries Priority", L"Moving the marked entry.");
      Start = SfbWindowStart (Pos, List->Count, SFB_VISIBLE_ROWS);
      Last = MIN (Start + SFB_VISIBLE_ROWS, List->Count);
      for (Index = Start; Index < Last; Index++) {
        SfbDrawRow ((BOOLEAN)(Index == Pos), (Index == Pos) ? L"=" : L" ",
                    List->Entry[Index].Spec.Name);
      }
      SfbEndScreen (L"Vol Up/Down: move entry   Power: done");

      Key = SfbWaitForKey (0);
      if (Key == SfbKeyUp && Pos > 0) {
        SfbEntryListMove (List, Pos, Pos - 1);
        Pos--;
        Moved = TRUE;
      } else if (Key == SfbKeyDown && Pos + 1 < List->Count) {
        SfbEntryListMove (List, Pos, Pos + 1);
        Pos++;
        Moved = TRUE;
      } else if (Key == SfbKeySelect) {
        break;
      }
    }

    if (Moved) {
      SfbAdvStore (List);
    }
    SfbDebounceMenuExit ();
  }
}


STATIC
VOID
SfbRunManagementMenu (VOID)
{
  STATIC CONST CHAR16  Confirm[2][SFB_ADV_ROW_CHARS] = {
    L"Delete",
    L"Keep"
  };
  SFB_ENTRY_LIST  *List = SfbEntries ();
  CHAR16          (*Rows)[SFB_ADV_ROW_CHARS];
  INTN            Chosen;
  UINTN           Cursor = 0;

  SfbShowEnteringScreen (L"Boot Entries Management");
  if (List == NULL) {
    return;
  }

  while (TRUE) {
    Rows = SfbAdvEntryRows (List);
    if (Rows == NULL) {
      SfbReportStatus (L"No boot entries", EFI_NOT_FOUND);
      return;
    }
    Chosen = SfbAdvChoose (L"Boot Entries Management",
                           L"Pick an entry to delete.", Rows, List->Count,
                           Cursor);
    if (Chosen < 0) {
      FreePool (Rows);
      return;
    }
    Cursor = (UINTN)Chosen;

    if (SfbAdvChoose (L"Delete boot entry", Rows[Chosen], Confirm, 2, 1) == 0) {
      SfbEntryListRemove (List, (UINTN)Chosen);
      SfbAdvStore (List);
    }
    FreePool (Rows);
  }
}




STATIC
BOOLEAN
SfbAdvIsConfigVolume (IN EFI_HANDLE Volume)
{
  EFI_HANDLE  Config = NULL;

  return (BOOLEAN)(!EFI_ERROR (SfbConfigStoreGetFs (NULL, &Config)) &&
                   Config == Volume);
}





STATIC
EFI_HANDLE
SfbAdvParentDiskHandle (IN EFI_HANDLE Volume)
{
  EFI_STATUS               Status;
  EFI_DEVICE_PATH_PROTOCOL *Dp = NULL;
  EFI_DEVICE_PATH_PROTOCOL *Node;
  EFI_DEVICE_PATH_PROTOCOL *Last = NULL;
  EFI_DEVICE_PATH_PROTOCOL *Trunc;
  EFI_DEVICE_PATH_PROTOCOL *Remaining;
  EFI_HANDLE               Parent = NULL;
  EFI_BLOCK_IO_PROTOCOL    *BlkIo = NULL;
  UINTN                    Len;

  Status = gBS->HandleProtocol (Volume, &gEfiDevicePathProtocolGuid,
                                (VOID **)&Dp);
  if (EFI_ERROR (Status) || Dp == NULL) {
    return NULL;
  }
  Node = Dp;
  while (!IsDevicePathEnd (Node)) {
    Last = Node;
    Node = NextDevicePathNode (Node);
  }
  if (Last == NULL || Last == Dp) {
    return NULL;
  }

  Len = (UINTN)((UINT8 *)Last - (UINT8 *)Dp);
  Trunc = AllocatePool (Len + sizeof (EFI_DEVICE_PATH_PROTOCOL));
  if (Trunc == NULL) {
    return NULL;
  }
  CopyMem (Trunc, Dp, Len);
  SetDevicePathEndNode ((UINT8 *)Trunc + Len);

  Remaining = Trunc;
  Status = gBS->LocateDevicePath (&gEfiBlockIoProtocolGuid, &Remaining, &Parent);
  FreePool (Trunc);
  if (EFI_ERROR (Status) || Parent == NULL) {
    return NULL;
  }
  if (EFI_ERROR (gBS->HandleProtocol (Parent, &gEfiBlockIoProtocolGuid,
                                      (VOID **)&BlkIo)) ||
      BlkIo == NULL || BlkIo->Media == NULL ||
      BlkIo->Media->LogicalPartition) {
    return NULL;
  }
  return Parent;
}


STATIC
INTN
SfbAdvLunOfDisk (IN EFI_HANDLE Disk)
{
  UINT32  Lun;
  UINT32  MaxLuns = GetMaxLuns ();
  UINTN   j;

  for (Lun = 0; Lun < MaxLuns && Lun < MAX_LUNS; Lun++) {
    for (j = 0; j < Ptable[Lun].MaxHandles; j++) {
      if (Ptable[Lun].HandleInfoList[j].Handle == NULL) {
        continue;
      }
      if (SfbAdvParentDiskHandle (Ptable[Lun].HandleInfoList[j].Handle) == Disk) {
        return (INTN)Lun;
      }
    }
  }
  return -1;
}

#define SFB_ADV_GROUPS_MAX  16
#define SFB_ADV_VROWS_MAX   48

typedef struct {
  BOOLEAN    IsHeader;
  EFI_HANDLE Volume;
  CHAR16     Text[SFB_ADV_ROW_CHARS];
} SFB_ADV_VROW;


STATIC
VOID
SfbAdvVolumeLabel (IN EFI_HANDLE Volume, OUT CHAR16 *Label, IN UINTN LabelChars)
{
  EFI_FILE_PROTOCOL  *Root = NULL;

  Label[0] = L'\0';
  if (!EFI_ERROR (SfbOpenVolumeRoot (Volume, &Root)) && Root != NULL) {
    SfbGetVolumeLabel (Root, Label, LabelChars);
    Root->Close (Root);
  }
}








#define SFB_ADV_GROUP_VOLS_MAX  32

typedef struct {
  EFI_HANDLE Key;
  INTN       Lun;
  CHAR16     Title[SFB_ADV_ROW_CHARS];
} SFB_ADV_GROUP;







STATIC
UINTN
SfbAdvCollectVolumes (OUT SFB_ADV_GROUP  *Groups,
                      OUT UINTN          *GroupCount,
                      IN UINTN           GroupsMax,
                      OUT EFI_HANDLE     *Volumes,
                      OUT EFI_HANDLE     *VolGroups,
                      IN UINTN           VolMax,
                      OUT BOOLEAN        *HaveConfig)
{
  EFI_STATUS  Status;
  EFI_HANDLE  *All = NULL;
  UINTN       Count = 0;
  UINTN       Index;
  UINTN       VolCount = 0;
  UINTN       G = 0;
  UINTN       GroupIdx;
  UINTN       Move;

  *GroupCount = 0;
  *HaveConfig = FALSE;



  Status = SfbLocateVolumes (&All, &Count);
  if (EFI_ERROR (Status) || All == NULL) {
    return 0;
  }

  for (Index = 0; Index < Count && VolCount < VolMax; Index++) {
    EFI_HANDLE  Key;
    INTN        Lun = -1;
    CHAR16      Label[SFB_DESC_CHARS];

    if (SfbAdvIsConfigVolume (All[Index])) {
      *HaveConfig = TRUE;
      Key = NULL;
    } else {
      EFI_HANDLE  Parent = SfbAdvParentDiskHandle (All[Index]);

      Key = (Parent != NULL) ? Parent : All[Index];
      if (Parent != NULL) {
        Lun = SfbAdvLunOfDisk (Parent);
      }
    }

    Volumes[VolCount] = All[Index];
    VolGroups[VolCount] = Key;



    for (GroupIdx = 0; GroupIdx < G; GroupIdx++) {
      if (Groups[GroupIdx].Key == Key) {
        break;
      }
    }
    if (GroupIdx == G) {
      if (G >= GroupsMax) {
        continue;
      }
      if (Key == NULL) {
        GroupIdx = G;
      } else if (Lun >= 0) {
        for (GroupIdx = 0; GroupIdx < G; GroupIdx++) {
          if (Groups[GroupIdx].Key == NULL ||
              (Groups[GroupIdx].Lun >= 0 && Groups[GroupIdx].Lun > Lun)) {
            break;
          }
        }
        for (Move = G; Move > GroupIdx; Move--) {
          Groups[Move] = Groups[Move - 1];
        }
      } else {
        GroupIdx = G;
      }
      Groups[GroupIdx].Key = Key;
      Groups[GroupIdx].Lun = Lun;
      SfbAdvVolumeLabel (All[Index], Label, SFB_DESC_CHARS);
      if (Key == NULL) {
        StrCpyS (Groups[GroupIdx].Title, SFB_ADV_ROW_CHARS, L"Config Store");
      } else if (Lun >= 0) {
        SfbFormat (Groups[GroupIdx].Title,
                       sizeof (Groups[GroupIdx].Title), L"LUN %d",
                       (INT32)Lun);
      } else if (Label[0] != L'\0') {
        SfbFormat (Groups[GroupIdx].Title,
                       sizeof (Groups[GroupIdx].Title), L"Disk %s", Label);
      } else {
        StrCpyS (Groups[GroupIdx].Title, SFB_ADV_ROW_CHARS, L"Disk");
      }
      G++;
    }
    VolCount++;
  }

  FreePool (All);
  *GroupCount = G;
  return VolCount;
}

STATIC
VOID
SfbRunVolumesMenu (VOID)
{
  SFB_ADV_GROUP  Groups[SFB_ADV_GROUPS_MAX];
  UINTN          GroupCount = 0;
  EFI_HANDLE     Volumes[SFB_ADV_GROUP_VOLS_MAX];
  EFI_HANDLE     VolGroups[SFB_ADV_GROUP_VOLS_MAX];
  UINTN          VolCount;
  CHAR16         (*Labels)[SFB_ADV_ROW_CHARS];
  CHAR16         (*Rows)[SFB_ADV_ROW_CHARS];
  UINTN          Index;
  UINTN          Count;
  UINTN          Member;
  INTN           Chosen;
  INTN           ChosenVol;
  BOOLEAN        HaveConfig;
  EFI_HANDLE     Volume;
  CHAR16         ChosenLabel[SFB_ADV_ROW_CHARS];

  SfbShowEnteringScreen (L"Volumes");

  while (TRUE) {
    VolCount = SfbAdvCollectVolumes (Groups, &GroupCount, SFB_ADV_GROUPS_MAX,
                                     Volumes, VolGroups,
                                     SFB_ADV_GROUP_VOLS_MAX, &HaveConfig);
    if (VolCount == 0 || GroupCount == 0) {
      SfbReportStatus (L"No file system volumes found", EFI_NOT_FOUND);
      return;
    }

    Labels = AllocateZeroPool (VolCount * sizeof (*Labels));
    if (Labels == NULL) {
      return;
    }
    for (Index = 0; Index < VolCount; Index++) {
      SfbAdvVolumeLabel (Volumes[Index], Labels[Index], SFB_ADV_ROW_CHARS);
      if (Labels[Index][0] == L'\0') {
        StrCpyS (Labels[Index], SFB_ADV_ROW_CHARS, L"Volume");
      }
    }


    Rows = AllocateZeroPool (GroupCount * sizeof (*Rows));
    if (Rows == NULL) {
      FreePool (Labels);
      return;
    }
    for (Index = 0; Index < GroupCount; Index++) {
      StrCpyS (Rows[Index], SFB_ADV_ROW_CHARS, Groups[Index].Title);
    }
    Chosen = SfbAdvChoose (L"Volumes", L"Pick a storage group.",
                           Rows, GroupCount, 0);
    FreePool (Rows);
    if (Chosen < 0) {
      FreePool (Labels);
      return;
    }


    while (TRUE) {
      Count = 0;
      for (Index = 0; Index < VolCount; Index++) {
        if (VolGroups[Index] == Groups[Chosen].Key) {
          Count++;
        }
      }
      if (Count == 0) {
        SfbReportStatus (L"No volumes in this group", EFI_NOT_FOUND);
        break;
      }

      Rows = AllocateZeroPool (Count * sizeof (*Rows));
      if (Rows == NULL) {
        break;
      }
      Member = 0;
      for (Index = 0; Index < VolCount; Index++) {
        if (VolGroups[Index] == Groups[Chosen].Key) {
          StrCpyS (Rows[Member], SFB_ADV_ROW_CHARS, Labels[Index]);
          Member++;
        }
      }

      ChosenVol = SfbAdvChoose (Groups[Chosen].Title,
                                L"Pick a volume to browse.",
                                Rows, Count, 0);
      FreePool (Rows);
      if (ChosenVol < 0) {
        break;
      }

      Member = 0;
      Volume = NULL;
      ChosenLabel[0] = L'\0';
      for (Index = 0; Index < VolCount; Index++) {
        if (VolGroups[Index] == Groups[Chosen].Key) {
          if ((INTN)Member == ChosenVol) {
            Volume = Volumes[Index];
            StrCpyS (ChosenLabel, SFB_ADV_ROW_CHARS, Labels[Index]);
            break;
          }
          Member++;
        }
      }

      if (Volume != NULL &&
          SfbBrowseVolume (Volume, ChosenLabel, L"\\")) {

        FreePool (Labels);
        SfbDebounceMenuExit ();
        return;
      }
      if (Volume == NULL) {
        break;
      }

    }

  }
}
STATIC
VOID
SfbRunMassStorageMenu (VOID)
{
  STATIC CONST CHAR16 Rows[3][SFB_ADV_ROW_CHARS] = {
    L"Export a partition >",
    L"Export a LUN >",
    L"Export Config Store >"
  };
  INTN Chosen;

  SfbShowEnteringScreen (L"USB Mass Storage");

  while (TRUE) {
    Chosen = SfbAdvChoose (L"USB Mass Storage",
                           L"Expose device storage to the host over USB.",
                           Rows, 3, 0);
    if (Chosen < 0) {
      return;
    }
    if (Chosen == 0) {
      SfbAdvExportPartitionFlow ();
    } else if (Chosen == 1) {
      SfbAdvExportLunFlow ();
    } else {
      SfbAdvExportConfigFlow ();
    }
  }
}

BOOLEAN
SfbRunAdvancedMenu (VOID)
{
  STATIC CONST CHAR16 Rows[6][SFB_ADV_ROW_CHARS] = {
    L"Enter Fastboot",
    L"USB Mass Storage >",
    L"Volumes >",
    L"Boot Entries Priority >",
    L"Boot Entries Management >",
    L"Language / 语言"
  };
  CONST CHAR16 *LockHint =
    L"Device locked: only fastboot authorization is available here.";
  INTN Chosen;
  UINTN RowCount;



  RowCount = SfbSecurityLocked () ? 1 : ARRAY_SIZE (Rows);

  SfbShowEnteringScreen (L"Advanced");

  while (TRUE) {
    Chosen = SfbAdvChoose (L"Advanced",
                           RowCount == 1 ? LockHint : NULL,
                           Rows, RowCount, 0);
    switch (Chosen) {
    case 0:

      return TRUE;
    case 1:
      SfbRunMassStorageMenu ();
      break;
    case 2:
      SfbRunVolumesMenu ();
      break;
    case 3:
      SfbRunPriorityMenu ();
      break;
    case 4:
      SfbRunManagementMenu ();
      break;
    case 5:
      SfbRunLanguageMenu ();
      break;
    default:
      return FALSE;
    }
  }
}
