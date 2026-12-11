/*
 * USB mass-storage export session over the platform's EFI_USB_MSD_PROTOCOL.
 *
 * Ported from the 7.x SuperFbMassStorage.c session core, minus the managed
 * container, lease and bundled-variant machinery: this build exports plain
 * BlockIo disks (a whole UFS LUN, or a partition behind a RAM-backed fake GPT)
 * through the resident platform driver.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "SuperFbUsbMsd.h"
#include "SuperFbMenu.h"

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Protocol/SimpleTextIn.h>







#define SFB_MSC_MAX_CONSECUTIVE_ERRORS  100000u



STATIC CONST EFI_GUID mSfbUsbfnIoProtocolGuid = {
  0x32d2963a, 0xfe5d, 0x4f30,
  { 0xb6, 0x33, 0x6e, 0x5d, 0xc5, 0x58, 0x03, 0xcc }
};
STATIC CONST EFI_GUID mSfbUsbMsdProtocolGuid = {
  0xc8591faf, 0xdbcc, 0x479e,
  { 0x9e, 0xf2, 0xfd, 0x08, 0x5b, 0xc3, 0x7b, 0xc7 }
};

STATIC CONST EFI_GUID mSfbInitUsbControllerGuid = {
  0x1c0cffce, 0xfc8d, 0x4e44,
  { 0x8c, 0x78, 0x9c, 0x9e, 0x5b, 0x53, 0x0d, 0x36 }
};

STATIC
VOID
EFIAPI
SfbMsdDummyNotify (IN EFI_EVENT Event, IN VOID *Context)
{
  (VOID)Event;
  (VOID)Context;
}











STATIC
VOID
SfbMsdEnsureUsbStack (VOID)
{
  EFI_STATUS Status;
  EFI_EVENT  Event;
  VOID       *Protocol = NULL;

  Status = gBS->LocateProtocol ((EFI_GUID *)&mSfbUsbfnIoProtocolGuid, NULL,
                                &Protocol);
  if (!EFI_ERROR (Status)) {
    return;
  }

  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK,
                               SfbMsdDummyNotify, NULL,
                               (EFI_GUID *)&mSfbInitUsbControllerGuid,
                               &Event);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: Usb controller init event not signaled: %r\n",
            Status));
    return;
  }
  gBS->SignalEvent (Event);
  gBS->CloseEvent (Event);
}







STATIC
VOID
SfbMsdDrainKeys (VOID)
{
  EFI_INPUT_KEY Key;
  UINTN         Drained = 0;

  if (gST == NULL || gST->ConIn == NULL) {
    return;
  }
  while (!EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
    Drained++;
  }
  if (Drained != 0) {
    DEBUG ((EFI_D_VERBOSE, "SFB: msc drained %u stale keys\n",
            (UINT32)Drained));
  }
}






STATIC
BOOLEAN
SfbMsdCancelled (VOID)
{
  EFI_INPUT_KEY Key;

  if (gST == NULL || gST->ConIn == NULL) {
    return FALSE;
  }
  if (EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
    return FALSE;
  }
  return (BOOLEAN)(Key.ScanCode == SCAN_DOWN);
}

EFI_STATUS
SfbUsbMsdExportBlkIo (IN EFI_BLOCK_IO_PROTOCOL *BlkIo,
                      IN CONST CHAR16          *Title,
                      IN CONST CHAR16          *Detail,
                      IN UINT64                Bytes)
{
  EFI_STATUS            Status;
  EFI_STATUS            CleanupStatus;
  SFB_USB_MSD_PROTOCOL  *Msd = NULL;
  BOOLEAN               Cancelled = FALSE;
  BOOLEAN               HostEjected = FALSE;
  UINT32                Consecutive = 0;

  if (BlkIo == NULL || BlkIo->Media == NULL || !BlkIo->Media->MediaPresent) {
    return EFI_NO_MEDIA;
  }



  gBS->SetWatchdogTimer (0, 0, 0, NULL);

  SfbMsdEnsureUsbStack ();

  Status = gBS->LocateProtocol ((EFI_GUID *)&mSfbUsbMsdProtocolGuid, NULL,
                                (VOID **)&Msd);
  if (EFI_ERROR (Status) || Msd == NULL) {
    DEBUG ((EFI_D_ERROR, "SFB: no resident USB MSD driver: %r\n", Status));
    return EFI_NOT_FOUND;
  }
  if (Msd->AssignBlkIoHandle == NULL || Msd->StopDevice == NULL ||
      Msd->StartDevice == NULL || Msd->EventHandler == NULL) {
    return EFI_UNSUPPORTED;
  }

  if (BlkIo->FlushBlocks != NULL) {
    (VOID)BlkIo->FlushBlocks (BlkIo);
  }

  Status = Msd->AssignBlkIoHandle (Msd, BlkIo, 0);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: msc assign lun0: %r\n", Status));
    return Status;
  }






  SfbBeginScreen ((Title != NULL) ? Title : L"USB Mass Storage",
                  L"The host may now mount the disk.");
  if (Detail != NULL && Detail[0] != L'\0') {
    Print (L"  %s\r\n", Detail);
  }
  if (Bytes != 0) {
    Print (L"  Size: %Lu bytes (%Lu MiB)\r\n", Bytes, Bytes / (1024 * 1024));
  }
  Print (L"\r\n");
  Print (L"  Volume Down ends this session.\r\n");
  SfbEndScreen (L"Volume Down: stop export");


  SfbMsdDrainKeys ();

  Status = Msd->StartDevice (Msd);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SFB: msc start: %r\n", Status));



    (VOID)Msd->StopDevice (Msd);
    (VOID)Msd->AssignBlkIoHandle (Msd, NULL, 0);
    return Status;
  }














  while (TRUE) {
    Status = Msd->EventHandler (Msd);

    if (Status == EFI_MEDIA_CHANGED) {
      HostEjected = TRUE;
      break;
    }
    if (EFI_ERROR (Status)) {
      Consecutive++;
      if (Consecutive >= SFB_MSC_MAX_CONSECUTIVE_ERRORS) {
        break;
      }
    } else {
      Consecutive = 0;
    }

    if (SfbMsdCancelled ()) {
      Cancelled = TRUE;
      break;
    }
  }

  CleanupStatus = Msd->StopDevice (Msd);
  if (Msd->AssignBlkIoHandle != NULL) {
    (VOID)Msd->AssignBlkIoHandle (Msd, NULL, 0);
  }




  SfbMsdDrainKeys ();

  DEBUG ((EFI_D_INFO,
          "SFB: msc session ending=%a cleanup=%r\n",
          HostEjected ? "host-eject" : (Cancelled ? "volume-down" : "gave-up"),
          CleanupStatus));

  if (HostEjected) {
    return EFI_MEDIA_CHANGED;
  }
  return Cancelled ? EFI_ABORTED : (EFI_ERROR (CleanupStatus) ? CleanupStatus
                                                             : EFI_SUCCESS);
}
