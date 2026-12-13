/*
 * Copyright (c) 2009, Google Inc.
 * All rights reserved.
 *
 * Copyright (c) 2009-2021, The Linux Foundation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above copyright
 *       notice, this list of conditions and the following disclaimer in the
 *       documentation and/or materials provided with the distribution.
 *     * Neither the name of The Linux Foundation nor
 *       the names of its contributors may be used to endorse or promote
 *       products derived from this software without specific prior written
 *       permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NON-INFRINGEMENT ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
 * OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 * ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

/*
 *  Changes from Qualcomm Innovation Center are provided under the following license:
 *
 *  Copyright (c) 2022 - 2025 Qualcomm Innovation Center, Inc. All rights
 *  reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted (subject to the limitations in the
 *  disclaimer below) provided that the following conditions are met:
 *
 *      * Redistributions of source code must retain the above copyright
 *        notice, this list of conditions and the following disclaimer.
 *
 *      * Redistributions in binary form must reproduce the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer in the documentation and/or other materials provided
 *        with the distribution.
 *
 *      * Neither the name of Qualcomm Innovation Center, Inc. nor the names of its
 *        contributors may be used to endorse or promote products derived
 *        from this software without specific prior written permission.
 *
 *  NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE
 *  GRANTED BY THIS LICENSE. THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT
 *  HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
 *  WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 *  MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 *  IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
 *  ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 *  DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
 *  GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 *  HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 *  LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 *  OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 *  DAMAGE.
 */

#include "AutoGen.h"
#include "LinuxLoaderLib.h"
#include <FastbootLib/FastbootMain.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PartitionTableUpdate.h>
#include <Library/ShutdownServices.h>
#include <Library/StackCanary.h>
#include "Library/ThreadStack.h"
#include <Protocol/EFICardInfo.h>
#include <Protocol/SimpleTextIn.h>
#include "SuperFbMenu.h"
#include <Library/SfbConfigStore.h>
#include <AndroidToolsUi.h>
#include <Library/SfbMemFixup.h>

#define MAX_APP_STR_LEN 64
#define MAX_NUM_FS 10
#define DEFAULT_STACK_CHK_GUARD 0xc0c0c0c0
#define BOOT_MENU_KEY_TIMEOUT_MS 2000






















STATIC UINT8
WaitForVolumeUpKey (IN UINT32 TimeoutMs)
{
  EFI_STATUS    Status;
  EFI_EVENT     TimerEvent;
  EFI_EVENT     WaitList[2];
  UINTN         EventIndex;
  EFI_INPUT_KEY Key;
  UINT8         KeyDetected = 0;


  if (gST->ConIn == NULL || gST->ConIn->WaitForKey == NULL) {
    DEBUG ((EFI_D_ERROR, "Boot menu input is unavailable\n"));
    return FALSE;
  }
  gST->ConIn->Reset (gST->ConIn, FALSE);


  Status = gBS->CreateEvent (
                  EVT_TIMER,
                  TPL_CALLBACK,
                  NULL,
                  NULL,
                  &TimerEvent
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "CreateEvent Timer failed: %r\n", Status));
    return FALSE;
  }


  Status = gBS->SetTimer (
                  TimerEvent,
                  TimerRelative,
                  (UINT64)TimeoutMs * 10000
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "SetTimer failed: %r\n", Status));
    gBS->CloseEvent (TimerEvent);
    return FALSE;
  }


  WaitList[0] = gST->ConIn->WaitForKey;
  WaitList[1] = TimerEvent;

  while (TRUE) {
    if (!EFI_ERROR (gBS->CheckEvent (TimerEvent))) {
      break;
    }
    Status = gBS->WaitForEvent (2, WaitList, &EventIndex);
    if (EFI_ERROR (Status)) {
      DEBUG ((EFI_D_ERROR, "WaitForEvent failed: %r\n", Status));
      break;
    }

    if (EventIndex == 0) {

      Status = gST->ConIn->ReadKeyStroke (gST->ConIn, &Key);
      if (!EFI_ERROR (Status)) {
        DEBUG ((EFI_D_INFO, "Key detected: ScanCode=0x%x, UnicodeChar=0x%x\n",
                Key.ScanCode, Key.UnicodeChar));

        if (Key.ScanCode == SCAN_UP) {

          KeyDetected = 1;
          break;
        }

        DEBUG ((EFI_D_INFO, "Not volume up key, continue waiting...\n"));
      }
    } else {

      DEBUG ((EFI_D_INFO, "Timeout: %d ms expired, no volume up key\n",
              TimeoutMs));
      break;
    }
  }


  gBS->SetTimer (TimerEvent, TimerCancel, 0);
  gBS->CloseEvent (TimerEvent);
  gST->ConIn->Reset (gST->ConIn, FALSE);

  return KeyDetected;
}

EFI_STATUS EFIAPI  __attribute__ ( (no_sanitize ("safe-stack")))
LinuxLoaderEntry (IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{

  EFI_STATUS Status;
  UINT8      MenuRequested;
  UINT64     EntryStartedMs;
  UINT64     EnumerationStartedMs;

  EntryStartedMs = GetTimerCountms ();








  DEBUG ((EFI_D_INFO, "Loader Build Info: %a %a\n", __DATE__, __TIME__));
  DEBUG ((EFI_D_VERBOSE, "LinuxLoader Load Address to debug ABL: 0x%llx\n",
         (UINTN)LinuxLoaderEntry & (~ (0xFFF))));
  DEBUG ((EFI_D_VERBOSE, "LinuxLoaderEntry Address: 0x%llx\n",
         (UINTN)LinuxLoaderEntry));

  Status = InitThreadUnsafeStack ();

  if (Status != EFI_SUCCESS) {
    DEBUG ((EFI_D_ERROR, "Unable to Allocate memory for Unsafe Stack: %r\n",
            Status));
    goto stack_guard_update_default;
  }











  AtUiDisableWatchdogs ();
  DEBUG ((EFI_D_INFO, "SFB: watchdogs ready after %Lu ms\n",
          GetTimerCountms () - EntryStartedMs));
  Status = SfbMemFixupInstall ();
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "Memory fix-ups incomplete: %r\n", Status));
  }

  EnumerationStartedMs = GetTimerCountms ();
  Status = EnumeratePartitions ();

  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "LinuxLoader: Could not enumerate partitions: %r\n",
            Status));

  } else {
    UpdatePartitionEntries ();
  }

  DEBUG ((EFI_D_INFO, "SFB: key input ready after %Lu ms, partition scan %Lu ms, generic=%u, window=%u ms\n",
          GetTimerCountms () - EntryStartedMs,
          GetTimerCountms () - EnumerationStartedMs,
          PartitionUsesGenericEnumeration (), BOOT_MENU_KEY_TIMEOUT_MS));
  MenuRequested = WaitForVolumeUpKey (BOOT_MENU_KEY_TIMEOUT_MS);
  DEBUG ((EFI_D_INFO, "SFB: power-on volume-up detected=%u\n", MenuRequested));

  {
















    Status = SfbStartFatStack ();
    if (EFI_ERROR (Status)) {
      DEBUG ((EFI_D_ERROR, "Unable to start the FAT stack: %r\n", Status));
    }
    Status = SfbConfigStoreMount ();
    if (EFI_ERROR (Status)) {
      DEBUG ((EFI_D_ERROR, "Booting without a config store: %r\n", Status));
    }



    (VOID)SfbMemFixupLoadConfig ();

















    SfbInitializeText ();
    DEBUG ((EFI_D_INFO, "SFB: menu configuration ready after %Lu ms\n",
            GetTimerCountms () - EntryStartedMs));
    SfbRunStartup ((BOOLEAN)(MenuRequested != 0));








    while (TRUE) {
      SfbShowEnteringMenu ();
      if (!SfbRunBootMenu ()) {
        Status = EFI_SUCCESS;
        goto stack_guard_update_default;
      }

      SfbShowFastbootMode ();
      DEBUG ((EFI_D_INFO, "Boot menu requested fastboot\n"));


      SfbConfigStoreUnmount ();
      Status = FastbootInitialize ();
      if (Status != EFI_ABORTED && EFI_ERROR (Status)) {
        DEBUG ((EFI_D_ERROR, "Failed to Launch Fastboot App: %d\n", Status));
        goto stack_guard_update_default;
      }

      DEBUG ((EFI_D_INFO, "Fastboot exited to the boot menu\n"));
      SfbDebounceMenuExit ();
      (VOID)SfbConfigStoreMount ();
      (VOID)SfbLoadStoredEntries (SfbEntries ());
    }
  }

#ifdef AUTO_VIRT_ABL
  DEBUG ((EFI_D_INFO, "Rebooting the device.\n"));
  RebootDevice (NORMAL_MODE);
#endif
  DEBUG ((EFI_D_INFO, "Launching fastboot\n"));
  Status = FastbootInitialize ();
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "Failed to Launch Fastboot App: %d\n", Status));
    goto stack_guard_update_default;
  }

stack_guard_update_default:

  __stack_chk_guard = DEFAULT_STACK_CHK_GUARD;

  DeInitThreadUnsafeStack ();

  return Status;
}
