/* Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause */

#include "SuperFbMenu.h"
#include "SuperFbAdvanced.h"
#include <AndroidToolsUi.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/SfbConfigStore.h>
#include <Library/ShutdownServices.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Protocol/SimpleTextIn.h>


CONST CHAR8 *gSfbMenuModuleTag = "SuperFbMenu";

#define SFB_ATTR_NORMAL    EFI_TEXT_ATTR (EFI_LIGHTGRAY, EFI_BLACK)
#define SFB_ATTR_SELECTED  EFI_TEXT_ATTR (EFI_BLACK, EFI_LIGHTGRAY)
#define SFB_ATTR_TITLE     EFI_TEXT_ATTR (EFI_WHITE, EFI_BLACK)

SFB_KEY
SfbWaitForKey (IN UINT32 TimeoutMs)
{
  EFI_STATUS     Status;
  EFI_EVENT      TimerEvent = NULL;
  EFI_EVENT      WaitList[2];
  UINTN          WaitCount;
  UINTN          EventIndex;
  EFI_INPUT_KEY  Key;
  SFB_KEY        Result = SfbKeyTimeout;

  if (TimeoutMs != 0) {
    Status = gBS->CreateEvent (EVT_TIMER, TPL_CALLBACK, NULL, NULL, &TimerEvent);
    if (EFI_ERROR (Status)) {
      TimerEvent = NULL;
    } else {

      Status = gBS->SetTimer (TimerEvent, TimerRelative,
                              (UINT64)TimeoutMs * 10000);
      if (EFI_ERROR (Status)) {
        gBS->CloseEvent (TimerEvent);
        TimerEvent = NULL;
      }
    }
  }

  WaitList[0] = gST->ConIn->WaitForKey;
  WaitCount = 1;
  if (TimerEvent != NULL) {
    WaitList[1] = TimerEvent;
    WaitCount = 2;
  }

  while (TRUE) {
    Status = gBS->WaitForEvent (WaitCount, WaitList, &EventIndex);
    if (EFI_ERROR (Status)) {
      DEBUG ((EFI_D_ERROR, "SFB: WaitForEvent failed: %r\n", Status));
      break;
    }

    if (EventIndex == 1) {
      break;
    }

    Status = gST->ConIn->ReadKeyStroke (gST->ConIn, &Key);
    if (EFI_ERROR (Status)) {
      continue;
    }









    if (Key.ScanCode == SCAN_UP) {
      Result = SfbKeyUp;
    } else if (Key.ScanCode == SCAN_DOWN) {
      Result = SfbKeyDown;
    } else {
      DEBUG ((EFI_D_VERBOSE, "SFB: confirm key scan=0x%x char=0x%x\n",
              Key.ScanCode, Key.UnicodeChar));
      Result = SfbKeySelect;
    }
    break;
  }

  if (TimerEvent != NULL) {
    gBS->CloseEvent (TimerEvent);
  }

  return Result;
}



VOID
SfbBeginScreenSized (IN CONST CHAR16 *Title, IN CONST CHAR16 *Subtitle, IN UINTN ContentRows)
{
  UINTN Rows = ContentRows + 3 + SfbTextLines (Title) +
                 SfbTextLines (Subtitle) +
                 SfbTextLines (L"Vol Up/Down: move   Power: select");
  AtUiDisableWatchdogs ();
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_TITLE);
  SfbClearScreen (Rows);
  SfbPrint (L"%s\r\n", SfbText (Title));
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);
  if (Subtitle != NULL) {
    SfbPrint (L"%s\r\n", SfbText (Subtitle));
  }
  SfbPrint (L"\r\n");
}
VOID SfbBeginScreen (CONST CHAR16 *Title, CONST CHAR16 *Subtitle)
{
  SfbBeginScreenSized (Title, Subtitle, SFB_VISIBLE_ROWS + 2);
}


VOID
SfbEndScreen (IN CONST CHAR16 *Footer)
{
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);
  SfbPrint (L"\r\n%s\r\n", SfbText (Footer));
}

VOID EFIAPI
SfbDrawRow (IN BOOLEAN Selected, IN CONST CHAR16 *Marker, IN CONST CHAR16 *Text)
{
  CHAR16 Visible[SFB_PATH_CHARS + 4];
  Text = SfbText (Text);
  UINTN Columns = SfbTextColumns ();
  UINTN Prefix = StrLen (Marker) + 3;
  UINTN Width = 0;
  UINTN Index = 0;

  if (Columns > Prefix + 4) {
    Columns -= Prefix + 1;
    while (Text[Index] != L'\0' && Index < ARRAY_SIZE (Visible) - 4) {
      UINTN CharacterWidth = (Text[Index] < 0x80) ? 1 : 2;
      if (Width + CharacterWidth > Columns) {
        break;
      }
      Width += CharacterWidth;
      Visible[Index] = Text[Index];
      Index++;
    }
    if (Text[Index] != L'\0') {
      while (Index != 0 && Width + 3 > Columns) {
        Index--;
        Width -= (Visible[Index] < 0x80) ? 1 : 2;
      }
      Visible[Index] = L'\0';
      StrCatS (Visible, ARRAY_SIZE (Visible), L"...");
    } else {
      Visible[Index] = L'\0';
    }
    Text = Visible;
  }
  gST->ConOut->SetAttribute (gST->ConOut,
                             Selected ? SFB_ATTR_SELECTED : SFB_ATTR_NORMAL);
  SfbPrint (L"%s %s %s", Selected ? L">" : L" ", Marker, Text);
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);
  SfbPrint (L"\r\n");
}





UINTN
SfbWindowStart (IN UINTN Cursor, IN UINTN Count, IN UINTN Rows)
{
  if (Count <= Rows) {
    return 0;
  }
  if (Cursor < Rows / 2) {
    return 0;
  }
  if (Cursor > Count - 1 - (Rows - Rows / 2 - 1)) {
    return Count - Rows;
  }

  return Cursor - Rows / 2;
}

VOID
SfbMoveCursor (IN OUT UINTN *Cursor, IN UINTN Count, IN SFB_KEY Key)
{
  if (Count == 0) {
    *Cursor = 0;
    return;
  }

  if (Key == SfbKeyUp) {
    *Cursor = (*Cursor == 0) ? Count - 1 : *Cursor - 1;
  } else if (Key == SfbKeyDown) {
    *Cursor = (*Cursor + 1 >= Count) ? 0 : *Cursor + 1;
  }
}


STATIC VOID
SfbReportStatusDetail (IN CONST CHAR16 *What, IN EFI_STATUS Status, IN CONST CHAR16 *Detail)
{
  CHAR16 StatusText[80];
  SfbFormat (StatusText, sizeof (StatusText), L"%r", Status);
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);
  SfbBeginScreenSized (What, NULL, SfbTextLines (StatusText) + 2 +
                        (Detail == NULL ? 0 : SfbTextLines (Detail)));
  SfbPrint (L"%s\r\n", SfbText (StatusText));
  if (Detail != NULL) SfbPrint (L"%s\r\n", Detail);
  SfbPrint (L"Press power to continue.\r\n");
  SfbWaitForKey (0);
}







VOID
SfbReportStatus (IN CONST CHAR16 *What, IN EFI_STATUS Status)
{
  SfbReportStatusDetail (What, Status, NULL);
}


VOID
SfbShowFastbootMode (VOID)
{
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_TITLE);
  SfbClearScreen (4);
  gST->ConOut->EnableCursor (gST->ConOut, FALSE);

  SfbPrint (L"FASTBOOT MODE\r\n");

  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);
}






STATIC CONST CHAR16 *
SfbGetFileName (IN CONST CHAR16 *Path)
{
  CONST CHAR16 *FileName = Path;
  while (*Path != L'\0') {
    if (*Path == L'\\') FileName = Path + 1;
    Path++;
  }
  return FileName;
}
STATIC BOOLEAN
SfbStrCaseEqual (IN CONST CHAR16 *Str1, IN CONST CHAR16 *Str2)
{
  while (*Str1 && *Str2) {
    CHAR16 c1 = (*Str1 >= L'a' && *Str1 <= L'z') ? *Str1 - 0x20 : *Str1;
    CHAR16 c2 = (*Str2 >= L'a' && *Str2 <= L'z') ? *Str2 - 0x20 : *Str2;
    if (c1 != c2) return FALSE;
    Str1++;
    Str2++;
  }
  return *Str1 == L'\0' && *Str2 == L'\0';
}
VOID
SfbShowBootingScreen (IN CONST CHAR16 *Name,
                      IN CONST CHAR16 *FilePath,
                      IN BOOLEAN       ClearScreen)
{
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_TITLE);





  if (ClearScreen) {
    SfbClearScreen (4);
  }
  gST->ConOut->EnableCursor (gST->ConOut, FALSE);

  if (FilePath != NULL) {
    CONST CHAR16 *FileName = SfbGetFileName (FilePath);
    if (!SfbStrCaseEqual (FileName, L"boot.efi")) {
      SfbPrint (L"Booting %s\r\n", (Name != NULL && Name[0] != L'\0') ? SfbText (Name) : L"...");
    }
  } else {
    SfbPrint (L"Booting %s\r\n", (Name != NULL && Name[0] != L'\0') ? SfbText (Name) : L"...");
  }

  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);
}






VOID
SfbShowActionScreen (IN CONST CHAR16 *Text)
{
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_TITLE);
  gST->ConOut->ClearScreen (gST->ConOut);
  gST->ConOut->EnableCursor (gST->ConOut, FALSE);

  SfbPrint (L"%s\r\n", Text);

  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);
}






#define SFB_ENTER_MENU_DELAY_S  3

VOID
SfbShowEnteringMenu (VOID)
{
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_TITLE);
  SfbClearScreen (4);
  gST->ConOut->EnableCursor (gST->ConOut, FALSE);

  SfbPrint (L"Entering Boot Menu\r\n");

  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);


  gBS->Stall (SFB_ENTER_MENU_DELAY_S * 1000 * 1000);



  gST->ConIn->Reset (gST->ConIn, FALSE);
}









#define SFB_ENTERING_SCREEN_DELAY_S  1

VOID
SfbShowEnteringScreen (IN CONST CHAR16 *What)
{
  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_TITLE);
  SfbClearScreen (4);
  gST->ConOut->EnableCursor (gST->ConOut, FALSE);

  SfbPrint (L"Entering %s\r\n", (What != NULL) ? SfbText (What) : L"...");

  gST->ConOut->SetAttribute (gST->ConOut, SFB_ATTR_NORMAL);



  gBS->Stall (SFB_ENTERING_SCREEN_DELAY_S * 1000 * 1000);
  gST->ConIn->Reset (gST->ConIn, FALSE);
}






VOID
SfbDebounceMenuExit (VOID)
{
  gBS->Stall (SFB_ENTERING_SCREEN_DELAY_S * 1000 * 1000);
  gST->ConIn->Reset (gST->ConIn, FALSE);
}



typedef enum {
  SfbRowEntry = 0,
  SfbRowFolder,
  SfbRowBack,
  SfbRowAdvanced,
  SfbRowPowerOff,
  SfbRowRestart
} SFB_ROW_KIND;

typedef struct {
  SFB_ROW_KIND  Kind;
  UINTN         Entry;
  CHAR16        Text[SFB_NAME_CHARS];
} SFB_MENU_ROW;

#define SFB_MAX_MENU_ROWS  (SFB_MAX_ENTRIES + 4)

STATIC
VOID
SfbAddRow (IN OUT SFB_MENU_ROW  *Rows,
           IN OUT UINTN         *Count,
           IN SFB_ROW_KIND      Kind,
           IN UINTN             Entry,
           IN CONST CHAR16      *Text)
{
  if (*Count >= SFB_MAX_MENU_ROWS) {
    return;
  }
  Rows[*Count].Kind = Kind;
  Rows[*Count].Entry = Entry;
  StrnCpyS (Rows[*Count].Text, SFB_NAME_CHARS, Text, SFB_NAME_CHARS - 1);
  (*Count)++;
}






STATIC
UINTN
SfbBuildRows (IN CONST SFB_ENTRY_LIST *List,
              IN CONST CHAR16         *Prefix,
              OUT SFB_MENU_ROW        *Rows)
{
  UINTN    Count = 0;
  UINTN    Index;
  UINTN    Row;
  CHAR16   Child[SFB_NAME_CHARS];
  BOOLEAN  IsFolder;
  BOOLEAN  Seen;

  for (Index = 0; Index < List->Count; Index++) {



    if (SfbEntryNameHidden (List->Entry[Index].Spec.Name)) {
      continue;
    }
    if (!SfbEntryNameChild (List->Entry[Index].Spec.Name, Prefix, Child,
                            ARRAY_SIZE (Child), &IsFolder)) {
      continue;
    }
    if (!IsFolder) {
      SfbAddRow (Rows, &Count, SfbRowEntry, Index, Child);
      continue;
    }
    Seen = FALSE;
    for (Row = 0; Row < Count; Row++) {
      if (Rows[Row].Kind == SfbRowFolder && StrCmp (Rows[Row].Text, Child) == 0) {
        Seen = TRUE;
        break;
      }
    }
    if (!Seen) {
      SfbAddRow (Rows, &Count, SfbRowFolder, SFB_NO_INDEX, Child);
    }
  }

  if (Prefix[0] == L'\0') {
    SfbAddRow (Rows, &Count, SfbRowAdvanced, SFB_NO_INDEX, L"Advanced");
    SfbAddRow (Rows, &Count, SfbRowPowerOff, SFB_NO_INDEX, L"Power Off");
    SfbAddRow (Rows, &Count, SfbRowRestart, SFB_NO_INDEX, L"Restart");
  } else {
    SfbAddRow (Rows, &Count, SfbRowBack, SFB_NO_INDEX, L"Back");
  }
  return Count;
}

STATIC
VOID
SfbDrawMenu (IN CONST SFB_MENU_ROW *Rows,
             IN UINTN              Count,
             IN UINTN              Cursor,
             IN CONST CHAR16       *Title)
{
  UINTN   Start;
  UINTN   Index;
  UINTN   Last;
  CHAR16  Text[SFB_NAME_CHARS + 4];

  SfbBeginScreen (Title, NULL);

  Start = SfbWindowStart (Cursor, Count, SFB_VISIBLE_ROWS);
  Last = Start + SFB_VISIBLE_ROWS;
  if (Last > Count) {
    Last = Count;
  }

  for (Index = Start; Index < Last; Index++) {


    if (Rows[Index].Kind == SfbRowFolder) {
      SfbFormat (Text, sizeof (Text), L"%s >", SfbText (Rows[Index].Text));
      SfbDrawRow ((BOOLEAN)(Index == Cursor), L" ", Text);
    } else {
      SfbDrawRow ((BOOLEAN)(Index == Cursor), L" ", Rows[Index].Text);
    }
  }

  if (Last < Count) {
    SfbPrint (L"    ... %u more\r\n", (UINT32)(Count - Last));
  }

  SfbEndScreen (L"Vol Up/Down: move   Power: select");
}


STATIC
VOID
SfbRefreshEntries (VOID)
{
  SFB_ENTRY_LIST  *List = SfbEntries ();

  if (List != NULL) {
    (VOID)SfbUpdateEntries (List, NULL);
    (VOID)SfbWriteStoredEntries (List);
  }
}






STATIC
BOOLEAN
SfbRunMenuLevel (IN CONST CHAR16 *Prefix, IN UINTN Depth)
{
  SFB_ENTRY_LIST  *List = SfbEntries ();
  SFB_MENU_ROW    *Rows;
  UINTN           Count = 0;
  UINTN           Cursor = 0;
  BOOLEAN         Rebuild = TRUE;
  BOOLEAN         Fastboot = FALSE;
  SFB_KEY         Key;
  EFI_STATUS      Status;
  CHAR16          *ChildPrefix;

  Rows = AllocateZeroPool (SFB_MAX_MENU_ROWS * sizeof (*Rows));
  ChildPrefix = AllocateZeroPool (SFB_NAME_CHARS * 2 * sizeof (CHAR16));
  if (List == NULL || Rows == NULL || ChildPrefix == NULL) {
    goto Done;
  }

  while (TRUE) {
    if (Rebuild) {
      Count = SfbBuildRows (List, Prefix, Rows);
      if (Cursor >= Count) {
        Cursor = 0;
      }
      Rebuild = FALSE;
    }

    SfbDrawMenu (Rows, Count, Cursor, (Prefix[0] == L'\0') ? L"Boot Menu"
                                                          : Prefix);



    Key = SfbWaitForKey (0);
    if (Key == SfbKeyUp || Key == SfbKeyDown) {
      SfbMoveCursor (&Cursor, Count, Key);
      continue;
    }
    if (Count == 0) {
      continue;
    }

    switch (Rows[Cursor].Kind) {
    case SfbRowBack:

      SfbDebounceMenuExit ();
      goto Done;

    case SfbRowFolder:
      if (Depth >= SFB_MAX_MENU_DEPTH) {
        SfbReportStatus (L"Menu too deep", EFI_BUFFER_TOO_SMALL);
        break;
      }
      if (Prefix[0] == L'\0') {
        StrCpyS (ChildPrefix, SFB_NAME_CHARS * 2, Rows[Cursor].Text);
      } else {
        SfbFormat (ChildPrefix, SFB_NAME_CHARS * 2 * sizeof (CHAR16),
                       L"%s\\%s", Prefix, Rows[Cursor].Text);
      }
      if (SfbRunMenuLevel (ChildPrefix, Depth + 1)) {
        Fastboot = TRUE;
        goto Done;
      }
      Rebuild = TRUE;
      break;

    case SfbRowAdvanced:


      if (SfbRunAdvancedMenu ()) {
        Fastboot = TRUE;
        goto Done;
      }


      Rebuild = TRUE;
      break;

    case SfbRowPowerOff:
      SfbShowActionScreen (L"Powering off...");
      ShutdownDevice ();
      break;

    case SfbRowRestart:
      SfbShowActionScreen (L"Restarting...");
      RebootDevice (NORMAL_MODE);
      break;

    case SfbRowEntry:
    default:
      Status = SfbLaunchEntry (&List->Entry[Rows[Cursor].Entry], TRUE, NULL);
      if (EFI_ERROR (Status)) {
        SfbReportStatus (L"Boot failed", Status);
      }
      Rebuild = TRUE;
      break;
    }
  }

Done:
  if (Rows != NULL) {
    FreePool (Rows);
  }
  if (ChildPrefix != NULL) {
    FreePool (ChildPrefix);
  }
  return Fastboot;
}

BOOLEAN
SfbRunBootMenu (VOID)
{

  SfbRefreshEntries ();
  return SfbRunMenuLevel (L"", 0);
}

VOID
SfbRunLanguageMenu (VOID)
{
  UINTN Cursor = SfbIsChinese () ? 1 : 0;
  UINTN Index;
  SFB_KEY Key;
  EFI_STATUS Status;
  CONST CHAR16 *Rows[3];

  SfbShowEnteringScreen (L"Language");
  while (TRUE) {
    Rows[0] = L"English";
    Rows[1] = SfbChineseAvailable () ? L"简体中文" : L"Simplified Chinese";
    Rows[2] = SfbText (L"Back");
    SfbBeginScreenSized (L"Language", L"Choose the menu language.", ARRAY_SIZE (Rows));
    for (Index = 0; Index < ARRAY_SIZE (Rows); Index++) {
      SfbDrawRow ((BOOLEAN)(Index == Cursor),
                   Index == (SfbIsChinese () ? 1U : 0U) ? L"*" : L" ",
                   Rows[Index]);
    }
    SfbEndScreen (L"Vol Up/Down: move   Power: select");
    Key = SfbWaitForKey (0);
    if (Key == SfbKeyTimeout) {
      continue;
    }
    if (Key == SfbKeyUp || Key == SfbKeyDown) {
      SfbMoveCursor (&Cursor, ARRAY_SIZE (Rows), Key);
      continue;
    }
    if (Cursor == 2) {
      break;
    }
    if (Cursor == 1 && !SfbChineseAvailable ()) {
      SfbReportStatus (L"Chinese text is unavailable on this display", EFI_UNSUPPORTED);
      continue;
    }
    Status = SfbSetChinese ((BOOLEAN)(Cursor == 1));
    if (EFI_ERROR (Status)) {
      SfbReportStatusDetail (L"Language changed for this boot; could not save", Status,
                             SfbConfigStoreErrorStage ());
    }
    break;
  }
  SfbDebounceMenuExit ();
}
