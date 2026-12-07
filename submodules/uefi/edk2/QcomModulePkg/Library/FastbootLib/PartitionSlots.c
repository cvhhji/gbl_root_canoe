#include <Library/LinuxLoaderLib.h>
#include <Library/PartitionTableUpdate.h>

BOOLEAN
PartitionHasMultiSlot (CONST CHAR16 *Name)
{
  CHAR16 Candidate[MAX_GPT_NAME_SIZE];
  UINTN Length;

  if (Name == NULL) {
    return FALSE;
  }
  Length = StrLen (Name);
  if (Length == 0 || Length + 3 > ARRAY_SIZE (Candidate)) {
    return FALSE;
  }
  StrCpyS (Candidate, ARRAY_SIZE (Candidate), Name);
  Candidate[Length] = L'_';
  Candidate[Length + 1] = L'a';
  Candidate[Length + 2] = 0;
  if (GetPartitionIndex (Candidate) == INVALID_PTN) {
    return FALSE;
  }
  Candidate[Length + 1] = L'b';
  return GetPartitionIndex (Candidate) != INVALID_PTN;
}

STATIC Slot
SlotFromMisc (VOID)
{
  Slot Result = {{0}};
  EFI_BLOCK_IO_PROTOCOL *Block = NULL;
  EFI_HANDLE *Handle = NULL;
  EFI_STATUS Status;
  UINTN BlockSize;
  UINTN Pages;
  UINTN Alignment;
  UINT8 *Buffer;
  UINT8 *Control;
  UINT32 Crc;

  if (GetPartitionIndex (L"misc") == INVALID_PTN) {
    return Result;
  }
  Status = PartitionGetInfo (L"misc", &Block, &Handle);
  if (EFI_ERROR (Status) || Block == NULL || Block->Media == NULL) {
    return Result;
  }
  BlockSize = Block->Media->BlockSize;
  if (BlockSize < 512 || BlockSize > 65536 ||
      (BlockSize & (BlockSize - 1)) != 0 ||
      GetPartitionSize (Block) < 2048 + 32) {
    return Result;
  }
  Pages = EFI_SIZE_TO_PAGES (BlockSize);
  Alignment = MAX ((UINTN)EFI_PAGE_SIZE, (UINTN)Block->Media->IoAlign);
  if ((Alignment & (Alignment - 1)) != 0) {
    return Result;
  }
  Buffer = AllocateAlignedPages (Pages, Alignment);
  if (Buffer == NULL) {
    return Result;
  }
  Status = Block->ReadBlocks (Block, Block->Media->MediaId, 2048 / BlockSize,
                              BlockSize, Buffer);
  Control = Buffer + 2048 % BlockSize;
  if (!EFI_ERROR (Status) && ReadUnaligned32 ((UINT32 *)(Control + 4)) ==
      SIGNATURE_32 ('B', 'C', 'A', 'B') && Control[8] == 1 &&
      (Control[9] & 7) == 2 &&
      !EFI_ERROR (gBS->CalculateCrc32 (Control, 28, &Crc)) &&
      Crc == ReadUnaligned32 ((UINT32 *)(Control + 28)) &&
      Control[0] == '_' && (Control[1] == 'a' || Control[1] == 'b') &&
      Control[2] == 0) {
    Result.Suffix[0] = L'_';
    Result.Suffix[1] = Control[1];
  }
  FreeAlignedPages (Buffer, Pages);
  return Result;
}

Slot
GetCurrentSlotSuffix (VOID)
{
  Slot Result = {{0}};
  INT32 a = GetPartitionIndex (L"boot_a");
  INT32 b = GetPartitionIndex (L"boot_b");
  UINT64 ActiveA;
  UINT64 ActiveB;
  UINT64 PriorityA;
  UINT64 PriorityB;

  if (a != INVALID_PTN && b != INVALID_PTN) {
    ActiveA = PtnEntries[a].PartEntry.Attributes & PART_ATT_ACTIVE_VAL;
    ActiveB = PtnEntries[b].PartEntry.Attributes & PART_ATT_ACTIVE_VAL;
    PriorityA = PtnEntries[a].PartEntry.Attributes & PART_ATT_PRIORITY_VAL;
    PriorityB = PtnEntries[b].PartEntry.Attributes & PART_ATT_PRIORITY_VAL;
    if ((ActiveA != 0) != (ActiveB != 0) || PriorityA != PriorityB) {
      Result.Suffix[0] = L'_';
      Result.Suffix[1] = ActiveA != ActiveB ?
                         (ActiveA ? L'a' : L'b') :
                         (PriorityA > PriorityB ? L'a' : L'b');
      return Result;
    }
  }
  return SlotFromMisc ();
}
