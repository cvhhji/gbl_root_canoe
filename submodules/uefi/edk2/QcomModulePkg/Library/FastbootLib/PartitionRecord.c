#include <Uefi.h>
#include <Protocol/PartitionInfo.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>

extern EFI_GUID gEfiPartitionRecordGuid;

EFI_STATUS
ReadPartitionRecord (IN EFI_HANDLE Handle, OUT EFI_PARTITION_ENTRY *Entry)
{
  EFI_STATUS Status;
  EFI_PARTITION_ENTRY *Vendor = NULL;
  EFI_PARTITION_INFO_PROTOCOL *Info = NULL;
  EFI_GUID Empty = {0};
  UINTN Index;

  if (Handle == NULL || Entry == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  Status = gBS->HandleProtocol (Handle, &gEfiPartitionRecordGuid,
                                (VOID **)&Vendor);
  if (!EFI_ERROR (Status) && Vendor != NULL) {
    CopyMem (Entry, Vendor, sizeof (*Entry));
  } else {
    Status = gBS->HandleProtocol (Handle, &gEfiPartitionInfoProtocolGuid,
                                  (VOID **)&Info);
    if (EFI_ERROR (Status) || Info == NULL || Info->Type != PARTITION_TYPE_GPT) {
      return EFI_NOT_FOUND;
    }
    CopyMem (Entry, &Info->Info.Gpt, sizeof (*Entry));
  }
  if (Entry->PartitionName[0] == 0 || Entry->StartingLBA > Entry->EndingLBA ||
      CompareMem (&Entry->PartitionTypeGUID, &Empty, sizeof (Empty)) == 0) {
    return EFI_VOLUME_CORRUPTED;
  }
  for (Index = 0; Index < sizeof (Entry->PartitionName) / sizeof (CHAR16); Index++) {
    if (Entry->PartitionName[Index] == 0) {
      return EFI_SUCCESS;
    }
  }
  return EFI_VOLUME_CORRUPTED;
}
