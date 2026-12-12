/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef EXT4_IMAGE_MAP_H
#define EXT4_IMAGE_MAP_H
#include <Uefi.h>
#include <Protocol/SimpleFileSystem.h>
#include <Protocol/BlockIo.h>
#define EXT4_IMAGE_BYTES (32U * 1024U * 1024U)
#define EXT4_IMAGE_MIN_BYTES (8U * 1024U * 1024U)
#define EXT4_IMAGE_MAX_BYTES (256U * 1024U * 1024U)
#define EXT4_IMAGE_STEP_BYTES EXT4_IMAGE_MIN_BYTES
#define EXT4_IMAGE_MAX_EXTENTS (EXT4_IMAGE_MAX_BYTES / 1024U)
STATIC inline BOOLEAN Ext4ImageSizeValid (UINT64 Bytes) {
  return Bytes >= EXT4_IMAGE_MIN_BYTES && Bytes <= EXT4_IMAGE_MAX_BYTES && Bytes % EXT4_IMAGE_STEP_BYTES == 0;
}
typedef struct {
  UINT64 Logical;
  UINT64 Physical;
  UINT64 Bytes;
} EXT4_IMAGE_RANGE;
typedef struct {
  EFI_BLOCK_IO_PROTOCOL *Parent;
  UINT32 MediaId;
  UINT64 Bytes;

  UINT8 Identity[24];
  UINTN Count;
  EXT4_IMAGE_RANGE Ranges[EXT4_IMAGE_MAX_EXTENTS];
} EXT4_IMAGE_MAP;

EFI_STATUS Ext4OpenImageFileSystem (EFI_HANDLE Controller, EFI_SIMPLE_FILE_SYSTEM_PROTOCOL **Fs);

EFI_STATUS Ext4ReleaseImageFileSystem (EFI_HANDLE Controller);

EFI_STATUS Ext4MapImage (EFI_FILE_PROTOCOL *File, EXT4_IMAGE_MAP **Map);
CONST CHAR16 *Ext4ImageMapStage (VOID);
#endif
