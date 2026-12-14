/* Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause */
#ifndef __SFB_CONFIG_STORE_H__
#define __SFB_CONFIG_STORE_H__
#include <Uefi.h>
#include <Protocol/BlockIo.h>
#include <Protocol/SimpleFileSystem.h>
typedef EFI_STATUS (*SFB_CONFIG_EXPORT_SINK) (EFI_BLOCK_IO_PROTOCOL *Container, VOID *Context);
EFI_STATUS SfbConfigReadStartup (CHAR16 *Path, VOID *Buffer, UINTN *Size, EFI_HANDLE *Source);
EFI_STATUS SfbConfigStoreMount (VOID);
VOID SfbConfigStoreUnmount (VOID);
CONST CHAR16 *SfbConfigStoreErrorStage (VOID);
EFI_STATUS SfbConfigStoreGetFs (EFI_SIMPLE_FILE_SYSTEM_PROTOCOL **Fs OPTIONAL, EFI_HANDLE *Volume OPTIONAL);
EFI_STATUS SfbConfigStoreExportUsb (SFB_CONFIG_EXPORT_SINK Sink, VOID *Context);
#endif
