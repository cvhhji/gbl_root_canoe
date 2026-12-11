/*
 * RAM-backed fake-GPT wrapper around one BlockIo extent.
 *
 * A raw partition exported to a PC reads back with no partition table at LBA0,
 * so the host shows it as an uninitialized disk and offers to initialize it -
 * which would write an MBR/GPT stub straight into the partition's first
 * blocks. The wrapper prepends a GPT built in RAM: the host sees a valid
 * one-partition disk, the exported extent appears as that partition, and any
 * host write to the GPT region is swallowed before it can reach the backing
 * device.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __SUPER_FB_SYNTH_DISK_H__
#define __SUPER_FB_SYNTH_DISK_H__

#include <Uefi.h>
#include <Protocol/BlockIo.h>

typedef struct {

  EFI_BLOCK_IO_PROTOCOL  BlockIo;
  EFI_BLOCK_IO_MEDIA     Media;



  BOOLEAN                PassThrough;


  EFI_BLOCK_IO_PROTOCOL  *Backing;

  UINT64                 FirstDataBlock;
  UINT64                 DataBlocks;




  UINT64                 DataStartLba;
  UINT64                 TotalBlocks;
  UINT32                 BlockSize;

  UINT8                  *Mbr;
  UINT8                  *Header;
  UINT8                  *BackupHeader;
  UINT8                  *Entries;
  UINT32                 EntryBlocks;
} SFB_SYNTH_DISK;













EFI_STATUS
SfbSynthDiskCreate (IN EFI_BLOCK_IO_PROTOCOL *Backing,
                    IN UINT64                FirstDataBlock,
                    IN UINT64                DataBlocks,
                    IN CONST EFI_GUID        *TypeGuid OPTIONAL,
                    IN CONST CHAR16          *Name OPTIONAL,
                    IN BOOLEAN               ReadOnly,
                    OUT SFB_SYNTH_DISK       **Disk);






EFI_STATUS
SfbPassDiskCreate (IN EFI_BLOCK_IO_PROTOCOL *Backing,
                   IN BOOLEAN               ReadOnly,
                   OUT SFB_SYNTH_DISK       **Disk);

VOID
SfbSynthDiskDestroy (IN SFB_SYNTH_DISK *Disk);

#endif
