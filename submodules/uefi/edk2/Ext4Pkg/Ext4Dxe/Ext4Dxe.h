/*
  Copyright (c) 2021 Pedro Falcato All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#ifndef _EXT4_H
#define _EXT4_H

#include <Uefi.h>

#include <Guid/FileInfo.h>
#include <Guid/FileSystemInfo.h>
#include <Guid/FileSystemVolumeLabelInfo.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DiskIo.h>
#include <Protocol/DiskIo2.h>
#include <Protocol/SimpleFileSystem.h>

#include <Library/PcdLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/OrderedCollectionLib.h>

#include "Ext4Disk.h"

#define EXT4_NAME_MAX  255

#define EXT4_DRIVER_VERSION  0x0000

EFI_STATUS
Ext4OpenPartition (
  IN EFI_HANDLE DeviceHandle,
  IN EFI_DISK_IO_PROTOCOL *DiskIo,
  IN OPTIONAL EFI_DISK_IO2_PROTOCOL *DiskIo2,
  IN EFI_BLOCK_IO_PROTOCOL *BlockIo
  );

typedef struct _Ext4File EXT4_FILE;

typedef struct _Ext4_PARTITION {
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL    Interface;
  EFI_DISK_IO_PROTOCOL               *DiskIo;
  EFI_DISK_IO2_PROTOCOL              *DiskIo2;
  EFI_BLOCK_IO_PROTOCOL              *BlockIo;

  EXT4_SUPERBLOCK                    SuperBlock;
  BOOLEAN                            Unmounting;

  UINT32                             FeaturesIncompat;
  UINT32                             FeaturesCompat;
  UINT32                             FeaturesRoCompat;
  UINT32                             InodeSize;
  UINT32                             BlockSize;
  BOOLEAN                            ReadOnly;
  UINT64                             NumberBlockGroups;
  EXT4_BLOCK_NR                      NumberBlocks;

  EXT4_BLOCK_GROUP_DESC              *BlockGroups;
  UINT32                             DescSize;
  EXT4_FILE                          *Root;

  UINT32                             InitialSeed;

  UINT16                             EntryShift;
} EXT4_PARTITION;

EFI_STATUS
Ext4OpenSuperblock (
  OUT EXT4_PARTITION *Partition
  );

STATIC inline
EFI_BLOCK_IO_PROTOCOL *
Ext4BlockIo (
  EXT4_PARTITION *Partition
  )
{
  return Partition->BlockIo;
}

STATIC inline
EFI_DISK_IO_PROTOCOL *
Ext4DiskIo (
  EXT4_PARTITION *Partition
  )
{
  return Partition->DiskIo;
}

STATIC inline
EFI_DISK_IO2_PROTOCOL *
Ext4DiskIo2 (
  EXT4_PARTITION *Partition
  )
{
  return Partition->DiskIo2;
}

STATIC inline
UINT32
Ext4MediaId (
  EXT4_PARTITION *Partition
  )
{
  return Partition->BlockIo->Media->MediaId;
}

EFI_STATUS
Ext4ReadDiskIo (
  IN EXT4_PARTITION *Partition,
  OUT VOID *Buffer,
  IN UINTN Length,
  IN UINT64 Offset
  );

EFI_STATUS
Ext4ReadBlocks (
  IN  EXT4_PARTITION *Partition,
  OUT VOID *Buffer,
  IN  UINTN NumberBlocks,
  IN  EXT4_BLOCK_NR BlockNumber
  );

VOID *
Ext4AllocAndReadBlocks (
  IN EXT4_PARTITION *Partition,
  IN UINTN NumberBlocks,
  IN EXT4_BLOCK_NR BlockNumber
  );

STATIC inline
BOOLEAN
Ext4Is64Bit (
  IN CONST EXT4_PARTITION *Partition
  )
{
  return Partition->FeaturesIncompat & EXT4_FEATURE_INCOMPAT_64BIT;
}

STATIC inline
EXT4_BLOCK_NR
Ext4MakeBlockNumberFromHalfs (
  IN CONST EXT4_PARTITION *Partition,
  IN UINT32 Low,
  IN UINT32 High
  )
{

  return Ext4Is64Bit (Partition) ? Low | ((UINT64)High << 32) : Low;
}

STATIC inline
EXT4_BLOCK_GROUP_DESC *
Ext4GetBlockGroupDesc (
  IN EXT4_PARTITION *Partition,
  IN UINT32 BlockGroup
  )
{

  return (EXT4_BLOCK_GROUP_DESC *)((CHAR8 *)Partition->BlockGroups + BlockGroup * Partition->DescSize);
}

EFI_STATUS
Ext4ReadInode (
  IN  EXT4_PARTITION *Partition,
  IN  EXT4_INO_NR InodeNum,
  OUT EXT4_INODE **OutIno
  );

STATIC inline
UINT64
Ext4BlockToByteOffset (
  IN CONST EXT4_PARTITION *Partition,
  IN EXT4_BLOCK_NR Block
  )
{
  return Partition->BlockSize * Block;
}

EFI_STATUS
Ext4Read (
  IN     EXT4_PARTITION *Partition,
  IN     EXT4_FILE *File,
  OUT    VOID *Buffer,
  IN     UINT64 Offset,
  IN OUT UINTN *Length
  );

STATIC inline
UINT64
Ext4InodeSize (
  CONST EXT4_INODE *Inode
  )
{
  return ((UINT64)Inode->i_size_hi << 32) | Inode->i_size_lo;
}

EFI_STATUS
Ext4GetExtent (
  IN  EXT4_PARTITION *Partition,
  IN  EXT4_FILE *File,
  IN  EXT4_BLOCK_NR LogicalBlock,
  OUT EXT4_EXTENT *Extent
  );

struct _Ext4File {
  EFI_FILE_PROTOCOL     Protocol;
  EXT4_INODE            *Inode;
  EXT4_INO_NR           InodeNum;

  UINT64                OpenMode;
  UINT64                Position;

  EXT4_PARTITION        *Partition;
  CHAR16                *FileName;

  ORDERED_COLLECTION    *ExtentsMap;
};

EFI_STATUS
Ext4RetrieveDirent (
  IN  EXT4_FILE *Directory,
  IN  CONST CHAR16 *NameUnicode,
  IN  EXT4_PARTITION *Partition,
  OUT EXT4_DIR_ENTRY *Result
  );

EFI_STATUS
Ext4OpenFile (
  IN  EXT4_FILE *Directory,
  IN  CONST CHAR16 *Name,
  IN  EXT4_PARTITION *Partition,
  IN  UINT64 OpenMode,
  OUT EXT4_FILE **OutFile
  );

EFI_STATUS
Ext4OpenDirent (
  IN  EXT4_PARTITION *Partition,
  IN  UINT64 OpenMode,
  OUT EXT4_FILE **OutFile,
  IN  EXT4_DIR_ENTRY *Entry
  );

EXT4_INODE *
Ext4AllocateInode (
  IN EXT4_PARTITION *Partition
  );

EFI_STATUS EFIAPI
Ext4OpenVolume (
  IN EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Partition,
  IN EFI_FILE_PROTOCOL **Root
  );

VOID
Ext4SetupFile (
  IN OUT EXT4_FILE *File,
  IN EXT4_PARTITION *Partition
  );

EFI_STATUS
Ext4CloseInternal (
  IN EXT4_FILE *File
  );

EFI_STATUS EFIAPI
Ext4Open (
  IN EFI_FILE_PROTOCOL        *This,
  OUT EFI_FILE_PROTOCOL       **NewHandle,
  IN CHAR16                   *FileName,
  IN UINT64                   OpenMode,
  IN UINT64                   Attributes
  );

EFI_STATUS EFIAPI
Ext4Close (
  IN EFI_FILE_PROTOCOL *This
  );

EFI_STATUS EFIAPI
Ext4Delete (
  IN EFI_FILE_PROTOCOL  *This
  );

EFI_STATUS
EFIAPI
Ext4ReadFile (
  IN EFI_FILE_PROTOCOL        *This,
  IN OUT UINTN                *BufferSize,
  OUT VOID                    *Buffer
  );

EFI_STATUS
EFIAPI
Ext4WriteFile (
  IN EFI_FILE_PROTOCOL        *This,
  IN OUT UINTN                *BufferSize,
  IN VOID                    *Buffer
  );

EFI_STATUS
EFIAPI
Ext4GetPosition (
  IN EFI_FILE_PROTOCOL        *This,
  OUT UINT64                  *Position
  );

EFI_STATUS
EFIAPI
Ext4SetPosition (
  IN EFI_FILE_PROTOCOL        *This,
  IN UINT64                   Position
  );

EFI_STATUS
EFIAPI
Ext4GetInfo (
  IN EFI_FILE_PROTOCOL        *This,
  IN EFI_GUID                 *InformationType,
  IN OUT UINTN                *BufferSize,
  OUT VOID                    *Buffer
  );

BOOLEAN
Ext4FileIsDir (
  IN CONST EXT4_FILE *File
  );

BOOLEAN
Ext4FileIsReg (
  IN CONST EXT4_FILE *File
  );

STATIC inline
BOOLEAN
Ext4FileIsOpenable (
  IN CONST EXT4_FILE *File
  )
{
  return Ext4FileIsReg (File) || Ext4FileIsDir (File);
}

#define Ext4InodeHasField(Inode, \
                          Field)  (Inode->i_extra_isize + EXT4_GOOD_OLD_INODE_SIZE >= OFFSET_OF (EXT4_INODE, Field) + \
                                   sizeof (((EXT4_INODE *)NULL)->Field))

UINT64
Ext4FilePhysicalSpace (
  EXT4_FILE *File
  );

VOID
Ext4FileATime (
  IN EXT4_FILE *File,
  OUT EFI_TIME *Time
  );

VOID
Ext4FileMTime (
  IN EXT4_FILE *File,
  OUT EFI_TIME *Time
  );

VOID
Ext4FileCreateTime (
  IN EXT4_FILE *File, OUT EFI_TIME *Time
  );

EFI_STATUS
Ext4InitialiseUnicodeCollation (
  EFI_HANDLE DriverHandle
  );

INTN
Ext4StrCmpInsensitive (
  IN CHAR16                                 *Str1,
  IN CHAR16                                 *Str2
  );

EFI_STATUS
Ext4GetUcs2DirentName (
  IN EXT4_DIR_ENTRY *Entry,
  OUT CHAR16 Ucs2FileName[EXT4_NAME_MAX + 1]
  );

EFI_STATUS
Ext4GetFileInfo (
  IN     EXT4_FILE *File,
  OUT    EFI_FILE_INFO *Info,
  IN OUT UINTN *BufferSize
  );

EFI_STATUS
Ext4ReadDir (
  IN EXT4_PARTITION *Partition,
  IN EXT4_FILE *File,
  OUT VOID *Buffer,
  IN UINT64 Offset,
  IN OUT UINTN *OutLength
  );

EFI_STATUS
Ext4InitExtentsMap (
  IN EXT4_FILE *File
  );

VOID
Ext4FreeExtentsMap (
  IN EXT4_FILE *File
  );

UINT32
CalculateCrc32c (
  IN CONST VOID *Buffer,
  IN UINTN Length,
  IN UINT32 InitialValue
  );

UINT32
Ext4CalculateChecksum (
  IN CONST EXT4_PARTITION *Partition,
  IN CONST VOID *Buffer,
  IN UINTN Length,
  IN UINT32 InitialValue
  );

UINT32
Ext4CalculateInodeChecksum (
  IN CONST EXT4_PARTITION *Partition,
  IN CONST EXT4_INODE *Inode,
  IN EXT4_INO_NR InodeNum
  );

BOOLEAN
Ext4CheckInodeChecksum (
  IN CONST EXT4_PARTITION *Partition,
  IN CONST EXT4_INODE *Inode,
  IN EXT4_INO_NR InodeNum
  );

EFI_STATUS
Ext4UnmountAndFreePartition (
  IN EXT4_PARTITION *Partition
  );

BOOLEAN
Ext4VerifyBlockGroupDescChecksum (
  IN CONST EXT4_PARTITION *Partition,
  IN CONST EXT4_BLOCK_GROUP_DESC *BlockGroupDesc,
  IN UINT32 BlockGroupNum
  );

UINT16
Ext4CalculateBlockGroupDescChecksum (
  IN CONST EXT4_PARTITION *Partition,
  IN CONST EXT4_BLOCK_GROUP_DESC *BlockGroupDesc,
  IN UINT32 BlockGroupNum
  );

STATIC inline
BOOLEAN
Ext4HasRoCompat (
  IN CONST EXT4_PARTITION *Partition,
  IN UINT32 RoCompatFeatureSet
  )
{
  return (Partition->FeaturesRoCompat & RoCompatFeatureSet) == RoCompatFeatureSet;
}

STATIC inline
BOOLEAN
Ext4HasCompat (
  IN CONST EXT4_PARTITION *Partition,
  IN UINT32 CompatFeatureSet
  )
{
  return (Partition->FeaturesCompat & CompatFeatureSet) == CompatFeatureSet;
}

STATIC inline
BOOLEAN
Ext4HasIncompat (
  IN CONST EXT4_PARTITION *Partition,
  IN UINT32 IncompatFeatureSet
  )
{
  return (Partition->FeaturesIncompat & IncompatFeatureSet) == IncompatFeatureSet;
}

STATIC inline
BOOLEAN
Ext4HasMetadataCsum (
  IN CONST EXT4_PARTITION *Partition
  )
{
  return Ext4HasRoCompat (Partition, EXT4_FEATURE_RO_COMPAT_METADATA_CSUM);
}

STATIC inline
BOOLEAN
Ext4HasGdtCsum (
  IN CONST EXT4_PARTITION *Partition
  )
{
  return Ext4HasRoCompat (Partition, EXT4_FEATURE_RO_COMPAT_GDT_CSUM);
}

BOOLEAN Ext4CheckExtentChecksum (CONST EXT4_EXTENT_HEADER *Header, CONST EXT4_FILE *File);

#endif
