/*
  Copyright (c) 2021 Pedro Falcato All rights reserved.

  SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include "Ext4Dxe.h"

UINT32
Ext4CalculateExtentChecksum (
  IN CONST EXT4_EXTENT_HEADER *ExtHeader,
  IN CONST EXT4_FILE *File
  );

VOID
Ext4CacheExtents (
  IN EXT4_FILE *File,
  IN CONST EXT4_EXTENT *Extents,
  IN UINT16 NumberExtents
  );

EXT4_EXTENT *
Ext4GetExtentFromMap (
  IN EXT4_FILE *File,
  IN UINT32 Block
  );

STATIC
EXT4_EXTENT_HEADER *
Ext4GetInoExtentHeader (
  IN EXT4_INODE *Inode
  )
{
  return (EXT4_EXTENT_HEADER *)Inode->i_data;
}

STATIC
BOOLEAN
Ext4ExtentHeaderValid (
  IN CONST EXT4_EXTENT_HEADER *Header
  )
{
  if(Header->eh_depth > EXT4_EXTENT_TREE_MAX_DEPTH) {
    DEBUG ((EFI_D_ERROR, "[ext4] Invalid extent header depth %u\n", Header->eh_depth));
    return FALSE;
  }

  if(Header->eh_magic != EXT4_EXTENT_HEADER_MAGIC) {
    DEBUG ((EFI_D_ERROR, "[ext4] Invalid extent header magic %x\n", Header->eh_magic));
    return FALSE;
  }

  if(Header->eh_max < Header->eh_entries) {
    DEBUG ((
      EFI_D_ERROR,
      "[ext4] Invalid extent header num entries %u max entries %u\n",
      Header->eh_entries,
      Header->eh_max
      ));
    return FALSE;
  }

  return TRUE;
}

STATIC
EXT4_EXTENT_INDEX *
Ext4BinsearchExtentIndex (
  IN EXT4_EXTENT_HEADER *Header,
  IN EXT4_BLOCK_NR LogicalBlock
  )
{
  EXT4_EXTENT_INDEX  *l;
  EXT4_EXTENT_INDEX  *r;
  EXT4_EXTENT_INDEX  *m;

  l = ((EXT4_EXTENT_INDEX *)(Header + 1)) + 1;
  r = ((EXT4_EXTENT_INDEX *)(Header + 1)) + Header->eh_entries - 1;

  while(l <= r) {
    m = l + (r - l) / 2;

    if(LogicalBlock < m->ei_block) {
      r = m - 1;
    } else {
      l = m + 1;
    }
  }

  return l - 1;
}

STATIC
EXT4_EXTENT *
Ext4BinsearchExtentExt (
  IN EXT4_EXTENT_HEADER *Header,
  IN EXT4_BLOCK_NR LogicalBlock
  )
{
  EXT4_EXTENT  *l;
  EXT4_EXTENT  *r;
  EXT4_EXTENT  *m;

  l = ((EXT4_EXTENT *)(Header + 1)) + 1;
  r = ((EXT4_EXTENT *)(Header + 1)) + Header->eh_entries - 1;

  if(Header->eh_entries == 0) {
    return NULL;
  }

  while(l <= r) {
    m = l + (r - l) / 2;

    if(LogicalBlock < m->ee_block) {
      r = m - 1;
    } else {
      l = m + 1;
    }
  }

  return l - 1;
}

STATIC
EXT4_BLOCK_NR
Ext4ExtentIdxLeafBlock (
  IN EXT4_EXTENT_INDEX *Index
  )
{
  return ((UINT64)Index->ei_leaf_hi << 32) | Index->ei_leaf_lo;
}

STATIC UINTN  GetExtentRequests  = 0;
STATIC UINTN  GetExtentCacheHits = 0;

EFI_STATUS
Ext4GetExtent (
  IN  EXT4_PARTITION *Partition,
  IN  EXT4_FILE *File,
  IN  EXT4_BLOCK_NR LogicalBlock,
  OUT EXT4_EXTENT *Extent
  )
{
  EXT4_INODE          *Inode;
  VOID                *Buffer;
  EXT4_EXTENT         *Ext;
  UINT32              CurrentDepth;
  EXT4_EXTENT_HEADER  *ExtHeader;

  Inode  = File->Inode;
  Ext    = NULL;
  Buffer = NULL;

  DEBUG ((EFI_D_VERBOSE, "[ext4] Looking up extent for block %lu\n",
          LogicalBlock));

  if (!(Inode->i_flags & EXT4_EXTENTS_FL)) {
    return EFI_UNSUPPORTED;
  }

  if (LogicalBlock > (UINT32)- 1) {
    return EFI_NO_MAPPING;
  }

  GetExtentRequests++;
 #if DEBUG_EXTENT_CACHE
    DEBUG ((
      EFI_D_INFO,
      "[ext4] Requests %lu, hits %lu, misses %lu\n",
      GetExtentRequests,
      GetExtentCacheHits,
      GetExtentRequests - GetExtentCacheHits
      ));
 #endif

  if ((Ext = Ext4GetExtentFromMap (File, (UINT32)LogicalBlock)) != NULL) {
    *Extent = *Ext;
    GetExtentCacheHits++;

    return EFI_SUCCESS;
  }

  ExtHeader = Ext4GetInoExtentHeader (Inode);

  if(!Ext4ExtentHeaderValid (ExtHeader)) {
    return EFI_VOLUME_CORRUPTED;
  }

  CurrentDepth = ExtHeader->eh_depth;

  while(ExtHeader->eh_depth != 0) {
    EXT4_EXTENT_INDEX  *Index;
    EFI_STATUS         Status;

    CurrentDepth--;

    Index = Ext4BinsearchExtentIndex (ExtHeader, LogicalBlock);

    if(Buffer == NULL) {
      Buffer = AllocatePool (Partition->BlockSize);
      if(Buffer == NULL) {
        return EFI_OUT_OF_RESOURCES;
      }
    }

    Status = Ext4ReadBlocks (Partition, Buffer, 1, Ext4ExtentIdxLeafBlock (Index));
    if(EFI_ERROR (Status)) {
      FreePool (Buffer);
      return Status;
    }

    ExtHeader = Buffer;

    if(!Ext4ExtentHeaderValid (ExtHeader)) {
      FreePool (Buffer);
      return EFI_VOLUME_CORRUPTED;
    }

    if(!Ext4CheckExtentChecksum (ExtHeader, File)) {
      DEBUG ((EFI_D_ERROR, "[ext4] Invalid extent checksum\n"));
      FreePool (Buffer);
      return EFI_VOLUME_CORRUPTED;
    }

    if(ExtHeader->eh_depth != CurrentDepth) {
      FreePool (Buffer);
      return EFI_VOLUME_CORRUPTED;
    }
  }

  Ext4CacheExtents (File, (EXT4_EXTENT *)(ExtHeader + 1), ExtHeader->eh_entries);

  Ext = Ext4BinsearchExtentExt (ExtHeader, LogicalBlock);

  if(!Ext) {
    if(Buffer != NULL) {
      FreePool (Buffer);
    }

    return EFI_NO_MAPPING;
  }

  if(!(LogicalBlock >= Ext->ee_block && Ext->ee_block + Ext->ee_len > LogicalBlock)) {

    if(Buffer != NULL) {
      FreePool (Buffer);
    }

    return EFI_NO_MAPPING;
  }

  *Extent = *Ext;

  if(Buffer != NULL) {
    FreePool (Buffer);
  }

  return EFI_SUCCESS;
}

STATIC
INTN EFIAPI
Ext4ExtentsMapStructCompare (
  IN CONST VOID *UserStruct1,
  IN CONST VOID *UserStruct2
  )
{
  CONST EXT4_EXTENT  *Extent1 = UserStruct1;
  CONST EXT4_EXTENT  *Extent2 = UserStruct2;

  return Extent1->ee_block < Extent2->ee_block ? - 1 :
         Extent1->ee_block > Extent2->ee_block ? 1 : 0;
}

STATIC
INTN EFIAPI
Ext4ExtentsMapKeyCompare (
  IN CONST VOID *StandaloneKey,
  IN CONST VOID *UserStruct
  )
{
  CONST EXT4_EXTENT  *Extent = UserStruct;

  UINT32  Block = (UINT32)(UINTN)StandaloneKey;

  if(Block >= Extent->ee_block && Block < Extent->ee_block + Extent->ee_len) {
    return 0;
  }

  return Block < Extent->ee_block ? - 1 :
         Block > Extent->ee_block ? 1 : 0;
}

EFI_STATUS
Ext4InitExtentsMap (
  IN EXT4_FILE *File
  )
{
  File->ExtentsMap = OrderedCollectionInit (Ext4ExtentsMapStructCompare, Ext4ExtentsMapKeyCompare);
  if (!File->ExtentsMap) {
    return EFI_OUT_OF_RESOURCES;
  }

  return EFI_SUCCESS;
}

VOID
Ext4FreeExtentsMap (
  IN EXT4_FILE *File
  )
{

  ORDERED_COLLECTION_ENTRY  *MinEntry = NULL;

  while ((MinEntry = OrderedCollectionMin (File->ExtentsMap)) != NULL) {
    EXT4_EXTENT  *Ext;
    OrderedCollectionDelete (File->ExtentsMap, MinEntry, (VOID **)&Ext);
    FreePool (Ext);
  }

  ASSERT (OrderedCollectionIsEmpty (File->ExtentsMap));

  OrderedCollectionUninit (File->ExtentsMap);
  File->ExtentsMap = NULL;
}

VOID
Ext4CacheExtents (
  IN EXT4_FILE *File, IN CONST EXT4_EXTENT *Extents, IN UINT16 NumberExtents
  )
{
  UINT16  i;

  for(i = 0; i < NumberExtents; i++, Extents++) {
    EXT4_EXTENT  *Extent;
    EFI_STATUS   Status;

    Extent = AllocatePool (sizeof (EXT4_EXTENT));

    if (Extent == NULL) {
      return;
    }

    CopyMem (Extent, Extents, sizeof (EXT4_EXTENT));
    Status = OrderedCollectionInsert (File->ExtentsMap, NULL, Extent);

    if (EFI_ERROR (Status)) {
      FreePool (Extent);

      if(Status == EFI_ALREADY_STARTED) {
        continue;
      }

      return;
    }

 #if DEBUG_EXTENT_CACHE
      DEBUG ((
        EFI_D_INFO,
        "[ext4] Cached extent [%lu, %lu]\n",
        Extent->ee_block,
        Extent->ee_block + Extent->ee_len - 1
        ));
 #endif
  }
}

EXT4_EXTENT *
Ext4GetExtentFromMap (
  IN EXT4_FILE *File,
  IN UINT32 Block
  )
{
  ORDERED_COLLECTION_ENTRY  *Entry;

  Entry = OrderedCollectionFind (File->ExtentsMap, (CONST VOID *)(UINTN)Block);

  if (Entry == NULL) {
    return NULL;
  }

  return OrderedCollectionUserStruct (Entry);
}

UINT32
Ext4CalculateExtentChecksum (
  IN CONST EXT4_EXTENT_HEADER *ExtHeader,
  IN CONST EXT4_FILE *File
  )
{
  UINT32          Csum;
  EXT4_PARTITION  *Partition;
  EXT4_INODE      *Inode;

  Partition = File->Partition;
  Inode     = File->Inode;

  Csum = Ext4CalculateChecksum (Partition, &File->InodeNum, sizeof (EXT4_INO_NR), Partition->InitialSeed);
  Csum = Ext4CalculateChecksum (Partition, &Inode->i_generation, sizeof (Inode->i_generation), Csum);
  Csum = Ext4CalculateChecksum (Partition, ExtHeader, Partition->BlockSize - sizeof (EXT4_EXTENT_TAIL), Csum);

  return Csum;
}

BOOLEAN
Ext4CheckExtentChecksum (
  IN CONST EXT4_EXTENT_HEADER *ExtHeader,
  IN CONST EXT4_FILE *File
  )
{
  EXT4_PARTITION    *Partition;
  EXT4_EXTENT_TAIL  *Tail;

  Partition = File->Partition;

  if(!Ext4HasMetadataCsum (Partition)) {
    return TRUE;
  }

  Tail = (EXT4_EXTENT_TAIL *)((CONST CHAR8 *)ExtHeader + (Partition->BlockSize - 4));

  return Tail->eb_checksum == Ext4CalculateExtentChecksum (ExtHeader, File);
}
