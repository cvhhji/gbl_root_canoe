/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include "Ext4Dxe.h"
#include <Library/Ext4ImageMap.h>

#define MAX_MAP_GROUPS 4096U
#define MAX_MAP_NODES 4096U
#define SPARSE_SUPER2 0x200U

typedef struct {
  EXT4_FILE *File;
  EXT4_IMAGE_MAP *Map;
  UINT64 Logical;
  UINTN NodeCount;
  UINT64 Nodes[MAX_MAP_NODES];
} MAP_CONTEXT;

STATIC BOOLEAN PowerOf (UINT64 Value, UINTN Base) {
  while (Value > 1 && Value % Base == 0) Value /= Base;
  return Value == 1;
}
STATIC BOOLEAN HasSuper (EXT4_PARTITION *P, UINT64 Group) {
  if (Group == 0) return TRUE;
  if (P->FeaturesCompat & SPARSE_SUPER2)
    return Group == P->SuperBlock.s_backup_bgs[0] || Group == P->SuperBlock.s_backup_bgs[1];
  if (!(P->FeaturesRoCompat & EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER)) return TRUE;
  return Group == 1 || PowerOf (Group, 3) || PowerOf (Group, 5) || PowerOf (Group, 7);
}
STATIC BOOLEAN Within (UINT64 Block, UINT64 Start, UINT64 Count) {
  return Block >= Start && Block - Start < Count;
}
STATIC BOOLEAN DataBlock (EXT4_PARTITION *P, UINT64 Block) {
  UINT64 G, TableBlocks, Descriptors;
  if (Block <= P->SuperBlock.s_first_data_block || Block >= P->NumberBlocks) return FALSE;
  TableBlocks = ((UINT64)P->SuperBlock.s_inodes_per_group * P->InodeSize + P->BlockSize - 1) / P->BlockSize;
  Descriptors = (P->NumberBlockGroups * P->DescSize + P->BlockSize - 1) / P->BlockSize;
  for (G = 0; G < P->NumberBlockGroups; G++) {
    EXT4_BLOCK_GROUP_DESC Copy;
    EXT4_BLOCK_GROUP_DESC *D = &Copy;
    ZeroMem (&Copy, sizeof (Copy));
    CopyMem (&Copy, Ext4GetBlockGroupDesc (P, (UINT32)G), P->DescSize);
    UINT64 Table = Ext4MakeBlockNumberFromHalfs (P, D->bg_inode_table_lo, D->bg_inode_table_hi);
    UINT64 Bitmap = Ext4MakeBlockNumberFromHalfs (P, D->bg_block_bitmap_lo, D->bg_block_bitmap_hi);
    UINT64 Inodes = Ext4MakeBlockNumberFromHalfs (P, D->bg_inode_bitmap_lo, D->bg_inode_bitmap_hi);
    UINT64 First = P->SuperBlock.s_first_data_block + G * P->SuperBlock.s_blocks_per_group;
    if (Block == Bitmap || Block == Inodes || Within (Block, Table, TableBlocks)) return FALSE;

    if (HasSuper (P, G) && Within (Block, First, 1 + Descriptors + P->SuperBlock.unused)) return FALSE;
  }
  return TRUE;
}

STATIC UINT32 ImageBe32 (CONST UINT8 *Bytes) {
  return ((UINT32)Bytes[0] << 24) | ((UINT32)Bytes[1] << 16) |
         ((UINT32)Bytes[2] << 8) | Bytes[3];
}

STATIC VOID ImagePutBe32 (UINT8 *Bytes, UINT32 Value) {
  Bytes[0] = (UINT8)(Value >> 24);
  Bytes[1] = (UINT8)(Value >> 16);
  Bytes[2] = (UINT8)(Value >> 8);
  Bytes[3] = (UINT8)Value;
}

typedef struct {
  UINT64 Block;
  UINT32 Offset;
  UINT32 Sequence;
  UINT32 Flags;
} IMAGE_JOURNAL_ENTRY;

STATIC UINT32 ImageJournalCrc (UINT32 Seed, CONST VOID *Data, UINTN Bytes) {
  return ~CalculateCrc32c (Data, Bytes, ~Seed);
}

STATIC BOOLEAN ImageJournalChecksum (UINT8 *Data, UINTN Bytes, UINTN At, UINT32 Seed) {
  UINT32 Expected = ImageBe32 (Data + At), Actual;
  ImagePutBe32 (Data + At, 0);
  Actual = ImageJournalCrc (Seed, Data, Bytes);
  ImagePutBe32 (Data + At, Expected);
  return Actual == Expected;
}

STATIC EFI_STATUS ImageJournalNext (UINT32 *Position, UINT32 First,
                                    UINT32 Blocks, UINT32 *Visited) {
  if (++*Visited >= Blocks - First) return EFI_VOLUME_CORRUPTED;
  if (++*Position == Blocks) *Position = First;
  return EFI_SUCCESS;
}

STATIC VOID ImageJournalUpdate (IMAGE_JOURNAL_ENTRY *Entries, UINTN *Count,
                               CONST IMAGE_JOURNAL_ENTRY *Entry) {
  UINTN Index;
  for (Index = 0; Index < *Count; Index++)
    if (Entries[Index].Block == Entry->Block) break;
  if (Index == *Count) ++*Count;
  Entries[Index] = *Entry;
}

STATIC EFI_STATUS ImageJournalCheckpointed (EXT4_PARTITION *P, UINT8 *Data,
                                           UINT32 Blocks, UINT64 *Physical,
                                           CONST EXT4_IMAGE_MAP *Map) {
  UINT32 First = ImageBe32 (Data + 20), Position = ImageBe32 (Data + 28);
  UINT32 Sequence = ImageBe32 (Data + 24), Features = ImageBe32 (Data + 40);
  UINT32 Visited = 0, Seed = 0, Transactions = 0;
  UINTN TagBytes, Limit, Index, Count = 0, PendingCount = 0, RevokeCount = 0;
  IMAGE_JOURNAL_ENTRY *Entries = NULL, *Pending = NULL, *Revokes = NULL;
  UINT8 *Home = NULL;
  EFI_STATUS Status = EFI_SUCCESS;
  BOOLEAN Checksums = (Features & 0x18U) != 0;
  BOOLEAN PendingControl = FALSE;

  if (ImageBe32 (Data + 32) != 0) return EFI_NOT_READY;
  if (ImageBe32 (Data + 36) != 0 || ImageBe32 (Data + 44) != 0 ||
      (Features & ~0x1bU) != 0 || (Features & 0x18U) == 0x18U)
    return EFI_UNSUPPORTED;
  if (Checksums) {
    if (Data[80] != 4 || !ImageJournalChecksum (Data, 1024, 252, MAX_UINT32))
      return EFI_VOLUME_CORRUPTED;
    Seed = ImageJournalCrc (MAX_UINT32, Data + 48, 16);
  }
  if (Position == 0) return EFI_SUCCESS;
  if (Position < First || Position >= Blocks) return EFI_VOLUME_CORRUPTED;
  Entries = AllocatePool ((UINTN)Blocks * sizeof (*Entries));
  Pending = AllocatePool ((UINTN)Blocks * sizeof (*Pending));
  Revokes = AllocatePool ((UINTN)Blocks * sizeof (*Revokes));
  Home = AllocatePool (P->BlockSize);
  if (Entries == NULL || Pending == NULL || Revokes == NULL || Home == NULL) {
    Status = EFI_OUT_OF_RESOURCES;
    goto Done;
  }
  TagBytes = (Features & 0x10U) ? 16 : ((Features & 2U) ? 12 : 8) + ((Features & 8U) ? 2 : 0);
  Limit = P->BlockSize - (Checksums ? 4 : 0);
  for (;;) {
    UINT8 *Block = Data + (UINTN)Position * P->BlockSize;
    UINT32 Type;
    if (ImageBe32 (Block) != 0xc03b3998U || ImageBe32 (Block + 8) != Sequence) break;
    Type = ImageBe32 (Block + 4);
    Status = ImageJournalNext (&Position, First, Blocks, &Visited);
    if (EFI_ERROR (Status)) goto Done;
    if (Type == 1) {
      UINTN At = 12;
      BOOLEAN Last = FALSE;
      PendingControl = TRUE;
      if (Checksums && !ImageJournalChecksum (Block, P->BlockSize, P->BlockSize - 4, Seed)) {
        Status = EFI_VOLUME_CORRUPTED;
        goto Done;
      }
      while (At <= Limit && TagBytes <= Limit - At) {
        IMAGE_JOURNAL_ENTRY Entry;
        UINT32 Expected, Actual;
        UINT8 *Payload, SequenceBytes[4];
        Entry.Block = ImageBe32 (Block + At);
        Entry.Flags = ImageBe32 (Block + At + 4);
        if (!(Features & 0x10U)) Entry.Flags &= 0xffffU;
        if (Features & 2U) Entry.Block |= (UINT64)ImageBe32 (Block + At + 8) << 32;
        Expected = (Features & 0x10U) ? ImageBe32 (Block + At + 12) :
                   ((UINT32)Block[At + 4] << 8) | Block[At + 5];
        Entry.Offset = Position;
        Entry.Sequence = Sequence;
        if (Entry.Block >= P->NumberBlocks || (Entry.Flags & ~15U) != 0 ||
            PendingCount == Blocks) {
          Status = EFI_VOLUME_CORRUPTED;
          goto Done;
        }
        At += TagBytes;
        if (!(Entry.Flags & 2U)) {
          if (At > Limit || 16 > Limit - At) { Status = EFI_VOLUME_CORRUPTED; goto Done; }
          At += 16;
        }
        Payload = Data + (UINTN)Position * P->BlockSize;
        if (Checksums) {
          ImagePutBe32 (SequenceBytes, Sequence);
          Actual = ImageJournalCrc (Seed, SequenceBytes, sizeof (SequenceBytes));
          Actual = ImageJournalCrc (Actual, Payload, P->BlockSize);
          if (!(Features & 0x10U)) Actual &= 0xffffU;
          if (Actual != Expected) { Status = EFI_VOLUME_CORRUPTED; goto Done; }
        }
        Pending[PendingCount++] = Entry;
        Status = ImageJournalNext (&Position, First, Blocks, &Visited);
        if (EFI_ERROR (Status)) goto Done;
        if (Entry.Flags & 8U) { Last = TRUE; break; }
      }
      if (!Last) { Status = EFI_VOLUME_CORRUPTED; goto Done; }
    } else if (Type == 5) {
      UINTN At, Bytes = ImageBe32 (Block + 12), Step = (Features & 2U) ? 8 : 4;
      PendingControl = TRUE;
      if (!(Features & 1U) || Bytes < 16 || Bytes > Limit || (Bytes - 16) % Step != 0 ||
          (Checksums && !ImageJournalChecksum (Block, P->BlockSize, P->BlockSize - 4, Seed))) {
        Status = EFI_VOLUME_CORRUPTED;
        goto Done;
      }
      for (At = 16; At < Bytes; At += Step) {
        IMAGE_JOURNAL_ENTRY Entry;
        Entry.Block = ImageBe32 (Block + At);
        if (Step == 8) Entry.Block = (Entry.Block << 32) | ImageBe32 (Block + At + 4);
        Entry.Sequence = Sequence;
        Entry.Offset = 0;
        Entry.Flags = 0;
        if (Entry.Block >= P->NumberBlocks || RevokeCount == Blocks) {
          Status = EFI_VOLUME_CORRUPTED;
          goto Done;
        }
        ImageJournalUpdate (Revokes, &RevokeCount, &Entry);
      }
    } else if (Type == 2) {
      if (Checksums && !ImageJournalChecksum (Block, P->BlockSize, 16, Seed)) {
        Status = EFI_VOLUME_CORRUPTED;
        goto Done;
      }
      for (Index = 0; Index < PendingCount; Index++)
        ImageJournalUpdate (Entries, &Count, &Pending[Index]);
      PendingCount = 0;
      PendingControl = FALSE;
      Sequence++;
      Transactions++;
    } else {
      DEBUG ((EFI_D_ERROR, "SFB: unknown journal type=%u\n", Type));
      Status = EFI_UNSUPPORTED;
      goto Done;
    }
  }
  if (PendingControl || Transactions == 0) { Status = EFI_NOT_READY; goto Done; }
  for (Index = 0; Index < Count; Index++) {
    IMAGE_JOURNAL_ENTRY *Entry = &Entries[Index];
    UINT8 *Payload = Data + (UINTN)Entry->Offset * P->BlockSize;
    UINTN Other;
    BOOLEAN Revoked = FALSE;
    for (Other = 0; Other < RevokeCount; Other++) {
      if (Revokes[Other].Block == Entry->Block &&
          (UINT32)(Revokes[Other].Sequence - Entry->Sequence) < 0x80000000U) Revoked = TRUE;
    }
    if (Revoked) continue;
    for (Other = 0; Other < Blocks; Other++) {
      if (Physical[Other] == Entry->Block) { Status = EFI_VOLUME_CORRUPTED; goto Done; }
    }
    for (Other = 0; Other < Map->Count; Other++) {
      CONST EXT4_IMAGE_RANGE *Range = &Map->Ranges[Other];
      if (Within (Entry->Block * P->BlockSize, Range->Physical, Range->Bytes)) {
        Status = EFI_NOT_READY;
        goto Done;
      }
    }
    Status = Ext4ReadBlocks (P, Home, 1, Entry->Block);
    if (EFI_ERROR (Status)) goto Done;
    if (Entry->Flags & 1U) {
      if (ImageBe32 (Home) != 0xc03b3998U ||
          CompareMem (Home + 4, Payload + 4, P->BlockSize - 4) != 0) Status = EFI_NOT_READY;
    } else if (CompareMem (Home, Payload, P->BlockSize) != 0) Status = EFI_NOT_READY;
    if (EFI_ERROR (Status)) goto Done;
  }
  DEBUG ((EFI_D_INFO, "SFB: journal checkpoint verified transactions=%u blocks=%u\n",
          Transactions, (UINT32)Count));
Done:
  if (Home != NULL) FreePool (Home);
  if (Revokes != NULL) FreePool (Revokes);
  if (Pending != NULL) FreePool (Pending);
  if (Entries != NULL) FreePool (Entries);
  return Status;
}

STATIC EFI_STATUS ImageJournalReady (EXT4_PARTITION *P, CONST EXT4_IMAGE_MAP *Map) {
  EXT4_FILE Journal;
  EXT4_EXTENT Extent;
  UINT8 *Data = NULL, *Header = NULL;
  UINT64 *Physical = NULL, Blocks, Logical, Block;
  UINTN Index;
  EFI_STATUS Status;
  BOOLEAN Initialized = FALSE;

  if (!(P->FeaturesIncompat & EXT4_FEATURE_INCOMPAT_RECOVER)) return EFI_SUCCESS;
  if (!(P->FeaturesCompat & EXT3_FEATURE_COMPAT_HAS_JOURNAL) ||
      P->SuperBlock.s_journal_dev != 0 || P->SuperBlock.s_journal_inum == 0)
    return EFI_UNSUPPORTED;
  ZeroMem (&Journal, sizeof (Journal));
  Journal.Partition = P;
  Journal.InodeNum = P->SuperBlock.s_journal_inum;
  Status = Ext4ReadInode (P, Journal.InodeNum, &Journal.Inode);
  if (EFI_ERROR (Status)) return Status;
  Blocks = Ext4InodeSize (Journal.Inode) / P->BlockSize;
  if (!Ext4FileIsReg (&Journal) || !(Journal.Inode->i_flags & EXT4_EXTENTS_FL) ||
      Ext4InodeSize (Journal.Inode) % P->BlockSize != 0 || Blocks < 2 ||
      Ext4InodeSize (Journal.Inode) > 32U * 1024U * 1024U) {
    Status = EFI_VOLUME_CORRUPTED;
    goto Done;
  }
  Status = Ext4InitExtentsMap (&Journal);
  if (EFI_ERROR (Status)) goto Done;
  Initialized = TRUE;
  Status = Ext4GetExtent (P, &Journal, 0, &Extent);
  if (EFI_ERROR (Status)) goto Done;
  Block = ((UINT64)Extent.ee_start_hi << 32) | Extent.ee_start_lo;
  if (Extent.ee_block != 0 || Extent.ee_len == 0 || Extent.ee_len > 32768 || !DataBlock (P, Block)) {
    Status = EFI_VOLUME_CORRUPTED;
    goto Done;
  }
  Header = AllocatePool (P->BlockSize);
  if (Header == NULL) { Status = EFI_OUT_OF_RESOURCES; goto Done; }
  Status = Ext4ReadBlocks (P, Header, 1, Block);
  if (EFI_ERROR (Status)) goto Done;
  if (ImageBe32 (Header) != 0xc03b3998U || ImageBe32 (Header + 4) != 4 ||
      ImageBe32 (Header + 12) != P->BlockSize || ImageBe32 (Header + 16) != Blocks ||
      ImageBe32 (Header + 20) == 0 || ImageBe32 (Header + 20) >= Blocks ||
      CompareMem (Header + 48, P->SuperBlock.s_uuid, 16) != 0) {
    Status = EFI_VOLUME_CORRUPTED;
    goto Done;
  }
  if (ImageBe32 (Header + 28) == 0) {
    Status = ImageJournalCheckpointed (P, Header, (UINT32)Blocks, NULL, Map);
    goto Done;
  }
  Data = AllocatePool ((UINTN)Blocks * P->BlockSize);
  Physical = AllocatePool ((UINTN)Blocks * sizeof (*Physical));
  if (Data == NULL || Physical == NULL) { Status = EFI_OUT_OF_RESOURCES; goto Done; }
  for (Logical = 0; Logical < Blocks;) {
    UINT64 Length, Start;
    Status = Ext4GetExtent (P, &Journal, Logical, &Extent);
    if (EFI_ERROR (Status)) goto Done;
    Start = ((UINT64)Extent.ee_start_hi << 32) | Extent.ee_start_lo;
    Length = Extent.ee_len;
    if (Extent.ee_block > Logical || Length == 0 || Length > 32768 ||
        Logical - Extent.ee_block >= Length) { Status = EFI_VOLUME_CORRUPTED; goto Done; }
    Start += Logical - Extent.ee_block;
    Length -= Logical - Extent.ee_block;
    if (Length > Blocks - Logical) Length = Blocks - Logical;
    for (Index = 0; Index < Length; Index++) {
      UINTN Old;
      if (!DataBlock (P, Start + Index)) { Status = EFI_VOLUME_CORRUPTED; goto Done; }
      for (Old = 0; Old < Map->Count; Old++) {
        if (Within ((Start + Index) * P->BlockSize, Map->Ranges[Old].Physical,
                    Map->Ranges[Old].Bytes)) { Status = EFI_VOLUME_CORRUPTED; goto Done; }
      }
      for (Old = 0; Old < Logical; Old++) {
        if (Physical[Old] == Start + Index) { Status = EFI_VOLUME_CORRUPTED; goto Done; }
      }
      Physical[Logical + Index] = Start + Index;
    }
    Status = Ext4ReadBlocks (P, Data + (UINTN)Logical * P->BlockSize, (UINTN)Length, Start);
    if (EFI_ERROR (Status)) goto Done;
    Logical += Length;
  }
  if (CompareMem (Data, Header, P->BlockSize) != 0) { Status = EFI_MEDIA_CHANGED; goto Done; }
  Status = ImageJournalCheckpointed (P, Data, (UINT32)Blocks, Physical, Map);
  if (!EFI_ERROR (Status)) {
    Status = Ext4ReadBlocks (P, Header, 1, Block);
    if (!EFI_ERROR (Status) && CompareMem (Data, Header, P->BlockSize) != 0) Status = EFI_MEDIA_CHANGED;
  }
Done:
  if (Physical != NULL) FreePool (Physical);
  if (Data != NULL) FreePool (Data);
  if (Header != NULL) FreePool (Header);
  if (Initialized) Ext4FreeExtentsMap (&Journal);
  FreePool (Journal.Inode);
  return Status;
}

STATIC EFI_STATUS Walk (MAP_CONTEXT *C, EXT4_EXTENT_HEADER *H, UINTN Capacity, UINTN Depth) {
  EXT4_PARTITION *P = C->File->Partition;
  UINTN I, J;
  if (Depth > 5 || H->eh_magic != EXT4_EXTENT_HEADER_MAGIC || H->eh_depth != Depth ||
      H->eh_entries == 0 || H->eh_entries > H->eh_max ||
      H->eh_max > (Capacity - sizeof (*H)) / sizeof (EXT4_EXTENT)) return EFI_VOLUME_CORRUPTED;
  for (I = 0; I < H->eh_entries; I++) {
    if (Depth != 0) {
      EXT4_EXTENT_INDEX *X = (EXT4_EXTENT_INDEX *)(H + 1) + I;
      UINT64 Block = ((UINT64)X->ei_leaf_hi << 32) | X->ei_leaf_lo;
      EXT4_EXTENT_HEADER *Child;
      EFI_STATUS Status;
      if (X->ei_block != C->Logical || X->ei_unused != 0 || !DataBlock (P, Block) ||
          C->NodeCount == MAX_MAP_NODES) return EFI_VOLUME_CORRUPTED;
      for (J = 0; J < C->NodeCount; J++) if (C->Nodes[J] == Block) return EFI_VOLUME_CORRUPTED;
      C->Nodes[C->NodeCount++] = Block;
      Child = AllocatePool (P->BlockSize);
      if (Child == NULL) return EFI_OUT_OF_RESOURCES;
      Status = Ext4ReadBlocks (P, Child, 1, Block);

      if (!EFI_ERROR (Status) &&
          (Child->eh_max > (P->BlockSize - sizeof (*Child) - sizeof (UINT32)) / sizeof (EXT4_EXTENT) ||
           !Ext4CheckExtentChecksum (Child, C->File))) Status = EFI_VOLUME_CORRUPTED;
      if (!EFI_ERROR (Status)) Status = Walk (C, Child, P->BlockSize - sizeof (UINT32), Depth - 1);
      FreePool (Child);
      if (EFI_ERROR (Status)) return Status;
    } else {
      EXT4_EXTENT *E = (EXT4_EXTENT *)(H + 1) + I;
      UINT64 Physical = ((UINT64)E->ee_start_hi << 32) | E->ee_start_lo;
      UINT64 Length = E->ee_len;
      EXT4_IMAGE_RANGE *R;
      if (E->ee_block != C->Logical || Length == 0 || Length > 32768 ||
          Length > C->Map->Bytes / P->BlockSize - C->Logical ||
          Physical >= P->NumberBlocks || Length > P->NumberBlocks - Physical ||
          C->Map->Count == EXT4_IMAGE_MAX_EXTENTS) return EFI_VOLUME_CORRUPTED;
      for (J = 0; J < Length; J++) if (!DataBlock (P, Physical + J)) return EFI_VOLUME_CORRUPTED;
      for (J = 0; J < C->Map->Count; J++) {
        EXT4_IMAGE_RANGE *Old = &C->Map->Ranges[J];
        if (Physical * P->BlockSize < Old->Physical + Old->Bytes &&
            Old->Physical < (Physical + Length) * P->BlockSize) return EFI_VOLUME_CORRUPTED;
      }
      R = &C->Map->Ranges[C->Map->Count++];
      R->Logical = C->Logical * P->BlockSize;
      R->Physical = Physical * P->BlockSize;
      R->Bytes = Length * P->BlockSize;
      C->Logical += Length;
    }
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS CheckAllocation (MAP_CONTEXT *C) {
  EXT4_PARTITION *P = C->File->Partition;
  UINT8 *Bitmap = AllocatePool (P->BlockSize);
  UINT64 G;
  EFI_STATUS Status = EFI_SUCCESS;
  if (Bitmap == NULL) return EFI_OUT_OF_RESOURCES;
  for (G = 0; G < P->NumberBlockGroups && !EFI_ERROR (Status); G++) {
    EXT4_BLOCK_GROUP_DESC Copy;
    EXT4_BLOCK_GROUP_DESC *D = &Copy;
    ZeroMem (&Copy, sizeof (Copy));
    CopyMem (&Copy, Ext4GetBlockGroupDesc (P, (UINT32)G), P->DescSize);
    UINT64 First = P->SuperBlock.s_first_data_block + G * P->SuperBlock.s_blocks_per_group;
    UINT64 End = First + P->SuperBlock.s_blocks_per_group;
    UINTN I;
    BOOLEAN Needed = FALSE;
    if (!Ext4VerifyBlockGroupDescChecksum (P, D, (UINT32)G)) { Status = EFI_VOLUME_CORRUPTED; break; }
    for (I = 0; I < C->Map->Count; I++) {
      EXT4_IMAGE_RANGE *R = &C->Map->Ranges[I];
      if (R->Physical / P->BlockSize < End && (R->Physical + R->Bytes) / P->BlockSize > First)
        Needed = TRUE;
    }
    for (I = 0; I < C->NodeCount; I++) if (Within (C->Nodes[I], First, End - First)) Needed = TRUE;
    if (!Needed) continue;
    if (D->bg_flags & 2) { Status = EFI_VOLUME_CORRUPTED; break; }
    Status = Ext4ReadBlocks (P, Bitmap, 1, Ext4MakeBlockNumberFromHalfs (P, D->bg_block_bitmap_lo, D->bg_block_bitmap_hi));
    if (EFI_ERROR (Status)) break;
    if (P->FeaturesRoCompat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) {
      UINT32 Expected = D->bg_block_bitmap_csum_lo;
      UINT32 Actual = CalculateCrc32c (Bitmap, P->SuperBlock.s_blocks_per_group / 8, P->InitialSeed);
      if (P->DescSize >= 64) Expected |= (UINT32)D->bg_block_bitmap_csum_hi << 16;
      else Actual &= 0xffff;
      if (Expected != Actual) { Status = EFI_VOLUME_CORRUPTED; break; }
    }
    for (I = 0; I < C->Map->Count && !EFI_ERROR (Status); I++) {
      EXT4_IMAGE_RANGE *R = &C->Map->Ranges[I];
      UINT64 Start = R->Physical / P->BlockSize;
      UINT64 Stop = (R->Physical + R->Bytes) / P->BlockSize;
      UINT64 B;
      if (Start < First) Start = First;
      if (Stop > End) Stop = End;
      for (B = Start; B < Stop; B++)
        if (!(Bitmap[(B - First) / 8] & (1U << ((B - First) % 8)))) { Status = EFI_VOLUME_CORRUPTED; break; }
    }
    for (I = 0; I < C->NodeCount; I++) {
      UINT64 B = C->Nodes[I];
      if (Within (B, First, End - First) && !(Bitmap[(B - First) / 8] & (1U << ((B - First) % 8))))
        Status = EFI_VOLUME_CORRUPTED;
    }
  }
  FreePool (Bitmap);
  return Status;
}

STATIC CONST CHAR16 *mImageMapStage;

CONST CHAR16 *Ext4ImageMapStage (VOID) {
  return mImageMapStage;
}

EFI_STATUS Ext4MapImage (EFI_FILE_PROTOCOL *Protocol, EXT4_IMAGE_MAP **Out) {
  EXT4_FILE *File;
  EXT4_PARTITION *P;
  MAP_CONTEXT *C;
  EXT4_INODE *Fresh = NULL;
  EXT4_SUPERBLOCK FreshSuper;
  EFI_STATUS Status;
  UINTN I, J;
  UINT32 OriginalMediaId;
  UINT64 DeviceBytes;
  UINT32 AllowedRo = EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER | EXT4_FEATURE_RO_COMPAT_LARGE_FILE |
                     EXT4_FEATURE_RO_COMPAT_HUGE_FILE | EXT4_FEATURE_RO_COMPAT_GDT_CSUM |
                     EXT4_FEATURE_RO_COMPAT_DIR_NLINK | EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE |
                     EXT4_FEATURE_RO_COMPAT_METADATA_CSUM;
  UINT32 AllowedCompat = EXT3_FEATURE_COMPAT_HAS_JOURNAL | EXT4_FEATURE_COMPAT_EXT_ATTR |
                         EXT4_FEATURE_COMPAT_RESIZE_INO | EXT4_FEATURE_COMPAT_DIR_INDEX | SPARSE_SUPER2;
  UINT32 AllowedIncompat = EXT4_FEATURE_INCOMPAT_RECOVER | EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS |
                          EXT4_FEATURE_INCOMPAT_64BIT | EXT4_FEATURE_INCOMPAT_FLEX_BG;
  mImageMapStage = L"settings.fat: file protocol";
  if (Out == NULL) return EFI_INVALID_PARAMETER;
  *Out = NULL;
  if (Protocol == NULL || Protocol->Read != Ext4ReadFile) {
    DEBUG ((EFI_D_ERROR, "SFB: MARK image-map reason=foreign-file-protocol read=%p expected=%p\n",
            Protocol == NULL ? NULL : Protocol->Read, Ext4ReadFile));
    return EFI_UNSUPPORTED;
  }
  File = (EXT4_FILE *)Protocol;
  P = File->Partition;
  mImageMapStage = L"settings.fat: media";
  if (P == NULL || P->Unmounting || P->BlockIo == NULL || P->BlockIo->Media == NULL ||
      P->BlockIo->Media->ReadOnly || !P->BlockIo->Media->MediaPresent) return EFI_NOT_READY;
  mImageMapStage = L"settings.fat: geometry";
  OriginalMediaId = P->BlockIo->Media->MediaId;
  if (P->BlockIo->Media->BlockSize == 0 || P->BlockIo->Media->LastBlock == MAX_UINT64 ||
      P->BlockIo->Media->LastBlock + 1 > MAX_UINT64 / P->BlockIo->Media->BlockSize) return EFI_VOLUME_CORRUPTED;
  DeviceBytes = (P->BlockIo->Media->LastBlock + 1) * P->BlockIo->Media->BlockSize;
  if (P->BlockSize < 1024 || P->BlockSize > 65536 || (P->BlockSize & (P->BlockSize - 1)) != 0 ||
      P->NumberBlocks > MAX_UINT64 / P->BlockSize || P->NumberBlockGroups == 0 ||
      P->NumberBlockGroups > MAX_MAP_GROUPS || P->BlockGroups == NULL ||
      (P->DescSize != 32 && P->DescSize != 64) ||
      ((P->FeaturesIncompat & EXT4_FEATURE_INCOMPAT_64BIT) && P->DescSize != 64) ||
      P->NumberBlocks > DeviceBytes / P->BlockSize ||
      P->SuperBlock.s_first_data_block >= P->NumberBlocks || P->SuperBlock.s_blocks_per_group == 0 || P->SuperBlock.s_blocks_per_group % 8 != 0 ||
      P->SuperBlock.s_blocks_per_group > P->BlockSize * 8) {
    DEBUG ((EFI_D_ERROR, "SFB: MARK image-map reason=geometry block=%u groups=%Lu descriptor=%u\n",
            P->BlockSize, P->NumberBlockGroups, P->DescSize));
    return EFI_UNSUPPORTED;
  }

  if (P->FeaturesIncompat & ~AllowedIncompat ||
      P->FeaturesRoCompat & ~AllowedRo || P->FeaturesCompat & ~AllowedCompat) {
    DEBUG ((EFI_D_ERROR, "SFB: MARK image-map reason=features incompat=%x ro=%x compat=%x\n",
            P->FeaturesIncompat, P->FeaturesRoCompat, P->FeaturesCompat));
    return EFI_UNSUPPORTED;
  }
  if (P->SuperBlock.s_state != EXT4_FS_STATE_UNMOUNTED || P->SuperBlock.s_last_orphan != 0) {
    DEBUG ((EFI_D_ERROR, "SFB: MARK image-map reason=filesystem-state state=%x orphan=%u\n",
            P->SuperBlock.s_state, P->SuperBlock.s_last_orphan));
    return EFI_UNSUPPORTED;
  }
  if (P->NumberBlockGroups != (P->NumberBlocks - P->SuperBlock.s_first_data_block - 1) /
      P->SuperBlock.s_blocks_per_group + 1) return EFI_VOLUME_CORRUPTED;
  mImageMapStage = L"settings.fat: metadata";
  Status = Ext4ReadDiskIo (P, &FreshSuper, sizeof (FreshSuper), EXT4_SUPERBLOCK_OFFSET);
  if (EFI_ERROR (Status)) return Status;
  if (CompareMem (&FreshSuper, &P->SuperBlock, sizeof (FreshSuper)) != 0) return EFI_MEDIA_CHANGED;
  Status = Ext4ReadInode (P, File->InodeNum, &Fresh);
  if (EFI_ERROR (Status)) return Status;
  if (CompareMem (Fresh, File->Inode, P->InodeSize) != 0 || !Ext4FileIsReg (File) ||
      !(File->Inode->i_flags & EXT4_EXTENTS_FL) || File->Inode->i_links != 1 ||
      !Ext4ImageSizeValid (Ext4InodeSize (File->Inode))) {
    FreePool (Fresh);
    return EFI_VOLUME_CORRUPTED;
  }
  FreePool (Fresh);

  if (File->Inode->i_flags & (EXT4_COMPR_FL | EXT4_COMPRBLK_FL | EXT4_ECOMPR_FL |
       EXT4_IMMUTABLE_FL | EXT4_APPEND_FL | EXT4_JOURNAL_DATA_FL | EXT4_VERITY_FL |
       0x10000000U)) return EFI_UNSUPPORTED;
  C = AllocateZeroPool (sizeof (*C));
  if (C == NULL) return EFI_OUT_OF_RESOURCES;
  C->Map = AllocateZeroPool (sizeof (*C->Map));
  if (C->Map == NULL) { FreePool (C); return EFI_OUT_OF_RESOURCES; }
  C->File = File;
  C->Map->Bytes = Ext4InodeSize (File->Inode);
  mImageMapStage = L"settings.fat: extents";
  Status = Walk (C, (EXT4_EXTENT_HEADER *)File->Inode->i_data, sizeof (File->Inode->i_data),
                 ((EXT4_EXTENT_HEADER *)File->Inode->i_data)->eh_depth);
  if (!EFI_ERROR (Status) && C->Logical != C->Map->Bytes / P->BlockSize) Status = EFI_VOLUME_CORRUPTED;

  for (I = 0; !EFI_ERROR (Status) && I < C->Map->Count; I++)
    for (J = 0; J < C->NodeCount; J++)
      if (Within (C->Nodes[J] * P->BlockSize, C->Map->Ranges[I].Physical, C->Map->Ranges[I].Bytes))
        Status = EFI_VOLUME_CORRUPTED;
  if (!EFI_ERROR (Status)) {
    mImageMapStage = L"settings.fat: allocation";
    Status = CheckAllocation (C);
  }
  if (!EFI_ERROR (Status)) {
    mImageMapStage = L"settings.fat: journal";
    Status = ImageJournalReady (P, C->Map);
  }
  if (P->BlockIo->Media->MediaId != OriginalMediaId || !P->BlockIo->Media->MediaPresent) Status = EFI_MEDIA_CHANGED;
  if (EFI_ERROR (Status)) FreePool (C->Map);
  else {
    C->Map->Parent = P->BlockIo;
    C->Map->MediaId = OriginalMediaId;
    CopyMem (C->Map->Identity, P->SuperBlock.s_uuid, 16);
    for (I = 0; I < 4; I++) {
      C->Map->Identity[16 + I] = (UINT8)(File->InodeNum >> (I * 8));
      C->Map->Identity[20 + I] = (UINT8)(File->Inode->i_generation >> (I * 8));
    }
    *Out = C->Map;
    mImageMapStage = NULL;
  }
  FreePool (C);
  return Status;
}
