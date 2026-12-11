/**
  @file Superblock managing routines

  Copyright (c) 2021 Pedro Falcato All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include "Ext4Dxe.h"

STATIC CONST UINT32  gSupportedCompatFeat = EXT4_FEATURE_COMPAT_EXT_ATTR;

STATIC CONST UINT32  gSupportedRoCompatFeat =
  EXT4_FEATURE_RO_COMPAT_DIR_NLINK | EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE |
  EXT4_FEATURE_RO_COMPAT_HUGE_FILE | EXT4_FEATURE_RO_COMPAT_LARGE_FILE |
  EXT4_FEATURE_RO_COMPAT_GDT_CSUM | EXT4_FEATURE_RO_COMPAT_METADATA_CSUM | EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER;

STATIC CONST UINT32  gSupportedIncompatFeat =
  EXT4_FEATURE_INCOMPAT_64BIT | EXT4_FEATURE_INCOMPAT_DIRDATA |
  EXT4_FEATURE_INCOMPAT_FLEX_BG | EXT4_FEATURE_INCOMPAT_FILETYPE |
  EXT4_FEATURE_INCOMPAT_EXTENTS | EXT4_FEATURE_INCOMPAT_LARGEDIR |
  EXT4_FEATURE_INCOMPAT_MMP | EXT4_FEATURE_INCOMPAT_RECOVER;











BOOLEAN
Ext4SuperblockValidate (
  EXT4_SUPERBLOCK *sb
  )
{
  if(sb->s_magic != EXT4_SIGNATURE) {
    return FALSE;
  }


  if(sb->s_rev_level != EXT4_DYNAMIC_REV && sb->s_rev_level != EXT4_GOOD_OLD_REV) {
    return FALSE;
  }



  if((sb->s_state & EXT4_FS_STATE_UNMOUNTED) == 0) {
    return FALSE;
  }

  return TRUE;
}

STATIC UINT32
Ext4CalculateSuperblockChecksum (
  EXT4_PARTITION *Partition, CONST EXT4_SUPERBLOCK *sb
  )
{


  UINT32  Checksum = Ext4CalculateChecksum (
                       Partition,
                       sb,
                       OFFSET_OF (EXT4_SUPERBLOCK, s_checksum),
                       ~0U
                       );

  return Checksum;
}

STATIC BOOLEAN
Ext4VerifySuperblockChecksum (
  EXT4_PARTITION *Partition, CONST EXT4_SUPERBLOCK *sb
  )
{
  if(!Ext4HasMetadataCsum (Partition)) {
    return TRUE;
  }

  return sb->s_checksum == Ext4CalculateSuperblockChecksum (Partition, sb);
}








EFI_STATUS
Ext4OpenSuperblock (
  OUT EXT4_PARTITION *Partition
  )
{
  UINT32           Index;
  EFI_STATUS       Status;
  EXT4_SUPERBLOCK  *Sb;
  UINT32  NrBlocksRem;
  UINTN   NrBlocks;
  UINT32  UnsupportedRoCompat;

  Status = Ext4ReadDiskIo (
             Partition,
             &Partition->SuperBlock,
             sizeof (EXT4_SUPERBLOCK),
             EXT4_SUPERBLOCK_OFFSET
             );

  if (EFI_ERROR (Status)) {
    return Status;
  }

  Sb = &Partition->SuperBlock;

  if (!Ext4SuperblockValidate (Sb)) {
    return EFI_VOLUME_CORRUPTED;
  }

  if (Sb->s_rev_level == EXT4_DYNAMIC_REV) {
    Partition->FeaturesCompat   = Sb->s_feature_compat;
    Partition->FeaturesIncompat = Sb->s_feature_incompat;
    Partition->FeaturesRoCompat = Sb->s_feature_ro_compat;
    Partition->InodeSize = Sb->s_inode_size;
  } else {

    Partition->FeaturesCompat = Partition->FeaturesIncompat = Partition->FeaturesRoCompat = 0;
    Partition->InodeSize = EXT4_GOOD_OLD_INODE_SIZE;
  }





  if (Partition->FeaturesIncompat & ~gSupportedIncompatFeat) {
    DEBUG ((EFI_D_INFO, "[Ext4] Unsupported %lx\n", Partition->FeaturesIncompat & ~gSupportedIncompatFeat));
    return EFI_UNSUPPORTED;
  }


  if ((Partition->FeaturesIncompat & EXT4_FEATURE_INCOMPAT_EXTENTS) == 0) {
    return EFI_UNSUPPORTED;
  }


  if (Partition->FeaturesCompat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM &&
      Sb->s_checksum_type != EXT4_CHECKSUM_CRC32C) {
    return EFI_UNSUPPORTED;
  }

  if (Partition->FeaturesIncompat & EXT4_FEATURE_INCOMPAT_CSUM_SEED) {
    Partition->InitialSeed = Sb->s_checksum_seed;
  } else {
    Partition->InitialSeed = Ext4CalculateChecksum (Partition, Sb->s_uuid, 16, ~0U);
  }

  UnsupportedRoCompat = Partition->FeaturesRoCompat & ~gSupportedRoCompatFeat;

  if (UnsupportedRoCompat != 0) {
    DEBUG ((EFI_D_INFO, "[Ext4] Unsupported ro compat %x\n", UnsupportedRoCompat));
    Partition->ReadOnly = TRUE;
  }

  (VOID)gSupportedCompatFeat;

  DEBUG ((EFI_D_INFO, "Read only = %u\n", Partition->ReadOnly));

  Partition->BlockSize = 1024 << Sb->s_log_block_size;


  if(Sb->s_blocks_per_group != 8 * Partition->BlockSize) {
    return EFI_UNSUPPORTED;
  }

  Partition->NumberBlocks = Ext4MakeBlockNumberFromHalfs (Partition, Sb->s_blocks_count, Sb->s_blocks_count_hi);








  Partition->NumberBlockGroups = DivU64x32 (
                                   Partition->NumberBlocks + Sb->s_blocks_per_group - 1,
                                   Sb->s_blocks_per_group
                                   );

  DEBUG ((
    EFI_D_INFO,
    "[ext4] Number of blocks = %lu\n[ext4] Number of block groups: %lu\n",
    Partition->NumberBlocks,
    Partition->NumberBlockGroups
    ));

  if (Ext4Is64Bit (Partition)) {
    Partition->DescSize = Sb->s_desc_size;
  } else {
    Partition->DescSize = EXT4_OLD_BLOCK_DESC_SIZE;
  }

  if (Partition->DescSize < EXT4_64BIT_BLOCK_DESC_SIZE && Ext4Is64Bit (Partition)) {

    return EFI_VOLUME_CORRUPTED;
  }

  if (!Ext4VerifySuperblockChecksum (Partition, Sb)) {
    DEBUG ((EFI_D_ERROR, "[ext4] Bad superblock checksum %lx\n", Ext4CalculateSuperblockChecksum (Partition, Sb)));
    return EFI_VOLUME_CORRUPTED;
  }

  NrBlocks = (UINTN)DivU64x32Remainder (
                              Partition->NumberBlockGroups * Partition->DescSize,
                              Partition->BlockSize,
                              &NrBlocksRem
                              );

  if(NrBlocksRem != 0) {
    NrBlocks++;
  }

  Partition->BlockGroups = Ext4AllocAndReadBlocks (Partition, NrBlocks, Partition->BlockSize == 1024 ? 2 : 1);

  if (!Partition->BlockGroups) {
    return EFI_OUT_OF_RESOURCES;
  }

  for (Index = 0; Index < Partition->NumberBlockGroups; Index++) {
    EXT4_BLOCK_GROUP_DESC  *Desc;

    Desc = Ext4GetBlockGroupDesc (Partition, Index);
    if (!Ext4VerifyBlockGroupDescChecksum (Partition, Desc, Index)) {
      DEBUG ((EFI_D_INFO, "[ext4] Block group descriptor %u has an invalid checksum\n", Index));
      return EFI_VOLUME_CORRUPTED;
    }
  }


  Status = Ext4OpenVolume (&Partition->Interface, (EFI_FILE_PROTOCOL **)&Partition->Root);

  DEBUG ((EFI_D_INFO, "[ext4] Root File %p\n", Partition->Root));
  return Status;
}










UINT32
Ext4CalculateChecksum (
  IN CONST EXT4_PARTITION *Partition, IN CONST VOID *Buffer, IN UINTN Length,
  IN UINT32 InitialValue
  )
{
  if(!Ext4HasMetadataCsum (Partition)) {
    return 0;
  }

  switch(Partition->SuperBlock.s_checksum_type) {
    case EXT4_CHECKSUM_CRC32C:

      return ~CalculateCrc32c(Buffer, Length, ~InitialValue);
    default:
      UNREACHABLE ();
      return 0;
  }
}
