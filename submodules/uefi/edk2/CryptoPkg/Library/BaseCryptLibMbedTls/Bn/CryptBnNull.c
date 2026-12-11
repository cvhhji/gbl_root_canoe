/** @file
  Big number API implementation based on MbedTLS

  Copyright (c) 2023, Intel Corporation. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Library/BaseCryptLib.h>
#include <Library/DebugLib.h>






VOID *
EFIAPI
BigNumInit (
  VOID
  )
{
  ASSERT (FALSE);
  return NULL;
}









VOID *
EFIAPI
BigNumFromBin (
  IN CONST UINT8  *Buf,
  IN UINTN        Len
  )
{
  ASSERT (FALSE);
  return NULL;
}










INTN
EFIAPI
BigNumToBin (
  IN CONST VOID  *Bn,
  OUT UINT8      *Buf
  )
{
  ASSERT (FALSE);
  return -1;
}







VOID
EFIAPI
BigNumFree (
  IN VOID     *Bn,
  IN BOOLEAN  Clear
  )
{
  ASSERT (FALSE);
}













BOOLEAN
EFIAPI
BigNumAdd (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}













BOOLEAN
EFIAPI
BigNumSub (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}













BOOLEAN
EFIAPI
BigNumMul (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}













BOOLEAN
EFIAPI
BigNumMod (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}














BOOLEAN
EFIAPI
BigNumExpMod (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnP,
  IN CONST VOID  *BnM,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}













BOOLEAN
EFIAPI
BigNumInverseMod (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnM,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}













BOOLEAN
EFIAPI
BigNumDiv (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}














BOOLEAN
EFIAPI
BigNumDiv2 (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  OUT VOID       *BnResQ,
  OUT VOID       *BnResR
  )
{
  ASSERT (FALSE);
  return FALSE;
}














BOOLEAN
EFIAPI
BigNumMulMod (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  IN CONST VOID  *BnM,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}











BOOLEAN
EFIAPI
BigNumGcd (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}











INTN
EFIAPI
BigNumCmp (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB
  )
{
  ASSERT (FALSE);
  return 0;
}








UINTN
EFIAPI
BigNumBits (
  IN CONST VOID  *Bn
  )
{
  ASSERT (FALSE);
  return 0;
}








UINTN
EFIAPI
BigNumBytes (
  IN CONST VOID  *Bn
  )
{
  ASSERT (FALSE);
  return 0;
}










BOOLEAN
EFIAPI
BigNumIsWord (
  IN CONST VOID  *Bn,
  IN UINTN       Num
  )
{
  ASSERT (FALSE);
  return FALSE;
}









BOOLEAN
EFIAPI
BigNumIsOdd (
  IN CONST VOID  *Bn
  )
{
  ASSERT (FALSE);
  return FALSE;
}










VOID *
EFIAPI
BigNumCopy (
  OUT VOID       *BnDst,
  IN CONST VOID  *BnSrc
  )
{
  ASSERT (FALSE);
  return NULL;
}







CONST VOID *
EFIAPI
BigNumValueOne (
  VOID
  )
{
  ASSERT (FALSE);
  return NULL;
}













BOOLEAN
EFIAPI
BigNumRShift (
  IN CONST VOID  *Bn,
  IN UINTN       N,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}








VOID
EFIAPI
BigNumConstTime (
  IN VOID  *Bn
  )
{
  ASSERT (FALSE);
}













BOOLEAN
EFIAPI
BigNumSqrMod (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnM,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}








VOID *
EFIAPI
BigNumNewContext (
  VOID
  )
{
  ASSERT (FALSE);
  return NULL;
}






VOID
EFIAPI
BigNumContextFree (
  IN VOID  *BnCtx
  )
{
  ASSERT (FALSE);
}







VOID
EFIAPI
BigNumContextStart (
  IN VOID  *BnCtx
  )
{
  ASSERT (FALSE);
}






VOID
EFIAPI
BigNumContextEnd (
  IN VOID  *BnCtx
  )
{
  ASSERT (FALSE);
}








VOID *
EFIAPI
BigNumContextGet (
  IN VOID  *BnCtx
  )
{
  ASSERT (FALSE);
  return NULL;
}










BOOLEAN
EFIAPI
BigNumSetUint (
  IN VOID   *Bn,
  IN UINTN  Val
  )
{
  ASSERT (FALSE);
  return FALSE;
}












BOOLEAN
EFIAPI
BigNumAddMod (
  IN CONST VOID  *BnA,
  IN CONST VOID  *BnB,
  IN CONST VOID  *BnM,
  OUT VOID       *BnRes
  )
{
  ASSERT (FALSE);
  return FALSE;
}
