/** @file
  PKCS7 Encryption implementation over mbedtls

  Copyright (c) 2026, Microsoft Corporation. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "CryptPkcs7Internal.h"
#include <mbedtls/cipher.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/asn1.h>
#include <mbedtls/asn1write.h>
#include <mbedtls/oid.h>
#include <mbedtls/x509_crt.h>

#ifndef USE_OAEP



#define USE_OAEP  0
#endif

#define PKCS7_MAX_RECIPIENT_COUNT  256





















STATIC
INT32
WriteEnvelopedDataKeyTransRecipientInfo (
  UINT8             **Ptr,
  UINT8             *Start,
  mbedtls_x509_crt  *Cert,
  UINT8             *EncryptedKey,
  UINTN             EncryptedKeyLen
  )
{
  INT32   Ret;
  UINT32  DerLen;
  UINT32  IssuerSerialLen;

  DerLen = 0;




  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_octet_string (Ptr, Start, EncryptedKey, EncryptedKeyLen)
    );

 #if USE_OAEP










  {
    UINT32  OaepParamsLen;
    UINT32  TmpLen;

    OaepParamsLen = 0;




    TmpLen = 0;


    EDKII_ASN1_CHK_ADD (TmpLen, mbedtls_asn1_write_null (Ptr, Start));
    EDKII_ASN1_CHK_ADD (
      TmpLen,
      mbedtls_asn1_write_oid (
        Ptr,
        Start,
        MBEDTLS_OID_DIGEST_ALG_SHA256,
        MBEDTLS_OID_SIZE (MBEDTLS_OID_DIGEST_ALG_SHA256)
        )
      );
    EDKII_ASN1_CHK_ADD (TmpLen, mbedtls_asn1_write_len (Ptr, Start, TmpLen));
    EDKII_ASN1_CHK_ADD (
      TmpLen,
      mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
      );


    EDKII_ASN1_CHK_ADD (
      TmpLen,
      mbedtls_asn1_write_oid (
        Ptr,
        Start,
        MBEDTLS_OID_MGF1,
        MBEDTLS_OID_SIZE (MBEDTLS_OID_MGF1)
        )
      );


    EDKII_ASN1_CHK_ADD (TmpLen, mbedtls_asn1_write_len (Ptr, Start, TmpLen));
    EDKII_ASN1_CHK_ADD (
      TmpLen,
      mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
      );


    EDKII_ASN1_CHK_ADD (TmpLen, mbedtls_asn1_write_len (Ptr, Start, TmpLen));
    EDKII_ASN1_CHK_ADD (
      TmpLen,
      mbedtls_asn1_write_tag (
        Ptr,
        Start,
        MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1
        )
      );
    OaepParamsLen += TmpLen;




    TmpLen = 0;
    EDKII_ASN1_CHK_ADD (TmpLen, mbedtls_asn1_write_null (Ptr, Start));
    EDKII_ASN1_CHK_ADD (
      TmpLen,
      mbedtls_asn1_write_oid (
        Ptr,
        Start,
        MBEDTLS_OID_DIGEST_ALG_SHA256,
        MBEDTLS_OID_SIZE (MBEDTLS_OID_DIGEST_ALG_SHA256)
        )
      );
    EDKII_ASN1_CHK_ADD (TmpLen, mbedtls_asn1_write_len (Ptr, Start, TmpLen));
    EDKII_ASN1_CHK_ADD (
      TmpLen,
      mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
      );


    EDKII_ASN1_CHK_ADD (TmpLen, mbedtls_asn1_write_len (Ptr, Start, TmpLen));
    EDKII_ASN1_CHK_ADD (
      TmpLen,
      mbedtls_asn1_write_tag (
        Ptr,
        Start,
        MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0
        )
      );
    OaepParamsLen += TmpLen;


    EDKII_ASN1_CHK_ADD (
      OaepParamsLen,
      mbedtls_asn1_write_len (Ptr, Start, OaepParamsLen)
      );
    EDKII_ASN1_CHK_ADD (
      OaepParamsLen,
      mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
      );


    EDKII_ASN1_CHK_ADD (
      DerLen,
      mbedtls_asn1_write_algorithm_identifier (
        Ptr,
        Start,
        MBEDTLS_OID_RSAES_OAEP,
        MBEDTLS_OID_SIZE (MBEDTLS_OID_RSAES_OAEP),
        OaepParamsLen
        )
      );
  }

 #else




  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_algorithm_identifier (
      Ptr,
      Start,
      MBEDTLS_OID_PKCS1_RSA,
      MBEDTLS_OID_SIZE (MBEDTLS_OID_PKCS1_RSA),
      0
      )
    );

 #endif








  IssuerSerialLen = 0;


  {
    UINT8 const  *SerialEnd;
    UINT8 const  *SerialStart;

    SerialEnd   = Cert->serial.p + Cert->serial.len;
    SerialStart = Cert->serial.p;



    if ((size_t)(*Ptr - Start) < Cert->serial.len) {
      return MBEDTLS_ERR_ASN1_BUF_TOO_SMALL;
    }

    while (SerialEnd > SerialStart) {
      *--(*Ptr) = *--SerialEnd;
      IssuerSerialLen++;
    }

    EDKII_ASN1_CHK_ADD (
      IssuerSerialLen,
      mbedtls_asn1_write_len (Ptr, Start, IssuerSerialLen)
      );
    EDKII_ASN1_CHK_ADD (
      IssuerSerialLen,
      mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_INTEGER)
      );
  }


  EDKII_ASN1_CHK_ADD (
    IssuerSerialLen,
    mbedtls_asn1_write_raw_buffer (Ptr, Start, Cert->issuer_raw.p, Cert->issuer_raw.len)
    );


  EDKII_ASN1_CHK_ADD (
    IssuerSerialLen,
    mbedtls_asn1_write_len (Ptr, Start, IssuerSerialLen)
    );
  EDKII_ASN1_CHK_ADD (
    IssuerSerialLen,
    mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
    );

  DerLen += IssuerSerialLen;




  EDKII_ASN1_CHK_ADD (DerLen, mbedtls_asn1_write_int (Ptr, Start, 0));




  EDKII_ASN1_CHK_ADD (DerLen, mbedtls_asn1_write_len (Ptr, Start, DerLen));
  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
    );

  return DerLen;
}






















STATIC
INT32
WriteEnvelopedDataEncryptedContentInfo (
  UINT8        **Ptr,
  UINT8        *Start,
  CONST CHAR8  *CipherOid,
  UINTN        CipherOidLen,
  UINT8        *Iv,
  UINTN        IvLen,
  UINT8        *EncryptedData,
  UINTN        EncryptedDataLen
  )
{
  INT32   Ret;
  UINT32  DerLen;
  UINT32  AlgIdParamLen;
  UINT32  AlgIdLen;

  DerLen = 0;




  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_raw_buffer (Ptr, Start, EncryptedData, EncryptedDataLen)
    );
  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_len (Ptr, Start, EncryptedDataLen)
    );
  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0)
    );





  AlgIdParamLen = 0;
  EDKII_ASN1_CHK_ADD (
    AlgIdParamLen,
    mbedtls_asn1_write_octet_string (Ptr, Start, Iv, IvLen)
    );

  AlgIdLen = 0;

  EDKII_ASN1_CHK_ADD (
    AlgIdLen,
    mbedtls_asn1_write_oid (Ptr, Start, CipherOid, CipherOidLen)
    );
  AlgIdLen += AlgIdParamLen;


  EDKII_ASN1_CHK_ADD (
    AlgIdLen,
    mbedtls_asn1_write_len (Ptr, Start, AlgIdLen)
    );
  EDKII_ASN1_CHK_ADD (
    AlgIdLen,
    mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
    );
  DerLen += AlgIdLen;




  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_oid (
      Ptr,
      Start,
      MBEDTLS_OID_PKCS7_DATA,
      MBEDTLS_OID_SIZE (MBEDTLS_OID_PKCS7_DATA)
      )
    );




  EDKII_ASN1_CHK_ADD (DerLen, mbedtls_asn1_write_len (Ptr, Start, DerLen));
  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_tag (Ptr, Start, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
    );

  return DerLen;
}

















STATIC
INT32
WriteEnvelopedDataRecipientInfos (
  UINT8  **Ptr,
  UINT8  *Start,
  UINT8  **RecipientInfoBlobs,
  UINTN  *RecipientInfoLens,
  UINTN  RecipientCount
  )
{
  INT32   Ret;
  UINT32  RecipientInfosLen;
  INTN    Idx;

  RecipientInfosLen = 0;
  for (Idx = (INTN)RecipientCount - 1; Idx >= 0; Idx--) {
    EDKII_ASN1_CHK_ADD (
      RecipientInfosLen,
      mbedtls_asn1_write_raw_buffer (
        Ptr,
        Start,
        RecipientInfoBlobs[Idx],
        RecipientInfoLens[Idx]
        )
      );
  }


  EDKII_ASN1_CHK_ADD (
    RecipientInfosLen,
    mbedtls_asn1_write_len (Ptr, Start, RecipientInfosLen)
    );
  EDKII_ASN1_CHK_ADD (
    RecipientInfosLen,
    mbedtls_asn1_write_tag (
      Ptr,
      Start,
      MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET
      )
    );

  return RecipientInfosLen;
}






















STATIC
INT32
WriteEnvelopedDataHeader (
  UINT8   **Ptr,
  UINT8   *Start,
  UINT32  BodyLen
  )
{
  INT32   Ret;
  UINT32  DerLen;

  DerLen = BodyLen;








  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_int (Ptr, Start, 0)
    );




  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_len (Ptr, Start, DerLen)
    );
  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_tag (
      Ptr,
      Start,
      MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE
      )
    );

  return DerLen - BodyLen;
}



















STATIC
INT32
WriteEnvelopedDataContentInfoHeader (
  UINT8   **Ptr,
  UINT8   *Start,
  UINT32  BodyLen
  )
{
  INT32   Ret;
  UINT32  DerLen;

  DerLen = BodyLen;




  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_len (Ptr, Start, DerLen)
    );
  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_tag (
      Ptr,
      Start,
      MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0
      )
    );




  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_oid (
      Ptr,
      Start,
      MBEDTLS_OID_PKCS7_ENVELOPED_DATA,
      MBEDTLS_OID_SIZE (MBEDTLS_OID_PKCS7_ENVELOPED_DATA)
      )
    );




  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_len (Ptr, Start, DerLen)
    );
  EDKII_ASN1_CHK_ADD (
    DerLen,
    mbedtls_asn1_write_tag (
      Ptr,
      Start,
      MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE
      )
    );

  return DerLen - BodyLen;
}































BOOLEAN
EFIAPI
Pkcs7Encrypt (
  IN   UINT8   *X509Stack,
  IN   UINT8   *InData,
  IN   UINTN   InDataSize,
  IN   UINT32  CipherNid,
  IN   UINT32  Flags,
  OUT  UINT8   **ContentInfo,
  OUT  UINTN   *ContentInfoSize
  )
{
  BOOLEAN                      Succeeded;
  INT32                        MbedResult;
  mbedtls_cipher_type_t        CipherType;
  CHAR8 const                  *CipherOid;
  UINTN                        CipherOidLen;
  mbedtls_cipher_info_t const  *CipherInfo;
  mbedtls_cipher_context_t     CipherCtx;
  UINTN                        ContentEncKeyLen;
  UINT8                        ContentEncKey[32];
  UINTN                        IvLen;
  UINT8                        Iv[AES_BLOCK_SIZE];
  UINTN                        EncryptedDataLen;
  UINT8                        *EncryptedData;
  UINTN                        DerBufSize;
  UINT8                        *DerBuf;
  UINT8                        *DerWritePtr;
  UINT32                       DerLen;
  UINTN                        RecipientCount;
  UINT8                        **RecipientInfoBlobs;
  UINTN                        *RecipientInfoLens;

  Succeeded          = FALSE;
  EncryptedData      = NULL;
  DerBuf             = NULL;
  RecipientCount     = 0;
  RecipientInfoBlobs = NULL;
  RecipientInfoLens  = NULL;

  mbedtls_cipher_init (&CipherCtx);

  if (ContentInfo != NULL) {
    *ContentInfo = NULL;
  }

  if (ContentInfoSize != NULL) {
    *ContentInfoSize = 0;
  }





  if ((X509Stack == NULL) ||
      (InData == NULL) ||
      (InDataSize > INT_MAX) ||
      (Flags != CRYPTO_PKCS7_DEFAULT) ||
      (ContentInfo == NULL) ||
      (ContentInfoSize == NULL))
  {
    goto Cleanup;
  }




  {
    mbedtls_x509_crt  *Cert;

    for (Cert = (mbedtls_x509_crt *)X509Stack; Cert != NULL; Cert = Cert->next) {
      if (mbedtls_pk_rsa (Cert->pk) == NULL) {

        goto Cleanup;
      }

      if (RecipientCount >= PKCS7_MAX_RECIPIENT_COUNT) {

        goto Cleanup;
      }

      RecipientCount += 1;
    }
  }

  if (RecipientCount == 0) {
    goto Cleanup;
  }





  switch (CipherNid) {
    case CRYPTO_NID_AES128CBC:
      CipherType   = MBEDTLS_CIPHER_AES_128_CBC;
      CipherOid    = MBEDTLS_OID_AES_128_CBC;
      CipherOidLen = MBEDTLS_OID_SIZE (MBEDTLS_OID_AES_128_CBC);
      break;
    case CRYPTO_NID_AES192CBC:
      CipherType   = MBEDTLS_CIPHER_AES_192_CBC;
      CipherOid    = MBEDTLS_OID_AES_192_CBC;
      CipherOidLen = MBEDTLS_OID_SIZE (MBEDTLS_OID_AES_192_CBC);
      break;
    case CRYPTO_NID_AES256CBC:
      CipherType   = MBEDTLS_CIPHER_AES_256_CBC;
      CipherOid    = MBEDTLS_OID_AES_256_CBC;
      CipherOidLen = MBEDTLS_OID_SIZE (MBEDTLS_OID_AES_256_CBC);
      break;
    default:
      goto Cleanup;
  }





  CipherInfo = mbedtls_cipher_info_from_type (CipherType);
  if (CipherInfo == NULL) {
    goto Cleanup;
  }

  MbedResult = mbedtls_cipher_setup (&CipherCtx, CipherInfo);
  if (MbedResult != 0) {
    goto Cleanup;
  }

  ContentEncKeyLen = (unsigned)mbedtls_cipher_get_key_bitlen (&CipherCtx) / 8;
  if ((ContentEncKeyLen == 0) || (ContentEncKeyLen > sizeof (ContentEncKey))) {
    goto Cleanup;
  }

  IvLen = (unsigned)mbedtls_cipher_get_iv_size (&CipherCtx);
  if ((IvLen == 0) || (IvLen > sizeof (Iv))) {
    goto Cleanup;
  }





  if (!RandomBytes (ContentEncKey, ContentEncKeyLen)) {
    goto Cleanup;
  }

  if (!RandomBytes (Iv, IvLen)) {
    goto Cleanup;
  }





  MbedResult = mbedtls_cipher_setkey (
                 &CipherCtx,
                 ContentEncKey,
                 (int)(ContentEncKeyLen * 8),
                 MBEDTLS_ENCRYPT
                 );
  if (MbedResult != 0) {
    goto Cleanup;
  }

  MbedResult = mbedtls_cipher_set_padding_mode (&CipherCtx, MBEDTLS_PADDING_PKCS7);
  if (MbedResult != 0) {
    goto Cleanup;
  }


  {
    UINTN  BlockSize;

    BlockSize = mbedtls_cipher_get_block_size (&CipherCtx);
    if ((BlockSize == 0) || (InDataSize > MAX_UINTN - BlockSize)) {
      goto Cleanup;
    }

    EncryptedDataLen = InDataSize + BlockSize;
  }

  EncryptedData = AllocatePool (EncryptedDataLen);
  if (EncryptedData == NULL) {
    goto Cleanup;
  }

  {
    size_t  Olen;

    Olen       = 0;
    MbedResult = mbedtls_cipher_crypt (
                   &CipherCtx,
                   Iv,
                   IvLen,
                   InData,
                   InDataSize,
                   EncryptedData,
                   &Olen
                   );
    if (MbedResult != 0) {
      goto Cleanup;
    }

    if (Olen > EncryptedDataLen) {
      ASSERT (FALSE);
      goto Cleanup;
    }

    EncryptedDataLen = Olen;
  }









  RecipientInfoBlobs = AllocateZeroPool (RecipientCount * sizeof (UINT8 *));
  RecipientInfoLens  = AllocateZeroPool (RecipientCount * sizeof (UINTN));
  if ((RecipientInfoBlobs == NULL) || (RecipientInfoLens == NULL)) {
    goto Cleanup;
  }

  {
    UINTN             Idx;
    mbedtls_x509_crt  *Cert;

    Idx = 0;
    for (Cert = (mbedtls_x509_crt *)X509Stack; Cert != NULL; Cert = Cert->next, Idx++) {
      mbedtls_rsa_context  *Rsa;
      UINTN                EncKeyBufSize;

      Rsa = mbedtls_pk_rsa (Cert->pk);
      if (Rsa == NULL) {
        ASSERT (FALSE);
        goto Cleanup;
      }

      EncKeyBufSize = mbedtls_pk_get_len (&Cert->pk);
      if (EncKeyBufSize == 0) {
        goto Cleanup;
      }

      UINT8   *EncKeyBuf;
      size_t  EncKeyLen;
      UINTN   TmpBufSize;
      UINT8   *TmpBuf;
      UINT8   *TmpPtr;

      EncKeyBuf = AllocatePool (EncKeyBufSize);
      if (EncKeyBuf == NULL) {
        goto Cleanup;
      }

      EncKeyLen = 0;

 #if USE_OAEP

      MbedResult = mbedtls_rsa_set_padding (Rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
      if (MbedResult != 0) {
        FreePool (EncKeyBuf);
        goto Cleanup;
      }

      MbedResult = mbedtls_rsa_rsaes_oaep_encrypt (
                     Rsa,
                     MbedtlsRand,
                     NULL,
                     NULL,
                     0,
                     ContentEncKeyLen,
                     ContentEncKey,
                     EncKeyBuf
                     );
      EncKeyLen = EncKeyBufSize;

 #else

      MbedResult = mbedtls_pk_encrypt (
                     &Cert->pk,
                     ContentEncKey,
                     ContentEncKeyLen,
                     EncKeyBuf,
                     &EncKeyLen,
                     EncKeyBufSize,
                     MbedtlsRand,
                     NULL
                     );

 #endif

      if (MbedResult != 0) {
        FreePool (EncKeyBuf);
        goto Cleanup;
      }



      if ((Cert->issuer_raw.len > MAX_UINTN - Cert->serial.len) ||
          (Cert->issuer_raw.len + Cert->serial.len > MAX_UINTN - EncKeyBufSize) ||
          (Cert->issuer_raw.len + Cert->serial.len + EncKeyBufSize > MAX_UINTN - 256))
      {
        FreePool (EncKeyBuf);
        goto Cleanup;
      }

      TmpBufSize = Cert->issuer_raw.len + Cert->serial.len + EncKeyBufSize + 256;
      TmpBuf     = AllocatePool (TmpBufSize);
      if (TmpBuf == NULL) {
        FreePool (EncKeyBuf);
        goto Cleanup;
      }

      TmpPtr     = TmpBuf + TmpBufSize;
      MbedResult = WriteEnvelopedDataKeyTransRecipientInfo (&TmpPtr, TmpBuf, Cert, EncKeyBuf, EncKeyLen);
      FreePool (EncKeyBuf);

      if (MbedResult < 0) {
        FreePool (TmpBuf);
        goto Cleanup;
      }



      RecipientInfoLens[Idx]  = (unsigned)MbedResult;
      RecipientInfoBlobs[Idx] = AllocateCopyPool ((unsigned)MbedResult, TmpPtr);
      FreePool (TmpBuf);
      if (RecipientInfoBlobs[Idx] == NULL) {
        goto Cleanup;
      }
    }
  }





  {
    UINTN  Outer;

    Outer = 1;
    for ( ; Outer < RecipientCount; Outer++) {
      UINT8  *OuterBlob;
      UINTN  OuterLen;
      INTN   Inner;

      OuterBlob = RecipientInfoBlobs[Outer];
      OuterLen  = RecipientInfoLens[Outer];
      Inner     = (INTN)Outer - 1;
      while (Inner >= 0) {
        UINTN  InnerLen;
        UINTN  MinLen;
        INTN   Cmp;

        InnerLen = RecipientInfoLens[Inner];
        MinLen   = MIN (OuterLen, InnerLen);
        Cmp      = CompareMem (OuterBlob, RecipientInfoBlobs[Inner], MinLen);
        if (Cmp == 0) {
          if (OuterLen < InnerLen) {
            Cmp = -1;
          } else if (OuterLen > InnerLen) {
            Cmp = 1;
          }
        }

        if (Cmp >= 0) {
          break;
        }

        RecipientInfoBlobs[Inner + 1] = RecipientInfoBlobs[Inner];
        RecipientInfoLens[Inner + 1]  = RecipientInfoLens[Inner];
        Inner--;
      }

      RecipientInfoBlobs[Inner + 1] = OuterBlob;
      RecipientInfoLens[Inner + 1]  = OuterLen;
    }
  }





  if (EncryptedDataLen > MAX_UINTN - 4096) {
    goto Cleanup;
  }

  DerBufSize = EncryptedDataLen + 4096;
  {
    UINTN  Idx;

    Idx = 0;
    for ( ; Idx < RecipientCount; Idx++) {
      if (RecipientInfoLens[Idx] > MAX_UINTN - DerBufSize) {
        goto Cleanup;
      }

      DerBufSize += RecipientInfoLens[Idx];
    }
  }

  DerBuf = AllocatePool (DerBufSize);
  if (DerBuf == NULL) {
    goto Cleanup;
  }

  DerWritePtr = DerBuf + DerBufSize;
  DerLen      = 0;

























  MbedResult = WriteEnvelopedDataEncryptedContentInfo (
                 &DerWritePtr,
                 DerBuf,
                 CipherOid,
                 CipherOidLen,
                 Iv,
                 IvLen,
                 EncryptedData,
                 EncryptedDataLen
                 );
  if (MbedResult < 0) {
    goto Cleanup;
  }

  DerLen += (UINT32)MbedResult;




  MbedResult = WriteEnvelopedDataRecipientInfos (
                 &DerWritePtr,
                 DerBuf,
                 RecipientInfoBlobs,
                 RecipientInfoLens,
                 RecipientCount
                 );
  if (MbedResult < 0) {
    goto Cleanup;
  }

  DerLen += (UINT32)MbedResult;




  MbedResult = WriteEnvelopedDataHeader (&DerWritePtr, DerBuf, DerLen);
  if (MbedResult < 0) {
    goto Cleanup;
  }

  DerLen += (UINT32)MbedResult;




  MbedResult = WriteEnvelopedDataContentInfoHeader (&DerWritePtr, DerBuf, DerLen);
  if (MbedResult < 0) {
    goto Cleanup;
  }

  DerLen += (UINT32)MbedResult;




  *ContentInfo = AllocatePool (DerLen);
  if (*ContentInfo == NULL) {
    goto Cleanup;
  }

  CopyMem (*ContentInfo, DerWritePtr, DerLen);
  *ContentInfoSize = DerLen;
  Succeeded        = TRUE;

Cleanup:

  ZeroMem (ContentEncKey, sizeof (ContentEncKey));
  ZeroMem (Iv, sizeof (Iv));

  if (RecipientInfoBlobs != NULL) {
    UINTN  Idx;

    Idx = 0;
    for ( ; Idx < RecipientCount; Idx++) {
      if (RecipientInfoBlobs[Idx] != NULL) {
        FreePool (RecipientInfoBlobs[Idx]);
      }
    }

    FreePool (RecipientInfoBlobs);
  }

  if (RecipientInfoLens != NULL) {
    FreePool (RecipientInfoLens);
  }

  if (EncryptedData != NULL) {
    FreePool (EncryptedData);
  }

  if (DerBuf != NULL) {
    FreePool (DerBuf);
  }

  mbedtls_cipher_free (&CipherCtx);

  return Succeeded;
}
