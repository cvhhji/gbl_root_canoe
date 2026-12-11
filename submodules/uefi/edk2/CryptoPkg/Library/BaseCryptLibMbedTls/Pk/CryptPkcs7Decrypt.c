/** @file
  PKCS7 Decryption implementation over mbedtls

  Mbed-TLS does not provide a PKCS#7 envelopedData decrypt API (its pkcs7 module
  only handles signedData), so, like the matching Pkcs7Encrypt, this file parses
  the ASN.1/DER by hand. It is the parsing mirror of CryptPkcs7Encrypt.c and is
  able to decrypt envelopes produced by that writer as well as standards-conformant
  envelopes produced by other implementations (e.g. OpenSSL), covering both
  RSAES-PKCS1-v1.5 and RSAES-OAEP (with any digest the mbedtls configuration
  supports, where the label digest and MGF1 use the same hash) key transport and
  AES-CBC content encryption.

  Copyright (c) 2026, Microsoft Corporation. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "CryptPkcs7Internal.h"
#include <mbedtls/cipher.h>
#include <mbedtls/md.h>
#include <mbedtls/rsa.h>

#include <Library/MemoryAllocationLib.h>




#define MAX_CONTENT_ENC_KEY_LEN  32











STATIC
BOOLEAN
Pkcs7Asn1GetOid (
  UINT8             **P,
  CONST UINT8       *End,
  mbedtls_asn1_buf  *Oid
  )
{
  size_t  Len;

  if (mbedtls_asn1_get_tag (P, End, &Len, MBEDTLS_ASN1_OID) != 0) {
    return FALSE;
  }

  Oid->tag = MBEDTLS_ASN1_OID;
  Oid->len = Len;
  Oid->p   = *P;
  *P      += Len;
  return TRUE;
}














STATIC
BOOLEAN
Pkcs7OidEquals (
  CONST mbedtls_asn1_buf  *Oid,
  CONST CHAR8             *Ref,
  UINTN                   RefLen
  )
{
  return (BOOLEAN)((Oid->len == RefLen) && (CompareMem (Oid->p, Ref, RefLen) == 0));
}












STATIC
BOOLEAN
Pkcs7ReadDigestAlgId (
  UINT8              **P,
  CONST UINT8        *End,
  mbedtls_md_type_t  *MdType
  )
{
  mbedtls_asn1_buf  Alg;

  if (mbedtls_asn1_get_alg_null (P, End, &Alg) != 0) {
    return FALSE;
  }

  return (BOOLEAN)(mbedtls_oid_get_md_alg (&Alg, MdType) == 0);
}



















STATIC
BOOLEAN
Pkcs7ParseOaepHash (
  CONST mbedtls_asn1_buf  *Params,
  mbedtls_md_type_t       *MdType
  )
{
  mbedtls_md_type_t  HashMd;
  mbedtls_md_type_t  MgfMd;
  UINT8              *P;
  UINT8              *SeqEnd;
  size_t             Len;




  if ((Params->tag == 0) || (Params->tag == MBEDTLS_ASN1_NULL)) {
    *MdType = MBEDTLS_MD_SHA1;
    return TRUE;
  }

  if (Params->tag != (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) {
    return FALSE;
  }

  HashMd = MBEDTLS_MD_SHA1;
  MgfMd  = MBEDTLS_MD_SHA1;
  P      = Params->p;
  SeqEnd = Params->p + Params->len;




  if ((P < SeqEnd) && (*P == (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0))) {
    UINT8  *FieldEnd;

    if (mbedtls_asn1_get_tag (&P, SeqEnd, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0) != 0) {
      return FALSE;
    }

    FieldEnd = P + Len;
    if (!Pkcs7ReadDigestAlgId (&P, FieldEnd, &HashMd)) {
      return FALSE;
    }

    P = FieldEnd;
  }




  if ((P < SeqEnd) && (*P == (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1))) {
    UINT8             *FieldEnd;
    UINT8             *MgfEnd;
    mbedtls_asn1_buf  MgfOid;

    if (mbedtls_asn1_get_tag (&P, SeqEnd, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1) != 0) {
      return FALSE;
    }

    FieldEnd = P + Len;

    if (mbedtls_asn1_get_tag (&P, FieldEnd, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
      return FALSE;
    }

    MgfEnd = P + Len;
    if (!Pkcs7Asn1GetOid (&P, MgfEnd, &MgfOid) ||
        !Pkcs7OidEquals (&MgfOid, MBEDTLS_OID_MGF1, MBEDTLS_OID_SIZE (MBEDTLS_OID_MGF1)))
    {
      return FALSE;
    }




    if (!Pkcs7ReadDigestAlgId (&P, MgfEnd, &MgfMd)) {
      return FALSE;
    }

    P = FieldEnd;
  }






  if (HashMd != MgfMd) {
    return FALSE;
  }

  *MdType = HashMd;
  return TRUE;
}


















STATIC
BOOLEAN
Pkcs7AesCbcDecryptContent (
  mbedtls_cipher_info_t const  *CipherInfo,
  CONST UINT8                  *Cek,
  UINTN                        CekLen,
  CONST UINT8                  *Iv,
  UINTN                        IvLen,
  CONST UINT8                  *EncData,
  UINTN                        EncDataLen,
  UINT8                        **OutData,
  UINTN                        *OutDataSize
  )
{
  BOOLEAN                   Succeeded;
  mbedtls_cipher_context_t  CipherCtx;
  UINT8                     *Plain;
  size_t                    Olen;

  Succeeded = FALSE;
  Plain     = NULL;
  Olen      = 0;

  mbedtls_cipher_init (&CipherCtx);

  if (EncDataLen == 0) {
    goto Cleanup;
  }







  if (IvLen != mbedtls_cipher_info_get_iv_size (CipherInfo)) {
    goto Cleanup;
  }

  if (mbedtls_cipher_setup (&CipherCtx, CipherInfo) != 0) {
    goto Cleanup;
  }

  if (mbedtls_cipher_setkey (&CipherCtx, Cek, (int)(CekLen * 8), MBEDTLS_DECRYPT) != 0) {
    goto Cleanup;
  }

  if (mbedtls_cipher_set_padding_mode (&CipherCtx, MBEDTLS_PADDING_PKCS7) != 0) {
    goto Cleanup;
  }




  Plain = AllocatePool (EncDataLen);
  if (Plain == NULL) {
    goto Cleanup;
  }

  if (mbedtls_cipher_crypt (&CipherCtx, Iv, IvLen, EncData, EncDataLen, Plain, &Olen) != 0) {



    goto Cleanup;
  }

  *OutData     = Plain;
  *OutDataSize = (UINTN)Olen;
  Plain        = NULL;
  Succeeded    = TRUE;

Cleanup:

  if (Plain != NULL) {
    FreePool (Plain);
  }

  mbedtls_cipher_free (&CipherCtx);
  return Succeeded;
}















































BOOLEAN
EFIAPI
Pkcs7Decrypt (
  IN   CONST UINT8  *PemData,
  IN   UINTN        PemSize,
  IN   CONST CHAR8  *Password           OPTIONAL,
  IN   CONST UINT8  *RecipientCert      OPTIONAL,
  IN   UINTN        RecipientCertSize   OPTIONAL,
  IN   CONST UINT8  *ContentInfo,
  IN   UINTN        ContentInfoSize,
  IN   UINT32       Flags,
  OUT  UINT8        **OutData,
  OUT  UINTN        *OutDataSize
  )
{
  BOOLEAN           Succeeded;
  VOID              *Rsa;
  mbedtls_x509_crt  Cert;
  UINT8             *ReturnData;
  UINTN             ReturnSize;

  UINT8   *P;
  UINT8   *End;
  size_t  Len;




  mbedtls_cipher_info_t const  *CipherInfo;
  UINTN                        ContentKeyLen;
  UINT8                        *Iv;
  UINTN                        IvLen;
  UINT8                        *EncContent;
  UINTN                        EncContentLen;




  UINT8  *RiCur;
  UINT8  *RiEnd;

  Succeeded  = FALSE;
  Rsa        = NULL;
  ReturnData = NULL;
  ReturnSize = 0;

  CipherInfo    = NULL;
  ContentKeyLen = 0;
  Iv            = NULL;
  IvLen         = 0;
  EncContent    = NULL;
  EncContentLen = 0;

  RiCur = NULL;
  RiEnd = NULL;

  mbedtls_x509_crt_init (&Cert);




  if ((PemData == NULL) ||
      (PemSize == 0) ||
      (PemSize > INT_MAX) ||
      (ContentInfo == NULL) ||
      (ContentInfoSize == 0) ||
      (ContentInfoSize > INT_MAX) ||
      (Flags != CRYPTO_PKCS7_DEFAULT) ||
      (OutData == NULL) ||
      (OutDataSize == NULL))
  {
    goto Done;
  }

  if ((RecipientCert != NULL) &&
      ((RecipientCertSize == 0) || (RecipientCertSize > INT_MAX)))
  {
    goto Done;
  }




  if (!RsaGetPrivateKeyFromPem (PemData, PemSize, Password, &Rsa)) {
    goto Done;
  }




  if (RecipientCert != NULL) {
    if (mbedtls_x509_crt_parse_der (&Cert, RecipientCert, RecipientCertSize) != 0) {
      goto Done;
    }
  }





  P   = (UINT8 *)ContentInfo;
  End = (UINT8 *)ContentInfo + ContentInfoSize;

  if (mbedtls_asn1_get_tag (&P, End, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
    goto Done;
  }

  End = P + Len;

  {
    mbedtls_asn1_buf  Oid;

    if (!Pkcs7Asn1GetOid (&P, End, &Oid) ||
        !Pkcs7OidEquals (&Oid, MBEDTLS_OID_PKCS7_ENVELOPED_DATA, MBEDTLS_OID_SIZE (MBEDTLS_OID_PKCS7_ENVELOPED_DATA)))
    {
      goto Done;
    }
  }




  if (mbedtls_asn1_get_tag (&P, End, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0) != 0) {
    goto Done;
  }

  End = P + Len;





  if (mbedtls_asn1_get_tag (&P, End, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
    goto Done;
  }

  End = P + Len;

  {
    int  Version;

    if (mbedtls_asn1_get_int (&P, End, &Version) != 0) {
      goto Done;
    }
  }




  if ((P < End) && (*P == (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0))) {
    if (mbedtls_asn1_get_tag (&P, End, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0) != 0) {
      goto Done;
    }

    P += Len;
  }




  if (mbedtls_asn1_get_tag (&P, End, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET) != 0) {
    goto Done;
  }

  RiCur = P;
  RiEnd = P + Len;
  P     = RiEnd;







  if (mbedtls_asn1_get_tag (&P, End, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
    goto Done;
  }

  {
    UINT8                  *EciEnd;
    mbedtls_asn1_buf       Oid;
    mbedtls_asn1_buf       Alg;
    mbedtls_asn1_buf       Params;
    mbedtls_cipher_type_t  CipherType;

    EciEnd = P + Len;




    if (!Pkcs7Asn1GetOid (&P, EciEnd, &Oid) ||
        !Pkcs7OidEquals (&Oid, MBEDTLS_OID_PKCS7_DATA, MBEDTLS_OID_SIZE (MBEDTLS_OID_PKCS7_DATA)))
    {
      goto Done;
    }




    if (mbedtls_asn1_get_alg (&P, EciEnd, &Alg, &Params) != 0) {
      goto Done;
    }

    if (mbedtls_oid_get_cipher_alg (&Alg, &CipherType) != 0) {
      goto Done;
    }

    CipherInfo = mbedtls_cipher_info_from_type (CipherType);
    if (CipherInfo == NULL) {
      goto Done;
    }

    ContentKeyLen = mbedtls_cipher_info_get_key_bitlen (CipherInfo) / 8;




    if (Params.tag != MBEDTLS_ASN1_OCTET_STRING) {
      goto Done;
    }

    Iv    = Params.p;
    IvLen = Params.len;




    if (mbedtls_asn1_get_tag (&P, EciEnd, &Len, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0) != 0) {
      goto Done;
    }

    EncContent    = P;
    EncContentLen = Len;
  }

  if ((ContentKeyLen == 0) || (ContentKeyLen > MAX_CONTENT_ENC_KEY_LEN) || (EncContentLen == 0)) {
    goto Done;
  }




  while (RiCur < RiEnd) {
    UINT8             *KtEnd;
    UINT8             *IssuerName;
    UINTN             IssuerNameLen;
    UINT8             *Serial;
    UINTN             SerialLen;
    mbedtls_asn1_buf  KeaAlg;
    mbedtls_asn1_buf  KeaParams;
    UINT8             *EncKey;
    UINTN             EncKeyLen;
    BOOLEAN           UseOaep;







    if (*RiCur != (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) {
      UINT8  *SkipCur;

      SkipCur = RiCur;
      if (mbedtls_asn1_get_tag (&SkipCur, RiEnd, &Len, *RiCur) != 0) {
        goto Done;
      }

      RiCur = SkipCur + Len;
      continue;
    }




    if (mbedtls_asn1_get_tag (&RiCur, RiEnd, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
      goto Done;
    }

    KtEnd = RiCur + Len;

    {
      int  Version;

      if (mbedtls_asn1_get_int (&RiCur, KtEnd, &Version) != 0) {
        goto Done;
      }
    }








    if ((RiCur >= KtEnd) || (*RiCur != (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE))) {
      RiCur = KtEnd;
      continue;
    }

    if (mbedtls_asn1_get_tag (&RiCur, KtEnd, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
      goto Done;
    }

    {
      UINT8  *IsnEnd;

      IsnEnd = RiCur + Len;




      IssuerName = RiCur;
      if (mbedtls_asn1_get_tag (&RiCur, IsnEnd, &Len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
        goto Done;
      }

      RiCur         = RiCur + Len;
      IssuerNameLen = (UINTN)(RiCur - IssuerName);




      if (mbedtls_asn1_get_tag (&RiCur, IsnEnd, &Len, MBEDTLS_ASN1_INTEGER) != 0) {
        goto Done;
      }

      Serial    = RiCur;
      SerialLen = Len;
      RiCur     = IsnEnd;
    }

    if ((RecipientCert != NULL) &&
        ((IssuerNameLen != Cert.issuer_raw.len) ||
         (CompareMem (IssuerName, Cert.issuer_raw.p, IssuerNameLen) != 0) ||
         (SerialLen != Cert.serial.len) ||
         (CompareMem (Serial, Cert.serial.p, SerialLen) != 0)))
    {
      RiCur = KtEnd;
      continue;
    }




    if (mbedtls_asn1_get_alg (&RiCur, KtEnd, &KeaAlg, &KeaParams) != 0) {
      goto Done;
    }

    UseOaep = Pkcs7OidEquals (&KeaAlg, MBEDTLS_OID_RSAES_OAEP, MBEDTLS_OID_SIZE (MBEDTLS_OID_RSAES_OAEP));
    if (!UseOaep &&
        !Pkcs7OidEquals (&KeaAlg, MBEDTLS_OID_PKCS1_RSA, MBEDTLS_OID_SIZE (MBEDTLS_OID_PKCS1_RSA)))
    {



      RiCur = KtEnd;
      continue;
    }




    if (mbedtls_asn1_get_tag (&RiCur, KtEnd, &Len, MBEDTLS_ASN1_OCTET_STRING) != 0) {
      goto Done;
    }

    EncKey    = RiCur;
    EncKeyLen = Len;
    RiCur     = KtEnd;





    if (EncKeyLen != mbedtls_rsa_get_len ((mbedtls_rsa_context *)Rsa)) {
      continue;
    }




    if (UseOaep) {
      mbedtls_md_type_t  OaepMd;

      if (!Pkcs7ParseOaepHash (&KeaParams, &OaepMd) ||
          (mbedtls_rsa_set_padding ((mbedtls_rsa_context *)Rsa, MBEDTLS_RSA_PKCS_V21, OaepMd) != 0))
      {
        continue;
      }
    } else {
      (VOID)mbedtls_rsa_set_padding ((mbedtls_rsa_context *)Rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE);
    }




    {
      UINT8    Cek[MAX_CONTENT_ENC_KEY_LEN];
      size_t   CekLen;
      BOOLEAN  DecryptOk;

      CekLen = 0;

      if (mbedtls_rsa_pkcs1_decrypt (
            (mbedtls_rsa_context *)Rsa,
            MbedtlsRand,
            NULL,
            &CekLen,
            EncKey,
            Cek,
            sizeof (Cek)
            ) != 0)
      {
        ZeroMem (Cek, sizeof (Cek));
        continue;
      }

      if (CekLen != ContentKeyLen) {
        ZeroMem (Cek, sizeof (Cek));
        continue;
      }

      DecryptOk = Pkcs7AesCbcDecryptContent (
                    CipherInfo,
                    Cek,
                    CekLen,
                    Iv,
                    IvLen,
                    EncContent,
                    EncContentLen,
                    &ReturnData,
                    &ReturnSize
                    );
      ZeroMem (Cek, sizeof (Cek));

      if (DecryptOk) {
        Succeeded = TRUE;
        goto Done;
      }




    }
  }

Done:





  if (Succeeded && (ReturnData == NULL)) {
    ReturnData = AllocateZeroPool (1);
    if (ReturnData == NULL) {
      Succeeded = FALSE;
    } else {
      ReturnSize = 0;
    }
  }

  if (!Succeeded && (ReturnData != NULL)) {
    FreePool (ReturnData);
    ReturnData = NULL;
    ReturnSize = 0;
  }

  if (Rsa != NULL) {
    RsaFree (Rsa);
  }

  mbedtls_x509_crt_free (&Cert);

  if (OutData != NULL) {
    *OutData = ReturnData;
  }

  if (OutDataSize != NULL) {
    *OutDataSize = ReturnSize;
  }

  return Succeeded;
}
