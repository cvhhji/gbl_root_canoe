/*
 * EFI_MEMORY_ATTRIBUTE_PROTOCOL (UEFI 2.10, section 7.2.x).
 *
 * The vendor MdePkg in this tree predates the protocol, so the definition
 * lives here. GUID, layout and semantics are the standard ones: a consumer
 * written against MdePkg/Include/Protocol/MemoryAttribute.h (for example the
 * Linux EFI stub) binds to it unchanged.
 *
 * Copyright (c) 2026, contributors to the canoe ABL tree.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __EFI_MEMORY_ATTRIBUTE_PROTOCOL_H__
#define __EFI_MEMORY_ATTRIBUTE_PROTOCOL_H__

#include <Uefi.h>

#define EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID \
  { \
    0xf4560cf6, 0x40ec, 0x4b4a, \
    { 0xa1, 0x92, 0xbf, 0x1d, 0x57, 0xd0, 0xb1, 0x89 } \
  }

typedef struct _EFI_MEMORY_ATTRIBUTE_PROTOCOL EFI_MEMORY_ATTRIBUTE_PROTOCOL;










typedef
EFI_STATUS
(EFIAPI *EFI_GET_MEMORY_ATTRIBUTES) (
  IN  EFI_MEMORY_ATTRIBUTE_PROTOCOL  *This,
  IN  EFI_PHYSICAL_ADDRESS            BaseAddress,
  IN  UINT64                          Length,
  OUT UINT64                         *Attributes
  );











typedef
EFI_STATUS
(EFIAPI *EFI_SET_MEMORY_ATTRIBUTES) (
  IN EFI_MEMORY_ATTRIBUTE_PROTOCOL  *This,
  IN EFI_PHYSICAL_ADDRESS            BaseAddress,
  IN UINT64                          Length,
  IN UINT64                          Attributes
  );


typedef
EFI_STATUS
(EFIAPI *EFI_CLEAR_MEMORY_ATTRIBUTES) (
  IN EFI_MEMORY_ATTRIBUTE_PROTOCOL  *This,
  IN EFI_PHYSICAL_ADDRESS            BaseAddress,
  IN UINT64                          Length,
  IN UINT64                          Attributes
  );

struct _EFI_MEMORY_ATTRIBUTE_PROTOCOL {
  EFI_GET_MEMORY_ATTRIBUTES    GetMemoryAttributes;
  EFI_SET_MEMORY_ATTRIBUTES    SetMemoryAttributes;
  EFI_CLEAR_MEMORY_ATTRIBUTES  ClearMemoryAttributes;
};

extern EFI_GUID gEfiMemoryAttributeProtocolGuid;

#endif
