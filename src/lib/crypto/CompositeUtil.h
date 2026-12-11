/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeUtil.h

 Composite key convenience functions
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITEUTIL_H
#define _SOFTHSM_V2_COMPOSITEUTIL_H

#include "config.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include "CompositePrivateKey.h"
#include "CompositePublicKey.h"
#include "cryptoki.h"
#include "Token.h"
#include "OSObject.h"

class CompositeUtil
{
public:
	CompositeUtil() = delete;

	// Fill the key from the token object; keyType is CKK_COMP_SIG or CKK_COMP_KEM
	static CK_RV getCompositePrivateKey(CompositePrivateKey* privateKey, Token* token, OSObject* key);
	static CK_RV getCompositePublicKey(CompositePublicKey* publicKey, Token* token, OSObject* key);

	// Store the private key of an unwrapped PrivateKeyInfo in the object, with the CKA_PUBLIC_KEY_INFO
	// derived from it; zeroPadded when it was unwrapped with CKM_AES_KEY_WRAP. CKR_WRAPPED_KEY_INVALID
	// if the encoding is invalid, is not of keyType or holds no valid key of its parameter set.
	static CK_RV setCompositePrivateKey(OSObject* key, const ByteString& ber, Token* token, bool isPrivate, CK_KEY_TYPE keyType, bool zeroPadded);

	// Store the CKA_PUBLIC_KEY_INFO of a private key object, derived from the private key value;
	// false if the value is not a valid private key of the parameter set
	static bool setDerivedPublicKeyInfo(OSObject* key, Token* token, bool isPrivate, CK_KEY_TYPE keyType, CK_ULONG parameterSet, const ByteString& privateValue);
};

#endif
#endif // !_SOFTHSM_V2_COMPOSITEUTIL_H
