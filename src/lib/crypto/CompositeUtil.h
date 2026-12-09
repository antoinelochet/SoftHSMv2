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
};

#endif
#endif // !_SOFTHSM_V2_COMPOSITEUTIL_H
