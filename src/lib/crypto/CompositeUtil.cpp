/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeUtil.cpp

 Composite key convenience functions
 *****************************************************************************/

#include "config.h"
#include "CompositeUtil.h"
#ifdef WITH_COMPOSITE

/*static*/ CK_RV CompositeUtil::getCompositePrivateKey(CompositePrivateKey* privateKey, Token* token, OSObject* key)
{
	if (privateKey == NULL || token == NULL || key == NULL) return CKR_ARGUMENTS_BAD;

	// When CKA_PRIVATE is not present use the default false
	bool isKeyPrivate = key->getBooleanValue(CKA_PRIVATE, false);

	ByteString value;
	if (isKeyPrivate)
	{
		if (!token->decrypt(key->getByteStringValue(CKA_VALUE), value))
			return CKR_GENERAL_ERROR;
	}
	else
	{
		value = key->getByteStringValue(CKA_VALUE);
	}

	privateKey->setKeyType(key->getUnsignedLongValue(CKA_KEY_TYPE, CKK_VENDOR_DEFINED));
	privateKey->setParameterSet(key->getUnsignedLongValue(CKA_PARAMETER_SET, 0));
	privateKey->setValue(value);

	return CKR_OK;
}

/*static*/ CK_RV CompositeUtil::getCompositePublicKey(CompositePublicKey* publicKey, Token* token, OSObject* key)
{
	if (publicKey == NULL || token == NULL || key == NULL) return CKR_ARGUMENTS_BAD;

	bool isKeyPrivate = key->getBooleanValue(CKA_PRIVATE, false);

	ByteString value;
	if (isKeyPrivate)
	{
		if (!token->decrypt(key->getByteStringValue(CKA_VALUE), value))
			return CKR_GENERAL_ERROR;
	}
	else
	{
		value = key->getByteStringValue(CKA_VALUE);
	}

	publicKey->setKeyType(key->getUnsignedLongValue(CKA_KEY_TYPE, CKK_VENDOR_DEFINED));
	publicKey->setParameterSet(key->getUnsignedLongValue(CKA_PARAMETER_SET, 0));
	publicKey->setValue(value);

	return CKR_OK;
}
#endif
