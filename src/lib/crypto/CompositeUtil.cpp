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
#include "CompositeAlgorithm.h"
#include "CryptoFactory.h"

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

/*static*/ CK_RV CompositeUtil::setCompositePrivateKey(OSObject* key, const ByteString& ber, Token* token, bool isPrivate, CK_KEY_TYPE keyType, bool zeroPadded)
{
	if (key == NULL || token == NULL) return CKR_ARGUMENTS_BAD;

	unsigned long decodedType = 0, parameterSet = 0;
	ByteString privateValue;
	if (!Composite::parsePrivateKeyInfo(ber, decodedType, parameterSet, privateValue, zeroPadded) || decodedType != keyType)
		return CKR_WRAPPED_KEY_INVALID;

	// The same checks as for an imported CKA_VALUE
	CompositeAlgorithm* composite = static_cast<CompositeAlgorithm*>(CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::COMPOSITE));
	if (composite == NULL) return CKR_GENERAL_ERROR;
	bool valid = composite->checkPrivateKey(keyType, parameterSet, privateValue);
	CryptoFactory::i()->recycleAsymmetricAlgorithm(composite);
	if (!valid) return CKR_WRAPPED_KEY_INVALID;

	ByteString value;
	if (isPrivate)
	{
		if (!token->encrypt(privateValue, value))
			return CKR_GENERAL_ERROR;
	}
	else
	{
		value = privateValue;
	}

	if (!key->setAttribute(CKA_PARAMETER_SET, parameterSet) ||
	    !key->setAttribute(CKA_VALUE, value) ||
	    !setDerivedPublicKeyInfo(key, token, isPrivate, keyType, parameterSet, privateValue))
		return CKR_GENERAL_ERROR;

	return CKR_OK;
}

/*static*/ bool CompositeUtil::setDerivedPublicKeyInfo(OSObject* key, Token* token, bool isPrivate, CK_KEY_TYPE keyType, CK_ULONG parameterSet, const ByteString& privateValue)
{
	if (key == NULL || token == NULL) return false;

	CompositeAlgorithm* composite = static_cast<CompositeAlgorithm*>(CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::COMPOSITE));
	if (composite == NULL) return false;
	ByteString publicValue;
	bool derived = composite->derivePublicKey(keyType, parameterSet, privateValue, publicValue);
	CryptoFactory::i()->recycleAsymmetricAlgorithm(composite);
	if (!derived) return false;

	ByteString info = Composite::publicKeyInfo(keyType, parameterSet, publicValue);
	if (info.size() == 0) return false;

	ByteString value;
	if (isPrivate)
	{
		if (!token->encrypt(info, value))
			return false;
	}
	else
	{
		value = info;
	}
	return key->setAttribute(CKA_PUBLIC_KEY_INFO, value);
}
#endif
