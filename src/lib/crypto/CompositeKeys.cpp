/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeKeys.cpp

 Composite public and private key classes
 *****************************************************************************/

#include "config.h"
#include "CompositePublicKey.h"
#include "CompositePrivateKey.h"
#ifdef WITH_COMPOSITE
#include <string.h>
#include "cryptoki.h"

/*static*/ const char* CompositePublicKey::type = "Composite public key";
/*static*/ const char* CompositePrivateKey::type = "Composite private key";

// Maximum signature or ciphertext length of the key
static unsigned long outputLength(unsigned long keyType, unsigned long parameterSet)
{
	if (keyType == CKK_COMP_SIG)
		return (unsigned long)Composite::sigMaxLength(Composite::findSig(parameterSet));
	if (keyType == CKK_COMP_KEM)
		return (unsigned long)Composite::kemCipherTextLength(Composite::findKem(parameterSet));
	return 0;
}

static unsigned long prehashLength(unsigned long keyType, unsigned long parameterSet)
{
	if (keyType != CKK_COMP_SIG) return 0;
	const Composite::SigSet* set = Composite::findSig(parameterSet);
	return set != NULL ? (unsigned long)set->prehashLength : 0;
}

static ByteString serialiseKey(unsigned long keyType, unsigned long parameterSet, const ByteString& value)
{
	return ByteString(keyType).serialise() + ByteString(parameterSet).serialise() + value.serialise();
}

static bool deserialiseKey(ByteString& serialised, unsigned long& keyType, unsigned long& parameterSet, ByteString& value)
{
	ByteString dKeyType = ByteString::chainDeserialise(serialised);
	ByteString dParameterSet = ByteString::chainDeserialise(serialised);
	ByteString dValue = ByteString::chainDeserialise(serialised);

	if (dKeyType.size() != 8 || dParameterSet.size() != 8)
		return false;

	keyType = dKeyType.long_val();
	parameterSet = dParameterSet.long_val();
	value = dValue;
	return true;
}

bool CompositePublicKey::isOfType(const char* inType)
{
	return strcmp(type, inType) == 0;
}

unsigned long CompositePublicKey::getBitLength() const
{
	return value.bits();
}

unsigned long CompositePublicKey::getOutputLength() const
{
	return outputLength(keyType, parameterSet);
}

unsigned long CompositePublicKey::getPrehashLength() const
{
	return prehashLength(keyType, parameterSet);
}

ByteString CompositePublicKey::serialise() const
{
	return serialiseKey(keyType, parameterSet, value);
}

bool CompositePublicKey::deserialise(ByteString& serialised)
{
	return deserialiseKey(serialised, keyType, parameterSet, value);
}

bool CompositePrivateKey::isOfType(const char* inType)
{
	return strcmp(type, inType) == 0;
}

unsigned long CompositePrivateKey::getBitLength() const
{
	return value.bits();
}

unsigned long CompositePrivateKey::getOutputLength() const
{
	return outputLength(keyType, parameterSet);
}

unsigned long CompositePrivateKey::getPrehashLength() const
{
	return prehashLength(keyType, parameterSet);
}

ByteString CompositePrivateKey::PKCS8Encode()
{
	return Composite::privateKeyInfo(keyType, parameterSet, value);
}

bool CompositePrivateKey::PKCS8Decode(const ByteString& ber)
{
	return Composite::parsePrivateKeyInfo(ber, keyType, parameterSet, value);
}

ByteString CompositePrivateKey::serialise() const
{
	return serialiseKey(keyType, parameterSet, value);
}

bool CompositePrivateKey::deserialise(ByteString& serialised)
{
	return deserialiseKey(serialised, keyType, parameterSet, value);
}
#endif
