/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositePrivateKey.h

 Composite signature / KEM private key. The value is the serialised composite
 key: mldsaSeed(32) || tradSK (signatures) or mlkemSeed(64) || tradSK (KEM).
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITEPRIVATEKEY_H
#define _SOFTHSM_V2_COMPOSITEPRIVATEKEY_H

#include "config.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include "PrivateKey.h"
#include "ByteString.h"

class CompositePrivateKey : public PrivateKey
{
public:
	CompositePrivateKey() : keyType(0), parameterSet(0) { }

	static const char* type;

	virtual bool isOfType(const char* inType);

	virtual unsigned long getBitLength() const;

	// Maximum signature length (signature keys) or ciphertext length (KEM keys)
	virtual unsigned long getOutputLength() const;

	// Length of PH(M) for signature keys
	unsigned long getPrehashLength() const;

	void setKeyType(unsigned long inKeyType) { keyType = inKeyType; }
	unsigned long getKeyType() const { return keyType; }

	void setParameterSet(unsigned long inParameterSet) { parameterSet = inParameterSet; }
	unsigned long getParameterSet() const { return parameterSet; }

	void setValue(const ByteString& inValue) { value = inValue; }
	const ByteString& getValue() const { return value; }

	// PrivateKeyInfo with the OID of the parameter set; decoding sets the key type,
	// the parameter set and the value without checking the key
	virtual ByteString PKCS8Encode();
	virtual bool PKCS8Decode(const ByteString& ber);

	virtual ByteString serialise() const;
	virtual bool deserialise(ByteString& serialised);

protected:
	unsigned long keyType;
	unsigned long parameterSet;
	ByteString value;
};

#endif
#endif // !_SOFTHSM_V2_COMPOSITEPRIVATEKEY_H
