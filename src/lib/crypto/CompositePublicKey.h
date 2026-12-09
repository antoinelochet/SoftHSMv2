/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositePublicKey.h

 Composite signature / KEM public key. The value is the serialised
 composite key: mldsaPK || tradPK (signatures) or mlkemPK || tradPK (KEM).
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITEPUBLICKEY_H
#define _SOFTHSM_V2_COMPOSITEPUBLICKEY_H

#include "config.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include "PublicKey.h"
#include "ByteString.h"

class CompositePublicKey : public PublicKey
{
public:
	CompositePublicKey() : keyType(0), parameterSet(0) { }

	static const char* type;

	virtual bool isOfType(const char* inType);

	// Bit length of the serialised key
	virtual unsigned long getBitLength() const;

	// Maximum signature length (signature keys) or ciphertext length (KEM keys)
	virtual unsigned long getOutputLength() const;

	// Length of PH(M) for signature keys
	unsigned long getPrehashLength() const;

	// CKK_COMP_SIG or CKK_COMP_KEM
	void setKeyType(unsigned long inKeyType) { keyType = inKeyType; }
	unsigned long getKeyType() const { return keyType; }

	void setParameterSet(unsigned long inParameterSet) { parameterSet = inParameterSet; }
	unsigned long getParameterSet() const { return parameterSet; }

	void setValue(const ByteString& inValue) { value = inValue; }
	const ByteString& getValue() const { return value; }

	virtual ByteString serialise() const;
	virtual bool deserialise(ByteString& serialised);

protected:
	unsigned long keyType;
	unsigned long parameterSet;
	ByteString value;
};

#endif
#endif // !_SOFTHSM_V2_COMPOSITEPUBLICKEY_H
