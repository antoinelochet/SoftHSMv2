/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeTestUtil.h

 Helpers shared by the composite signature and KEM tests
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITETESTUTIL_H
#define _SOFTHSM_V2_COMPOSITETESTUTIL_H

#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <cppunit/extensions/HelperMacros.h>
#include "AsymmetricKeyPair.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include "CompositeKeyPair.h"

// Decode base64 text of the known answer tests
static inline ByteString fromBase64(const char* text)
{
	size_t len = strlen(text);
	ByteString out;
	out.resize(len / 4 * 3 + 3);
	int n = EVP_DecodeBlock(out.byte_str(), (const unsigned char*)text, (int)len);
	CPPUNIT_ASSERT(n >= 0);
	size_t pad = 0;
	while (len > pad && text[len - 1 - pad] == '=') pad++;
	out.resize((size_t)n - pad);
	return out;
}

static inline ByteString bytesOf(const char* text)
{
	return ByteString((const unsigned char*)text, strlen(text));
}

static inline AsymmetricKeyPair* generate(AsymmetricAlgorithm* composite, unsigned long keyType, unsigned long parameterSet)
{
	CompositeParameters p;
	p.setKeyType(keyType);
	p.setParameterSet(parameterSet);

	AsymmetricKeyPair* kp = NULL;
	CPPUNIT_ASSERT(composite->generateKeyPair(&kp, &p));
	CPPUNIT_ASSERT(kp != NULL);
	return kp;
}

static inline CompositePublicKey* pubOf(AsymmetricKeyPair* kp)
{
	return static_cast<CompositePublicKey*>(kp->getPublicKey());
}

static inline CompositePrivateKey* privOf(AsymmetricKeyPair* kp)
{
	return static_cast<CompositePrivateKey*>(kp->getPrivateKey());
}

static inline ByteString flipLastBit(const ByteString& in)
{
	ByteString out = in;
	out[out.size() - 1] ^= 0x01;
	return out;
}

static inline ByteString flipFirstBit(const ByteString& in)
{
	ByteString out = in;
	out[0] ^= 0x01;
	return out;
}

#endif
#endif // !_SOFTHSM_V2_COMPOSITETESTUTIL_H
