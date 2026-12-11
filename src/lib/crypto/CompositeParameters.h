/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeParameters.h

 Composite signature and KEM parameter sets (PKCS#11 3.3 draft,
 RFC 10073 Composite ML-DSA and draft-ietf-lamps-pq-composite-kem).
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITEPARAMETERS_H
#define _SOFTHSM_V2_COMPOSITEPARAMETERS_H

#include "config.h"

#ifdef WITH_COMPOSITE

#include "CompositeSupport.h"

#include <stddef.h>
#include "ByteString.h"
#include "AsymmetricParameters.h"

namespace Composite
{
	// Traditional component algorithm
	enum Trad
	{
		RSA_PSS,
		RSA_PKCS15,
		ECDSA,
		ED25519,
		ED448,
		RSA_OAEP,
		ECDH,
		X25519,
		X448
	};

	// Elliptic curve of an ECDSA or ECDH component
	struct Curve
	{
		const char* name;		// Short curve name, as known by OpenSSL
		size_t fieldLength;		// Size in bytes of a field element
	};

	// Composite signature parameter set
	struct SigSet
	{
		unsigned long parameterSet;	// CKP_COMP_SIG_*
		const char* label;		// Label of the composite
		unsigned long mldsaSet;		// CKP_ML_DSA_*
		Trad trad;
		unsigned rsaBits;		// RSA modulus size, 0 if not RSA
		const Curve* curve;		// NULL if not ECDSA
		const char* prehash;		// "SHA256", "SHA512" or "SHAKE256"
		size_t prehashLength;		// Length of PH(M) in bytes
		unsigned oidArc;		// Last arc of the OID 1.3.6.1.5.5.7.6
	};

	// Composite KEM parameter set
	struct KemSet
	{
		unsigned long parameterSet;	// CKP_COMP_KEM_*
		const char* label;		// Label of the combiner
		size_t labelLength;
		unsigned long mlkemSet;		// CKP_ML_KEM_*
		Trad trad;
		unsigned rsaBits;		// RSA modulus size, 0 if not RSA
		const Curve* curve;		// NULL if not ECDH
		unsigned oidArc;		// Last arc of the OID 1.3.6.1.5.5.7.6
	};

	// Lookup; NULL if the parameter set is not supported
	const SigSet* findSig(unsigned long parameterSet);
	const KemSet* findKem(unsigned long parameterSet);

	// DER SubjectPublicKeyInfo for CKA_PUBLIC_KEY_INFO, empty if the parameter set is unsupported
	ByteString publicKeyInfo(unsigned long keyType, unsigned long parameterSet, const ByteString& publicValue);

	// DER PrivateKeyInfo (PKCS#8) of a private key, empty if the parameter set is unsupported
	ByteString privateKeyInfo(unsigned long keyType, unsigned long parameterSet, const ByteString& privateValue);

	// Parse a PrivateKeyInfo made by privateKeyInfo(); false if it is malformed, has a version
	// other than 0, algorithm parameters or attributes, or the parameter set is unsupported.
	// zeroPadded accepts up to 7 trailing zero bytes, the padding of CKM_AES_KEY_WRAP.
	// The private key itself is not checked.
	bool parsePrivateKeyInfo(const ByteString& der, unsigned long& keyType, unsigned long& parameterSet, ByteString& privateValue, bool zeroPadded = false);

	// Sizes in bytes. RSA components use the public exponent 65537, so every
	// composite public key has a fixed length.
	size_t sigPublicKeyLength(const SigSet* set);
	size_t sigMaxLength(const SigSet* set);			// maximum signature length
	size_t sigMinLength(const SigSet* set);			// ML-DSA signature + one byte
	size_t kemPublicKeyLength(const KemSet* set);
	size_t kemCipherTextLength(const KemSet* set);
	size_t mldsaPublicKeyLength(unsigned long mldsaSet);
	size_t mldsaSignatureLength(unsigned long mldsaSet);
	size_t mlkemPublicKeyLength(unsigned long mlkemSet);
	size_t mlkemCipherTextLength(unsigned long mlkemSet);

	// Range of the composite public key lengths in bytes
	void sigPublicKeyRange(unsigned long& min, unsigned long& max);
	void kemPublicKeyRange(unsigned long& min, unsigned long& max);

	// Length of the CKA_VALUE of the private key: seed plus the traditional private key
	static const size_t MLDSA_SEED_LENGTH = 32;
	static const size_t MLKEM_SEED_LENGTH = 64;
}

// Parameters for composite key generation
class CompositeParameters : public AsymmetricParameters
{
public:
	CompositeParameters() : keyType(0), parameterSet(0) { }

	static const char* type;

	virtual bool areOfType(const char* inType);

	// CKK_COMP_SIG or CKK_COMP_KEM
	void setKeyType(unsigned long inKeyType) { keyType = inKeyType; }
	unsigned long getKeyType() const { return keyType; }

	void setParameterSet(unsigned long inParameterSet) { parameterSet = inParameterSet; }
	unsigned long getParameterSet() const { return parameterSet; }

	virtual ByteString serialise() const;
	virtual bool deserialise(ByteString& serialised);

private:
	unsigned long keyType;
	unsigned long parameterSet;
};

#endif // WITH_COMPOSITE
#endif // !_SOFTHSM_V2_COMPOSITEPARAMETERS_H
