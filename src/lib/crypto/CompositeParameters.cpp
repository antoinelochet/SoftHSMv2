/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeParameters.cpp

 Composite signature and KEM parameter sets
 *****************************************************************************/

#include "config.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include <string.h>
#include "cryptoki.h"

using namespace Composite;

// Tag, definite length and content
static ByteString derElement(unsigned char tag, const ByteString& content)
{
	ByteString out;
	out += tag;
	size_t len = content.size();
	if (len < 0x80)
	{
		out += (unsigned char) len;
	}
	else
	{
		unsigned char bytes[sizeof(size_t)];
		size_t n = 0;
		for (size_t l = len; l > 0; l >>= 8)
			bytes[n++] = (unsigned char)(l & 0xff);
		out += (unsigned char)(0x80 | n);
		while (n > 0)
			out += bytes[--n];
	}
	out += content;
	return out;
}

/*static*/ const char* CompositeParameters::type = "Composite parameters";

// Brainpool and NIST curves
static const Curve P256 = { "prime256v1", 32 };
static const Curve P384 = { "secp384r1", 48 };
static const Curve P521 = { "secp521r1", 66 };
static const Curve BP256 = { "brainpoolP256r1", 32 };
static const Curve BP384 = { "brainpoolP384r1", 48 };

static const SigSet sigSets[] =
{
	{ CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256,           "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",    CKP_ML_DSA_44, RSA_PSS,   2048, NULL,  "SHA256",   32, 37 },
	{ CKP_COMP_SIG_MLDSA44_RSA2048_PKCS15_SHA256,        "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", CKP_ML_DSA_44, RSA_PKCS15, 2048, NULL, "SHA256",   32, 38 },
	{ CKP_COMP_SIG_MLDSA44_ED25519_SHA512,               "COMPSIG-MLDSA44-Ed25519-SHA512",        CKP_ML_DSA_44, ED25519,   0,    NULL,  "SHA512",   64, 39 },
	{ CKP_COMP_SIG_MLDSA44_ECDSA_P256_SHA256,            "COMPSIG-MLDSA44-ECDSA-P256-SHA256",     CKP_ML_DSA_44, ECDSA,     0,    &P256,  "SHA256",   32, 40 },
	{ CKP_COMP_SIG_MLDSA65_RSA3072_PSS_SHA512,           "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",    CKP_ML_DSA_65, RSA_PSS,   3072, NULL,  "SHA512",   64, 41 },
	{ CKP_COMP_SIG_MLDSA65_RSA3072_PKCS15_SHA512,        "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", CKP_ML_DSA_65, RSA_PKCS15, 3072, NULL, "SHA512",   64, 42 },
	{ CKP_COMP_SIG_MLDSA65_RSA4096_PSS_SHA512,           "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",    CKP_ML_DSA_65, RSA_PSS,   4096, NULL,  "SHA512",   64, 43 },
	{ CKP_COMP_SIG_MLDSA65_RSA4096_PKCS15_SHA512,        "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", CKP_ML_DSA_65, RSA_PKCS15, 4096, NULL, "SHA512",   64, 44 },
	{ CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512,            "COMPSIG-MLDSA65-ECDSA-P256-SHA512",     CKP_ML_DSA_65, ECDSA,     0,    &P256,  "SHA512",   64, 45 },
	{ CKP_COMP_SIG_MLDSA65_ECDSA_P384_SHA512,            "COMPSIG-MLDSA65-ECDSA-P384-SHA512",     CKP_ML_DSA_65, ECDSA,     0,    &P384,  "SHA512",   64, 46 },
	{ CKP_COMP_SIG_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512, "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",    CKP_ML_DSA_65, ECDSA,     0,    &BP256, "SHA512",   64, 47 },
	{ CKP_COMP_SIG_MLDSA65_ED25519_SHA512,               "COMPSIG-MLDSA65-Ed25519-SHA512",        CKP_ML_DSA_65, ED25519,   0,    NULL,  "SHA512",   64, 48 },
	{ CKP_COMP_SIG_MLDSA87_ECDSA_P384_SHA512,            "COMPSIG-MLDSA87-ECDSA-P384-SHA512",     CKP_ML_DSA_87, ECDSA,     0,    &P384,  "SHA512",   64, 49 },
	{ CKP_COMP_SIG_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512, "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",    CKP_ML_DSA_87, ECDSA,     0,    &BP384, "SHA512",   64, 50 },
	{ CKP_COMP_SIG_MLDSA87_ED448_SHAKE256,               "COMPSIG-MLDSA87-Ed448-SHAKE256",        CKP_ML_DSA_87, ED448,     0,    NULL,  "SHAKE256", 64, 51 },
	{ CKP_COMP_SIG_MLDSA87_RSA3072_PSS_SHA512,           "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",    CKP_ML_DSA_87, RSA_PSS,   3072, NULL,  "SHA512",   64, 52 },
	{ CKP_COMP_SIG_MLDSA87_RSA4096_PSS_SHA512,           "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",    CKP_ML_DSA_87, RSA_PSS,   4096, NULL,  "SHA512",   64, 53 },
	{ CKP_COMP_SIG_MLDSA87_ECDSA_P521_SHA512,            "COMPSIG-MLDSA87-ECDSA-P521-SHA512",     CKP_ML_DSA_87, ECDSA,     0,    &P521,  "SHA512",   64, 54 }
};

static const KemSet kemSets[] =
{
	{ CKP_COMP_KEM_MLKEM768_RSA2048,               "MLKEM768-RSAOAEP2048",  20, CKP_ML_KEM_768,  RSA_OAEP, 2048, NULL, 55 },
	{ CKP_COMP_KEM_MLKEM768_RSA3072,               "MLKEM768-RSAOAEP3072",  20, CKP_ML_KEM_768,  RSA_OAEP, 3072, NULL, 56 },
	{ CKP_COMP_KEM_MLKEM768_RSA4096,               "MLKEM768-RSAOAEP4096",  20, CKP_ML_KEM_768,  RSA_OAEP, 4096, NULL, 57 },
	{ CKP_COMP_KEM_MLKEM768_X25519,                "\x5c\x2e\x2f\x2f\x5e\x5c", 6, CKP_ML_KEM_768, X25519,   0,    NULL, 58 },
	{ CKP_COMP_KEM_MLKEM768_ECDH_P256,             "MLKEM768-P256",         13, CKP_ML_KEM_768,  ECDH,     0,    &P256, 59 },
	{ CKP_COMP_KEM_MLKEM768_ECDH_P384,             "MLKEM768-P384",         13, CKP_ML_KEM_768,  ECDH,     0,    &P384, 60 },
	{ CKP_COMP_KEM_MLKEM768_ECDH_BRAINPOOLP256R1,  "MLKEM768-BP256",        14, CKP_ML_KEM_768,  ECDH,     0,    &BP256, 61 },
	{ CKP_COMP_KEM_MLKEM1024_RSA3072,              "MLKEM1024-RSAOAEP3072", 21, CKP_ML_KEM_1024, RSA_OAEP, 3072, NULL, 62 },
	{ CKP_COMP_KEM_MLKEM1024_ECDH_P384,            "MLKEM1024-P384",        14, CKP_ML_KEM_1024, ECDH,     0,    &P384, 63 },
	{ CKP_COMP_KEM_MLKEM1024_ECDH_BRAINPOOLP384R1, "MLKEM1024-BP384",       15, CKP_ML_KEM_1024, ECDH,     0,    &BP384, 64 },
	{ CKP_COMP_KEM_MLKEM1024_X448,                 "MLKEM1024-X448",        14, CKP_ML_KEM_1024, X448,     0,    NULL, 65 },
	{ CKP_COMP_KEM_MLKEM1024_ECDH_P521,            "MLKEM1024-P521",        14, CKP_ML_KEM_1024, ECDH,     0,    &P521, 66 }
};

// Last arc of the OID 1.3.6.1.5.5.7.6 of a parameter set, 0 if the set is unsupported
static unsigned oidArc(unsigned long keyType, unsigned long parameterSet)
{
	if (keyType == CKK_COMP_SIG)
	{
		const SigSet* set = findSig(parameterSet);
		return set != NULL ? set->oidArc : 0;
	}
	if (keyType == CKK_COMP_KEM)
	{
		const KemSet* set = findKem(parameterSet);
		return set != NULL ? set->oidArc : 0;
	}
	return 0;
}

// AlgorithmIdentifier SEQUENCE { OID 1.3.6.1.5.5.7.6 } without the last arc; all arcs are below 128
// and the composite specifications leave the parameters absent
static const unsigned char algorithmPrefix[] = { 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06 };

// SubjectPublicKeyInfo of a composite public key: the BIT STRING holds the public
// key as in CKA_VALUE (RFC 10073 and the composite KEM draft)
ByteString Composite::publicKeyInfo(unsigned long keyType, unsigned long parameterSet, const ByteString& publicValue)
{
	unsigned arc = oidArc(keyType, parameterSet);
	if (arc == 0 || publicValue.size() == 0) return ByteString();

	ByteString info(algorithmPrefix, sizeof(algorithmPrefix));
	info += (unsigned char) arc;

	// BIT STRING with no unused bits
	ByteString bits;
	bits += (unsigned char) 0x00;
	bits += publicValue;
	info += derElement(0x03, bits);

	return derElement(0x30, info);
}

// PrivateKeyInfo (RFC 5208) of a composite private key: version 0, no attributes, and the
// OCTET STRING holds the private key as in CKA_VALUE (RFC 10073 and the composite KEM draft)
ByteString Composite::privateKeyInfo(unsigned long keyType, unsigned long parameterSet, const ByteString& privateValue)
{
	unsigned arc = oidArc(keyType, parameterSet);
	if (arc == 0 || privateValue.size() == 0) return ByteString();

	static const unsigned char version[] = { 0x02, 0x01, 0x00 };
	ByteString info(version, sizeof(version));
	info += ByteString(algorithmPrefix, sizeof(algorithmPrefix));
	info += (unsigned char) arc;
	info += derElement(0x04, privateValue);

	return derElement(0x30, info);
}

// Read the header of a DER element with the given tag at pos; on success pos is the
// start of the content. Only the minimal definite length encoding is accepted.
static bool derHeader(const ByteString& in, size_t& pos, unsigned char tag, size_t& length)
{
	const unsigned char* p = in.const_byte_str();
	size_t size = in.size();
	if (pos + 2 > size || p[pos] != tag) return false;
	size_t first = p[pos + 1];
	pos += 2;
	if (first < 0x80)
	{
		length = first;
	}
	else
	{
		size_t n = first & 0x7f;
		if (n == 0 || n > sizeof(size_t) || pos + n > size || p[pos] == 0) return false;
		length = 0;
		for (size_t i = 0; i < n; i++)
			length = (length << 8) | p[pos++];
		if (length < 0x80) return false;
	}
	return length <= size - pos;
}

bool Composite::parsePrivateKeyInfo(const ByteString& der, unsigned long& keyType, unsigned long& parameterSet, ByteString& privateValue, bool zeroPadded)
{
	const unsigned char* p = der.const_byte_str();
	size_t pos = 0, length = 0;
	if (!derHeader(der, pos, 0x30, length)) return false;
	size_t end = pos + length;
	if (end != der.size())
	{
		// CKM_AES_KEY_WRAP pads to its 8 byte block with zeros
		if (!zeroPadded || der.size() - end >= 8) return false;
		for (size_t i = end; i < der.size(); i++)
			if (p[i] != 0x00) return false;
	}

	// Version 0
	if (!derHeader(der, pos, 0x02, length) || length != 1 || p[pos] != 0x00) return false;
	pos += 1;

	// AlgorithmIdentifier of a composite parameter set, without parameters
	if (pos + sizeof(algorithmPrefix) + 1 > end ||
	    memcmp(p + pos, algorithmPrefix, sizeof(algorithmPrefix)) != 0) return false;
	unsigned arc = p[pos + sizeof(algorithmPrefix)];
	pos += sizeof(algorithmPrefix) + 1;

	// The private key fills the rest: no attributes
	if (!derHeader(der, pos, 0x04, length) || length == 0 || pos + length != end) return false;

	for (const SigSet& set : sigSets)
	{
		if (set.oidArc != arc) continue;
		if (findSig(set.parameterSet) == NULL) return false;
		keyType = CKK_COMP_SIG;
		parameterSet = set.parameterSet;
		privateValue = der.substr(pos, length);
		return true;
	}
	for (const KemSet& set : kemSets)
	{
		if (set.oidArc != arc) continue;
		if (findKem(set.parameterSet) == NULL) return false;
		keyType = CKK_COMP_KEM;
		parameterSet = set.parameterSet;
		privateValue = der.substr(pos, length);
		return true;
	}
	return false;
}

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

const SigSet* Composite::findSig(unsigned long parameterSet)
{
	if (!supportedSig(parameterSet))
		return NULL;
	for (size_t i = 0; i < COUNT(sigSets); i++)
		if (sigSets[i].parameterSet == parameterSet)
			return &sigSets[i];
	return NULL;
}

const KemSet* Composite::findKem(unsigned long parameterSet)
{
	if (!supportedKem(parameterSet))
		return NULL;
	for (size_t i = 0; i < COUNT(kemSets); i++)
		if (kemSets[i].parameterSet == parameterSet)
			return &kemSets[i];
	return NULL;
}

// Length of the DER encoded RSAPublicKey with a 65537 exponent
static size_t rsaPublicKeyLength(unsigned bits)
{
	switch (bits)
	{
		case 2048: return 270;
		case 3072: return 398;
		case 4096: return 526;
		default: return 0;
	}
}

// Length of the traditional public key
static size_t tradPublicKeyLength(Trad trad, unsigned rsaBits, const Curve* curve)
{
	switch (trad)
	{
		case RSA_PSS:
		case RSA_PKCS15:
		case RSA_OAEP:
			return rsaPublicKeyLength(rsaBits);
		case ECDSA:
		case ECDH:
			return 1 + 2 * curve->fieldLength;
		case ED25519:
		case X25519:
			return 32;
		case ED448:
			return 57;
		case X448:
			return 56;
	}
	return 0;
}

// Maximum length of the traditional signature
static size_t tradSignatureLength(const SigSet* set)
{
	switch (set->trad)
	{
		case RSA_PSS:
		case RSA_PKCS15:
			return set->rsaBits / 8;
		case ECDSA:
			// DER Ecdsa-Sig-Value with two maximum size integers
			switch (set->curve->fieldLength)
			{
				case 32: return 72;
				case 48: return 104;
				default: return 139;
			}
		case ED25519:
			return 64;
		case ED448:
			return 114;
		default:
			return 0;
	}
}

size_t Composite::mldsaPublicKeyLength(unsigned long mldsaSet)
{
	switch (mldsaSet)
	{
		case CKP_ML_DSA_44: return 1312;
		case CKP_ML_DSA_65: return 1952;
		case CKP_ML_DSA_87: return 2592;
		default: return 0;
	}
}

size_t Composite::mldsaSignatureLength(unsigned long mldsaSet)
{
	switch (mldsaSet)
	{
		case CKP_ML_DSA_44: return 2420;
		case CKP_ML_DSA_65: return 3309;
		case CKP_ML_DSA_87: return 4627;
		default: return 0;
	}
}

size_t Composite::mlkemPublicKeyLength(unsigned long mlkemSet)
{
	switch (mlkemSet)
	{
		case CKP_ML_KEM_768: return 1184;
		case CKP_ML_KEM_1024: return 1568;
		default: return 0;
	}
}

size_t Composite::mlkemCipherTextLength(unsigned long mlkemSet)
{
	switch (mlkemSet)
	{
		case CKP_ML_KEM_768: return 1088;
		case CKP_ML_KEM_1024: return 1568;
		default: return 0;
	}
}

size_t Composite::sigPublicKeyLength(const SigSet* set)
{
	if (set == NULL) return 0;
	return mldsaPublicKeyLength(set->mldsaSet) + tradPublicKeyLength(set->trad, set->rsaBits, set->curve);
}

size_t Composite::sigMaxLength(const SigSet* set)
{
	if (set == NULL) return 0;
	return mldsaSignatureLength(set->mldsaSet) + tradSignatureLength(set);
}

size_t Composite::sigMinLength(const SigSet* set)
{
	if (set == NULL) return 0;
	return mldsaSignatureLength(set->mldsaSet) + 1;
}

size_t Composite::kemPublicKeyLength(const KemSet* set)
{
	if (set == NULL) return 0;
	return mlkemPublicKeyLength(set->mlkemSet) + tradPublicKeyLength(set->trad, set->rsaBits, set->curve);
}

// The ciphertext of the traditional KEM is the RSA-OAEP block or the ephemeral public key
size_t Composite::kemCipherTextLength(const KemSet* set)
{
	if (set == NULL) return 0;
	size_t trad;
	switch (set->trad)
	{
		case RSA_OAEP:
			trad = set->rsaBits / 8;
			break;
		default:
			trad = tradPublicKeyLength(set->trad, set->rsaBits, set->curve);
			break;
	}
	return mlkemCipherTextLength(set->mlkemSet) + trad;
}

void Composite::sigPublicKeyRange(unsigned long& min, unsigned long& max)
{
	min = (unsigned long)-1;
	max = 0;
	for (size_t i = 0; i < COUNT(sigSets); i++)
	{
		if (!supportedSig(sigSets[i].parameterSet)) continue;
		unsigned long length = (unsigned long)sigPublicKeyLength(&sigSets[i]);
		if (length < min) min = length;
		if (length > max) max = length;
	}
}

void Composite::kemPublicKeyRange(unsigned long& min, unsigned long& max)
{
	min = (unsigned long)-1;
	max = 0;
	for (size_t i = 0; i < COUNT(kemSets); i++)
	{
		if (!supportedKem(kemSets[i].parameterSet)) continue;
		unsigned long length = (unsigned long)kemPublicKeyLength(&kemSets[i]);
		if (length < min) min = length;
		if (length > max) max = length;
	}
}

// Are the parameters of the given type?
bool CompositeParameters::areOfType(const char* inType)
{
	if (inType == NULL) return false;
	return strcmp(type, inType) == 0;
}

ByteString CompositeParameters::serialise() const
{
	return ByteString(keyType).serialise() + ByteString(parameterSet).serialise();
}

bool CompositeParameters::deserialise(ByteString& serialised)
{
	ByteString dKeyType = ByteString::chainDeserialise(serialised);
	ByteString dParameterSet = ByteString::chainDeserialise(serialised);

	if (dKeyType.size() != 8 || dParameterSet.size() != 8)
		return false;

	keyType = dKeyType.long_val();
	parameterSet = dParameterSet.long_val();
	return true;
}
#endif
