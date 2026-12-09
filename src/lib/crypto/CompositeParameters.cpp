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

/*static*/ const char* CompositeParameters::type = "Composite parameters";

// Brainpool and NIST curve names as known by OpenSSL
#define P256 "prime256v1"
#define P384 "secp384r1"
#define P521 "secp521r1"
#define BP256 "brainpoolP256r1"
#define BP384 "brainpoolP384r1"

static const SigSet sigSets[] =
{
	{ CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256,           "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",    CKP_ML_DSA_44, RSA_PSS,   2048, NULL,  "SHA256",   32 },
	{ CKP_COMP_SIG_MLDSA44_RSA2048_PKCS15_SHA256,        "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", CKP_ML_DSA_44, RSA_PKCS15, 2048, NULL, "SHA256",   32 },
	{ CKP_COMP_SIG_MLDSA44_ED25519_SHA512,               "COMPSIG-MLDSA44-Ed25519-SHA512",        CKP_ML_DSA_44, ED25519,   0,    NULL,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA44_ECDSA_P256_SHA256,            "COMPSIG-MLDSA44-ECDSA-P256-SHA256",     CKP_ML_DSA_44, ECDSA,     0,    P256,  "SHA256",   32 },
	{ CKP_COMP_SIG_MLDSA65_RSA3072_PSS_SHA512,           "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",    CKP_ML_DSA_65, RSA_PSS,   3072, NULL,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA65_RSA3072_PKCS15_SHA512,        "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", CKP_ML_DSA_65, RSA_PKCS15, 3072, NULL, "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA65_RSA4096_PSS_SHA512,           "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",    CKP_ML_DSA_65, RSA_PSS,   4096, NULL,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA65_RSA4096_PKCS15_SHA512,        "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", CKP_ML_DSA_65, RSA_PKCS15, 4096, NULL, "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512,            "COMPSIG-MLDSA65-ECDSA-P256-SHA512",     CKP_ML_DSA_65, ECDSA,     0,    P256,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA65_ECDSA_P384_SHA512,            "COMPSIG-MLDSA65-ECDSA-P384-SHA512",     CKP_ML_DSA_65, ECDSA,     0,    P384,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512, "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",    CKP_ML_DSA_65, ECDSA,     0,    BP256, "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA65_ED25519_SHA512,               "COMPSIG-MLDSA65-Ed25519-SHA512",        CKP_ML_DSA_65, ED25519,   0,    NULL,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA87_ECDSA_P384_SHA512,            "COMPSIG-MLDSA87-ECDSA-P384-SHA512",     CKP_ML_DSA_87, ECDSA,     0,    P384,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512, "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",    CKP_ML_DSA_87, ECDSA,     0,    BP384, "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA87_ED448_SHAKE256,               "COMPSIG-MLDSA87-Ed448-SHAKE256",        CKP_ML_DSA_87, ED448,     0,    NULL,  "SHAKE256", 64 },
	{ CKP_COMP_SIG_MLDSA87_RSA3072_PSS_SHA512,           "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",    CKP_ML_DSA_87, RSA_PSS,   3072, NULL,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA87_RSA4096_PSS_SHA512,           "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",    CKP_ML_DSA_87, RSA_PSS,   4096, NULL,  "SHA512",   64 },
	{ CKP_COMP_SIG_MLDSA87_ECDSA_P521_SHA512,            "COMPSIG-MLDSA87-ECDSA-P521-SHA512",     CKP_ML_DSA_87, ECDSA,     0,    P521,  "SHA512",   64 }
};

static const KemSet kemSets[] =
{
	{ CKP_COMP_KEM_MLKEM768_RSA2048,               "MLKEM768-RSAOAEP2048",  20, CKP_ML_KEM_768,  RSA_OAEP, 2048, NULL },
	{ CKP_COMP_KEM_MLKEM768_RSA3072,               "MLKEM768-RSAOAEP3072",  20, CKP_ML_KEM_768,  RSA_OAEP, 3072, NULL },
	{ CKP_COMP_KEM_MLKEM768_RSA4096,               "MLKEM768-RSAOAEP4096",  20, CKP_ML_KEM_768,  RSA_OAEP, 4096, NULL },
	{ CKP_COMP_KEM_MLKEM768_X25519,                "\x5c\x2e\x2f\x2f\x5e\x5c", 6, CKP_ML_KEM_768, X25519,   0,    NULL },
	{ CKP_COMP_KEM_MLKEM768_ECDH_P256,             "MLKEM768-P256",         13, CKP_ML_KEM_768,  ECDH,     0,    P256 },
	{ CKP_COMP_KEM_MLKEM768_ECDH_P384,             "MLKEM768-P384",         13, CKP_ML_KEM_768,  ECDH,     0,    P384 },
	{ CKP_COMP_KEM_MLKEM768_ECDH_BRAINPOOLP256R1,  "MLKEM768-BP256",        14, CKP_ML_KEM_768,  ECDH,     0,    BP256 },
	{ CKP_COMP_KEM_MLKEM1024_RSA3072,              "MLKEM1024-RSAOAEP3072", 21, CKP_ML_KEM_1024, RSA_OAEP, 3072, NULL },
	{ CKP_COMP_KEM_MLKEM1024_ECDH_P384,            "MLKEM1024-P384",        14, CKP_ML_KEM_1024, ECDH,     0,    P384 },
	{ CKP_COMP_KEM_MLKEM1024_ECDH_BRAINPOOLP384R1, "MLKEM1024-BP384",       15, CKP_ML_KEM_1024, ECDH,     0,    BP384 },
	{ CKP_COMP_KEM_MLKEM1024_X448,                 "MLKEM1024-X448",        14, CKP_ML_KEM_1024, X448,     0,    NULL },
	{ CKP_COMP_KEM_MLKEM1024_ECDH_P521,            "MLKEM1024-P521",        14, CKP_ML_KEM_1024, ECDH,     0,    P521 }
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

const SigSet* Composite::findSig(unsigned long parameterSet)
{
	for (size_t i = 0; i < COUNT(sigSets); i++)
		if (sigSets[i].parameterSet == parameterSet)
			return &sigSets[i];
	return NULL;
}

const KemSet* Composite::findKem(unsigned long parameterSet)
{
	for (size_t i = 0; i < COUNT(kemSets); i++)
		if (kemSets[i].parameterSet == parameterSet)
			return &kemSets[i];
	return NULL;
}

// Size in bytes of an elliptic curve field element
static size_t ecFieldLength(const char* curve)
{
	if (curve == NULL) return 0;
	if (strstr(curve, "256") != NULL) return 32;
	if (strstr(curve, "384") != NULL) return 48;
	if (strstr(curve, "521") != NULL) return 66;
	return 0;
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

// Maximum length of the traditional public key
static size_t tradPublicKeyLength(Trad trad, unsigned rsaBits, const char* curve)
{
	switch (trad)
	{
		case RSA_PSS:
		case RSA_PKCS15:
		case RSA_OAEP:
			return rsaPublicKeyLength(rsaBits);
		case ECDSA:
		case ECDH:
			return 1 + 2 * ecFieldLength(curve);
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

// Minimum length of the traditional public key; the RSA modulus has leading zeros stripped
static size_t tradPublicKeyMinLength(Trad trad, unsigned rsaBits, const char* curve)
{
	size_t max = tradPublicKeyLength(trad, rsaBits, curve);
	switch (trad)
	{
		case RSA_PSS:
		case RSA_PKCS15:
		case RSA_OAEP:
			return max - 2;
		default:
			return max;
	}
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
			switch (ecFieldLength(set->curve))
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

size_t Composite::sigPublicKeyMinLength(const SigSet* set)
{
	if (set == NULL) return 0;
	return mldsaPublicKeyLength(set->mldsaSet) + tradPublicKeyMinLength(set->trad, set->rsaBits, set->curve);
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

size_t Composite::kemPublicKeyMinLength(const KemSet* set)
{
	if (set == NULL) return 0;
	return mlkemPublicKeyLength(set->mlkemSet) + tradPublicKeyMinLength(set->trad, set->rsaBits, set->curve);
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
		unsigned long lo = (unsigned long)sigPublicKeyMinLength(&sigSets[i]);
		unsigned long hi = (unsigned long)sigPublicKeyLength(&sigSets[i]);
		if (lo < min) min = lo;
		if (hi > max) max = hi;
	}
}

void Composite::kemPublicKeyRange(unsigned long& min, unsigned long& max)
{
	min = (unsigned long)-1;
	max = 0;
	for (size_t i = 0; i < COUNT(kemSets); i++)
	{
		unsigned long lo = (unsigned long)kemPublicKeyMinLength(&kemSets[i]);
		unsigned long hi = (unsigned long)kemPublicKeyLength(&kemSets[i]);
		if (lo < min) min = lo;
		if (hi > max) max = hi;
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
