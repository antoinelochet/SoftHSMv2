/*
 * Copyright (c) 2012 SURFnet
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
 * GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
 * IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*****************************************************************************
 SignVerifyTests.cpp

 Contains test cases for:
	 C_SignInit
	 C_Sign
	 C_SignUpdate
	 C_SignFinal
	 C_VerifyInit
	 C_Verify
	 C_VerifyUpdate
	 C_VerifyFinal

 *****************************************************************************/

#include <config.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <algorithm>
#include <vector>
#include "SignVerifyTests.h"
#ifdef P11_TEST_COMPOSITE
#include "../crypto/CompositeSupport.h"
#include "../crypto/test/CompositeSigKAT.h"
#endif
#if defined(WITH_SLH_DSA) && !defined(P11_SHARED_LIBRARY)
#include <openssl/evp.h>
#include <openssl/err.h>
#endif
#ifdef _WIN32
#include "setenv.h"
#endif

// CKA_TOKEN
const CK_BBOOL ON_TOKEN = CK_TRUE;
const CK_BBOOL IN_SESSION = CK_FALSE;

// CKA_PRIVATE
const CK_BBOOL IS_PRIVATE = CK_TRUE;
const CK_BBOOL IS_PUBLIC = CK_FALSE;

static std::vector<CK_BYTE> hexToBytes(const char* hex)
{
	std::vector<CK_BYTE> out;
	for (size_t i = 0; hex[i] != '\0' && hex[i+1] != '\0'; i += 2)
	{
		char byte[3] = { hex[i], hex[i+1], '\0' };
		out.push_back((CK_BYTE)strtoul(byte, NULL, 16));
	}
	return out;
}


CPPUNIT_TEST_SUITE_REGISTRATION(SignVerifyTests);

CK_RV SignVerifyTests::generateRSA(CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_RSA;
	CK_ULONG bits = 1536;
	CK_BYTE pubExp[] = {0x01, 0x00, 0x01};
	CK_BYTE label[] = { 0x12, 0x34 }; // dummy
	CK_BYTE id[] = { 123 } ; // dummy
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_ENCRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_WRAP, &bFalse, sizeof(bFalse) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) },
		{ CKA_MODULUS_BITS, &bits, sizeof(bits) },
		{ CKA_PUBLIC_EXPONENT, &pubExp[0], sizeof(pubExp) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		// CKM_RSA_X_509 signing is raw RSA decryption and needs CKA_DECRYPT
		{ CKA_DECRYPT, &bTrue, sizeof(bTrue) },
		{ CKA_UNWRAP, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_EXTRACTABLE, &bFalse, sizeof(bFalse) }
	};

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
							 pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
							 prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
							 &hPuk, &hPrk) );
}

#ifdef WITH_ECC
CK_RV SignVerifyTests::generateEC(const char* curve, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_EC;
	CK_BYTE oidP256[] = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
	CK_BYTE oidP384[] = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 };
	CK_BYTE oidP521[] = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23 };
	CK_BYTE label[] = { 0x12, 0x34 }; // dummy
	CK_BYTE id[] = { 123 } ; // dummy
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;

	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, NULL, 0 },
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_ENCRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_WRAP, &bFalse, sizeof(bFalse) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_DECRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_UNWRAP, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_EXTRACTABLE, &bFalse, sizeof(bFalse) }
	};

	/* Select the curve */
	if (strcmp(curve, "P-256") == 0)
	{
		pukAttribs[0].pValue = oidP256;
		pukAttribs[0].ulValueLen = sizeof(oidP256);
	}
	else if (strcmp(curve, "P-384") == 0)
	{
		pukAttribs[0].pValue = oidP384;
		pukAttribs[0].ulValueLen = sizeof(oidP384);
	}
	else if (strcmp(curve, "P-521") == 0)
	{
		pukAttribs[0].pValue = oidP521;
		pukAttribs[0].ulValueLen = sizeof(oidP521);
	}
	else
	{
		return CKR_GENERAL_ERROR;
	}

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
							 pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
							 prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
							 &hPuk, &hPrk) );
}
#endif

#ifdef WITH_EDDSA
CK_RV SignVerifyTests::generateED(const char* curve, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { CKM_EC_EDWARDS_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_EC_EDWARDS;
	CK_BYTE curveNameEd25519[] = { 0x13, 0x0c, 0x65, 0x64, 0x77, 0x61, 0x72,
				       0x64, 0x73, 0x32, 0x35, 0x35, 0x31, 0x39 };
	CK_BYTE curveNameEd448[] = { 0x13, 0x0a, 0x65, 0x64, 0x77, 0x61,
				     0x72, 0x64, 0x73, 0x34, 0x34, 0x38 };
	CK_BYTE label[] = { 0x12, 0x34 }; // dummy
	CK_BYTE id[] = { 123 } ; // dummy
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;

	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_EC_PARAMS, NULL, 0 },
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_ENCRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_WRAP, &bFalse, sizeof(bFalse) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_DECRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_UNWRAP, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_EXTRACTABLE, &bFalse, sizeof(bFalse) }
	};

	/* Select the curve */
	if (strcmp(curve, "Ed25519") == 0)
	{
		pukAttribs[0].pValue = curveNameEd25519;
		pukAttribs[0].ulValueLen = sizeof(curveNameEd25519);
	}
	else if (strcmp(curve, "Ed448") == 0)
	{
		pukAttribs[0].pValue = curveNameEd448;
		pukAttribs[0].ulValueLen = sizeof(curveNameEd448);
	}
	else
	{
		return CKR_GENERAL_ERROR;
	}

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
							 pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
							 prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
							 &hPuk, &hPrk) );
}
#endif

#ifdef WITH_ML_DSA
CK_RV SignVerifyTests::generateMLDSA(CK_ULONG parameterSet, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { CKM_ML_DSA_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_ML_DSA;
	CK_BYTE label[] = { 0x12, 0x34 }; // dummy
	CK_BYTE id[] = { 123 } ; // dummy
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;

	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_ENCRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_WRAP, &bFalse, sizeof(bFalse) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_DECRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_UNWRAP, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_EXTRACTABLE, &bFalse, sizeof(bFalse) }
	};

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
							 pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
							 prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
							 &hPuk, &hPrk) );
}
#endif

#ifdef WITH_SLH_DSA
/** Generate an SLH-DSA pair with the requested parameter set and object visibility. */
CK_RV SignVerifyTests::generateSLHDSA(CK_ULONG parameterSet, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk) {
	CK_MECHANISM mechanism = { CKM_SLH_DSA_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_SLH_DSA;
	CK_BYTE label[] = { 0x12, 0x34 }; // dummy
	CK_BYTE id[] = { 123 } ; // dummy
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;

	CK_ATTRIBUTE pukAttribs[] =
	{
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_ENCRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_WRAP, &bFalse, sizeof(bFalse) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] =
	{
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_DECRYPT, &bFalse, sizeof(bFalse) },
		{ CKA_UNWRAP, &bFalse, sizeof(bFalse) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_EXTRACTABLE, &bFalse, sizeof(bFalse) }
	};

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
							 pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
							 prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
							 &hPuk, &hPrk) );
}
#endif



/** Sign and verify a complete message, then reject changed data and mismatched SLH-DSA contexts. */
void SignVerifyTests::signVerifySingle(CK_MECHANISM_TYPE mechanismType, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_VOID_PTR param /* = NULL_PTR */, CK_ULONG paramLen /* = 0 */)
{
	CK_RV rv;
	CK_MECHANISM mechanism = { mechanismType, param, paramLen };
	CK_BYTE data[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,0x0C, 0x0D, 0x0F };
	CK_BYTE signature[64 * 1024];
	CK_ULONG ulSignatureLen = 0;

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession,&mechanism,hPrivateKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession,data,sizeof(data),signature,&ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Verify(hSession,data,sizeof(data),signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

#ifdef WITH_SLH_DSA
	if (mechanismType == CKM_SLH_DSA && param != NULL &&
	    static_cast<CK_SIGN_ADDITIONAL_CONTEXT*>(param)->ulContextLen > 0)
		verifySLHDSAContexts(hSession, hPublicKey, data, sizeof(data), signature,
			ulSignatureLen, static_cast<CK_SIGN_ADDITIONAL_CONTEXT*>(param), false);
#endif

	// verify again, but now change the input that is being signed.
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	data[0] = 0xff;
	rv = CRYPTOKI_F_PTR( C_Verify(hSession,data,sizeof(data),signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_SIGNATURE_INVALID);
}

void SignVerifyTests::signVerifySingleData(size_t dataSize, CK_MECHANISM_TYPE mechanismType, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_VOID_PTR param /* = NULL_PTR */, CK_ULONG paramLen /* = 0 */)
{
	CK_RV rv;
	CK_MECHANISM mechanism = { mechanismType, param, paramLen };
	CK_BYTE signature[64 * 1024];
	CK_ULONG ulSignatureLen = 0;

	CPPUNIT_ASSERT(dataSize > 0);
	CK_BYTE *data = (CK_BYTE*)malloc(dataSize);
	CPPUNIT_ASSERT(data != NULL);

	for (size_t i = 0; i < dataSize; i++)
		data[i] = (CK_BYTE) i;

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession,&mechanism,hPrivateKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession,data,dataSize,signature,&ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Verify(hSession,data,dataSize,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	// verify again, but now change the input that is being signed.
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	data[0] = 0xff;
	rv = CRYPTOKI_F_PTR( C_Verify(hSession,data,dataSize,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_SIGNATURE_INVALID);

	free(data);
}

void SignVerifyTests::signVerifySingleData(CK_BYTE_PTR data, size_t dataSize, CK_MECHANISM_TYPE mechanismType, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_VOID_PTR param /* = NULL_PTR */, CK_ULONG paramLen /* = 0 */)
{
	CK_RV rv;
	CK_MECHANISM mechanism = { mechanismType, param, paramLen };
	CK_BYTE signature[1024];
	CK_ULONG ulSignatureLen = 0;

	CPPUNIT_ASSERT(dataSize > 0);
	CPPUNIT_ASSERT(data != NULL);

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession,&mechanism,hPrivateKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession,data,dataSize,signature,&ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Verify(hSession,data,dataSize,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	// verify again, but now change the input that is being signed.
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_BYTE origByte = data[0];
	data[0] = 0xff;
	rv = CRYPTOKI_F_PTR( C_Verify(hSession,data,dataSize,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_SIGNATURE_INVALID);

	// the caller owns the buffer and may reuse it, so leave it untouched
	data[0] = origByte;
}

/** Sign and verify with different update boundaries and reject altered data or contexts. */
void SignVerifyTests::signVerifyMulti(CK_MECHANISM_TYPE mechanismType, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_VOID_PTR param /* = NULL_PTR */, CK_ULONG paramLen /* = 0 */)
{
	CK_RV rv;
	CK_MECHANISM mechanism = { mechanismType, param, paramLen };
	CK_BYTE data[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,0x0C, 0x0D, 0x0F };
	CK_BYTE signature[64 * 1024];
	CK_ULONG ulSignatureLen = 0;

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession,&mechanism,hPrivateKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv =CRYPTOKI_F_PTR( C_SignUpdate(hSession,data,5) );
	CPPUNIT_ASSERT(rv==CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignUpdate(hSession,data+5,sizeof(data)-5) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	ulSignatureLen = sizeof(signature);
	rv =CRYPTOKI_F_PTR( C_SignFinal(hSession,signature,&ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSession,data,7) );
	CPPUNIT_ASSERT(rv==CKR_OK);
	rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSession,data+7,sizeof(data)-7) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyFinal(hSession,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

#ifdef WITH_SLH_DSA
	if (mechanismType == CKM_SLH_DSA && param != NULL &&
	    static_cast<CK_SIGN_ADDITIONAL_CONTEXT*>(param)->ulContextLen > 0)
		verifySLHDSAContexts(hSession, hPublicKey, data, sizeof(data), signature,
			ulSignatureLen, static_cast<CK_SIGN_ADDITIONAL_CONTEXT*>(param), true);
#endif

	// verify again, but now change the input that is being signed.
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	data[0] = 0xff;
	rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSession,data,7) );
	CPPUNIT_ASSERT(rv==CKR_OK);
	rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSession,data+7,sizeof(data)-7) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyFinal(hSession,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_SIGNATURE_INVALID);
}

void SignVerifyTests::testRsaSignVerify()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;
	CK_RSA_PKCS_PSS_PARAMS params[] = {
		{ CKM_SHA_1,  CKG_MGF1_SHA1,   0  },
		{ CKM_SHA224, CKG_MGF1_SHA224, 28 },
		{ CKM_SHA256, CKG_MGF1_SHA256, 32 },
		{ CKM_SHA384, CKG_MGF1_SHA384, 0  },
		{ CKM_SHA512, CKG_MGF1_SHA512, 0  },
#ifdef WITH_SHA3
		{ CKM_SHA3_224, CKG_MGF1_SHA3_224, 28 },
		{ CKM_SHA3_256, CKG_MGF1_SHA3_256, 32 },
		{ CKM_SHA3_384, CKG_MGF1_SHA3_384, 48 },
		{ CKM_SHA3_512, CKG_MGF1_SHA3_512, 64 }
#endif
	};

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	// Public Session keys
	rv = generateRSA(hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	signVerifySingle(CKM_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_RSA_X_509, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_MD5_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SHA1_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SHA224_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SHA256_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SHA384_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SHA512_RSA_PKCS, hSessionRO, hPuk,hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_SHA3_224_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_256_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_384_RSA_PKCS, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_512_RSA_PKCS, hSessionRO, hPuk,hPrk);
#endif

#ifdef WITH_RAW_PSS
	signVerifySingleData(20, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingleData(28, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingleData(32, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingleData(48, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingleData(64, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
#ifdef WITH_SHA3
	signVerifySingleData(28, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifySingleData(32, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[6], sizeof(params[6]));
	signVerifySingleData(48, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[7], sizeof(params[7]));
	signVerifySingleData(64, CKM_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[8], sizeof(params[8]));
#endif
#endif

	signVerifyMulti(CKM_SHA1_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_SHA224_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_SHA256_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_SHA384_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_SHA512_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
#ifdef WITH_SHA3
	signVerifyMulti(CKM_SHA3_224_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_SHA3_256_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[6], sizeof(params[6]));
	signVerifyMulti(CKM_SHA3_384_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[7], sizeof(params[7]));
	signVerifyMulti(CKM_SHA3_512_RSA_PKCS_PSS, hSessionRO, hPuk,hPrk, &params[8], sizeof(params[8]));
#endif

	// Private Session Keys
	rv = generateRSA(hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	signVerifySingle(CKM_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifySingle(CKM_RSA_X_509, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_MD5_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA1_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA224_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA256_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA384_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA512_RSA_PKCS, hSessionRW, hPuk,hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_SHA3_224_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_256_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_384_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_512_RSA_PKCS, hSessionRW, hPuk,hPrk);
#endif
	signVerifyMulti(CKM_SHA1_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_SHA224_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_SHA256_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_SHA384_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_SHA512_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[4], sizeof(params[4]));
#ifdef WITH_SHA3
	signVerifyMulti(CKM_SHA3_224_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_SHA3_256_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[6], sizeof(params[6]));
	signVerifyMulti(CKM_SHA3_384_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[7], sizeof(params[7]));
	signVerifyMulti(CKM_SHA3_512_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[8], sizeof(params[8]));
#endif

	// Public Token Keys
	rv = generateRSA(hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	signVerifySingle(CKM_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifySingle(CKM_RSA_X_509, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_MD5_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA1_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA224_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA256_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA384_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA512_RSA_PKCS, hSessionRW, hPuk,hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_SHA3_224_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_256_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_384_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_512_RSA_PKCS, hSessionRW, hPuk,hPrk);
#endif
	signVerifyMulti(CKM_SHA1_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_SHA224_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_SHA256_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_SHA384_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_SHA512_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[4], sizeof(params[4]));
#ifdef WITH_SHA3
	signVerifyMulti(CKM_SHA3_224_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_SHA3_256_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[6], sizeof(params[6]));
	signVerifyMulti(CKM_SHA3_384_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[7], sizeof(params[7]));
	signVerifyMulti(CKM_SHA3_512_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[8], sizeof(params[8]));
#endif

	// Private Token Keys
	rv = generateRSA(hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	signVerifySingle(CKM_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifySingle(CKM_RSA_X_509, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_MD5_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA1_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA224_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA256_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA384_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA512_RSA_PKCS, hSessionRW, hPuk,hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_SHA3_224_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_256_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_384_RSA_PKCS, hSessionRW, hPuk,hPrk);
	signVerifyMulti(CKM_SHA3_512_RSA_PKCS, hSessionRW, hPuk,hPrk);
#endif
	signVerifyMulti(CKM_SHA1_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_SHA224_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_SHA256_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_SHA384_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_SHA512_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[4], sizeof(params[4]));
#ifdef WITH_SHA3
	signVerifyMulti(CKM_SHA3_224_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_SHA3_256_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[6], sizeof(params[6]));
	signVerifyMulti(CKM_SHA3_384_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[7], sizeof(params[7]));
	signVerifyMulti(CKM_SHA3_512_RSA_PKCS_PSS, hSessionRW, hPuk,hPrk, &params[8], sizeof(params[8]));
#endif
}

#ifdef WITH_ECC
void SignVerifyTests::testEcSignVerify()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	// Public Session keys
	rv = generateEC("P-256", hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	rv = generateEC("P-384", hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	rv = generateEC("P-521", hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	// Private Session Keys
	rv = generateEC("P-256", hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	rv = generateEC("P-384", hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	rv = generateEC("P-521", hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	// Public Token Keys
	rv = generateEC("P-256", hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	rv = generateEC("P-384", hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	rv = generateEC("P-521", hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	// Private Token Keys
	rv = generateEC("P-256", hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	rv = generateEC("P-384", hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	rv = generateEC("P-521", hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ECDSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifySingle(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifySingle(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif

	signVerifyMulti(CKM_ECDSA_SHA1, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA512, hSessionRO, hPuk, hPrk);
#ifdef WITH_SHA3
	signVerifyMulti(CKM_ECDSA_SHA3_224, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_256, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_384, hSessionRO, hPuk, hPrk);
	signVerifyMulti(CKM_ECDSA_SHA3_512, hSessionRO, hPuk, hPrk);
#endif
}
#endif

#ifdef WITH_EDDSA
void SignVerifyTests::testEdSignVerify(const char* curve)
{
#ifndef WITH_ED448
	if (strcmp(curve, "Ed448") == 0)
		return;
#endif

	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	// Public Session keys
	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk,hPrk);

	// Private Session Keys
	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk,hPrk);

	// Public Token Keys
	rv = generateED(curve, hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk,hPrk);

	// Private Token Keys
	rv = generateED(curve, hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk,hPrk);
}

void SignVerifyTests::testEdSignVerifyWithContext(const char* curve)
{
#ifdef WITH_EDDSA_CONTEXT
	bool contextSupported = true;
#else
	bool contextSupported = false;
#endif

	if (!contextSupported)
	{
		fprintf(stdout, "EdDSA context is not supported. Skipping testEdSignVerifyWithContext.\n");
		return;
	}	

	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	// Test EdDSA signature with context data
	// Create EdDSA parameters with context
	CK_BYTE contextData[] = "context-data";
	CK_ULONG dataSize = (CK_ULONG)(sizeof(contextData) - 1); // exclude trailing NULL
	CK_EDDSA_PARAMS params = 
			{
			CK_FALSE,  // phFlag = 0 (no pre-hash)
			dataSize,  // context_data_len
			contextData  // context_data
	};

	// Public Session keys with context
	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk, hPrk, &params, sizeof(params));

	// Private Session Keys with context
	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk, hPrk, &params, sizeof(params));

	// Test with different context data
	CK_BYTE anotherContext[] = "Bob";
	dataSize = (CK_ULONG)(sizeof(anotherContext) - 1); // exclude trailing NULL
	CK_EDDSA_PARAMS eddsaParams2 = {
		CK_FALSE,  // phFlag = 0
		dataSize,  // context_data_len
		anotherContext  // context_data
	};

	// Public Token Keys with different context
	rv = generateED(curve, hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk, hPrk, &eddsaParams2, sizeof(eddsaParams2));

	// Private Token Keys with different context
	rv = generateED(curve, hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk, hPrk, &eddsaParams2, sizeof(eddsaParams2));

	// Test with empty context
	CK_EDDSA_PARAMS eddsaParamsNoCtx = {
		CK_FALSE,  // phFlag = 0
		0,     // context_data_len = 0
		NULL   // context_data = NULL
	};

	// Generate new keys for empty context test
	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_EDDSA, hSessionRO, hPuk, hPrk, &eddsaParamsNoCtx, sizeof(CK_EDDSA_PARAMS));
}

void SignVerifyTests::testEdSignVerifyWithContextPreHashed(const char* curve)
{
#ifndef WITH_ED448
	if (strcmp(curve, "Ed448") == 0)
	{
		fprintf(stdout, "Ed448 is not supported. Skipping testEdSignVerifyWithContextPreHashed for Ed448.\n");
		return;
	}
#endif
#ifndef WITH_EDDSA_PREHASH
	fprintf(stdout, "EdDSA pre-hash is not supported. Skipping testEdSignVerifyWithContextPreHashed.\n");
	return;
#endif

	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	// With phFlag set the token does the pre-hashing, so this is just the message to be signed
	CK_BYTE message[] = { 0x11, 0x79, 0x06, 0xd8, 0xd7, 0xd9, 0x4d, 0xbc, 0x02, 0x01, 0x93, 0x2f, 0xbb, 0xab, 0x01, 0xed, 0x5b, 0x9e, 0xbc, 0x0f, 0x3c, 0x85, 0xef, 0xa0, 0x78, 0x61, 0xa1, 0xfa, 0xff, 0xb4, 0xee, 0xb2, 0x33, 0xdf, 0x44, 0xaa, 0xa0, 0x2d, 0x7b, 0x8f, 0xf2, 0x50, 0x7f, 0x98, 0x42, 0x7e, 0x3e, 0x1f, 0x5c, 0x7b, 0x9d, 0x6a, 0x2e, 0x4c, 0x8f, 0x1a, 0x3b, 0x5d, 0x6e, 0x7f, 0x8a, 0x9b };
	CK_EDDSA_PARAMS eddsaParams = {
		CK_TRUE,  // phFlag = 1 (pre-hash)
		0,     // context_data_len = 0
		NULL   // context_data = NULL
	};

	// Public Session keys
	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingleData(message, sizeof(message), CKM_EDDSA, hSessionRO, hPuk, hPrk, &eddsaParams, sizeof(CK_EDDSA_PARAMS));

	// Private Session Keys
	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingleData(message, sizeof(message), CKM_EDDSA, hSessionRO, hPuk, hPrk, &eddsaParams, sizeof(CK_EDDSA_PARAMS));

	// Test with a different message
	CK_BYTE anotherMessage[] = { 0x13, 0xe8, 0x06, 0x38, 0x7a, 0xdc, 0x2d, 0x73, 0x3c, 0x85, 0xa9, 0xd0, 0x81, 0x91, 0xfa, 0xa0, 0xcd, 0xeb, 0x11, 0xca, 0x4d, 0x1c, 0x2a, 0x05, 0x7c, 0x27, 0xf3, 0x6c, 0xeb, 0xc4, 0xdf, 0x88, 0x8a, 0x45, 0x6a, 0xc5, 0xc0, 0x91, 0x69, 0x31, 0x4e, 0xb0, 0x49, 0xe7, 0xdf, 0xdc, 0xf8, 0x68, 0x67, 0x21, 0xf6, 0xda, 0x13, 0x46, 0x1c, 0x57, 0x5c, 0x6e, 0x78, 0x36, 0x91, 0xc4, 0x2d, 0x09 };
	CK_EDDSA_PARAMS eddsaParams2 = {
		CK_TRUE,  // phFlag = 1 (pre-hash)
		0,     // context_data_len = 0
		NULL   // context_data = NULL
	};

	// Public Token Keys
	rv = generateED(curve, hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingleData(anotherMessage, sizeof(anotherMessage), CKM_EDDSA, hSessionRO, hPuk, hPrk, &eddsaParams2, sizeof(CK_EDDSA_PARAMS));

	// Private Token Keys
	rv = generateED(curve, hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingleData(anotherMessage, sizeof(anotherMessage), CKM_EDDSA, hSessionRO, hPuk, hPrk, &eddsaParams2, sizeof(CK_EDDSA_PARAMS));

	// Test with empty context
	CK_EDDSA_PARAMS eddsaParamsNoCtx = {
		CK_TRUE,  // phFlag = 1 (pre-hash)
		0,     // context_data_len = 0
		NULL   // context_data = NULL
	};

	// Generate new keys for empty context test
	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingleData(64, CKM_EDDSA, hSessionRO, hPuk, hPrk, &eddsaParamsNoCtx, sizeof(CK_EDDSA_PARAMS));
}

void SignVerifyTests::signVerifyMismatchedParams(CK_BYTE_PTR data, size_t dataSize, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_VOID_PTR signParam, CK_ULONG signParamLen, CK_VOID_PTR verifyParam, CK_ULONG verifyParamLen)
{
	CK_RV rv;
	CK_MECHANISM signMechanism = { CKM_EDDSA, signParam, signParamLen };
	CK_MECHANISM verifyMechanism = { CKM_EDDSA, verifyParam, verifyParamLen };
	CK_BYTE signature[1024];
	CK_ULONG ulSignatureLen = sizeof(signature);

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession,&signMechanism,hPrivateKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Sign(hSession,data,dataSize,signature,&ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&verifyMechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Verify(hSession,data,dataSize,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_SIGNATURE_INVALID);
}

// A signature made with one set of EdDSA parameters must not verify under another
void SignVerifyTests::testEdSignVerifyMismatchedParams(const char* curve)
{
#ifndef WITH_ED448
	if (strcmp(curve, "Ed448") == 0)
		return;
#endif

#ifdef WITH_EDDSA_CONTEXT
	bool contextSupported = true;
#else
	bool contextSupported = false;
#endif
#ifdef WITH_EDDSA_PREHASH
	bool preHashSupported = true;
#else
	bool preHashSupported = false;
#endif

	if (!contextSupported && !preHashSupported)
	{
		fprintf(stdout, "Neither EdDSA context nor pre-hash is supported. Skipping testEdSignVerifyMismatchedParams.\n");
		return;
	}

	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	rv = generateED(curve, hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_BYTE data[64];
	for (size_t i = 0; i < sizeof(data); i++)
		data[i] = (CK_BYTE) i;

	CK_BYTE contextAlice[] = "Alice";
	CK_BYTE contextBob[] = "Bob";
	CK_EDDSA_PARAMS aliceParams = { CK_FALSE, (CK_ULONG)(sizeof(contextAlice) - 1), contextAlice };
	CK_EDDSA_PARAMS bobParams   = { CK_FALSE, (CK_ULONG)(sizeof(contextBob) - 1), contextBob };
	CK_EDDSA_PARAMS pureParams  = { CK_FALSE, 0, NULL };
	CK_EDDSA_PARAMS preHashParams = { CK_TRUE, 0, NULL };

	if (contextSupported)
	{
		// Different context data
		signVerifyMismatchedParams(data, sizeof(data), hSessionRO, hPuk, hPrk,
					   &aliceParams, sizeof(aliceParams), &bobParams, sizeof(bobParams));

		// Context data on signing only
		signVerifyMismatchedParams(data, sizeof(data), hSessionRO, hPuk, hPrk,
					   &aliceParams, sizeof(aliceParams), &pureParams, sizeof(pureParams));

		// Context data dropped by omitting the parameters altogether
		signVerifyMismatchedParams(data, sizeof(data), hSessionRO, hPuk, hPrk,
					   &aliceParams, sizeof(aliceParams), NULL_PTR, 0);
	}

	if (preHashSupported)
	{
		// Pre-hash on signing only
		signVerifyMismatchedParams(data, sizeof(data), hSessionRO, hPuk, hPrk,
					   &preHashParams, sizeof(preHashParams), &pureParams, sizeof(pureParams));
	}
}

void SignVerifyTests::testEdSignVerifyInvalidParams()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	rv = generateED("Ed25519", hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_BYTE context[256] = { 0 };
	CK_EDDSA_PARAMS validParams = { CK_FALSE, 0, NULL };
	CK_EDDSA_PARAMS tooLongContext = { CK_FALSE, (CK_ULONG) sizeof(context), context };
	CK_EDDSA_PARAMS nullContext = { CK_FALSE, 1, NULL };

	CK_MECHANISM mechanisms[] = {
		// No parameters but a non-zero length
		{ CKM_EDDSA, NULL_PTR, sizeof(CK_EDDSA_PARAMS) },
		// Wrong parameter length
		{ CKM_EDDSA, &validParams, sizeof(CK_EDDSA_PARAMS) - 1 },
		{ CKM_EDDSA, &validParams, sizeof(CK_EDDSA_PARAMS) + 1 },
		// Context data longer than 255 bytes
		{ CKM_EDDSA, &tooLongContext, sizeof(tooLongContext) },
		// Non-zero context length with a NULL context pointer
		{ CKM_EDDSA, &nullContext, sizeof(nullContext) }
	};

	for (size_t i = 0; i < sizeof(mechanisms) / sizeof(CK_MECHANISM); i++)
	{
		rv = CRYPTOKI_F_PTR( C_SignInit(hSessionRO,&mechanisms[i],hPrk) );
		CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_MECHANISM_PARAM_INVALID, rv);

		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSessionRO,&mechanisms[i],hPuk) );
		CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_MECHANISM_PARAM_INVALID, rv);
	}
}

// Issue #932: C_CreateObject has to refuse an Edwards private key that cannot be used
void SignVerifyTests::testEdPrivateKeyImportValidation()
{
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Finalize(NULL_PTR)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL_PTR)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));

	CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
	CK_KEY_TYPE keyType = CKK_EC_EDWARDS;
	CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
	CK_BYTE ed25519Oid[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };
	CK_BYTE ed25519Name[] = { 0x13, 0x0c, 'e', 'd', 'w', 'a', 'r', 'd', 's', '2', '5', '5', '1', '9' };
	CK_BYTE x25519Oid[] = { 0x06, 0x03, 0x2B, 0x65, 0x6E };
	CK_BYTE x25519Name[] = { 0x13, 0x0a, 'c', 'u', 'r', 'v', 'e', '2', '5', '5', '1', '9' };
	CK_BYTE x448Oid[] = { 0x06, 0x03, 0x2B, 0x65, 0x6F };
	CK_BYTE x448Name[] = { 0x13, 0x08, 'c', 'u', 'r', 'v', 'e', '4', '4', '8' };
	CK_BYTE unknownOid[] = { 0x06, 0x03, 0x2B, 0x65, 0x72 };
	CK_BYTE value[57];
	for (size_t i = 0; i < sizeof(value); i++) value[i] = (CK_BYTE)(0x40 + i);

	struct {
		CK_BYTE* params;
		CK_ULONG paramsLen;
		CK_ULONG valueLen;
		CK_RV expected;
		bool edwards;
	} cases[] = {
		{ ed25519Oid, sizeof(ed25519Oid), 32, CKR_OK, true },
		{ ed25519Name, sizeof(ed25519Name), 32, CKR_OK, true },
		{ ed25519Oid, sizeof(ed25519Oid), 31, CKR_ATTRIBUTE_VALUE_INVALID, true },
		{ ed25519Oid, sizeof(ed25519Oid), 33, CKR_ATTRIBUTE_VALUE_INVALID, true },
		{ ed25519Oid, sizeof(ed25519Oid), 0, CKR_ATTRIBUTE_VALUE_INVALID, true },
		{ unknownOid, sizeof(unknownOid), 32, CKR_ATTRIBUTE_VALUE_INVALID, true },
		// Montgomery keys share CKK_EC_EDWARDS and are used for key agreement
		{ x25519Oid, sizeof(x25519Oid), 32, CKR_OK, false },
		{ x25519Name, sizeof(x25519Name), 32, CKR_OK, false },
		{ x25519Name, sizeof(x25519Name), 31, CKR_ATTRIBUTE_VALUE_INVALID, false },
		{ x448Oid, sizeof(x448Oid), 56, CKR_OK, false },
		{ x448Name, sizeof(x448Name), 56, CKR_OK, false },
		{ x448Name, sizeof(x448Name), 57, CKR_ATTRIBUTE_VALUE_INVALID, false },
	};
	for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); i++)
	{
		CK_ATTRIBUTE attribs[] = {
			{ CKA_CLASS, &cls, sizeof(cls) },
			{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
			{ CKA_SIGN, &bTrue, sizeof(bTrue) },
			{ CKA_EC_PARAMS, cases[i].params, cases[i].paramsLen },
			{ CKA_VALUE, value, cases[i].valueLen }
		};
		CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
		CK_RV rv = CRYPTOKI_F_PTR(C_CreateObject(session, attribs, sizeof(attribs)/sizeof(CK_ATTRIBUTE), &hKey));
		CPPUNIT_ASSERT_EQUAL_MESSAGE("case " + std::to_string(i), cases[i].expected, rv);
		if (rv == CKR_OK && !cases[i].edwards)
		{
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, hKey)));
		}
		else if (rv == CKR_OK)
		{
			// An imported key has to be usable
			CK_MECHANISM mechanism = { CKM_EDDSA, NULL_PTR, 0 };
			CK_BYTE sig[64];
			CK_ULONG sigLen = sizeof(sig);
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_SignInit(session, &mechanism, hKey)));
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Sign(session, (CK_BYTE_PTR)"abc", 3, sig, &sigLen)));
			CPPUNIT_ASSERT_EQUAL(CK_ULONG(64), sigLen);
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, hKey)));
		}
	}
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}

// Issue #909: the raw CKA_EC_POINT of PKCS#11 v3.1+ is accepted next to the DER octet string of v3.0
void SignVerifyTests::testEdPublicKeyRawEcPoint()
{
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Finalize(NULL_PTR)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL_PTR)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));

	// RFC 8032 section 7.1, TEST 3
	std::vector<CK_BYTE> pub = hexToBytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
	std::vector<CK_BYTE> msg = hexToBytes("af82");
	std::vector<CK_BYTE> sig = hexToBytes("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
		"18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
	std::vector<CK_BYTE> der(pub);
	der.insert(der.begin(), { 0x04, 0x20 });
	std::vector<CK_BYTE> shortPoint(pub.begin(), pub.end() - 1);
	std::vector<CK_BYTE> longPoint(pub);
	longPoint.push_back(0);
	std::vector<CK_BYTE> badDer(der);
	badDer[1] = 0x1f;

	CK_OBJECT_CLASS cls = CKO_PUBLIC_KEY;
	CK_KEY_TYPE keyType = CKK_EC_EDWARDS;
	CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
	CK_BYTE ed25519Oid[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };
	CK_BYTE ed25519Name[] = { 0x13, 0x0c, 'e', 'd', 'w', 'a', 'r', 'd', 's', '2', '5', '5', '1', '9' };
	CK_BYTE x25519Name[] = { 0x13, 0x0a, 'c', 'u', 'r', 'v', 'e', '2', '5', '5', '1', '9' };
	// RFC 7748 section 6.1, Alice's public key
	std::vector<CK_BYTE> x25519Pub = hexToBytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
	std::vector<CK_BYTE> x25519Der(x25519Pub);
	x25519Der.insert(x25519Der.begin(), { 0x04, 0x20 });
	std::vector<CK_BYTE> x25519Short(x25519Pub.begin(), x25519Pub.end() - 1);

	struct {
		CK_BYTE* params;
		CK_ULONG paramsLen;
		std::vector<CK_BYTE>* point;
		bool valid;
		bool edwards;
	} cases[] = {
		{ ed25519Oid, sizeof(ed25519Oid), &pub, true, true },
		{ ed25519Oid, sizeof(ed25519Oid), &der, true, true },
		{ ed25519Name, sizeof(ed25519Name), &pub, true, true },
		{ ed25519Name, sizeof(ed25519Name), &der, true, true },
		{ ed25519Oid, sizeof(ed25519Oid), &shortPoint, false, true },
		{ ed25519Oid, sizeof(ed25519Oid), &longPoint, false, true },
		{ ed25519Oid, sizeof(ed25519Oid), &badDer, false, true },
		{ x25519Name, sizeof(x25519Name), &x25519Pub, true, false },
		{ x25519Name, sizeof(x25519Name), &x25519Der, true, false },
		{ x25519Name, sizeof(x25519Name), &x25519Short, false, false },
	};
	for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); i++)
	{
		CK_ATTRIBUTE attribs[] = {
			{ CKA_CLASS, &cls, sizeof(cls) },
			{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
			{ CKA_EC_PARAMS, cases[i].params, cases[i].paramsLen },
			{ CKA_EC_POINT, cases[i].point->data(), cases[i].point->size() }
		};
		CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
		CK_RV rv = CRYPTOKI_F_PTR(C_CreateObject(session, attribs, sizeof(attribs)/sizeof(CK_ATTRIBUTE), &hKey));
		CPPUNIT_ASSERT_EQUAL_MESSAGE("case " + std::to_string(i), CK_RV(cases[i].valid ? CKR_OK : CKR_ATTRIBUTE_VALUE_INVALID), rv);
		if (rv != CKR_OK) continue;
		if (!cases[i].edwards)
		{
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, hKey)));
			continue;
		}

		CK_MECHANISM mechanism = { CKM_EDDSA, NULL_PTR, 0 };
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_VerifyInit(session, &mechanism, hKey)));
		CPPUNIT_ASSERT_EQUAL_MESSAGE("case " + std::to_string(i), CK_RV(CKR_OK),
			CRYPTOKI_F_PTR(C_Verify(session, msg.data(), msg.size(), sig.data(), sig.size())));
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, hKey)));
	}
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}
#endif

#ifdef WITH_ML_DSA
/** Exercise ML-DSA one-shot and multipart signatures for session and token keys with contexts. */
void SignVerifyTests::testMLDSASignVerify(CK_ULONG parameterSet)
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

    CK_BYTE data[] = "context-context-context";
    CK_ULONG dataSize = (CK_ULONG)(sizeof(data) - 1); // exclude trailing NULL

	CK_SIGN_ADDITIONAL_CONTEXT params[] = {
		{ CKH_HEDGE_PREFERRED,  NULL,   0  },
		{ CKH_HEDGE_PREFERRED,  data,   dataSize  },
		{ CKH_HEDGE_REQUIRED,  NULL,   0  },
		{ CKH_HEDGE_REQUIRED,  data,   dataSize  },
		{ CKH_DETERMINISTIC_REQUIRED,  NULL,   0  },
		{ CKH_DETERMINISTIC_REQUIRED,  data,   dataSize  },
	};

	// Public Session keys
	rv = generateMLDSA(parameterSet,hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));

	// Private Session Keys
	rv = generateMLDSA(parameterSet,hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));

	// Public Token Keys
	rv = generateMLDSA(parameterSet,hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));

	// Private Token Keys
	rv = generateMLDSA(parameterSet, hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifySingle(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_ML_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
}

#endif

#ifdef WITH_SLH_DSA
/** Exercise SLH-DSA signing modes and contexts for session and token keys. */
void SignVerifyTests::testSLHDSASignVerify(CK_ULONG parameterSet)
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	CK_BYTE data[] = "context-context-context";
	CK_ULONG dataSize = (CK_ULONG)(sizeof(data) - 1); // exclude trailing NULL

	CK_SIGN_ADDITIONAL_CONTEXT params[] =
	{
		{ CKH_HEDGE_PREFERRED,  NULL,   0  },
		{ CKH_HEDGE_PREFERRED,  data,   dataSize  },
		{ CKH_HEDGE_REQUIRED,  NULL,   0  },
		{ CKH_HEDGE_REQUIRED,  data,   dataSize  },
		{ CKH_DETERMINISTIC_REQUIRED,  NULL,   0  },
		{ CKH_DETERMINISTIC_REQUIRED,  data,   dataSize  },
	};

	// The data signed with CKM_HASH_SLH_DSA is a digest, so it must have the pre-hash's length.
	struct PreHashCase
	{
		CK_HASH_SIGN_ADDITIONAL_CONTEXT params;
		size_t digestSize;
	};
	PreHashCase preHashCases[] =
	{
		{ { CKH_HEDGE_PREFERRED, NULL, 0, CKM_SHA256 }, 32 },
		{ { CKH_HEDGE_PREFERRED, data, dataSize, CKM_SHA256 }, 32 },
		{ { CKH_HEDGE_PREFERRED, NULL, 0, CKM_SHA3_512 }, 64 },
		{ { CKH_HEDGE_PREFERRED, data, dataSize, CKM_SHA3_512 }, 64 },
		{ { CKH_HEDGE_REQUIRED, NULL, 0, CKM_SHA224 }, 28 },
		{ { CKH_HEDGE_REQUIRED, data, dataSize, CKM_SHA224 }, 28 },
		{ { CKH_DETERMINISTIC_REQUIRED, NULL, 0, CKM_SHA3_384 }, 48 },
		{ { CKH_DETERMINISTIC_REQUIRED, data, dataSize, CKM_SHA3_384 }, 48 },
	};

	// Public Session keys
	rv = generateSLHDSA(parameterSet,hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	for (PreHashCase& preHash : preHashCases)
	{
		signVerifySingleData(preHash.digestSize, CKM_HASH_SLH_DSA, hSessionRO, hPuk, hPrk, &preHash.params, sizeof(preHash.params));
	}

	// Private Session Keys
	rv = generateSLHDSA(parameterSet,hSessionRW,IN_SESSION,IS_PRIVATE,IN_SESSION,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	for (PreHashCase& preHash : preHashCases)
	{
		signVerifySingleData(preHash.digestSize, CKM_HASH_SLH_DSA, hSessionRO, hPuk, hPrk, &preHash.params, sizeof(preHash.params));
	}

	// Public Token Keys
	rv = generateSLHDSA(parameterSet,hSessionRW,ON_TOKEN,IS_PUBLIC,ON_TOKEN,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	for (PreHashCase& preHash : preHashCases)
	{
		signVerifySingleData(preHash.digestSize, CKM_HASH_SLH_DSA, hSessionRO, hPuk, hPrk, &preHash.params, sizeof(preHash.params));
	}

	// Private Token Keys
	rv = generateSLHDSA(parameterSet, hSessionRW,ON_TOKEN,IS_PRIVATE,ON_TOKEN,IS_PRIVATE,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk);
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk);
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[0], sizeof(params[0]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[1], sizeof(params[1]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[2], sizeof(params[2]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[3], sizeof(params[3]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[4], sizeof(params[4]));
	signVerifySingle(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	signVerifyMulti(CKM_SLH_DSA, hSessionRO, hPuk,hPrk, &params[5], sizeof(params[5]));
	for (PreHashCase& preHash : preHashCases)
	{
		signVerifySingleData(preHash.digestSize, CKM_HASH_SLH_DSA, hSessionRO, hPuk, hPrk, &preHash.params, sizeof(preHash.params));
	}
}
#endif

CK_RV SignVerifyTests::generateKey(CK_SESSION_HANDLE hSession, CK_KEY_TYPE keyType, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey)
{
#ifndef WITH_BOTAN
#define GEN_KEY_LEN	75
#else
#define GEN_KEY_LEN	64
#endif
	CK_RV rv;
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_BYTE val[GEN_KEY_LEN];
	//CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BYTE oid[] = { 0x06, 0x07, 0x2A, 0x85, 0x03, 0x02, 0x02, 0x1F, 0x00 };
	CK_ATTRIBUTE kAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE, val, sizeof(val) },
		{ CKA_GOST28147_PARAMS, oid, sizeof(oid) }
	};

	rv = CRYPTOKI_F_PTR( C_GenerateRandom(hSession, val, GEN_KEY_LEN) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	hKey = CK_INVALID_HANDLE;
	if (keyType == CKK_GOST28147)
	{
		return CRYPTOKI_F_PTR( C_CreateObject(hSession, kAttribs, 9, &hKey) );
	}
	else
	{
		return CRYPTOKI_F_PTR( C_CreateObject(hSession, kAttribs, 8, &hKey) );
	}
}

CK_RV SignVerifyTests::generateDes2Key(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey)
{
	CK_MECHANISM mechanism = { CKM_DES2_KEY_GEN, NULL_PTR, 0 };
	// CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKey(hSession, &mechanism,
			     keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			     &hKey) );
}

CK_RV SignVerifyTests::generateDes3Key(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey)
{
	CK_MECHANISM mechanism = { CKM_DES3_KEY_GEN, NULL_PTR, 0 };
	// CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKey(hSession, &mechanism,
			     keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			     &hKey) );
}

CK_RV SignVerifyTests::generateAesKey(CK_SESSION_HANDLE hSession, CK_BBOOL bToken, CK_BBOOL bPrivate, CK_OBJECT_HANDLE &hKey)
{
	CK_MECHANISM mechanism = { CKM_AES_KEY_GEN, NULL_PTR, 0 };
	CK_ULONG bytes = 16;
	// CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
		{ CKA_PRIVATE, &bPrivate, sizeof(bPrivate) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE_LEN, &bytes, sizeof(bytes) }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKey(hSession, &mechanism,
			     keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE),
			     &hKey) );
}

void SignVerifyTests::macSignVerify(CK_MECHANISM_TYPE mechanismType, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey)
{
	CK_RV rv;
	CK_MECHANISM mechanism = { mechanismType, NULL_PTR, 0 };
	CK_BYTE data[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,0x0C, 0x0D, 0x0F };
	CK_BYTE signature[256];
	CK_ULONG ulSignatureLen = 0;

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession,&mechanism,hKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv =CRYPTOKI_F_PTR( C_SignUpdate(hSession,data,sizeof(data)) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	ulSignatureLen = sizeof(signature);
	rv =CRYPTOKI_F_PTR( C_SignFinal(hSession,signature,&ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSession,data,sizeof(data)) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyFinal(hSession,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	// verify again, but now change the input that is being signed.
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,&mechanism,hKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	data[0] = 0xff;
	rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSession,data,sizeof(data)) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyFinal(hSession,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_SIGNATURE_INVALID);
}

void SignVerifyTests::testMacSignVerify()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Open read-only session on when the token is not initialized should fail
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-only session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	// Public Session keys
	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
	rv = generateKey(hSessionRW,CKK_MD5_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_MD5_HMAC, hSessionRO, hKey);

	rv = generateKey(hSessionRW,CKK_SHA_1_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA_1_HMAC, hSessionRO, hKey);

	rv = generateKey(hSessionRW,CKK_SHA224_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA224_HMAC, hSessionRO, hKey);

	rv = generateKey(hSessionRW,CKK_SHA256_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA256_HMAC, hSessionRO, hKey);

	rv = generateKey(hSessionRW,CKK_SHA384_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA384_HMAC, hSessionRO, hKey);

#ifdef WITH_SHA3
	rv = generateKey(hSessionRW,CKK_SHA3_224_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA3_224_HMAC, hSessionRO, hKey);

	rv = generateKey(hSessionRW,CKK_SHA3_256_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA3_256_HMAC, hSessionRO, hKey);

	rv = generateKey(hSessionRW,CKK_SHA3_384_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA3_384_HMAC, hSessionRO, hKey);

	rv = generateKey(hSessionRW,CKK_SHA3_512_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA3_512_HMAC, hSessionRO, hKey);

#endif
	rv = generateKey(hSessionRW,CKK_SHA512_HMAC,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA512_HMAC, hSessionRO, hKey);

#ifdef WITH_GOST
	rv = generateKey(hSessionRW,CKK_GOST28147,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_GOSTR3411_HMAC, hSessionRO, hKey);
#endif

	rv = generateDes2Key(hSessionRW,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_DES3_CMAC, hSessionRO, hKey);

	rv = generateDes3Key(hSessionRW,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_DES3_CMAC, hSessionRO, hKey);

	rv = generateAesKey(hSessionRW,IN_SESSION,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_AES_CMAC, hSessionRO, hKey);

	// Private Session Keys
	rv = generateKey(hSessionRW,CKK_MD5_HMAC,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_MD5_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA_1_HMAC,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA_1_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA224_HMAC,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA224_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA256_HMAC,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA256_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA384_HMAC,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA384_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA512_HMAC,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA512_HMAC, hSessionRW, hKey);

#ifdef WITH_GOST
	rv = generateKey(hSessionRW,CKK_GOST28147,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_GOSTR3411_HMAC, hSessionRW, hKey);
#endif

	rv = generateDes2Key(hSessionRW,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_DES3_CMAC, hSessionRO, hKey);

	rv = generateDes3Key(hSessionRW,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_DES3_CMAC, hSessionRO, hKey);

	rv = generateAesKey(hSessionRW,IN_SESSION,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_AES_CMAC, hSessionRO, hKey);

	// Public Token Keys
	rv = generateKey(hSessionRW,CKK_MD5_HMAC,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_MD5_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA_1_HMAC,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA_1_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA224_HMAC,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA224_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA256_HMAC,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA256_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA384_HMAC,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA384_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA512_HMAC,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA512_HMAC, hSessionRW, hKey);

#ifdef WITH_GOST
	rv = generateKey(hSessionRW,CKK_GOST28147,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_GOSTR3411_HMAC, hSessionRW, hKey);
#endif

	rv = generateDes2Key(hSessionRW,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_DES3_CMAC, hSessionRO, hKey);

	rv = generateDes3Key(hSessionRW,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_DES3_CMAC, hSessionRO, hKey);

	rv = generateAesKey(hSessionRW,ON_TOKEN,IS_PUBLIC,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_AES_CMAC, hSessionRO, hKey);

	// Private Token Keys
	rv = generateKey(hSessionRW,CKK_MD5_HMAC,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_MD5_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA_1_HMAC,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA_1_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA224_HMAC,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA224_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA256_HMAC,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA256_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA384_HMAC,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA384_HMAC, hSessionRW, hKey);

	rv = generateKey(hSessionRW,CKK_SHA512_HMAC,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_SHA512_HMAC, hSessionRW, hKey);

#ifdef WITH_GOST
	rv = generateKey(hSessionRW,CKK_GOST28147,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_GOSTR3411_HMAC, hSessionRW, hKey);
#endif

	rv = generateDes2Key(hSessionRW,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_DES3_CMAC, hSessionRO, hKey);

	rv = generateDes3Key(hSessionRW,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_DES3_CMAC, hSessionRO, hKey);

	rv = generateAesKey(hSessionRW,ON_TOKEN,IS_PRIVATE,hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	macSignVerify(CKM_AES_CMAC, hSessionRO, hKey);
}

// C_SignInit with mismatched key type must return CKR_KEY_TYPE_INCONSISTENT,
// not accept the key and crash during C_Sign.
void SignVerifyTests::testSignInitWrongKeyType()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// EC private key with RSA/DSA mechanisms
	CK_OBJECT_HANDLE hEcPub = CK_INVALID_HANDLE, hEcPriv = CK_INVALID_HANDLE;
#ifdef WITH_ECC
	rv = generateEC("P-256", hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hEcPub, hEcPriv);
	CPPUNIT_ASSERT(rv == CKR_OK);

	// RSA mechanisms with EC key
	CK_MECHANISM_TYPE rsaMechs[] = {
		CKM_RSA_PKCS, CKM_RSA_X_509,
		CKM_SHA1_RSA_PKCS, CKM_SHA256_RSA_PKCS,
		CKM_SHA384_RSA_PKCS, CKM_SHA512_RSA_PKCS
	};
	for (size_t i = 0; i < sizeof(rsaMechs)/sizeof(rsaMechs[0]); i++)
	{
		CK_MECHANISM mechanism = { rsaMechs[i], NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hEcPriv) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}

	// DSA mechanisms with EC key
	CK_MECHANISM_TYPE dsaMechs[] = { CKM_DSA, CKM_DSA_SHA1, CKM_DSA_SHA256
#ifdef WITH_SHA3
		, CKM_DSA_SHA3_256
#endif
	};
	for (size_t i = 0; i < sizeof(dsaMechs)/sizeof(dsaMechs[0]); i++)
	{
		CK_MECHANISM mechanism = { dsaMechs[i], NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hEcPriv) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

	// RSA private key with ECDSA/EdDSA mechanisms
	CK_OBJECT_HANDLE hRsaPub = CK_INVALID_HANDLE, hRsaPriv = CK_INVALID_HANDLE;
	rv = generateRSA(hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hRsaPub, hRsaPriv);
	CPPUNIT_ASSERT(rv == CKR_OK);

#ifdef WITH_ECC
	// ECDSA mechanisms with RSA key
	CK_MECHANISM_TYPE ecdsaMechs[] = { CKM_ECDSA, CKM_ECDSA_SHA1, CKM_ECDSA_SHA256 };
	for (size_t i = 0; i < sizeof(ecdsaMechs)/sizeof(ecdsaMechs[0]); i++)
	{
		CK_MECHANISM mechanism = { ecdsaMechs[i], NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hRsaPriv) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

#ifdef WITH_EDDSA
	// EdDSA mechanism with RSA key
	{
		CK_MECHANISM mechanism = { CKM_EDDSA, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hRsaPriv) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

#ifdef WITH_GOST
	// GOST mechanism with RSA key
	{
		CK_MECHANISM mechanism = { CKM_GOSTR3410, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hRsaPriv) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

#ifdef WITH_ML_DSA
	// ML-DSA mechanism with RSA key
	{
		CK_MECHANISM mechanism = { CKM_ML_DSA, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hRsaPriv) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

#ifdef WITH_SLH_DSA
	// SLH-DSA mechanisms with RSA key
	{
		CK_MECHANISM mechanism = { CKM_SLH_DSA, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hRsaPriv) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);

		CK_HASH_SIGN_ADDITIONAL_CONTEXT params = { CKH_HEDGE_PREFERRED, NULL, 0, CKM_SHA256 };
		mechanism = { CKM_HASH_SLH_DSA, &params, sizeof(params) };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hRsaPriv) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

	C_Logout(hSession);
	C_CloseSession(hSession);
}

// Same as above but for C_VerifyInit.
void SignVerifyTests::testVerifyInitWrongKeyType()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// EC public key with RSA/DSA mechanisms
	CK_OBJECT_HANDLE hEcPub = CK_INVALID_HANDLE, hEcPriv = CK_INVALID_HANDLE;
#ifdef WITH_ECC
	rv = generateEC("P-256", hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hEcPub, hEcPriv);
	CPPUNIT_ASSERT(rv == CKR_OK);

	// RSA mechanisms with EC key
	CK_MECHANISM_TYPE rsaMechs[] = {
		CKM_RSA_PKCS, CKM_RSA_X_509,
		CKM_SHA1_RSA_PKCS, CKM_SHA256_RSA_PKCS,
		CKM_SHA384_RSA_PKCS, CKM_SHA512_RSA_PKCS
	};
	for (size_t i = 0; i < sizeof(rsaMechs)/sizeof(rsaMechs[0]); i++)
	{
		CK_MECHANISM mechanism = { rsaMechs[i], NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hEcPub) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}

	// DSA mechanisms with EC key
	CK_MECHANISM_TYPE dsaMechs[] = { CKM_DSA, CKM_DSA_SHA1, CKM_DSA_SHA256
#ifdef WITH_SHA3
		, CKM_DSA_SHA3_256
#endif
	};
	for (size_t i = 0; i < sizeof(dsaMechs)/sizeof(dsaMechs[0]); i++)
	{
		CK_MECHANISM mechanism = { dsaMechs[i], NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hEcPub) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

	// RSA public key with ECDSA/EdDSA mechanisms
	CK_OBJECT_HANDLE hRsaPub = CK_INVALID_HANDLE, hRsaPriv = CK_INVALID_HANDLE;
	rv = generateRSA(hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hRsaPub, hRsaPriv);
	CPPUNIT_ASSERT(rv == CKR_OK);

#ifdef WITH_ECC
	// ECDSA mechanisms with RSA key
	CK_MECHANISM_TYPE ecdsaMechs[] = { CKM_ECDSA, CKM_ECDSA_SHA1, CKM_ECDSA_SHA256 };
	for (size_t i = 0; i < sizeof(ecdsaMechs)/sizeof(ecdsaMechs[0]); i++)
	{
		CK_MECHANISM mechanism = { ecdsaMechs[i], NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hRsaPub) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

#ifdef WITH_EDDSA
	// EdDSA mechanism with RSA key
	{
		CK_MECHANISM mechanism = { CKM_EDDSA, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hRsaPub) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

#ifdef WITH_GOST
	// GOST mechanism with RSA key
	{
		CK_MECHANISM mechanism = { CKM_GOSTR3410, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hRsaPub) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

#ifdef WITH_ML_DSA
	// ML-DSA mechanism with RSA key
	{
		CK_MECHANISM mechanism = { CKM_ML_DSA, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hRsaPub) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

#ifdef WITH_SLH_DSA
	// SLH-DSA mechanisms with RSA key
	{
		CK_MECHANISM mechanism = { CKM_SLH_DSA, NULL_PTR, 0 };
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hRsaPub) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);

		CK_HASH_SIGN_ADDITIONAL_CONTEXT params = { CKH_HEDGE_PREFERRED, NULL, 0, CKM_SHA256 };
		mechanism = { CKM_HASH_SLH_DSA, &params, sizeof(params) };
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hRsaPub) );
		CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	}
#endif

	C_Logout(hSession);
	C_CloseSession(hSession);
}

/** Raw RSA must reject data longer than the modulus instead of underflowing the padding length. */
void SignVerifyTests::testRsaRawDataTooLong()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	rv = generateRSA(hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Size of the modulus in bytes
	CK_ATTRIBUTE modulus = { CKA_MODULUS, NULL_PTR, 0 };
	rv = CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPuk, &modulus, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	const CK_ULONG k = modulus.ulValueLen;
	CPPUNIT_ASSERT(k > 0 && k <= 512);

	CK_MECHANISM mechanism = { CKM_RSA_X_509, NULL_PTR, 0 };
	CK_BYTE data[1024];
	CK_BYTE signature[512];
	CK_ULONG ulSignatureLen;
	memset(data, 0x01, sizeof(data));
	data[0] = 0x00; // keep the value below the modulus when exactly k bytes are used

	// Sign: k bytes is accepted, k + 1 and much larger are rejected
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, k, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(ulSignatureLen == k);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Verify(hSession, data, k, signature, ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, k + 1, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_DATA_LEN_RANGE);

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_DATA_LEN_RANGE);

	// The size query rejects oversized data too
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = 0;
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, k + 1, NULL_PTR, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_DATA_LEN_RANGE);

	// A valid size query succeeds and leaves the operation active
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = 0;
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, k, NULL_PTR, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(ulSignatureLen == k);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, k, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Verify: data longer than the modulus is rejected
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Verify(hSession, data, k + 1, signature, k) );
	CPPUNIT_ASSERT(rv == CKR_DATA_LEN_RANGE);

	// The library is still usable afterwards
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, k, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CRYPTOKI_F_PTR( C_Logout(hSession) );
	CRYPTOKI_F_PTR( C_CloseSession(hSession) );
}

// Issue #906: a raw RSA signature is RSA decryption, so CKM_RSA_X_509
// signing needs CKA_DECRYPT. Hash-and-sign mechanisms do not.
void SignVerifyTests::testRsaRawSignRequiresDecrypt()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	rv = generateRSA(hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Make the private key sign-only
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE noDecrypt[] = { { CKA_DECRYPT, &bFalse, sizeof(bFalse) } };
	rv = CRYPTOKI_F_PTR( C_SetAttributeValue(hSession, hPrk, noDecrypt, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_MECHANISM raw = { CKM_RSA_X_509, NULL_PTR, 0 };
	rv = CRYPTOKI_F_PTR( C_DecryptInit(hSession, &raw, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &raw, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);

	// Padded signatures do not need CKA_DECRYPT
	signVerifySingle(CKM_RSA_PKCS, hSession, hPuk, hPrk);
	signVerifySingle(CKM_SHA256_RSA_PKCS, hSession, hPuk, hPrk);
	signVerifyMulti(CKM_SHA256_RSA_PKCS, hSession, hPuk, hPrk);

	// With CKA_DECRYPT the raw signature is allowed again
	CK_ATTRIBUTE decrypt[] = { { CKA_DECRYPT, &bTrue, sizeof(bTrue) } };
	rv = CRYPTOKI_F_PTR( C_SetAttributeValue(hSession, hPrk, decrypt, 1) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	signVerifySingle(CKM_RSA_X_509, hSession, hPuk, hPrk);

	CRYPTOKI_F_PTR( C_Logout(hSession) );
	CRYPTOKI_F_PTR( C_CloseSession(hSession) );
}

// A Final call on a single-part operation should be rejected and should terminate the operation.
void SignVerifyTests::testSinglePartRejectedFinal()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	// Make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	rv = generateRSA(hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	// CKM_RSA_PKCS only supports single-part signing and verification
	CK_MECHANISM mechanism = { CKM_RSA_PKCS, NULL_PTR, 0 };
	CK_BYTE data[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
	CK_BYTE signature[512];
	CK_ULONG ulSignatureLen;

	// The final call should give an "operation not initialized" error.
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_SignFinal(hSession, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_OPERATION_NOT_INITIALIZED, rv);

	// The operation should have terminated properly, so we can still sign.
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_OK, rv);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// The final call should give an "operation not initialized" error.
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_VerifyFinal(hSession, signature, ulSignatureLen) );
	CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_OPERATION_NOT_INITIALIZED, rv);

	// Again, the operation should have terminated properly, so we can still verify.
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) );
	CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_OK, rv);
	rv = CRYPTOKI_F_PTR( C_Verify(hSession, data, sizeof(data), signature, ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CRYPTOKI_F_PTR( C_Logout(hSession) );
	CRYPTOKI_F_PTR( C_CloseSession(hSession) );
}

// Issue #900: an operation started with a private key does not survive
// C_Logout, while operations that do not use a private object do.
void SignVerifyTests::testOperationAfterLogout()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;
	CK_SESSION_HANDLE hSession2;
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPubPuk = CK_INVALID_HANDLE, hPubPrk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
	CK_MECHANISM mechanism = { CKM_SHA256_RSA_PKCS, NULL_PTR, 0 };
	CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL_PTR, 0 };
	CK_MECHANISM digest = { CKM_SHA256, NULL_PTR, 0 };
	CK_BYTE data[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
	CK_BYTE signature[512];
	CK_ULONG ulSignatureLen;
	CK_BYTE hash[64];
	CK_ULONG ulHashLen;
	CK_OBJECT_HANDLE hAesKey = CK_INVALID_HANDLE;
	CK_BYTE iv[16] = { 0 };
	CK_MECHANISM aesCbc = { CKM_AES_CBC, iv, sizeof(iv) };
	CK_MECHANISM rsaPkcs = { CKM_RSA_PKCS, NULL_PTR, 0 };
	CK_BYTE block[16] = { 0 };
	CK_BYTE output[512];
	CK_ULONG ulOutputLen;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE canEncrypt[] = { { CKA_ENCRYPT, &bTrue, sizeof(bTrue) } };
	enum { SYM_ENCRYPT, SYM_DECRYPT, ASYM_ENCRYPT, ASYM_DECRYPT, MAC_VERIFY, ASYM_VERIFY, OPERATIONS };
	const char* operationNames[OPERATIONS] = {
		"encryption with a secret key", "decryption with a secret key",
		"encryption with a public key", "decryption with a private key",
		"MAC verification", "verification with a public key"
	};

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession2) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Single-part sign started before C_Logout
	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateRSA(hSession, ON_TOKEN, IS_PUBLIC, ON_TOKEN, IS_PRIVATE, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Logout(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);

	// The handle of the private key is not valid any more
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);

	// Multi-part sign, logged out from another session on the same slot
	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	// The old handle stays invalid after the login
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	rv = generateRSA(hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignUpdate(hSession, data, sizeof(data)) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Logout(hSession2) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignUpdate(hSession, data, sizeof(data)) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_SignFinal(hSession, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);

	// Logging in again does not bring the operation back
	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateRSA(hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Logout(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);

	// A MAC with a private secret key ends too
	rv = generateKey(hSession, CKK_SHA256_HMAC, IN_SESSION, IS_PRIVATE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &hmac, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignUpdate(hSession, data, sizeof(data)) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Logout(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_SignFinal(hSession, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);

	// So do the other operations that keep a key of a private object
	for (int operation = 0; operation < OPERATIONS; operation++)
	{
		rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = generateRSA(hSession, IN_SESSION, IS_PRIVATE, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = CRYPTOKI_F_PTR( C_SetAttributeValue(hSession, hPuk, canEncrypt, 1) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = generateAesKey(hSession, IN_SESSION, IS_PRIVATE, hAesKey);
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = generateKey(hSession, CKK_SHA256_HMAC, IN_SESSION, IS_PRIVATE, hKey);
		CPPUNIT_ASSERT(rv == CKR_OK);

		switch (operation)
		{
			case SYM_ENCRYPT:
				rv = CRYPTOKI_F_PTR( C_EncryptInit(hSession, &aesCbc, hAesKey) );
				break;
			case SYM_DECRYPT:
				rv = CRYPTOKI_F_PTR( C_DecryptInit(hSession, &aesCbc, hAesKey) );
				break;
			case ASYM_ENCRYPT:
				rv = CRYPTOKI_F_PTR( C_EncryptInit(hSession, &rsaPkcs, hPuk) );
				break;
			case ASYM_DECRYPT:
				rv = CRYPTOKI_F_PTR( C_DecryptInit(hSession, &rsaPkcs, hPrk) );
				break;
			case MAC_VERIFY:
				rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &hmac, hKey) );
				break;
			default:
				rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) );
				break;
		}
		CPPUNIT_ASSERT_MESSAGE(operationNames[operation], rv == CKR_OK);

		rv = CRYPTOKI_F_PTR( C_Logout(hSession) );
		CPPUNIT_ASSERT(rv == CKR_OK);

		ulOutputLen = sizeof(output);
		switch (operation)
		{
			case SYM_ENCRYPT:
			case ASYM_ENCRYPT:
				rv = CRYPTOKI_F_PTR( C_Encrypt(hSession, block, sizeof(block), output, &ulOutputLen) );
				break;
			case SYM_DECRYPT:
			case ASYM_DECRYPT:
				rv = CRYPTOKI_F_PTR( C_Decrypt(hSession, block, sizeof(block), output, &ulOutputLen) );
				break;
			default:
				rv = CRYPTOKI_F_PTR( C_Verify(hSession, data, sizeof(data), block, sizeof(block)) );
				break;
		}
		CPPUNIT_ASSERT_MESSAGE(operationNames[operation], rv == CKR_OPERATION_NOT_INITIALIZED);
	}

	// A digest that took in a private key ends as well
	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateKey(hSession, CKK_SHA256_HMAC, IN_SESSION, IS_PRIVATE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_DigestInit(hSession, &digest) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_DigestKey(hSession, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Logout(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulHashLen = sizeof(hash);
	rv = CRYPTOKI_F_PTR( C_DigestFinal(hSession, hash, &ulHashLen) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);

	// A session can start a new operation after its old one was ended
	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = generateRSA(hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPubPuk, hPubPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPubPrk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Operations without a private object survive C_Logout
	rv = generateKey(hSession, CKK_SHA256_HMAC, IN_SESSION, IS_PUBLIC, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPubPuk) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_DigestInit(hSession2, &digest) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_DigestKey(hSession2, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Logout(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Verify(hSession, data, sizeof(data), signature, ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulHashLen = sizeof(hash);
	rv = CRYPTOKI_F_PTR( C_DigestFinal(hSession2, hash, &ulHashLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CRYPTOKI_F_PTR( C_CloseSession(hSession2) );
	CRYPTOKI_F_PTR( C_CloseSession(hSession) );
}

// The functions that start an operation with a key report a handle that is
// not valid as CKR_KEY_HANDLE_INVALID
void SignVerifyTests::testInvalidKeyHandle()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;
	CK_BYTE iv[16] = { 0 };
	CK_MECHANISM rsaPkcs = { CKM_RSA_PKCS, NULL_PTR, 0 };
	CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL_PTR, 0 };
	CK_MECHANISM aesCbc = { CKM_AES_CBC, iv, sizeof(iv) };

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Signing and verification, with a key pair and with a MAC
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &rsaPkcs, CK_INVALID_HANDLE) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &hmac, CK_INVALID_HANDLE) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &rsaPkcs, CK_INVALID_HANDLE) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &hmac, CK_INVALID_HANDLE) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);

	// Encryption and decryption, with a key pair and with a secret key
	rv = CRYPTOKI_F_PTR( C_EncryptInit(hSession, &rsaPkcs, CK_INVALID_HANDLE) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	rv = CRYPTOKI_F_PTR( C_EncryptInit(hSession, &aesCbc, CK_INVALID_HANDLE) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	rv = CRYPTOKI_F_PTR( C_DecryptInit(hSession, &rsaPkcs, CK_INVALID_HANDLE) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);
	rv = CRYPTOKI_F_PTR( C_DecryptInit(hSession, &aesCbc, CK_INVALID_HANDLE) );
	CPPUNIT_ASSERT(rv == CKR_KEY_HANDLE_INVALID);

	CRYPTOKI_F_PTR( C_CloseSession(hSession) );
}

#ifdef WITH_ML_DSA
/** Reject imported ML-DSA keys whose value length does not match the parameter set. */
void SignVerifyTests::testMLDSAImportLengths()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));
	CK_KEY_TYPE type = CKK_ML_DSA;
	CK_ULONG parameterSet = CKP_ML_DSA_44;
	const CK_ULONG lengths[2] = {1312, 2560};
	CK_BYTE raw[2560 + 1] = {0};
	for (CK_OBJECT_CLASS objectClass : {CKO_PUBLIC_KEY, CKO_PRIVATE_KEY})
	{
		CK_ULONG length = lengths[objectClass == CKO_PUBLIC_KEY ? 0 : 1];
		for (int delta : {-1, 0, 1})
		{
			CK_ATTRIBUTE attributes[] = {
				{CKA_CLASS, &objectClass, sizeof(objectClass)},
				{CKA_KEY_TYPE, &type, sizeof(type)},
				{CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet)},
				{CKA_VALUE, raw, length + delta}
			};
			CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
			CK_RV rv = CRYPTOKI_F_PTR(C_CreateObject(session, attributes, 4, &key));
			CPPUNIT_ASSERT_EQUAL(CK_RV(delta == 0 ? CKR_OK : CKR_ATTRIBUTE_VALUE_INVALID), rv);
			if (rv == CKR_OK)
				CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
		}
		// An unsupported parameter set has no valid length
		CK_ULONG unknownSet = 0;
		CK_ATTRIBUTE attributes[] = {
			{CKA_CLASS, &objectClass, sizeof(objectClass)},
			{CKA_KEY_TYPE, &type, sizeof(type)},
			{CKA_PARAMETER_SET, &unknownSet, sizeof(unknownSet)},
			{CKA_VALUE, raw, length}
		};
		CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR(C_CreateObject(session, attributes, 4, &key)));
		// The parameter set is required
		CK_ATTRIBUTE incomplete[] = {
			{CKA_CLASS, &objectClass, sizeof(objectClass)},
			{CKA_KEY_TYPE, &type, sizeof(type)},
			{CKA_VALUE, raw, length}
		};
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_TEMPLATE_INCOMPLETE), CRYPTOKI_F_PTR(C_CreateObject(session, incomplete, 3, &key)));
	}
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}
#endif

CK_RV SignVerifyTests::importAesKey(CK_SESSION_HANDLE hSession, const std::vector<CK_BYTE>& value, CK_OBJECT_HANDLE &hKey)
{
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_AES;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE, const_cast<CK_BYTE_PTR>(value.data()), value.size() }
	};

	hKey = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_CreateObject(hSession, keyAttribs, sizeof(keyAttribs)/sizeof(CK_ATTRIBUTE), &hKey) );
}

void SignVerifyTests::testAesGmacVectors()
{
	// NIST CAVP GCM test vectors with an empty plaintext (i.e. GMAC), from
	// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
	// With CKM_AES_GMAC the data given to C_Sign/C_Verify is the AAD.
	struct {
		const char* key;
		const char* iv;
		const char* aad;
		const char* tag;
	} vectors[] = {
		// gcmEncryptExtIV128.rsp [Keylen = 128] [IVlen = 96] [PTlen = 0] [AADlen = 0] [Taglen = 128] Count = 0
		{ "11754cd72aec309bf52f7687212e8957",
		  "3c819d9a9bed087615030b65",
		  "",
		  "250327c674aaf477aef2675748cf6971" },
		// gcmEncryptExtIV128.rsp [Keylen = 128] [IVlen = 96] [PTlen = 0] [AADlen = 128] [Taglen = 128] Count = 0
		{ "77be63708971c4e240d1cb79e8d77feb",
		  "e0e00f19fed7ba0136a797f3",
		  "7a43ec1d9c0a5a78a0b16533a6213cab",
		  "209fcc8d3675ed938e9c7166709dd946" },
		// gcmEncryptExtIV128.rsp [Keylen = 128] [IVlen = 96] [PTlen = 0] [AADlen = 160] [Taglen = 128] Count = 0
		{ "2fb45e5b8f993a2bfebc4b15b533e0b4",
		  "5b05755f984d2b90f94b8027",
		  "e85491b2202caf1d7dce03b97e09331c32473941",
		  "c75b7832b2a2d9bd827412b6ef5769db" },
		// gcmEncryptExtIV128.rsp [Keylen = 128] [IVlen = 96] [PTlen = 0] [AADlen = 720] [Taglen = 128] Count = 0
		{ "20b5b6b854e187b058a84d57bc1538b6",
		  "94c1935afc061cbf254b936f",
		  "ca418e71dbf810038174eaa3719b3fcb80531c7110ad9192d105eeaafa15b819"
		  "ac005668752b344ed1b22faf77048baf03dbddb3b47d6b00e95c4f005e0cc9b7"
		  "627ccafd3f21b3312aa8d91d3fa0893fe5bff7d44ca46f23afe0",
		  "b37286ebaf4a54e0ffc2a1deafc9f6db" },
		// gcmEncryptExtIV128.rsp [Keylen = 128] [IVlen = 96] [PTlen = 0] [AADlen = 128] [Taglen = 96] Count = 0
		{ "bea48ae4980d27f357611014d4486625",
		  "32bddb5c3aa998a08556454c",
		  "8a50b0b8c7654bced884f7f3afda2ead",
		  "8e0f6d8bf05ffebe6f500eb1" },
		// gcmEncryptExtIV128.rsp [Keylen = 128] [IVlen = 96] [PTlen = 0] [AADlen = 128] [Taglen = 64] Count = 0
		{ "f106707b6feaf55ff3716682babb153c",
		  "a8fe0334b48d9315d900e7c9",
		  "c37b8f27d53ac3df1b8e6f705d0a24f4",
		  "6da65b0b5be02142" },
		// gcmEncryptExtIV128.rsp [Keylen = 128] [IVlen = 1024] [PTlen = 0] [AADlen = 128] [Taglen = 128] Count = 0
		{ "ce0f07629d8eb6714c32b5e5d681a227",
		  "21e610cedeb1cac8f6709c20f225f5b4af70c3bab5d5c7efc391316a4a208f5a"
		  "cb0870f3cec2ec19a22b9dc4e3cea1d3761b6b83366edec8328f128091ded4e0"
		  "c0ce9cd3e20904b8d01c0a2eec248ad688564f3a57dce97ec0f87b09a01b55fe"
		  "4f09b39370c854eabfc5fc5983e368844c6c93b252ca8c500aa5f8924e7e2468",
		  "3c6ef2cfa387ee7ef39c930113a13f54",
		  "2148a5ddbe3384a007f95132d1cbf237" },
		// gcmEncryptExtIV128.rsp [Keylen = 128] [IVlen = 8] [PTlen = 0] [AADlen = 128] [Taglen = 128] Count = 0
		{ "0bf79b6712d27951b712239ee6698eca",
		  "e9",
		  "86ffca2e414e9f1fff80c3decf95a5ae",
		  "a00003e30d07ce07b45ce19420596e1a" },
		// gcmEncryptExtIV192.rsp [Keylen = 192] [IVlen = 96] [PTlen = 0] [AADlen = 128] [Taglen = 128] Count = 0
		{ "41c5da8667ef725220ffe39ae0ac590ac9fca729ab60ada0",
		  "05ad13a5e2c2ab667e1a6fbc",
		  "8b5c124bef6e2f0fe4d8c95cd5fa4cf1",
		  "204bdb1bd62154bf08922aaa54eed705" },
		// gcmEncryptExtIV192.rsp [Keylen = 192] [IVlen = 96] [PTlen = 0] [AADlen = 720] [Taglen = 128] Count = 0
		{ "c25d347ffb5b7ba079be2279a0a7f220f19c74bb9c5a15b6",
		  "b35f142182fea65c642368ed",
		  "1967a0bd80cf2c9c58e441e12cba788f9c072177e1ce02f30d58ae981ab37eac"
		  "452c0d9f1c5f3485d7b16ae09366821d23d44479d52ccc4acd8fa6f5b9013845"
		  "c629f69c612c9cbbcdca3bdf43855fa7c71bff458a7d4c019ad9",
		  "f5a0d64924aeab15a636c7ce4db52243" },
		// gcmEncryptExtIV256.rsp [Keylen = 256] [IVlen = 96] [PTlen = 0] [AADlen = 128] [Taglen = 128] Count = 0
		{ "78dc4e0aaf52d935c3c01eea57428f00ca1fd475f5da86a49c8dd73d68c8e223",
		  "d79cf22d504cc793c3fb6c8a",
		  "b96baa8c1c75a671bfb2d08d06be5f36",
		  "3e5d486aa2e30b22e040b85723a06e76" },
		// gcmEncryptExtIV256.rsp [Keylen = 256] [IVlen = 96] [PTlen = 0] [AADlen = 720] [Taglen = 128] Count = 0
		{ "03ccb7dbc7b8425465c2c3fc39ed0593929ffd02a45ff583bd89b79c6f646fe9",
		  "fd119985533bd5520b301d12",
		  "98e68c10bf4b5ae62d434928fc6405147c6301417303ef3a703dcfd2c0c339a4"
		  "d0a89bd29fe61fecf1066ab06d7a5c31a48ffbfed22f749b17e9bd0dc1c6f8fb"
		  "d6fd4587184db964d5456132106d782338c3f117ec05229b0899",
		  "cf54e7141349b66f248154427810c87a" },
		// McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)", Appendix B,
		// Test Cases 1, 7 and 13 (all-zero key and IV, empty plaintext and AAD; 128, 192 and 256-bit keys)
		{ "00000000000000000000000000000000",
		  "000000000000000000000000",
		  "",
		  "58e2fccefa7e3061367f1d57a4e7455a" },
		{ "000000000000000000000000000000000000000000000000",
		  "000000000000000000000000",
		  "",
		  "cd33b28ac773f74ba00ed1f312572435" },
		{ "0000000000000000000000000000000000000000000000000000000000000000",
		  "000000000000000000000000",
		  "",
		  "530f8afbc74536b9a963b4f1c4cb738b" },
	};

	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	for (size_t v = 0; v < sizeof(vectors)/sizeof(vectors[0]); v++)
	{
		std::vector<CK_BYTE> key = hexToBytes(vectors[v].key);
		std::vector<CK_BYTE> iv = hexToBytes(vectors[v].iv);
		std::vector<CK_BYTE> aad = hexToBytes(vectors[v].aad);
		std::vector<CK_BYTE> tag = hexToBytes(vectors[v].tag);
		CK_BYTE_PTR pAad = aad.empty() ? NULL_PTR : aad.data();
		CK_ULONG half = aad.size() / 2;

		CK_OBJECT_HANDLE hKey;
		rv = importAesKey(hSession, key, hKey);
		CPPUNIT_ASSERT(rv == CKR_OK);

		CK_GCM_PARAMS params = { iv.data(), iv.size(), iv.size()*8, NULL_PTR, 0, tag.size()*8 };
		CK_MECHANISM mechanism = { CKM_AES_GMAC, &params, sizeof(params) };
		CK_BYTE signature[16];
		CK_ULONG ulSignatureLen;

		// Single-part sign, with a length query first
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = CRYPTOKI_F_PTR( C_Sign(hSession, pAad, aad.size(), NULL_PTR, &ulSignatureLen) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		CPPUNIT_ASSERT(ulSignatureLen == tag.size());
		rv = CRYPTOKI_F_PTR( C_Sign(hSession, pAad, aad.size(), signature, &ulSignatureLen) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		CPPUNIT_ASSERT(ulSignatureLen == tag.size());
		CPPUNIT_ASSERT(memcmp(signature, tag.data(), tag.size()) == 0);

		// Multi-part sign
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		if (!aad.empty())
		{
			rv = CRYPTOKI_F_PTR( C_SignUpdate(hSession, aad.data(), half) );
			CPPUNIT_ASSERT(rv == CKR_OK);
			rv = CRYPTOKI_F_PTR( C_SignUpdate(hSession, aad.data() + half, aad.size() - half) );
			CPPUNIT_ASSERT(rv == CKR_OK);
		}
		ulSignatureLen = sizeof(signature);
		rv = CRYPTOKI_F_PTR( C_SignFinal(hSession, signature, &ulSignatureLen) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		CPPUNIT_ASSERT(ulSignatureLen == tag.size());
		CPPUNIT_ASSERT(memcmp(signature, tag.data(), tag.size()) == 0);

		// AAD from CK_GCM_PARAMS is prepended to the data
		if (!aad.empty())
		{
			CK_GCM_PARAMS prefixParams = { iv.data(), iv.size(), iv.size()*8, aad.data(), half, tag.size()*8 };
			CK_MECHANISM prefixMechanism = { CKM_AES_GMAC, &prefixParams, sizeof(prefixParams) };
			rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &prefixMechanism, hKey) );
			CPPUNIT_ASSERT(rv == CKR_OK);
			ulSignatureLen = sizeof(signature);
			rv = CRYPTOKI_F_PTR( C_Sign(hSession, aad.data() + half, aad.size() - half, signature, &ulSignatureLen) );
			CPPUNIT_ASSERT(rv == CKR_OK);
			CPPUNIT_ASSERT(memcmp(signature, tag.data(), tag.size()) == 0);
		}

		// Single-part and multi-part verify
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = CRYPTOKI_F_PTR( C_Verify(hSession, pAad, aad.size(), tag.data(), tag.size()) );
		CPPUNIT_ASSERT(rv == CKR_OK);

		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		if (!aad.empty())
		{
			rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSession, aad.data(), half) );
			CPPUNIT_ASSERT(rv == CKR_OK);
			rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSession, aad.data() + half, aad.size() - half) );
			CPPUNIT_ASSERT(rv == CKR_OK);
		}
		rv = CRYPTOKI_F_PTR( C_VerifyFinal(hSession, tag.data(), tag.size()) );
		CPPUNIT_ASSERT(rv == CKR_OK);

		// Tampered tag
		std::vector<CK_BYTE> badTag = tag;
		badTag.back() ^= 0x01;
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = CRYPTOKI_F_PTR( C_Verify(hSession, pAad, aad.size(), badTag.data(), badTag.size()) );
		CPPUNIT_ASSERT(rv == CKR_SIGNATURE_INVALID);

		// Tampered data
		if (!aad.empty())
		{
			std::vector<CK_BYTE> badAad = aad;
			badAad[0] ^= 0x01;
			rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
			CPPUNIT_ASSERT(rv == CKR_OK);
			rv = CRYPTOKI_F_PTR( C_Verify(hSession, badAad.data(), badAad.size(), tag.data(), tag.size()) );
			CPPUNIT_ASSERT(rv == CKR_SIGNATURE_INVALID);
		}

		// Truncated tag
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
		rv = CRYPTOKI_F_PTR( C_Verify(hSession, pAad, aad.size(), tag.data(), tag.size() - 1) );
		CPPUNIT_ASSERT(rv == CKR_SIGNATURE_LEN_RANGE);

		rv = CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKey) );
		CPPUNIT_ASSERT(rv == CKR_OK);
	}

	C_Logout(hSession);
	C_CloseSession(hSession);
}

// A CKM_AES_GMAC operation using a private key must end when the user logs out
void SignVerifyTests::testAesGmacLogoutEndsOperation()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_HANDLE hKey;
	rv = generateAesKey(hSession, IN_SESSION, IS_PRIVATE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_BYTE iv[12] = { 0 };
	CK_GCM_PARAMS params = { iv, sizeof(iv), sizeof(iv)*8, NULL_PTR, 0, 128 };
	CK_MECHANISM mechanism = { CKM_AES_GMAC, &params, sizeof(params) };
	CK_BYTE signature[16] = { 0 };
	CK_ULONG ulSignatureLen = sizeof(signature);

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Logout(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, NULL_PTR, 0, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);

	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	// Logout destroyed the private session key
	rv = generateAesKey(hSession, IN_SESSION, IS_PRIVATE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Logout(hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Verify(hSession, NULL_PTR, 0, signature, sizeof(signature)) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);

	C_CloseSession(hSession);
}

// CKM_AES_GMAC mechanism information and key checks
void SignVerifyTests::testAesGmacMechanismAndKeyChecks()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Mechanism information
	CK_MECHANISM_INFO info;
	rv = CRYPTOKI_F_PTR( C_GetMechanismInfo(m_initializedTokenSlotID, CKM_AES_GMAC, &info) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(info.ulMinKeySize == 16);
	CPPUNIT_ASSERT(info.ulMaxKeySize == 32);
	CPPUNIT_ASSERT((info.flags & (CKF_SIGN | CKF_VERIFY)) == (CKF_SIGN | CKF_VERIFY));
	CPPUNIT_ASSERT((info.flags & (CKF_ENCRYPT | CKF_DECRYPT)) == 0);

	CK_ULONG count = 0;
	rv = CRYPTOKI_F_PTR( C_GetMechanismList(m_initializedTokenSlotID, NULL_PTR, &count) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	std::vector<CK_MECHANISM_TYPE> mechs(count);
	rv = CRYPTOKI_F_PTR( C_GetMechanismList(m_initializedTokenSlotID, mechs.data(), &count) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	CPPUNIT_ASSERT(std::find(mechs.begin(), mechs.end(), (CK_MECHANISM_TYPE)CKM_AES_GMAC) != mechs.end());

	CK_BYTE iv[12] = { 0 };
	CK_GCM_PARAMS params = { iv, sizeof(iv), sizeof(iv)*8, NULL_PTR, 0, 128 };
	CK_MECHANISM mechanism = { CKM_AES_GMAC, &params, sizeof(params) };

	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	std::vector<CK_BYTE> value(16, 0x42);
	CK_OBJECT_HANDLE hKey;

	// A key of another type is rejected
	CK_KEY_TYPE genericType = CKK_GENERIC_SECRET;
	CK_ATTRIBUTE genericAttribs[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &genericType, sizeof(genericType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_VALUE, value.data(), value.size() }
	};
	rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, genericAttribs, sizeof(genericAttribs)/sizeof(CK_ATTRIBUTE), &hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_KEY_TYPE_INCONSISTENT);

	// An AES key without CKA_SIGN / CKA_VERIFY is rejected
	CK_KEY_TYPE aesType = CKK_AES;
	CK_ATTRIBUTE noUsageAttribs[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &aesType, sizeof(aesType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_SIGN, &bFalse, sizeof(bFalse) },
		{ CKA_VERIFY, &bFalse, sizeof(bFalse) },
		{ CKA_VALUE, value.data(), value.size() }
	};
	rv = CRYPTOKI_F_PTR( C_CreateObject(hSession, noUsageAttribs, sizeof(noUsageAttribs)/sizeof(CK_ATTRIBUTE), &hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_KEY_FUNCTION_NOT_PERMITTED);

	// Only one operation at a time
	rv = importAesKey(hSession, value, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_ACTIVE);

	C_Logout(hSession);
	C_CloseSession(hSession);
}

void SignVerifyTests::testAesGmacInvalidParams()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSession;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSession, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_OBJECT_HANDLE hKey;
	rv = generateAesKey(hSession, IN_SESSION, IS_PRIVATE, hKey);
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_BYTE iv[12] = { 0 };

	// Missing parameters
	CK_MECHANISM noParams = { CKM_AES_GMAC, NULL_PTR, 0 };
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &noParams, hKey) );
	CPPUNIT_ASSERT(rv == CKR_ARGUMENTS_BAD);
	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &noParams, hKey) );
	CPPUNIT_ASSERT(rv == CKR_ARGUMENTS_BAD);

	CK_GCM_PARAMS invalid[] = {
		{ iv, 0, 0, NULL_PTR, 0, 128 },			// empty IV
		{ NULL_PTR, sizeof(iv), sizeof(iv)*8, NULL_PTR, 0, 128 },	// IV pointer missing
		{ iv, sizeof(iv), sizeof(iv)*8, NULL_PTR, 4, 128 },	// AAD pointer missing
		{ iv, sizeof(iv), sizeof(iv)*8, NULL_PTR, 0, 0 },	// empty tag
		{ iv, sizeof(iv), sizeof(iv)*8, NULL_PTR, 0, 100 },	// tag not a whole number of bytes
		{ iv, sizeof(iv), sizeof(iv)*8, NULL_PTR, 0, 136 }	// tag longer than a block
	};
	// Same error codes as CKM_AES_GCM: bad IV or AAD is a bad mechanism parameter,
	// a bad tag length is a bad argument.
	for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++)
	{
		const CK_RV expected = (i < 3) ? CKR_MECHANISM_PARAM_INVALID : CKR_ARGUMENTS_BAD;
		CK_MECHANISM mechanism = { CKM_AES_GMAC, &invalid[i], sizeof(invalid[i]) };
		rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
		CPPUNIT_ASSERT(rv == expected);
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hKey) );
		CPPUNIT_ASSERT(rv == expected);
	}

	// Data is mandatory unless empty
	CK_GCM_PARAMS params = { iv, sizeof(iv), sizeof(iv)*8, NULL_PTR, 0, 128 };
	CK_MECHANISM mechanism = { CKM_AES_GMAC, &params, sizeof(params) };
	CK_BYTE signature[16];
	CK_ULONG ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, NULL_PTR, 1, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_ARGUMENTS_BAD);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, NULL_PTR, 0, signature, NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_ARGUMENTS_BAD);

	// Signature buffer too small keeps the operation active
	ulSignatureLen = 8;
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, NULL_PTR, 0, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_BUFFER_TOO_SMALL);
	CPPUNIT_ASSERT(ulSignatureLen == 16);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, NULL_PTR, 0, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Single-part call after a multi-part update is rejected
	CK_BYTE data[] = { 0x01, 0x02, 0x03 };
	rv = CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hKey) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignUpdate(hSession, data, sizeof(data)) );
	CPPUNIT_ASSERT(rv == CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv == CKR_OPERATION_NOT_INITIALIZED);

	C_Logout(hSession);
	C_CloseSession(hSession);
}

#ifdef WITH_SLH_DSA
/** Reject changed or absent signature contexts while ignoring the verification hedge flag. */
void SignVerifyTests::verifySLHDSAContexts(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE publicKey,
	CK_BYTE_PTR data, CK_ULONG dataLen, CK_BYTE_PTR signature, CK_ULONG signatureLen,
	CK_SIGN_ADDITIONAL_CONTEXT* context, bool multipart)
{
	CK_BYTE differentContext[255];
	CPPUNIT_ASSERT(context->ulContextLen > 0 && context->ulContextLen <= sizeof(differentContext));
	memcpy(differentContext, context->pContext, context->ulContextLen);
	differentContext[0] ^= 1;
	CK_SIGN_ADDITIONAL_CONTEXT changed = *context;
	changed.pContext = differentContext;
	CK_SIGN_ADDITIONAL_CONTEXT ignoredHedge = *context;
	ignoredHedge.hedgeVariant = static_cast<CK_HEDGE_TYPE>(~0UL);
	CK_MECHANISM mechanisms[] = {
		{ CKM_SLH_DSA, &changed, sizeof(changed) },
		{ CKM_SLH_DSA, NULL, 0 },
		{ CKM_SLH_DSA, &ignoredHedge, sizeof(ignoredHedge) }
	};
	for (size_t i = 0; i < 3; ++i)
	{
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_VerifyInit(session, &mechanisms[i], publicKey)));
		CK_RV rv;
		if (multipart)
		{
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_VerifyUpdate(session, data, 3)));
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_VerifyUpdate(session, data + 3, dataLen - 3)));
			rv = CRYPTOKI_F_PTR(C_VerifyFinal(session, signature, signatureLen));
		}
		else
			rv = CRYPTOKI_F_PTR(C_Verify(session, data, dataLen, signature, signatureLen));
		CPPUNIT_ASSERT_EQUAL(CK_RV(i == 2 ? CKR_OK : CKR_SIGNATURE_INVALID), rv);
	}
}

/** Sign a digest with one SLH-DSA mechanism and check the result of verifying it with another. */
void SignVerifyTests::signVerifyMismatchedSLHDSAParams(CK_BYTE_PTR digest, size_t digestSize, CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hPublicKey, CK_OBJECT_HANDLE hPrivateKey, CK_MECHANISM_PTR signMechanism, CK_MECHANISM_PTR verifyMechanism, CK_RV expectedRV)
{
	CK_RV rv;
	CK_BYTE signature[64 * 1024];
	CK_ULONG ulSignatureLen = sizeof(signature);

	rv = CRYPTOKI_F_PTR( C_SignInit(hSession,signMechanism,hPrivateKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Sign(hSession,digest,digestSize,signature,&ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSession,verifyMechanism,hPublicKey) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Verify(hSession,digest,digestSize,signature,ulSignatureLen) );
	CPPUNIT_ASSERT(rv==expectedRV);
}

/** A signature made with one set of HashSLH-DSA parameters must not verify under another */
void SignVerifyTests::testHashSLHDSASignVerifyMismatchedParams()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Ensure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	rv = generateSLHDSA(CKP_SLH_DSA_SHA2_128F, hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	// A SHA-256 or SHA3-256 digest
	CK_BYTE digest[32];
	for (size_t i = 0; i < sizeof(digest); i++)
		digest[i] = (CK_BYTE) i;

	CK_BYTE contextAlice[] = "Alice";
	CK_BYTE contextBob[] = "Bob";
	CK_HASH_SIGN_ADDITIONAL_CONTEXT aliceParams = { CKH_HEDGE_PREFERRED, contextAlice, (CK_ULONG)(sizeof(contextAlice) - 1), CKM_SHA256 };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT bobParams = { CKH_HEDGE_PREFERRED, contextBob, (CK_ULONG)(sizeof(contextBob) - 1), CKM_SHA256 };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT noContextParams = { CKH_HEDGE_PREFERRED, NULL, 0, CKM_SHA256 };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT sha3Params = { CKH_HEDGE_PREFERRED, contextAlice, (CK_ULONG)(sizeof(contextAlice) - 1), CKM_SHA3_256 };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT unknownHedgeParams = aliceParams;
	unknownHedgeParams.hedgeVariant = static_cast<CK_HEDGE_TYPE>(~0UL);
	CK_SIGN_ADDITIONAL_CONTEXT pureParams = { CKH_HEDGE_PREFERRED, contextAlice, (CK_ULONG)(sizeof(contextAlice) - 1) };

	CK_MECHANISM alice = { CKM_HASH_SLH_DSA, &aliceParams, sizeof(aliceParams) };
	CK_MECHANISM bob = { CKM_HASH_SLH_DSA, &bobParams, sizeof(bobParams) };
	CK_MECHANISM noContext = { CKM_HASH_SLH_DSA, &noContextParams, sizeof(noContextParams) };
	CK_MECHANISM sha3 = { CKM_HASH_SLH_DSA, &sha3Params, sizeof(sha3Params) };
	CK_MECHANISM unknownHedge = { CKM_HASH_SLH_DSA, &unknownHedgeParams, sizeof(unknownHedgeParams) };
	CK_MECHANISM pure = { CKM_SLH_DSA, &pureParams, sizeof(pureParams) };

	// Different context data
	signVerifyMismatchedSLHDSAParams(digest, sizeof(digest), hSessionRO, hPuk, hPrk, &alice, &bob, CKR_SIGNATURE_INVALID);

	// Context data on signing only
	signVerifyMismatchedSLHDSAParams(digest, sizeof(digest), hSessionRO, hPuk, hPrk, &alice, &noContext, CKR_SIGNATURE_INVALID);

	// Context data on verification only
	signVerifyMismatchedSLHDSAParams(digest, sizeof(digest), hSessionRO, hPuk, hPrk, &noContext, &alice, CKR_SIGNATURE_INVALID);

	// A different pre-hash with the same digest length
	signVerifyMismatchedSLHDSAParams(digest, sizeof(digest), hSessionRO, hPuk, hPrk, &alice, &sha3, CKR_SIGNATURE_INVALID);

	// Verified as pure SLH-DSA
	signVerifyMismatchedSLHDSAParams(digest, sizeof(digest), hSessionRO, hPuk, hPrk, &alice, &pure, CKR_SIGNATURE_INVALID);

	// Hedge only affects signing, so an unknown hedge is ignored for verification
	signVerifyMismatchedSLHDSAParams(digest, sizeof(digest), hSessionRO, hPuk, hPrk, &alice, &unknownHedge, CKR_OK);
}

/** Invalid CKM_HASH_SLH_DSA parameters must be rejected, and the mechanism is single-part only */
void SignVerifyTests::testHashSLHDSAInvalidParams()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Ensure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	rv = generateSLHDSA(CKP_SLH_DSA_SHA2_128F, hSessionRW,IN_SESSION,IS_PUBLIC,IN_SESSION,IS_PUBLIC,hPuk,hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_BYTE longContext[256] = { 0 };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT validParams = { CKH_HEDGE_PREFERRED, NULL, 0, CKM_SHA256 };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT tooLongContext = { CKH_HEDGE_PREFERRED, longContext, sizeof(longContext), CKM_SHA256 };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT nullContext = { CKH_HEDGE_PREFERRED, NULL, 3, CKM_SHA256 };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT shakePreHash = { CKH_HEDGE_PREFERRED, NULL, 0, CKM_SHAKE_256_KEY_DERIVE };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT unknownPreHash = { CKH_HEDGE_PREFERRED, NULL, 0, CKM_MD5 };

	CK_MECHANISM mechanisms[] = {
		{ CKM_HASH_SLH_DSA, NULL_PTR, 0 },
		// Wrong parameter length
		{ CKM_HASH_SLH_DSA, &validParams, sizeof(validParams) - 1 },
		{ CKM_HASH_SLH_DSA, &validParams, sizeof(validParams) + 1 },
		// Context data longer than 255 bytes
		{ CKM_HASH_SLH_DSA, &tooLongContext, sizeof(tooLongContext) },
		// Non-zero context length with a NULL context pointer
		{ CKM_HASH_SLH_DSA, &nullContext, sizeof(nullContext) },
		// SHAKE cannot be named as a pre-hash in PKCS#11 v3.2
		{ CKM_HASH_SLH_DSA, &shakePreHash, sizeof(shakePreHash) },
		// Not a pre-hash allowed for HashSLH-DSA
		{ CKM_HASH_SLH_DSA, &unknownPreHash, sizeof(unknownPreHash) }
	};

	for (size_t i = 0; i < sizeof(mechanisms) / sizeof(CK_MECHANISM); i++)
	{
		rv = CRYPTOKI_F_PTR( C_SignInit(hSessionRO,&mechanisms[i],hPrk) );
		CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_ARGUMENTS_BAD, rv);

		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSessionRO,&mechanisms[i],hPuk) );
		CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_ARGUMENTS_BAD, rv);
	}

	// An unknown hedge should be rejected for signing, but ignored for verification
	CK_HASH_SIGN_ADDITIONAL_CONTEXT unknownHedge = validParams;
	unknownHedge.hedgeVariant = static_cast<CK_HEDGE_TYPE>(~0UL);
	CK_MECHANISM unknownHedgeMechanism = { CKM_HASH_SLH_DSA, &unknownHedge, sizeof(unknownHedge) };
	rv = CRYPTOKI_F_PTR( C_SignInit(hSessionRO,&unknownHedgeMechanism,hPrk) );
	CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_ARGUMENTS_BAD, rv);

	CK_BYTE digest[32] = { 0 };
	CK_MECHANISM mechanism = { CKM_HASH_SLH_DSA, &validParams, sizeof(validParams) };
	rv = CRYPTOKI_F_PTR( C_SignInit(hSessionRO,&mechanism,hPrk) );
	CPPUNIT_ASSERT(rv==CKR_OK);
	rv = CRYPTOKI_F_PTR( C_SignUpdate(hSessionRO,digest,sizeof(digest)) );
	CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_OPERATION_NOT_INITIALIZED, rv);

	rv = CRYPTOKI_F_PTR( C_VerifyInit(hSessionRO,&mechanism,hPuk) );
	CPPUNIT_ASSERT(rv==CKR_OK);
	rv = CRYPTOKI_F_PTR( C_VerifyUpdate(hSessionRO,digest,sizeof(digest)) );
	CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_OPERATION_NOT_INITIALIZED, rv);
}

/** CKM_HASH_SLH_DSA must reject data that does not have the digest length of the pre-hash */
void SignVerifyTests::testHashSLHDSAWrongDigestLength()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;

	// Ensure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSessionRO) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	rv = CRYPTOKI_F_PTR( C_Login(hSessionRO, CKU_USER, m_userPin1, m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	rv = generateSLHDSA(CKP_SLH_DSA_SHA2_128F, hSessionRW, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk, hPrk);
	CPPUNIT_ASSERT(rv == CKR_OK);

	CK_HASH_SIGN_ADDITIONAL_CONTEXT params = { CKH_HEDGE_PREFERRED, NULL, 0, CKM_SHA256 };
	CK_MECHANISM mechanism = { CKM_HASH_SLH_DSA, &params, sizeof(params) };

	// A SHA-256 digest is 32 bytes, so use data that is one byte shorter or longer
	const CK_ULONG digestLen = 32;
	CK_BYTE data[digestLen + 1] = { 0 };
	const CK_ULONG wrongLengths[] = { digestLen - 1, digestLen + 1 };
	CK_BYTE signature[64 * 1024];
	CK_ULONG ulSignatureLen;

	// For signing, both the size query and subsequent signing call should reject the invalid digest
	for (const CK_ULONG dataLen : wrongLengths)
	{
		rv = CRYPTOKI_F_PTR( C_SignInit(hSessionRO, &mechanism, hPrk) );
		CPPUNIT_ASSERT(rv==CKR_OK);
		ulSignatureLen = 0;
		rv = CRYPTOKI_F_PTR( C_Sign(hSessionRO, data, dataLen, NULL_PTR, &ulSignatureLen) );
		CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_DATA_LEN_RANGE, rv);

		rv = CRYPTOKI_F_PTR( C_SignInit(hSessionRO, &mechanism, hPrk) );
		CPPUNIT_ASSERT(rv==CKR_OK);
		ulSignatureLen = sizeof(signature);
		rv = CRYPTOKI_F_PTR( C_Sign(hSessionRO, data, dataLen, signature, &ulSignatureLen) );
		CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_DATA_LEN_RANGE, rv);
	}

	rv = CRYPTOKI_F_PTR( C_SignInit(hSessionRO, &mechanism, hPrk) );
	CPPUNIT_ASSERT(rv==CKR_OK);
	ulSignatureLen = sizeof(signature);
	rv = CRYPTOKI_F_PTR( C_Sign(hSessionRO, data, digestLen, signature, &ulSignatureLen) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	// For verifying, the call should likewise error for the invalid digest lengths
	for (const CK_ULONG dataLen : wrongLengths)
	{
		rv = CRYPTOKI_F_PTR( C_VerifyInit(hSessionRO, &mechanism, hPuk) );
		CPPUNIT_ASSERT(rv==CKR_OK);
		rv = CRYPTOKI_F_PTR( C_Verify(hSessionRO, data, dataLen, signature, ulSignatureLen) );
		CPPUNIT_ASSERT_EQUAL((CK_RV) CKR_DATA_LEN_RANGE, rv);
	}
}

/** Validate imported key lengths and bytes, sensitive readback, and use of the imported pair. */
void SignVerifyTests::testSLHDSAImportLengths()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));
	CK_KEY_TYPE type = CKK_SLH_DSA;
	CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
	for (CK_ULONG parameterSet : {CKP_SLH_DSA_SHA2_128S, CKP_SLH_DSA_SHA2_192S, CKP_SLH_DSA_SHAKE_256F})
	{
		CK_MECHANISM generation = {CKM_SLH_DSA_KEY_PAIR_GEN, NULL, 0};
		CK_ATTRIBUTE publicAttributes[] = {{CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet)}};
		CK_ATTRIBUTE privateAttributes[] = {
			{CKA_EXTRACTABLE, &yes, sizeof(yes)},
			{CKA_SENSITIVE, &no, sizeof(no)}
		};
		CK_OBJECT_HANDLE generated[2];
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_GenerateKeyPair(session, &generation,
			publicAttributes, 1, privateAttributes, 2, &generated[0], &generated[1])));
		CK_BYTE raw[2][129] = {};
		CK_ULONG publicLength = parameterSet == CKP_SLH_DSA_SHA2_128S ? 32 :
			(parameterSet == CKP_SLH_DSA_SHA2_192S ? 48 : 64);
		for (size_t i = 0; i < 2; ++i)
		{
			CK_ATTRIBUTE value = {CKA_VALUE, raw[i], sizeof(raw[i])};
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_GetAttributeValue(session, generated[i], &value, 1)));
			CPPUNIT_ASSERT_EQUAL(i == 0 ? publicLength : 2 * publicLength, value.ulValueLen);
			// Remove the source pair so signing can only exercise imported objects.
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, generated[i])));
		}
		for (CK_BBOOL isPrivate : {CK_FALSE, CK_TRUE})
		{
			CK_OBJECT_HANDLE keys[2] = {CK_INVALID_HANDLE, CK_INVALID_HANDLE};
			for (CK_OBJECT_CLASS objectClass : {CKO_PUBLIC_KEY, CKO_PRIVATE_KEY})
			{
				size_t index = objectClass == CKO_PUBLIC_KEY ? 0 : 1;
				CK_ULONG length = index == 0 ? publicLength : 2 * publicLength;
				for (int delta : {-1, 0, 1})
				{
					CK_ATTRIBUTE attributes[] = {
						{CKA_CLASS, &objectClass, sizeof(objectClass)},
						{CKA_KEY_TYPE, &type, sizeof(type)},
						{CKA_PRIVATE, &isPrivate, sizeof(isPrivate)},
						{CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet)},
						{CKA_VALUE, raw[index], length + delta},
						{index == 0 ? CKA_VERIFY : CKA_SIGN, &yes, sizeof(yes)},
						{CKA_EXTRACTABLE, &yes, sizeof(yes)},
						{CKA_SENSITIVE, &no, sizeof(no)}
					};
					CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
					CK_ULONG attributeCount = index == 0 ? 6 : 8;
					CK_RV rv = CRYPTOKI_F_PTR(C_CreateObject(session, attributes, attributeCount, &key));
					CPPUNIT_ASSERT_EQUAL(CK_RV(delta == 0 ? CKR_OK : CKR_ATTRIBUTE_VALUE_INVALID), rv);
					if (rv == CKR_OK)
					{
						keys[index] = key;
						CK_BYTE imported[sizeof(raw[index])] = {0};
						CK_ATTRIBUTE value = {CKA_VALUE, imported, sizeof(imported)};
						CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_GetAttributeValue(session, key, &value, 1)));
						CPPUNIT_ASSERT_EQUAL(length, value.ulValueLen);
						CPPUNIT_ASSERT(memcmp(raw[index], imported, length) == 0);
						if (objectClass == CKO_PRIVATE_KEY)
						{
							attributes[7].pValue = &yes;
							CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CreateObject(session, attributes, attributeCount, &key)));
							CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_SENSITIVE), CRYPTOKI_F_PTR(C_GetAttributeValue(session, key, &value, 1)));
							CPPUNIT_ASSERT_EQUAL(CK_ULONG(CK_UNAVAILABLE_INFORMATION), value.ulValueLen);
							CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
						}
					}
				}
			}
			signVerifySingle(CKM_SLH_DSA, session, keys[0], keys[1]);
			// The parameter set is required
			CK_OBJECT_CLASS publicClass = CKO_PUBLIC_KEY;
			CK_ATTRIBUTE incomplete[] = {
				{CKA_CLASS, &publicClass, sizeof(publicClass)},
				{CKA_KEY_TYPE, &type, sizeof(type)},
				{CKA_VALUE, raw[0], publicLength}
			};
			CK_OBJECT_HANDLE unused = CK_INVALID_HANDLE;
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_TEMPLATE_INCOMPLETE), CRYPTOKI_F_PTR(C_CreateObject(session, incomplete, 3, &unused)));
			for (CK_OBJECT_HANDLE key : keys)
				CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
		}
	}
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}

/** Report malformed wrapped key data separately from invalid unwrap-template attributes. */
void SignVerifyTests::testSLHDSAInvalidWrappedKey()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));
	CK_BBOOL yes = CK_TRUE;
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_KEY_TYPE aesType = CKK_AES;
	CK_BYTE aesValue[16] = {1};
	CK_ATTRIBUTE aesTemplate[] = {
		{CKA_CLASS, &secretClass, sizeof(secretClass)},
		{CKA_KEY_TYPE, &aesType, sizeof(aesType)},
		{CKA_VALUE, aesValue, sizeof(aesValue)},
		{CKA_ENCRYPT, &yes, sizeof(yes)},
		{CKA_UNWRAP, &yes, sizeof(yes)}
	};
	CK_OBJECT_HANDLE aesKey, imported = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CreateObject(session, aesTemplate, 5, &aesKey)));
	CK_BYTE iv[16] = {0}, invalidPKCS8[] = {0x30, 0x00}, ciphertext[32];
	CK_MECHANISM mechanism = {CKM_AES_CBC_PAD, iv, sizeof(iv)};
	CK_ULONG ciphertextLength = sizeof(ciphertext);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_EncryptInit(session, &mechanism, aesKey)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Encrypt(session,
		invalidPKCS8, sizeof(invalidPKCS8), ciphertext, &ciphertextLength)));
	CK_OBJECT_CLASS privateClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE slhdsaType = CKK_SLH_DSA;
	CK_ULONG parameterSet = CKP_SLH_DSA_SHA2_128F;
	CK_ATTRIBUTE keyTemplate[] = {
		{CKA_CLASS, &privateClass, sizeof(privateClass)},
		{CKA_KEY_TYPE, &slhdsaType, sizeof(slhdsaType)},
		{CKA_PARAMETER_SET, &parameterSet, 1}
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_WRAPPED_KEY_INVALID), CRYPTOKI_F_PTR(C_UnwrapKey(session,
		&mechanism, aesKey, ciphertext, ciphertextLength, keyTemplate, 2, &imported)));
	CPPUNIT_ASSERT_EQUAL(CK_OBJECT_HANDLE(CK_INVALID_HANDLE), imported);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR(C_UnwrapKey(session,
		&mechanism, aesKey, ciphertext, ciphertextLength, keyTemplate, 3, &imported)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, aesKey)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}

/** Take the SLH-DSA parameter set from the public key template only. */
void SignVerifyTests::testSLHDSAParameterSets()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));
	CK_MECHANISM mechanism = {CKM_SLH_DSA_KEY_PAIR_GEN, NULL, 0};
	CK_ULONG publicParameter = 0, privateParameter = 0;
	CK_ATTRIBUTE publicTemplate = {CKA_PARAMETER_SET, &publicParameter, sizeof(publicParameter)};
	CK_ATTRIBUTE privateTemplate = {CKA_PARAMETER_SET, &privateParameter, sizeof(privateParameter)};
	CK_OBJECT_HANDLE publicKey = CK_INVALID_HANDLE, privateKey = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_TEMPLATE_INCOMPLETE), CRYPTOKI_F_PTR(C_GenerateKeyPair(session,
		&mechanism, &publicTemplate, 0, &privateTemplate, 0, &publicKey, &privateKey)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_PARAMETER_SET_NOT_SUPPORTED), CRYPTOKI_F_PTR(C_GenerateKeyPair(session,
		&mechanism, &publicTemplate, 1, &privateTemplate, 0, &publicKey, &privateKey)));
	publicParameter = privateParameter = CKP_SLH_DSA_SHA2_128F;
	// The parameter set must not be specified in the private key template.
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_TEMPLATE_INCOMPLETE), CRYPTOKI_F_PTR(C_GenerateKeyPair(session,
		&mechanism, &publicTemplate, 0, &privateTemplate, 1, &publicKey, &privateKey)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_READ_ONLY), CRYPTOKI_F_PTR(C_GenerateKeyPair(session,
		&mechanism, &publicTemplate, 1, &privateTemplate, 1, &publicKey, &privateKey)));
	// Conflicting values in one template are rejected, identical ones are not.
	CK_ULONG otherParameter = CKP_SLH_DSA_SHAKE_128F;
	CK_ATTRIBUTE duplicateTemplate[] = {
		{CKA_PARAMETER_SET, &publicParameter, sizeof(publicParameter)},
		{CKA_PARAMETER_SET, &otherParameter, sizeof(otherParameter)}
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_TEMPLATE_INCONSISTENT), CRYPTOKI_F_PTR(C_GenerateKeyPair(session,
		&mechanism, duplicateTemplate, 2, &privateTemplate, 0, &publicKey, &privateKey)));
	otherParameter = publicParameter;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_GenerateKeyPair(session,
		&mechanism, duplicateTemplate, 2, &privateTemplate, 0, &publicKey, &privateKey)));
	for (CK_OBJECT_HANDLE key : {publicKey, privateKey})
	{
		CK_ULONG stored = 0;
		CK_ATTRIBUTE attribute = {CKA_PARAMETER_SET, &stored, sizeof(stored)};
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_GetAttributeValue(session, key, &attribute, 1)));
		CPPUNIT_ASSERT_EQUAL(publicParameter, stored);
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
	}
#ifndef P11_SHARED_LIBRARY
	// Restrict local OpenSSL fetches without changing a separately loaded module's configuration.
	char* properties = EVP_get1_default_properties(NULL);
	int configured = EVP_set_default_properties(NULL, "provider=softhsm-test-missing-provider");
	publicParameter = CKP_SLH_DSA_SHA2_128F;
	CK_RV unavailable = CRYPTOKI_F_PTR(C_GenerateKeyPair(session, &mechanism,
		&publicTemplate, 1, &privateTemplate, 0, &publicKey, &privateKey));
	int restored = EVP_set_default_properties(NULL, properties);
	OPENSSL_free(properties);
	ERR_clear_error();
	CPPUNIT_ASSERT_EQUAL(1, configured);
	CPPUNIT_ASSERT_EQUAL(1, restored);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_PARAMETER_SET_NOT_SUPPORTED), unavailable);
#endif
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}

#ifndef P11_SHARED_LIBRARY
/** Check that the local RSA-only mechanism policy rejects key pair generation. */
void SignVerifyTests::testSLHDSAMechanismPolicy()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	// The existing allow-list fixture enables only RSA mechanisms.
	setenv("SOFTHSM2_CONF", "./softhsm2-mech.conf", 1);
	CK_RV init = CRYPTOKI_F_PTR(C_Initialize(NULL));
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_RV opened = CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session));
	CK_OBJECT_HANDLE publicKey = CK_INVALID_HANDLE, privateKey = CK_INVALID_HANDLE;
	CK_RV generated = generateSLHDSA(CKP_SLH_DSA_SHA2_128F, session,
		IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, publicKey, privateKey);
	CK_MECHANISM rsaMechanism = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_RV generatedRSA = CRYPTOKI_F_PTR(C_GenerateKeyPair(session, &rsaMechanism,
		NULL_PTR, 0, NULL_PTR, 0, &publicKey, &privateKey));
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	setenv("SOFTHSM2_CONF", "./softhsm2.conf", 1);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), init);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), opened);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_MECHANISM_INVALID), generated);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_MECHANISM_INVALID), generatedRSA);
}
#endif // !P11_SHARED_LIBRARY
#endif

#ifdef P11_TEST_COMPOSITE
/** Generate a composite signature pair with the requested parameter set and object visibility. */
CK_RV SignVerifyTests::generateComposite(CK_ULONG parameterSet, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk, CK_BBOOL bExtractable)
{
	CK_MECHANISM mechanism = { CKM_COMP_SIG_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_COMP_SIG;
	CK_BYTE label[] = { 0x12, 0x34 }; // dummy
	CK_BYTE id[] = { 123 } ; // dummy
	CK_BBOOL bTrue = CK_TRUE;

	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_SENSITIVE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPrk, sizeof(bTokenPrk) },
		{ CKA_PRIVATE, &bPrivatePrk, sizeof(bPrivatePrk) },
		{ CKA_EXTRACTABLE, &bExtractable, sizeof(bExtractable) }
	};

	hPuk = CK_INVALID_HANDLE;
	hPrk = CK_INVALID_HANDLE;
	return CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &mechanism,
							 pukAttribs, sizeof(pukAttribs)/sizeof(CK_ATTRIBUTE),
							 prkAttribs, sizeof(prkAttribs)/sizeof(CK_ATTRIBUTE),
							 &hPuk, &hPrk) );
}

/** Start the library and return a logged in read-write session. */
CK_SESSION_HANDLE SignVerifyTests::openCompositeSession()
{
	CK_SESSION_HANDLE hSession;
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Login(hSession,CKU_USER,m_userPin1,m_userPin1Length) ));
	return hSession;
}

/** Sign and verify one-shot and multipart, with and without a context, and query the signature size. */
void SignVerifyTests::testCompositeSignVerify(CK_ULONG parameterSet)
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedSig(parameterSet)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	CK_BYTE context[] = "composite-context";
	CK_SIGN_ADDITIONAL_CONTEXT params[] = {
		{ CKH_HEDGE_PREFERRED, NULL, 0 },
		{ CKH_HEDGE_PREFERRED, context, (CK_ULONG)(sizeof(context) - 1) },
		{ CKH_DETERMINISTIC_REQUIRED, context, (CK_ULONG)(sizeof(context) - 1) },
	};

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(parameterSet, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk));

	signVerifySingle(CKM_COMP_SIG, hSession, hPuk, hPrk);
	signVerifyMulti(CKM_COMP_SIG, hSession, hPuk, hPrk);
	for (size_t i = 0; i < sizeof(params)/sizeof(params[0]); i++)
	{
		signVerifySingle(CKM_COMP_SIG, hSession, hPuk, hPrk, &params[i], sizeof(params[i]));
		signVerifyMulti(CKM_COMP_SIG, hSession, hPuk, hPrk, &params[i], sizeof(params[i]));
	}

	// The size query returns the maximum, the signature itself may be shorter (DER encoded ECDSA)
	CK_MECHANISM mechanism = { CKM_COMP_SIG, NULL_PTR, 0 };
	CK_BYTE data[] = { 1, 2, 3 };
	CK_BYTE signature[64 * 1024];
	CK_ULONG maxLen = 0;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), NULL_PTR, &maxLen) ));
	CPPUNIT_ASSERT(maxLen > 0);
	CK_ULONG len = maxLen - 1;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_BUFFER_TOO_SMALL), CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &len) ));
	len = sizeof(signature);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &len) ));
	CPPUNIT_ASSERT(len <= maxLen);

	// A modified signature must be rejected
	signature[len - 1] ^= 0x01;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_SIGNATURE_INVALID), CRYPTOKI_F_PTR( C_Verify(hSession, data, sizeof(data), signature, len) ));
	signature[len - 1] ^= 0x01;

	// A signature that is too long must be rejected
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_SIGNATURE_LEN_RANGE), CRYPTOKI_F_PTR( C_Verify(hSession, data, sizeof(data), signature, maxLen + 1) ));

	// A signature that is too short must be rejected
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_SIGNATURE_LEN_RANGE), CRYPTOKI_F_PTR( C_Verify(hSession, data, sizeof(data), signature, 1) ));

	// The context is part of what is signed
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) ));
	len = sizeof(signature);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Sign(hSession, data, sizeof(data), signature, &len) ));
	CK_MECHANISM withContext = { CKM_COMP_SIG, &params[1], sizeof(params[1]) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &withContext, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_SIGNATURE_INVALID), CRYPTOKI_F_PTR( C_Verify(hSession, data, sizeof(data), signature, len) ));

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** Composite keys can be private and persistent. */
void SignVerifyTests::testCompositeTokenKeys()
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedSig(CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512, hSession, ON_TOKEN, IS_PRIVATE, ON_TOKEN, IS_PRIVATE, hPuk, hPrk));
	signVerifySingle(CKM_COMP_SIG, hSession, hPuk, hPrk);
	signVerifyMulti(CKM_COMP_SIG, hSession, hPuk, hPrk);

	// Both keys carry the SubjectPublicKeyInfo: a DER SEQUENCE that ends with the public value
	CK_BYTE publicValue[4096];
	CK_BYTE publicInfo[4096];
	CK_BYTE privateInfo[4096];
	CK_ATTRIBUTE getPublicValue = { CKA_VALUE, publicValue, sizeof(publicValue) };
	CK_ATTRIBUTE getPublicInfo = { CKA_PUBLIC_KEY_INFO, publicInfo, sizeof(publicInfo) };
	CK_ATTRIBUTE getPrivateInfo = { CKA_PUBLIC_KEY_INFO, privateInfo, sizeof(privateInfo) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPuk, &getPublicValue, 1) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPuk, &getPublicInfo, 1) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPrk, &getPrivateInfo, 1) ));
	CPPUNIT_ASSERT(getPublicInfo.ulValueLen > getPublicValue.ulValueLen);
	CPPUNIT_ASSERT_EQUAL((CK_BYTE)0x30, publicInfo[0]);
	CPPUNIT_ASSERT(memcmp(publicInfo + getPublicInfo.ulValueLen - getPublicValue.ulValueLen, publicValue, getPublicValue.ulValueLen) == 0);
	CPPUNIT_ASSERT_EQUAL(getPublicInfo.ulValueLen, getPrivateInfo.ulValueLen);
	CPPUNIT_ASSERT(memcmp(publicInfo, privateInfo, getPublicInfo.ulValueLen) == 0);

	// The private key value is sensitive
	CK_BYTE value[16];
	CK_ATTRIBUTE valueAttrib = { CKA_VALUE, value, sizeof(value) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_SENSITIVE), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPrk, &valueAttrib, 1) ));

	// The public key reports its parameter set and key type
	CK_ULONG parameterSet = 0;
	CK_KEY_TYPE keyType = 0;
	CK_ATTRIBUTE attribs[] = {
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPuk, attribs, 2) ));
	CPPUNIT_ASSERT_EQUAL((CK_ULONG)CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512, parameterSet);
	CPPUNIT_ASSERT_EQUAL((CK_KEY_TYPE)CKK_COMP_SIG, keyType);

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** CKM_COMP_SIG_EXTERNAL_HASH signs PH(M); the result verifies as a CKM_COMP_SIG signature of M. */
void SignVerifyTests::testCompositeExternalHash()
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedSig(CKP_COMP_SIG_MLDSA44_ECDSA_P256_SHA256)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

	// SHA-256 is the pre-hash of this parameter set
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(CKP_COMP_SIG_MLDSA44_ECDSA_P256_SHA256, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk, hPrk));

	CK_BYTE message[] = "message to be pre-hashed by the application";
	CK_BYTE hash[32];
	CK_ULONG hashLen = sizeof(hash);
	CK_MECHANISM sha256 = { CKM_SHA256, NULL_PTR, 0 };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DigestInit(hSession, &sha256) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Digest(hSession, message, sizeof(message) - 1, hash, &hashLen) ));
	CPPUNIT_ASSERT_EQUAL((CK_ULONG)32, hashLen);

	CK_BYTE signature[64 * 1024];
	CK_ULONG len = sizeof(signature);
	CK_MECHANISM external = { CKM_COMP_SIG_EXTERNAL_HASH, NULL_PTR, 0 };
	CK_MECHANISM plain = { CKM_COMP_SIG, NULL_PTR, 0 };

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_SignInit(hSession, &external, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Sign(hSession, hash, hashLen, signature, &len) ));

	// Same signature verifies against the message and against the hash
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &plain, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Verify(hSession, message, sizeof(message) - 1, signature, len) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &external, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Verify(hSession, hash, hashLen, signature, len) ));

	// A different hash is rejected
	hash[0] ^= 0x01;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &external, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_SIGNATURE_INVALID), CRYPTOKI_F_PTR( C_Verify(hSession, hash, hashLen, signature, len) ));
	hash[0] ^= 0x01;

	// The input must have the length of the hash
	len = sizeof(signature);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_SignInit(hSession, &external, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_DATA_LEN_RANGE), CRYPTOKI_F_PTR( C_Sign(hSession, message, sizeof(message) - 1, signature, &len) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_SignInit(hSession, &external, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_DATA_LEN_RANGE), CRYPTOKI_F_PTR( C_Sign(hSession, hash, hashLen - 1, signature, &len) ));
	len = sizeof(signature);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_SignInit(hSession, &external, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Sign(hSession, hash, hashLen, signature, &len) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &external, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_DATA_LEN_RANGE), CRYPTOKI_F_PTR( C_Verify(hSession, message, sizeof(message) - 1, signature, len) ));

	// There is no multipart variant of the external hash mechanism
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_SignInit(hSession, &external, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OPERATION_NOT_INITIALIZED), CRYPTOKI_F_PTR( C_SignUpdate(hSession, hash, hashLen) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &external, hPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OPERATION_NOT_INITIALIZED), CRYPTOKI_F_PTR( C_VerifyUpdate(hSession, hash, hashLen) ));

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** Bad templates, parameters and key types are rejected. */
void SignVerifyTests::testCompositeInvalid()
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedSig(CKP_COMP_SIG_MLDSA44_ED25519_SHA512)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;
	CK_MECHANISM genMechanism = { CKM_COMP_SIG_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_COMP_SIG;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;

	// No parameter set
	CK_ATTRIBUTE noParams[] = {
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_TEMPLATE_INCOMPLETE), CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &genMechanism, noParams, 4, NULL_PTR, 0, &hPuk, &hPrk) ));

	// Unknown parameter set
	CK_ULONG unknownSet = 0x7fff;
	CK_ATTRIBUTE unknownParams[] = {
		{ CKA_PARAMETER_SET, &unknownSet, sizeof(unknownSet) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_PARAMETER_SET_NOT_SUPPORTED), CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &genMechanism, unknownParams, 5, NULL_PTR, 0, &hPuk, &hPrk) ));

	// Key type of the template must match the mechanism
	CK_KEY_TYPE wrongType = CKK_ML_DSA;
	CK_ULONG sigSet = CKP_COMP_SIG_MLDSA44_ED25519_SHA512;
	CK_ATTRIBUTE wrongKeyType[] = {
		{ CKA_PARAMETER_SET, &sigSet, sizeof(sigSet) },
		{ CKA_KEY_TYPE, &wrongType, sizeof(wrongType) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_TEMPLATE_INCONSISTENT), CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &genMechanism, wrongKeyType, 3, NULL_PTR, 0, &hPuk, &hPrk) ));

	// Key type and mechanism must match when signing and verifying
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(CKP_COMP_SIG_MLDSA44_ED25519_SHA512, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk, hPrk));
	CK_MECHANISM mldsa = { CKM_ML_DSA, NULL_PTR, 0 };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_KEY_TYPE_INCONSISTENT), CRYPTOKI_F_PTR( C_SignInit(hSession, &mldsa, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_KEY_TYPE_INCONSISTENT), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mldsa, hPuk) ));
	CK_OBJECT_HANDLE hMLPuk = CK_INVALID_HANDLE, hMLPrk = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateMLDSA(CKP_ML_DSA_44, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hMLPuk, hMLPrk));
	CK_MECHANISM composite = { CKM_COMP_SIG, NULL_PTR, 0 };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_KEY_TYPE_INCONSISTENT), CRYPTOKI_F_PTR( C_SignInit(hSession, &composite, hMLPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_KEY_TYPE_INCONSISTENT), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &composite, hMLPuk) ));

	// Mechanism parameters: the context is at most 255 bytes
	CK_BYTE longContext[256] = { 0 };
	CK_SIGN_ADDITIONAL_CONTEXT tooLong = { CKH_HEDGE_PREFERRED, longContext, 256 };
	CK_SIGN_ADDITIONAL_CONTEXT maximum = { CKH_HEDGE_PREFERRED, longContext, 255 };
	CK_SIGN_ADDITIONAL_CONTEXT noPointer = { CKH_HEDGE_PREFERRED, NULL, 1 };
	CK_MECHANISM mechanism = { CKM_COMP_SIG, &tooLong, sizeof(tooLong) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ARGUMENTS_BAD), CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ARGUMENTS_BAD), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &mechanism, hPuk) ));
	mechanism.pParameter = &noPointer;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ARGUMENTS_BAD), CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) ));
	mechanism.pParameter = &maximum;
	mechanism.ulParameterLen = sizeof(maximum) - 1;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ARGUMENTS_BAD), CRYPTOKI_F_PTR( C_SignInit(hSession, &mechanism, hPrk) ));
	mechanism.ulParameterLen = sizeof(maximum);
	signVerifySingle(CKM_COMP_SIG, hSession, hPuk, hPrk, &maximum, sizeof(maximum));

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** Imported composite keys are checked for parameter set and value length. */
void SignVerifyTests::testCompositeImportLengths()
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedSig(CKP_COMP_SIG_MLDSA44_ED25519_SHA512)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_CLASS publicClass = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS privateClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE keyType = CKK_COMP_SIG;
	CK_ULONG parameterSet = CKP_COMP_SIG_MLDSA44_ED25519_SHA512;
	CK_ULONG unknownSet = 0x7fff;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;
	CK_BYTE value[65] = { 0 };
	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;

	// ML-DSA-44 public key (1312) plus an Ed25519 public key (32)
	CK_BYTE publicValue[1312 + 32] = { 0 };
	CK_ATTRIBUTE publicKey[] = {
		{ CKA_CLASS, &publicClass, sizeof(publicClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_VALUE, publicValue, sizeof(publicValue) },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hKey) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKey) ));

	publicKey[3].ulValueLen = sizeof(publicValue) - 1;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hKey) ));
	publicKey[3].ulValueLen = sizeof(publicValue) + 1;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hKey) ));
	publicKey[3].ulValueLen = sizeof(publicValue);
	publicKey[2].pValue = &unknownSet;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hKey) ));

	// The private key is the ML-DSA seed followed by the raw 32 byte Ed25519 private key
	CK_ATTRIBUTE privateKey[] = {
		{ CKA_CLASS, &privateClass, sizeof(privateClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_VALUE, value, 32 },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, privateKey, 7, &hKey) ));
	privateKey[3].ulValueLen = 64;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, privateKey, 7, &hKey) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKey) ));
	privateKey[3].ulValueLen = 63;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, privateKey, 7, &hKey) ));
	privateKey[3].ulValueLen = 65;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, privateKey, 7, &hKey) ));

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** The composite mechanisms are listed and report their usage. */
void SignVerifyTests::testCompositeMechanismInfo()
{
	CK_SESSION_HANDLE hSession = openCompositeSession();
	struct { CK_MECHANISM_TYPE type; CK_FLAGS flags; } expected[] = {
		{ CKM_COMP_SIG_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR },
		{ CKM_COMP_SIG, CKF_SIGN | CKF_VERIFY },
		{ CKM_COMP_SIG_EXTERNAL_HASH, CKF_SIGN | CKF_VERIFY },
		{ CKM_COMP_KEM_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR },
		{ CKM_COMP_KEM, CKF_ENCAPSULATE | CKF_DECAPSULATE },
	};

	CK_ULONG count = 0;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetMechanismList(m_initializedTokenSlotID, NULL_PTR, &count) ));
	std::vector<CK_MECHANISM_TYPE> list(count);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetMechanismList(m_initializedTokenSlotID, &list[0], &count) ));

	for (size_t i = 0; i < sizeof(expected)/sizeof(expected[0]); i++)
	{
		bool found = false;
		for (CK_ULONG j = 0; j < count; j++)
			found = found || list[j] == expected[i].type;
		CPPUNIT_ASSERT(found);

		CK_MECHANISM_INFO info;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetMechanismInfo(m_initializedTokenSlotID, expected[i].type, &info) ));
		CPPUNIT_ASSERT_EQUAL(expected[i].flags, info.flags & expected[i].flags);
		CPPUNIT_ASSERT(info.ulMinKeySize > 0 && info.ulMinKeySize <= info.ulMaxKeySize);
	}

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}
#endif

#ifdef P11_TEST_COMPOSITE

/** Decode base64 into a byte vector. */
static std::vector<CK_BYTE> katFromBase64(const char* text)
{
	std::vector<CK_BYTE> out;
	unsigned int acc = 0;
	int bits = 0;
	for (const char* p = text; *p != '\0' && *p != '='; p++)
	{
		const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
		const char* pos = strchr(alphabet, *p);
		CPPUNIT_ASSERT(pos != NULL);
		acc = (acc << 6) | (unsigned int)(pos - alphabet);
		bits += 6;
		if (bits >= 8)
		{
			bits -= 8;
			out.push_back((CK_BYTE)((acc >> bits) & 0xff));
		}
	}
	return out;
}

/** Decode hex into a byte vector. */
static std::vector<CK_BYTE> katFromHex(const char* text)
{
	std::vector<CK_BYTE> out;
	for (const char* p = text; p[0] != '\0' && p[1] != '\0'; p += 2)
	{
		char pair[3] = { p[0], p[1], '\0' };
		out.push_back((CK_BYTE)strtoul(pair, NULL, 16));
	}
	return out;
}

/** Import the published RFC 10073 keys and check the published signatures through the PKCS#11 interface. */
void SignVerifyTests::testCompositeKnownAnswers()
{
	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_CLASS publicClass = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS privateClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE keyType = CKK_COMP_SIG;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;

	const CK_ULONG messageLen = (CK_ULONG)(sizeof(compositeSigKATMessage) - 1);
	CK_BYTE_PTR message = (CK_BYTE_PTR)compositeSigKATMessage;
	CK_SIGN_ADDITIONAL_CONTEXT withContext = { CKH_DETERMINISTIC_REQUIRED, (CK_BYTE_PTR)compositeSigKATContext, (CK_ULONG)(sizeof(compositeSigKATContext) - 1) };
	CK_MECHANISM plain = { CKM_COMP_SIG, NULL_PTR, 0 };
	CK_MECHANISM contextual = { CKM_COMP_SIG, &withContext, sizeof(withContext) };

	for (const CompositeSigKAT& kat : compositeSigKATs)
	{
		if (!Composite::supportedSig(kat.parameterSet)) continue;
		std::string name(kat.name);
		CK_ULONG parameterSet = kat.parameterSet;
		std::vector<CK_BYTE> pk = katFromBase64(kat.pk);
		std::vector<CK_BYTE> sk = katFromBase64(kat.sk);
		std::vector<CK_BYTE> s = katFromBase64(kat.s);
		std::vector<CK_BYTE> sWithContext = katFromBase64(kat.sWithContext);

		CK_ATTRIBUTE publicKey[] = {
			{ CKA_CLASS, &publicClass, sizeof(publicClass) },
			{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
			{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
			{ CKA_VALUE, &pk[0], (CK_ULONG)pk.size() },
			{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		};
		CK_ATTRIBUTE privateKey[] = {
			{ CKA_CLASS, &privateClass, sizeof(privateClass) },
			{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
			{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
			{ CKA_VALUE, &sk[0], (CK_ULONG)sk.size() },
			{ CKA_SIGN, &bTrue, sizeof(bTrue) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		};
		CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, privateKey, 7, &hPrk) ));

		// CKA_PUBLIC_KEY_INFO of the imported public key is the SubjectPublicKeyInfo of the published certificate
		std::string header;
		for (const CompositeSigSpkiKAT& spki : compositeSigSpkiKATs)
			if (name == spki.name) header = spki.header;
		CPPUNIT_ASSERT_MESSAGE(name, header.size() > 0);
		std::vector<CK_BYTE> expectedInfo = katFromHex(header.c_str());
		expectedInfo.insert(expectedInfo.end(), pk.begin(), pk.end());
		std::vector<CK_BYTE> info(expectedInfo.size() + 16);
		CK_ATTRIBUTE infoAttrib = { CKA_PUBLIC_KEY_INFO, &info[0], (CK_ULONG)info.size() };
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPuk, &infoAttrib, 1) ));
		info.resize(infoAttrib.ulValueLen);
		CPPUNIT_ASSERT_MESSAGE(name, info == expectedInfo);

		// The imported private key carries the same SubjectPublicKeyInfo, derived from its value
		std::vector<CK_BYTE> privateInfo(expectedInfo.size() + 16);
		CK_ATTRIBUTE privateInfoAttrib = { CKA_PUBLIC_KEY_INFO, &privateInfo[0], (CK_ULONG)privateInfo.size() };
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPrk, &privateInfoAttrib, 1) ));
		privateInfo.resize(privateInfoAttrib.ulValueLen);
		CPPUNIT_ASSERT_MESSAGE(name, privateInfo == expectedInfo);

		// Published signatures verify, one-shot and multipart; the context is part of what is signed
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &plain, hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Verify(hSession, message, messageLen, &s[0], (CK_ULONG)s.size()) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &plain, hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyUpdate(hSession, message, 10) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyUpdate(hSession, message + 10, messageLen - 10) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyFinal(hSession, &s[0], (CK_ULONG)s.size()) ));

		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &contextual, hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Verify(hSession, message, messageLen, &sWithContext[0], (CK_ULONG)sWithContext.size()) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &contextual, hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_SIGNATURE_INVALID), CRYPTOKI_F_PTR( C_Verify(hSession, message, messageLen, &s[0], (CK_ULONG)s.size()) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &plain, hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_SIGNATURE_INVALID), CRYPTOKI_F_PTR( C_Verify(hSession, message, messageLen, &sWithContext[0], (CK_ULONG)sWithContext.size()) ));

		// A flipped bit in the published signature is rejected
		s[s.size() - 1] ^= 0x01;
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &plain, hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_SIGNATURE_INVALID), CRYPTOKI_F_PTR( C_Verify(hSession, message, messageLen, &s[0], (CK_ULONG)s.size()) ));

		// The imported private key signs for the published public key
		std::vector<CK_BYTE> signature(64 * 1024);
		CK_ULONG signatureLen = (CK_ULONG)signature.size();
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_SignInit(hSession, &contextual, hPrk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Sign(hSession, message, messageLen, &signature[0], &signatureLen) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_VerifyInit(hSession, &contextual, hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Verify(hSession, message, messageLen, &signature[0], signatureLen) ));

		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPrk) ));
	}

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** Composite keys are found by class, key type, parameter set, label/id and public value. */
void SignVerifyTests::testCompositeFindObjects()
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedSig(CKP_COMP_SIG_MLDSA44_ED25519_SHA512) || !Composite::supportedSig(CKP_COMP_SIG_MLDSA65_ED25519_SHA512)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hOtherPuk = CK_INVALID_HANDLE, hOtherPrk = CK_INVALID_HANDLE;

	// generateComposite labels every key with the same label and id
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(CKP_COMP_SIG_MLDSA44_ED25519_SHA512, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hPuk, hPrk));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(CKP_COMP_SIG_MLDSA65_ED25519_SHA512, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PUBLIC, hOtherPuk, hOtherPrk));

	CK_KEY_TYPE keyType = CKK_COMP_SIG;
	CK_ULONG parameterSet = CKP_COMP_SIG_MLDSA44_ED25519_SHA512;
	CK_OBJECT_CLASS publicClass = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS privateClass = CKO_PRIVATE_KEY;
	CK_BYTE id[] = { 123 };

	// Key type alone finds all four
	CK_ATTRIBUTE byType[] = { { CKA_KEY_TYPE, &keyType, sizeof(keyType) } };
	CK_OBJECT_HANDLE found[16];
	CK_ULONG count = 0;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsInit(hSession, byType, 1) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjects(hSession, found, 16, &count) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsFinal(hSession) ));
	CPPUNIT_ASSERT_EQUAL((CK_ULONG)4, count);

	// Parameter set and class find one
	CK_ATTRIBUTE bySet[] = {
		{ CKA_CLASS, &publicClass, sizeof(publicClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsInit(hSession, bySet, 3) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjects(hSession, found, 16, &count) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsFinal(hSession) ));
	CPPUNIT_ASSERT_EQUAL((CK_ULONG)1, count);
	CPPUNIT_ASSERT(found[0] == hPuk);

	bySet[0].pValue = &privateClass;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsInit(hSession, bySet, 3) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjects(hSession, found, 16, &count) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsFinal(hSession) ));
	CPPUNIT_ASSERT_EQUAL((CK_ULONG)1, count);
	CPPUNIT_ASSERT(found[0] == hPrk);

	// The public value finds the public key
	CK_BYTE value[4096];
	CK_ATTRIBUTE getValue = { CKA_VALUE, value, sizeof(value) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPuk, &getValue, 1) ));
	CK_ATTRIBUTE byValue[] = { { CKA_VALUE, value, getValue.ulValueLen } };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsInit(hSession, byValue, 1) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjects(hSession, found, 16, &count) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsFinal(hSession) ));
	CPPUNIT_ASSERT_EQUAL((CK_ULONG)1, count);
	CPPUNIT_ASSERT(found[0] == hPuk);

	// The id is shared by all four
	CK_ATTRIBUTE byId[] = { { CKA_ID, id, sizeof(id) } };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsInit(hSession, byId, 1) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjects(hSession, found, 16, &count) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_FindObjectsFinal(hSession) ));
	CPPUNIT_ASSERT_EQUAL((CK_ULONG)4, count);

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** DER header of an element with the given tag and content length. */
static std::vector<CK_BYTE> derHeader(CK_BYTE tag, size_t length)
{
	std::vector<CK_BYTE> out(1, tag);
	if (length < 0x80)
	{
		out.push_back((CK_BYTE)length);
		return out;
	}
	std::vector<CK_BYTE> bytes;
	for (size_t l = length; l > 0; l >>= 8)
		bytes.insert(bytes.begin(), (CK_BYTE)(l & 0xff));
	out.push_back((CK_BYTE)(0x80 | bytes.size()));
	out.insert(out.end(), bytes.begin(), bytes.end());
	return out;
}

/** PrivateKeyInfo of a composite private key whose OID is 1.3.6.1.5.5.7.6.arc. */
static std::vector<CK_BYTE> compositePKCS8(CK_BYTE arc, const std::vector<CK_BYTE>& sk)
{
	static const CK_BYTE versionAndAlgorithm[] = { 0x02, 0x01, 0x00, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06 };
	std::vector<CK_BYTE> content(versionAndAlgorithm, versionAndAlgorithm + sizeof(versionAndAlgorithm));
	content.push_back(arc);
	std::vector<CK_BYTE> octets = derHeader(0x04, sk.size());
	content.insert(content.end(), octets.begin(), octets.end());
	content.insert(content.end(), sk.begin(), sk.end());
	std::vector<CK_BYTE> out = derHeader(0x30, content.size());
	out.insert(out.end(), content.begin(), content.end());
	return out;
}

/** C_WrapKey exports a composite private key as PKCS#8 and C_UnwrapKey restores it with the parameter set of its OID. */
void SignVerifyTests::testCompositeWrapUnwrap()
{
	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_OBJECT_CLASS publicClass = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS privateClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE aesType = CKK_AES;
	CK_KEY_TYPE keyType = CKK_COMP_SIG;
	CK_KEY_TYPE kemType = CKK_COMP_KEM;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;

	CK_BYTE aesValue[32] = { 1, 2, 3 };
	CK_ATTRIBUTE aesTemplate[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &aesType, sizeof(aesType) },
		{ CKA_VALUE, aesValue, sizeof(aesValue) },
		{ CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
		{ CKA_WRAP, &bTrue, sizeof(bTrue) },
		{ CKA_UNWRAP, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	CK_OBJECT_HANDLE hAes = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, aesTemplate, 7, &hAes) ));

	CK_MECHANISM wrapMechanism = { CKM_AES_KEY_WRAP_PAD, NULL_PTR, 0 };
	CK_ULONG templateSet = CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256;
	CK_ATTRIBUTE unwrapTemplate[] = {
		{ CKA_CLASS, &privateClass, sizeof(privateClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_SIGN, &bTrue, sizeof(bTrue) },
		{ CKA_SENSITIVE, &bFalse, sizeof(bFalse) },
		{ CKA_EXTRACTABLE, &bTrue, sizeof(bTrue) },
		{ CKA_PARAMETER_SET, &templateSet, sizeof(templateSet) }
	};
	// Without CKA_PARAMETER_SET
	const CK_ULONG unwrapCount = 7;

	auto publicKeyInfoOf = [&](CK_OBJECT_HANDLE hKey) -> std::vector<CK_BYTE>
	{
		CK_ATTRIBUTE attrib = { CKA_PUBLIC_KEY_INFO, NULL_PTR, 0 };
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hKey, &attrib, 1) ));
		std::vector<CK_BYTE> info(attrib.ulValueLen);
		if (info.empty()) return info;
		attrib.pValue = &info[0];
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hKey, &attrib, 1) ));
		return info;
	};

	static const CK_ULONG sets[] = {
		CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256, CKP_COMP_SIG_MLDSA44_ECDSA_P256_SHA256,
		CKP_COMP_SIG_MLDSA44_ED25519_SHA512, CKP_COMP_SIG_MLDSA87_ED448_SHAKE256
	};
	std::vector<CK_BYTE> rsaWrapped;
	for (CK_ULONG parameterSet : sets)
	{
		// The traditional algorithm of this parameter set is not compiled in
		if (!Composite::supportedSig(parameterSet)) continue;

		CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(parameterSet, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk, CK_TRUE));

		CK_ULONG wrappedLen = 0;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrapMechanism, hAes, hPrk, NULL_PTR, &wrappedLen) ));
		std::vector<CK_BYTE> wrapped(wrappedLen);
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrapMechanism, hAes, hPrk, &wrapped[0], &wrappedLen) ));
		wrapped.resize(wrappedLen);

		CK_OBJECT_HANDLE hUnwrapped = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_UnwrapKey(hSession, &wrapMechanism, hAes, &wrapped[0], wrappedLen, unwrapTemplate, unwrapCount, &hUnwrapped) ));

		// The parameter set comes from the OID
		CK_ULONG unwrappedSet = 0;
		CK_ATTRIBUTE setAttrib = { CKA_PARAMETER_SET, &unwrappedSet, sizeof(unwrappedSet) };
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hUnwrapped, &setAttrib, 1) ));
		CPPUNIT_ASSERT_EQUAL(parameterSet, unwrappedSet);

		// The SubjectPublicKeyInfo is derived from the unwrapped private key
		std::vector<CK_BYTE> publicInfo = publicKeyInfoOf(hPuk);
		CPPUNIT_ASSERT(publicInfo.size() > 0);
		CPPUNIT_ASSERT(publicKeyInfoOf(hUnwrapped) == publicInfo);

		// The unwrapped key signs for the original public key and wraps to the same bytes
		signVerifySingle(CKM_COMP_SIG, hSession, hPuk, hUnwrapped);
		std::vector<CK_BYTE> rewrapped(wrappedLen);
		CK_ULONG rewrappedLen = wrappedLen;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrapMechanism, hAes, hUnwrapped, &rewrapped[0], &rewrappedLen) ));
		rewrapped.resize(rewrappedLen);
		CPPUNIT_ASSERT(rewrapped == wrapped);

		if (parameterSet == CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256)
			rsaWrapped = wrapped;

		// CKM_AES_KEY_WRAP zero pads the PKCS#8 to its 8 byte block; the padding is not part of the key
		CK_MECHANISM unpaddedMechanism = { CKM_AES_KEY_WRAP, NULL_PTR, 0 };
		CK_ULONG unpaddedLen = 0;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_WrapKey(hSession, &unpaddedMechanism, hAes, hPrk, NULL_PTR, &unpaddedLen) ));
		std::vector<CK_BYTE> unpadded(unpaddedLen);
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_WrapKey(hSession, &unpaddedMechanism, hAes, hPrk, &unpadded[0], &unpaddedLen) ));
		CK_OBJECT_HANDLE hUnpadded = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_UnwrapKey(hSession, &unpaddedMechanism, hAes, &unpadded[0], unpaddedLen, unwrapTemplate, unwrapCount, &hUnpadded) ));
		signVerifySingle(CKM_COMP_SIG, hSession, hPuk, hUnpadded);
		CPPUNIT_ASSERT(publicKeyInfoOf(hUnpadded) == publicInfo);
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hUnpadded) ));

		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hUnwrapped) ));
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPuk) ));
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hPrk) ));
	}

	// The key type of the template must be the one of the OID, which alone gives the parameter set
	CK_OBJECT_HANDLE hUnwrapped = CK_INVALID_HANDLE;
	unwrapTemplate[1].pValue = &kemType;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_WRAPPED_KEY_INVALID), CRYPTOKI_F_PTR( C_UnwrapKey(hSession, &wrapMechanism, hAes, &rsaWrapped[0], (CK_ULONG)rsaWrapped.size(), unwrapTemplate, 4, &hUnwrapped) ));
	CPPUNIT_ASSERT_EQUAL((CK_OBJECT_HANDLE)CK_INVALID_HANDLE, hUnwrapped);
	unwrapTemplate[1].pValue = &keyType;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_READ_ONLY), CRYPTOKI_F_PTR( C_UnwrapKey(hSession, &wrapMechanism, hAes, &rsaWrapped[0], (CK_ULONG)rsaWrapped.size(), unwrapTemplate, unwrapCount + 1, &hUnwrapped) ));
	CPPUNIT_ASSERT_EQUAL((CK_OBJECT_HANDLE)CK_INVALID_HANDLE, hUnwrapped);

	// A PKCS#8 key made outside the token: the RFC 10073 private key unwraps with its
	// value unchanged and signs for the published public key
	const CompositeSigKAT& kat = compositeSigKATs[0];
	CPPUNIT_ASSERT_EQUAL((CK_ULONG)CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256, (CK_ULONG)kat.parameterSet);
	const CK_BYTE katArc = 37;
	CK_ULONG katSet = kat.parameterSet;
	std::vector<CK_BYTE> pk = katFromBase64(kat.pk);
	std::vector<CK_BYTE> sk = katFromBase64(kat.sk);
	CK_ATTRIBUTE publicKey[] = {
		{ CKA_CLASS, &publicClass, sizeof(publicClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PARAMETER_SET, &katSet, sizeof(katSet) },
		{ CKA_VALUE, &pk[0], (CK_ULONG)pk.size() },
		{ CKA_VERIFY, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
	};
	CK_OBJECT_HANDLE hKatPuk = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 6, &hKatPuk) ));

	CK_BYTE iv[16] = { 0 };
	CK_MECHANISM cbcMechanism = { CKM_AES_CBC_PAD, iv, sizeof(iv) };
	auto encryptAndUnwrap = [&](const std::vector<CK_BYTE>& plain, CK_OBJECT_HANDLE& hKey) -> CK_RV
	{
		std::vector<CK_BYTE> cipher(plain.size() + 16);
		CK_ULONG cipherLen = (CK_ULONG)cipher.size();
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncryptInit(hSession, &cbcMechanism, hAes) ));
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Encrypt(hSession, (CK_BYTE_PTR)&plain[0], (CK_ULONG)plain.size(), &cipher[0], &cipherLen) ));
		hKey = CK_INVALID_HANDLE;
		return CRYPTOKI_F_PTR( C_UnwrapKey(hSession, &cbcMechanism, hAes, &cipher[0], cipherLen, unwrapTemplate, unwrapCount, &hKey) );
	};

	CK_OBJECT_HANDLE hKatPrk = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), encryptAndUnwrap(compositePKCS8(katArc, sk), hKatPrk));
	std::vector<CK_BYTE> value(sk.size() + 16);
	CK_ATTRIBUTE valueAttrib = { CKA_VALUE, &value[0], (CK_ULONG)value.size() };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hKatPrk, &valueAttrib, 1) ));
	value.resize(valueAttrib.ulValueLen);
	CPPUNIT_ASSERT(value == sk);
	signVerifySingle(CKM_COMP_SIG, hSession, hKatPuk, hKatPrk);
	CPPUNIT_ASSERT(publicKeyInfoOf(hKatPrk) == publicKeyInfoOf(hKatPuk));

	// A traditional key that does not decode, an unknown OID and data that is not PKCS#8 are invalid
	CK_OBJECT_HANDLE hInvalid = CK_INVALID_HANDLE;
	std::vector<CK_BYTE> shortSk(sk.begin(), sk.end() - 1);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_WRAPPED_KEY_INVALID), encryptAndUnwrap(compositePKCS8(katArc, shortSk), hInvalid));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_WRAPPED_KEY_INVALID), encryptAndUnwrap(compositePKCS8(0x7f, sk), hInvalid));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_WRAPPED_KEY_INVALID), encryptAndUnwrap(std::vector<CK_BYTE>{ 0x30, 0x00 }, hInvalid));
	CPPUNIT_ASSERT_EQUAL((CK_OBJECT_HANDLE)CK_INVALID_HANDLE, hInvalid);

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKatPrk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKatPuk) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hAes) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}
#endif
