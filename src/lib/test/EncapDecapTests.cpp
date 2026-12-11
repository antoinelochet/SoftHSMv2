/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 EncapDecapTests.cpp

 Contains test cases for C_EncapsulateKey and C_DecapsulateKey
 *****************************************************************************/

#include <config.h>
#include <stdlib.h>
#include <string.h>
#include "EncapDecapTests.h"
#ifdef P11_TEST_COMPOSITE
#include "../crypto/CompositeSupport.h"
#include "../crypto/test/CompositeKemKAT.h"
#endif
#if defined(WITH_ML_KEM) && !defined(_WIN32) && !defined(P11_SHARED_LIBRARY)
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

/** Count live descriptors, returning false when descriptor enumeration is unavailable. */
static bool openDescriptorCount(size_t& count)
{
	DIR* directory = opendir("/dev/fd");
	if (directory == NULL) return false;
	count = 0;
	for (dirent* entry = readdir(directory); entry != NULL; entry = readdir(directory))
	{
		char* end;
		long fd = strtol(entry->d_name, &end, 10);
		if (*end == '\0' && fd >= 0 && fcntl(static_cast<int>(fd), F_GETFD) != -1) ++count;
	}
	closedir(directory);
	return true;
}
#endif

#if defined(WITH_ML_KEM) || defined(P11_TEST_COMPOSITE)
const CK_BBOOL IN_SESSION = CK_FALSE;

const CK_BBOOL IS_PRIVATE = CK_TRUE;
const CK_BBOOL IS_PUBLIC = CK_FALSE;
#endif

CPPUNIT_TEST_SUITE_REGISTRATION(EncapDecapTests);

#ifdef WITH_ML_KEM
CK_RV EncapDecapTests::generateMLKEM(CK_ULONG parameterSet, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk)
{
	CK_MECHANISM mechanism = { CKM_ML_KEM_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_ML_KEM;
	CK_BYTE label[] = { 0x12, 0x34 }; // dummy
	CK_BYTE id[] = { 123 } ; // dummy
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;

	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_ENCAPSULATE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_LABEL, &label[0], sizeof(label) },
		{ CKA_ID, &id[0], sizeof(id) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_DECAPSULATE, &bTrue, sizeof(bFalse) },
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

void EncapDecapTests::testMLKEMEncapsulationDecapsulation(CK_ULONG parameterSet)
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRW;
    CK_MECHANISM mechanism = { CKM_ML_KEM, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
    CK_KEY_TYPE keyType = CKK_AES;
    CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRW,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

    // Generate ML-KEM key pair
    rv = generateMLKEM(parameterSet, hSessionRW, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hPuk != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(hPrk != CK_INVALID_HANDLE);

    // Test encapsulation - create a new AES key through encapsulation
    CK_ATTRIBUTE keyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    CK_OBJECT_HANDLE hEncapKey = CK_INVALID_HANDLE;
    CK_BYTE cipherText[2048];
    CK_ULONG ulCipherTextLen = sizeof(cipherText);
    memset(cipherText, 0, sizeof(cipherText));

    rv = CRYPTOKI_F_PTR(C_EncapsulateKey(
        hSessionRW,
        &mechanism,
        hPuk,
        keyAttribs,
        sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE),
        cipherText,
        &ulCipherTextLen,
        &hEncapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hEncapKey != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(ulCipherTextLen > 0);

    CK_BYTE encapKCV[64];
    CK_ULONG encapKCVLen = sizeof(encapKCV);
    CK_ATTRIBUTE getEncapKCVAttrib = { CKA_CHECK_VALUE, encapKCV, encapKCVLen };

    rv = CRYPTOKI_F_PTR(C_GetAttributeValue(hSessionRW, hEncapKey, &getEncapKCVAttrib, 1));
    CPPUNIT_ASSERT(rv == CKR_OK);
    encapKCVLen = getEncapKCVAttrib.ulValueLen;

    // Test decapsulation - recover the shared secret using the ciphertext
    CK_OBJECT_HANDLE hDecapKey = CK_INVALID_HANDLE;

    CK_ATTRIBUTE decapKeyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    rv = CRYPTOKI_F_PTR(C_DecapsulateKey(
        hSessionRW,
        &mechanism,
        hPrk,
        decapKeyAttribs,
        sizeof(decapKeyAttribs) / sizeof(CK_ATTRIBUTE),
        cipherText,
        ulCipherTextLen,
        &hDecapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hDecapKey != CK_INVALID_HANDLE);

    // Verify that the decapsulated key has the same value as the encapsulated key
    CK_BYTE decapKCV[64];
    CK_ULONG decapKCVLen = sizeof(decapKCV);
    CK_ATTRIBUTE getDecapKCVAttrib = { CKA_CHECK_VALUE, decapKCV, decapKCVLen };

    rv = CRYPTOKI_F_PTR(C_GetAttributeValue(hSessionRW, hDecapKey, &getDecapKCVAttrib, 1));
    CPPUNIT_ASSERT(rv == CKR_OK);
    decapKCVLen = getDecapKCVAttrib.ulValueLen;

    CPPUNIT_ASSERT(encapKCVLen == decapKCVLen);
    CPPUNIT_ASSERT(memcmp(encapKCV, decapKCV, encapKCVLen) == 0);

    // Clean up
    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hEncapKey));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hDecapKey));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPuk));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPrk));
    CPPUNIT_ASSERT(rv == CKR_OK);

	// Close the session
	rv = CRYPTOKI_F_PTR(C_CloseSession(hSessionRW));
	CPPUNIT_ASSERT(rv == CKR_OK);
}

void EncapDecapTests::testMLKEMEncapsulationCiphertextIsNull()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRW;
    CK_MECHANISM mechanism = { CKM_ML_KEM, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
    CK_KEY_TYPE keyType = CKK_AES;
    CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
    CK_ULONG parameterSet = CKP_ML_KEM_512;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRW,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

    // Generate ML-KEM key pair
    rv = generateMLKEM(parameterSet, hSessionRW, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hPuk != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(hPrk != CK_INVALID_HANDLE);

    // Test encapsulation - create a new AES key through encapsulation
    CK_ATTRIBUTE keyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    CK_OBJECT_HANDLE hEncapKey = CK_INVALID_HANDLE;
    CK_ULONG ulCipherTextLen = sizeof(CK_ULONG);

    rv = CRYPTOKI_F_PTR(C_EncapsulateKey(
        hSessionRW,
        &mechanism,
        hPuk,
        keyAttribs,
        sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE),
        NULL_PTR,  // Passing NULL_PTR for ciphertext to test behavior
        &ulCipherTextLen,
        &hEncapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hEncapKey == CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(ulCipherTextLen > 0);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPuk));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPrk));
    CPPUNIT_ASSERT(rv == CKR_OK);

	// Close the session
	rv = CRYPTOKI_F_PTR(C_CloseSession(hSessionRW));
	CPPUNIT_ASSERT(rv == CKR_OK);
}

void EncapDecapTests::testMLKEMDecapsulationCiphertextLengthIsZero()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRW;
    CK_MECHANISM mechanism = { CKM_ML_KEM, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
    CK_KEY_TYPE keyType = CKK_AES;
    CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
    CK_ULONG parameterSet = CKP_ML_KEM_512;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRW,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

    // Generate ML-KEM key pair
    rv = generateMLKEM(parameterSet, hSessionRW, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hPuk != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(hPrk != CK_INVALID_HANDLE);

    // Test encapsulation - create a new AES key through encapsulation
    CK_ATTRIBUTE keyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    CK_OBJECT_HANDLE hEncapKey = CK_INVALID_HANDLE;
    CK_BYTE cipherText[2048];
    CK_ULONG ulCipherTextLen = sizeof(cipherText);
    memset(cipherText, 0, sizeof(cipherText));

    rv = CRYPTOKI_F_PTR(C_EncapsulateKey(
        hSessionRW,
        &mechanism,
        hPuk,
        keyAttribs,
        sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE),
        cipherText,
        &ulCipherTextLen,
        &hEncapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hEncapKey != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(ulCipherTextLen > 0);

    // Test decapsulation - recover the shared secret using the ciphertext
    CK_OBJECT_HANDLE hDecapKey = CK_INVALID_HANDLE;

    CK_ATTRIBUTE decapKeyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    rv = CRYPTOKI_F_PTR(C_DecapsulateKey(
        hSessionRW,
        &mechanism,
        hPrk,
        decapKeyAttribs,
        sizeof(decapKeyAttribs) / sizeof(CK_ATTRIBUTE),
        cipherText,
        0,  // Passing 0 for ciphertext length to test behavior
        &hDecapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_ATTRIBUTE_VALUE_INVALID);

    // Clean up
    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hEncapKey));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPuk));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPrk));
    CPPUNIT_ASSERT(rv == CKR_OK);

	// Close the session
	rv = CRYPTOKI_F_PTR(C_CloseSession(hSessionRW));
	CPPUNIT_ASSERT(rv == CKR_OK);
}

/** Report a ciphertext that is too short or too long as such. */
void EncapDecapTests::testMLKEMDecapsulationCiphertextLengthIsWrong()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));
	CK_OBJECT_HANDLE publicKey, privateKey;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateMLKEM(CKP_ML_KEM_768, session,
		IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, publicKey, privateKey));
	CK_MECHANISM mechanism = {CKM_ML_KEM, NULL, 0};
	CK_OBJECT_CLASS objectClass = CKO_SECRET_KEY;
	CK_KEY_TYPE type = CKK_GENERIC_SECRET;
	CK_ATTRIBUTE attributes[] = {
		{CKA_CLASS, &objectClass, sizeof(objectClass)},
		{CKA_KEY_TYPE, &type, sizeof(type)}
	};
	CK_BYTE ciphertext[2048] = {0};
	CK_ULONG ciphertextLength = sizeof(ciphertext);
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_EncapsulateKey(session,
		&mechanism, publicKey, attributes, 2, ciphertext, &ciphertextLength, &key)));
	CPPUNIT_ASSERT_EQUAL(CK_ULONG(1088), ciphertextLength);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
	for (CK_ULONG length : {ciphertextLength - 1, ciphertextLength + 1, CK_ULONG(1)})
	{
		key = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_WRAPPED_KEY_LEN_RANGE), CRYPTOKI_F_PTR(C_DecapsulateKey(session,
			&mechanism, privateKey, attributes, 2, ciphertext, length, &key)));
		CPPUNIT_ASSERT_EQUAL(CK_OBJECT_HANDLE(CK_INVALID_HANDLE), key);
	}
	// The ciphertext is still accepted with its own length
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DecapsulateKey(session,
		&mechanism, privateKey, attributes, 2, ciphertext, ciphertextLength, &key)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}

void EncapDecapTests::testMLKEMDecapsulationCiphertextIsNull()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRW;
    CK_MECHANISM mechanism = { CKM_ML_KEM, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
    CK_KEY_TYPE keyType = CKK_AES;
    CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
    CK_ULONG parameterSet = CKP_ML_KEM_512;

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRW,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

    // Generate ML-KEM key pair
    rv = generateMLKEM(parameterSet, hSessionRW, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hPuk != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(hPrk != CK_INVALID_HANDLE);

    // Test encapsulation - create a new AES key through encapsulation
    CK_ATTRIBUTE keyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    CK_OBJECT_HANDLE hEncapKey = CK_INVALID_HANDLE;
    CK_BYTE cipherText[2048];
    CK_ULONG ulCipherTextLen = sizeof(cipherText);
    memset(cipherText, 0, sizeof(cipherText));

    rv = CRYPTOKI_F_PTR(C_EncapsulateKey(
        hSessionRW,
        &mechanism,
        hPuk,
        keyAttribs,
        sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE),
        cipherText,
        &ulCipherTextLen,
        &hEncapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hEncapKey != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(ulCipherTextLen > 0);

    // Test decapsulation - recover the shared secret using the ciphertext
    CK_OBJECT_HANDLE hDecapKey = CK_INVALID_HANDLE;

    CK_ATTRIBUTE decapKeyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    rv = CRYPTOKI_F_PTR(C_DecapsulateKey(
        hSessionRW,
        &mechanism,
        hPrk,
        decapKeyAttribs,
        sizeof(decapKeyAttribs) / sizeof(CK_ATTRIBUTE),
        NULL_PTR,  // Passing NULL_PTR for ciphertext to test behavior
        ulCipherTextLen,
        &hDecapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_ATTRIBUTE_VALUE_INVALID);

    // Clean up
    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hEncapKey));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPuk));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPrk));
    CPPUNIT_ASSERT(rv == CKR_OK);

	// Close the session
	rv = CRYPTOKI_F_PTR(C_CloseSession(hSessionRW));
	CPPUNIT_ASSERT(rv == CKR_OK);
}

void EncapDecapTests::testMLKEMEncapsulationDecapsulationWithValueLen(CK_ULONG ulValueLen)
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRO;
	CK_SESSION_HANDLE hSessionRW;
    CK_MECHANISM mechanism = { CKM_ML_KEM, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
    CK_KEY_TYPE keyType = CKK_AES;
    CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
    CK_ULONG parameterSet = CKP_ML_KEM_512;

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

    // Generate ML-KEM key pair
    rv = generateMLKEM(parameterSet, hSessionRW, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hPuk != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(hPrk != CK_INVALID_HANDLE);

    // Test encapsulation with specific key length
    CK_ATTRIBUTE keyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_VALUE_LEN, &ulValueLen, sizeof(ulValueLen) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    CK_OBJECT_HANDLE hEncapKey = CK_INVALID_HANDLE;
    CK_BYTE cipherText[2048];
    CK_ULONG ulCipherTextLen = sizeof(cipherText);
    memset(cipherText, 0, sizeof(cipherText));

    rv = CRYPTOKI_F_PTR(C_EncapsulateKey(
        hSessionRW,
        &mechanism,
        hPuk,
        keyAttribs,
        sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE),
        cipherText,
        &ulCipherTextLen,
        &hEncapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hEncapKey != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(ulCipherTextLen > 0);

    // Verify the decapsulated key has the correct length
    CK_ULONG encapKeyLength = 0;
    CK_ULONG encapKeyLengthLen = sizeof(encapKeyLength);
    CK_ATTRIBUTE getEncapKeyValueAttrib = { CKA_VALUE_LEN, &encapKeyLength, encapKeyLengthLen };

    rv = CRYPTOKI_F_PTR(C_GetAttributeValue(hSessionRW, hEncapKey, &getEncapKeyValueAttrib, 1));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(encapKeyLength == ulValueLen);

    // Get key check value for encapsulated key
    CK_BYTE encapKCV[64];
    CK_ULONG encapKCVLen = sizeof(encapKCV);
    CK_ATTRIBUTE getEncapKCVAttrib = { CKA_CHECK_VALUE, encapKCV, encapKCVLen };

    rv = CRYPTOKI_F_PTR(C_GetAttributeValue(hSessionRW, hEncapKey, &getEncapKCVAttrib, 1));
    CPPUNIT_ASSERT(rv == CKR_OK);
    encapKCVLen = getEncapKCVAttrib.ulValueLen;

    // Test decapsulation with specific key length
    CK_OBJECT_HANDLE hDecapKey = CK_INVALID_HANDLE;

    CK_ATTRIBUTE decapKeyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_VALUE_LEN, &ulValueLen, sizeof(ulValueLen) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    rv = CRYPTOKI_F_PTR(C_DecapsulateKey(
        hSessionRW,
        &mechanism,
        hPrk,
        decapKeyAttribs,
        sizeof(decapKeyAttribs) / sizeof(CK_ATTRIBUTE),
        cipherText,
        ulCipherTextLen,
        &hDecapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hDecapKey != CK_INVALID_HANDLE);

    // Verify the decapsulated key has the correct length
    CK_ULONG decapKeyLength = 0;
    CK_ULONG decapKeyLengthLen = sizeof(decapKeyLength);
    CK_ATTRIBUTE getDecapKeyValueAttrib = { CKA_VALUE_LEN, &decapKeyLength, decapKeyLengthLen };

    rv = CRYPTOKI_F_PTR(C_GetAttributeValue(hSessionRW, hDecapKey, &getDecapKeyValueAttrib, 1));
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(decapKeyLength == ulValueLen);

    // Get key check value for decapsulated key
    CK_BYTE decapKCV[64];
    CK_ULONG decapKCVLen = sizeof(decapKCV);
    CK_ATTRIBUTE getDecapKCVAttrib = { CKA_CHECK_VALUE, decapKCV, decapKCVLen };

    rv = CRYPTOKI_F_PTR(C_GetAttributeValue(hSessionRW, hDecapKey, &getDecapKCVAttrib, 1));
    CPPUNIT_ASSERT(rv == CKR_OK);
    decapKCVLen = getDecapKCVAttrib.ulValueLen;

    // Verify both keys have the same check values
    CPPUNIT_ASSERT(encapKCVLen == decapKCVLen);
    CPPUNIT_ASSERT(memcmp(encapKCV, decapKCV, encapKCVLen) == 0);

    // Clean up
    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hEncapKey));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hDecapKey));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPuk));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPrk));
    CPPUNIT_ASSERT(rv == CKR_OK);

	// Close the session
	rv = CRYPTOKI_F_PTR(C_CloseSession(hSessionRW));
	CPPUNIT_ASSERT(rv == CKR_OK);
}

void EncapDecapTests::testMLKEMEncapsulationDecapsulationWithValueLenWrong()
{
	CK_RV rv;
	CK_SESSION_HANDLE hSessionRW;
    CK_MECHANISM mechanism = { CKM_ML_KEM, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
    CK_KEY_TYPE keyType = CKK_AES;
    CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
    CK_ULONG parameterSet = CKP_ML_KEM_512;
    CK_ULONG ulValueLen = 10; // Intentionally incorrect value length for testing

	// Just make sure that we finalize any previous tests
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );

	// Initialize the library and start the test.
	rv = CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Open read-write session
	rv = CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSessionRW) );
	CPPUNIT_ASSERT(rv == CKR_OK);

	// Login USER into the sessions so we can create a private objects
	rv = CRYPTOKI_F_PTR( C_Login(hSessionRW,CKU_USER,m_userPin1,m_userPin1Length) );
	CPPUNIT_ASSERT(rv==CKR_OK);

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;

    // Generate ML-KEM key pair
    rv = generateMLKEM(parameterSet, hSessionRW, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk);
    CPPUNIT_ASSERT(rv == CKR_OK);
    CPPUNIT_ASSERT(hPuk != CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(hPrk != CK_INVALID_HANDLE);

    // Test encapsulation with specific key length
    CK_ATTRIBUTE keyAttribs[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_KEY_TYPE, &keyType, sizeof(keyType) },
        { CKA_VALUE_LEN, &ulValueLen, sizeof(ulValueLen) },
        { CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
        { CKA_DECRYPT, &bTrue, sizeof(bTrue) }
    };

    CK_OBJECT_HANDLE hEncapKey = CK_INVALID_HANDLE;
    CK_BYTE cipherText[2048];
    CK_ULONG ulCipherTextLen = sizeof(cipherText);
    memset(cipherText, 0, sizeof(cipherText));

    rv = CRYPTOKI_F_PTR(C_EncapsulateKey(
        hSessionRW,
        &mechanism,
        hPuk,
        keyAttribs,
        sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE),
        cipherText,
        &ulCipherTextLen,
        &hEncapKey
    ));
    CPPUNIT_ASSERT(rv == CKR_ATTRIBUTE_VALUE_INVALID);
    CPPUNIT_ASSERT(hEncapKey == CK_INVALID_HANDLE);
    CPPUNIT_ASSERT(ulCipherTextLen == 0);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPuk));
    CPPUNIT_ASSERT(rv == CKR_OK);

    rv = CRYPTOKI_F_PTR(C_DestroyObject(hSessionRW, hPrk));
    CPPUNIT_ASSERT(rv == CKR_OK);

	// Close the session
	rv = CRYPTOKI_F_PTR(C_CloseSession(hSessionRW));
	CPPUNIT_ASSERT(rv == CKR_OK);
}

#endif

#ifdef WITH_ML_KEM
/** Check truncated ML-KEM secret values and their SHA-1 check values on both sides. */
void EncapDecapTests::testMLKEMGenericSecretCheckValue()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));
	CK_OBJECT_HANDLE publicKey, privateKey;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateMLKEM(CKP_ML_KEM_512, session,
		IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, publicKey, privateKey));
	CK_MECHANISM mechanism = {CKM_ML_KEM, NULL, 0};
	CK_OBJECT_CLASS objectClass = CKO_SECRET_KEY;
	CK_KEY_TYPE type = CKK_GENERIC_SECRET;
	CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
	for (CK_ULONG length : {16, 24, 32})
	{
		CK_ATTRIBUTE attributes[] = {
			{CKA_CLASS, &objectClass, sizeof(objectClass)},
			{CKA_KEY_TYPE, &type, sizeof(type)},
			{CKA_VALUE_LEN, &length, sizeof(length)},
			{CKA_SENSITIVE, &no, sizeof(no)},
			{CKA_EXTRACTABLE, &yes, sizeof(yes)}
		};
		CK_BYTE ciphertext[2048];
		CK_ULONG ciphertextLength = sizeof(ciphertext);
		CK_OBJECT_HANDLE encapsulated = CK_INVALID_HANDLE, decapsulated = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ARGUMENTS_BAD), CRYPTOKI_F_PTR(C_EncapsulateKey(session,
			&mechanism, publicKey, attributes, 5, ciphertext, NULL, &encapsulated)));
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_EncapsulateKey(session,
			&mechanism, publicKey, attributes, 5, ciphertext, &ciphertextLength, &encapsulated)));
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DecapsulateKey(session,
			&mechanism, privateKey, attributes, 5, ciphertext, ciphertextLength, &decapsulated)));
		CK_BYTE previousValue[32] = {0};
		for (CK_OBJECT_HANDLE key : {encapsulated, decapsulated})
		{
			CK_BYTE value[32], kcv[3], digest[20];
			CK_ATTRIBUTE result[] = {{CKA_VALUE, value, sizeof(value)}, {CKA_CHECK_VALUE, kcv, sizeof(kcv)}};
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_GetAttributeValue(session, key, result, 2)));
			CPPUNIT_ASSERT_EQUAL(length, result[0].ulValueLen);
			CPPUNIT_ASSERT_EQUAL(CK_ULONG(3), result[1].ulValueLen);
			CK_MECHANISM sha1 = {CKM_SHA_1, NULL, 0};
			CK_ULONG digestLength = sizeof(digest);
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DigestInit(session, &sha1)));
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Digest(session, value, length, digest, &digestLength)));
			CPPUNIT_ASSERT(memcmp(kcv, digest, sizeof(kcv)) == 0);
			if (key == encapsulated) memcpy(previousValue, value, length);
			else CPPUNIT_ASSERT(memcmp(previousValue, value, length) == 0);
			CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
		}
	}
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}

/** Ensure rejected check-value templates release token transactions and invalidate output handles. */
void EncapDecapTests::testMLKEMInvalidCheckValue()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));
	CK_OBJECT_HANDLE publicKey, privateKey;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateMLKEM(CKP_ML_KEM_512, session,
		IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, publicKey, privateKey));
	CK_MECHANISM mechanism = {CKM_ML_KEM, NULL, 0};
	CK_OBJECT_CLASS objectClass = CKO_SECRET_KEY;
	CK_KEY_TYPE type = CKK_GENERIC_SECRET;
	CK_BBOOL yes = CK_TRUE;
	CK_BYTE checkValue[3] = {1, 2, 3};
	CK_ATTRIBUTE attributes[] = {
		{CKA_CLASS, &objectClass, sizeof(objectClass)},
		{CKA_KEY_TYPE, &type, sizeof(type)},
		{CKA_TOKEN, &yes, sizeof(yes)},
		{CKA_CHECK_VALUE, checkValue, sizeof(checkValue)}
	};
	CK_BYTE ciphertext[2048];
	CK_ULONG ciphertextLength = sizeof(ciphertext);
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR(C_EncapsulateKey(session,
		&mechanism, publicKey, attributes, 4, ciphertext, &ciphertextLength, &key)));
	CPPUNIT_ASSERT_EQUAL(CK_OBJECT_HANDLE(CK_INVALID_HANDLE), key);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_EncapsulateKey(session,
		&mechanism, publicKey, attributes, 3, ciphertext, &ciphertextLength, &key)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
	// Warm up decapsulation before measuring resources held by the rejected object.
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DecapsulateKey(session,
		&mechanism, privateKey, attributes, 3, ciphertext, ciphertextLength, &key)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
#if !defined(_WIN32) && !defined(P11_SHARED_LIBRARY)
	size_t descriptorsBefore = 0;
	const bool haveDescriptorCount = openDescriptorCount(descriptorsBefore);
#endif
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR(C_DecapsulateKey(session,
		&mechanism, privateKey, attributes, 4, ciphertext, ciphertextLength, &key)));
#if !defined(_WIN32) && !defined(P11_SHARED_LIBRARY)
	// An un-aborted ObjectFile transaction leaks its lock descriptor, even after deletion.
	size_t descriptorsAfter = 0;
	if (haveDescriptorCount && openDescriptorCount(descriptorsAfter))
		CPPUNIT_ASSERT_EQUAL(descriptorsBefore, descriptorsAfter);
#endif
	CPPUNIT_ASSERT_EQUAL(CK_OBJECT_HANDLE(CK_INVALID_HANDLE), key);
	// Valid decapsulation must still work after rejecting the malformed template.
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DecapsulateKey(session,
		&mechanism, privateKey, attributes, 3, ciphertext, ciphertextLength, &key)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_DestroyObject(session, key)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_CloseSession(session)));
}
/** Reject imported ML-KEM keys whose value length does not match the parameter set. */
void EncapDecapTests::testMLKEMImportLengths()
{
	CRYPTOKI_F_PTR(C_Finalize(NULL));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Initialize(NULL)));
	CK_SESSION_HANDLE session;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_OpenSession(m_initializedTokenSlotID,
		CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session)));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR(C_Login(session, CKU_USER, m_userPin1, m_userPin1Length)));
	CK_KEY_TYPE type = CKK_ML_KEM;
	CK_ULONG parameterSet = CKP_ML_KEM_512;
	const CK_ULONG lengths[2] = {800, 1632};
	CK_BYTE raw[1632 + 1] = {0};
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

#ifdef P11_TEST_COMPOSITE
/** Generate a composite KEM pair with the requested parameter set and object visibility. */
CK_RV EncapDecapTests::generateComposite(CK_ULONG parameterSet, CK_SESSION_HANDLE hSession, CK_BBOOL bTokenPuk, CK_BBOOL bPrivatePuk, CK_BBOOL bTokenPrk, CK_BBOOL bPrivatePrk, CK_OBJECT_HANDLE &hPuk, CK_OBJECT_HANDLE &hPrk, CK_BBOOL bExtractable)
{
	CK_MECHANISM mechanism = { CKM_COMP_KEM_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_COMP_KEM;
	CK_BBOOL bTrue = CK_TRUE;

	CK_ATTRIBUTE pukAttribs[] = {
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_ENCAPSULATE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bTokenPuk, sizeof(bTokenPuk) },
		{ CKA_PRIVATE, &bPrivatePuk, sizeof(bPrivatePuk) }
	};
	CK_ATTRIBUTE prkAttribs[] = {
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_DECAPSULATE, &bTrue, sizeof(bTrue) },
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
CK_SESSION_HANDLE EncapDecapTests::openCompositeSession()
{
	CK_SESSION_HANDLE hSession;
	CRYPTOKI_F_PTR( C_Finalize(NULL_PTR) );
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Initialize(NULL_PTR) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_OpenSession(m_initializedTokenSlotID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_Login(hSession,CKU_USER,m_userPin1,m_userPin1Length) ));
	return hSession;
}

/** The secret from encapsulation equals the secret from decapsulation; the ciphertext has the size of the key set. */
void EncapDecapTests::testCompositeEncapsulationDecapsulation(CK_ULONG parameterSet)
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedKem(parameterSet)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;
	CK_MECHANISM mechanism = { CKM_COMP_KEM, NULL_PTR, 0 };
	CK_BBOOL bTrue = CK_TRUE;
	CK_KEY_TYPE keyType = CKK_AES;
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
		{ CKA_DECRYPT, &bTrue, sizeof(bTrue) }
	};
	const CK_ULONG attribCount = sizeof(keyAttribs) / sizeof(CK_ATTRIBUTE);

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(parameterSet, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk));

	// Size query
	CK_ULONG ctLen = 0;
	CK_OBJECT_HANDLE hEncapKey = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hPuk, keyAttribs, attribCount, NULL_PTR, &ctLen, &hEncapKey) ));
	CPPUNIT_ASSERT(ctLen > 0);

	// Encapsulate
	std::vector<CK_BYTE> cipherText(ctLen);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hPuk, keyAttribs, attribCount, &cipherText[0], &ctLen, &hEncapKey) ));
	CPPUNIT_ASSERT(hEncapKey != CK_INVALID_HANDLE);
	CPPUNIT_ASSERT_EQUAL((size_t)ctLen, cipherText.size());

	// Decapsulate
	CK_OBJECT_HANDLE hDecapKey = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &mechanism, hPrk, keyAttribs, attribCount, &cipherText[0], ctLen, &hDecapKey) ));
	CPPUNIT_ASSERT(hDecapKey != CK_INVALID_HANDLE);

	CK_BYTE encapKCV[64], decapKCV[64];
	CK_ATTRIBUTE encapAttrib = { CKA_CHECK_VALUE, encapKCV, sizeof(encapKCV) };
	CK_ATTRIBUTE decapAttrib = { CKA_CHECK_VALUE, decapKCV, sizeof(decapKCV) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hEncapKey, &encapAttrib, 1) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hDecapKey, &decapAttrib, 1) ));
	CPPUNIT_ASSERT(encapAttrib.ulValueLen > 0);
	CPPUNIT_ASSERT_EQUAL(encapAttrib.ulValueLen, decapAttrib.ulValueLen);
	CPPUNIT_ASSERT(memcmp(encapKCV, decapKCV, encapAttrib.ulValueLen) == 0);

	// Two encapsulations are independent
	CK_OBJECT_HANDLE hOtherKey = CK_INVALID_HANDLE;
	CK_ULONG otherLen = ctLen;
	std::vector<CK_BYTE> otherCipherText(ctLen);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hPuk, keyAttribs, attribCount, &otherCipherText[0], &otherLen, &hOtherKey) ));
	CPPUNIT_ASSERT(otherCipherText != cipherText);

	// The private key is not usable for encapsulation and the public key not for decapsulation
	CK_OBJECT_HANDLE hWrong = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT(CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &mechanism, hPuk, keyAttribs, attribCount, &cipherText[0], ctLen, &hWrong) ) != CKR_OK);

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** Bad parameters and key types are rejected. */
void EncapDecapTests::testCompositeInvalid()
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedKem(CKP_COMP_KEM_MLKEM768_X25519)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPrk = CK_INVALID_HANDLE;
	CK_MECHANISM genMechanism = { CKM_COMP_KEM_KEY_PAIR_GEN, NULL_PTR, 0 };
	CK_MECHANISM mechanism = { CKM_COMP_KEM, NULL_PTR, 0 };
	CK_KEY_TYPE keyType = CKK_COMP_KEM;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;

	// Missing, signature and unknown parameter sets
	CK_ATTRIBUTE noParams[] = {
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_ENCAPSULATE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_TEMPLATE_INCOMPLETE), CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &genMechanism, noParams, 4, NULL_PTR, 0, &hPuk, &hPrk) ));
	// Parameter set values of the signature family above the last KEM value are not KEM sets
	CK_ULONG sigSet = CKP_COMP_SIG_MLDSA87_ED448_SHAKE256;
	CK_ATTRIBUTE sigParams[] = {
		{ CKA_PARAMETER_SET, &sigSet, sizeof(sigSet) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_ENCAPSULATE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_PARAMETER_SET_NOT_SUPPORTED), CRYPTOKI_F_PTR( C_GenerateKeyPair(hSession, &genMechanism, sigParams, 5, NULL_PTR, 0, &hPuk, &hPrk) ));

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(CKP_COMP_KEM_MLKEM768_X25519, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk));

	CK_BBOOL bTrue2 = CK_TRUE;
	CK_KEY_TYPE aes = CKK_AES;
	CK_OBJECT_CLASS keyClass = CKO_SECRET_KEY;
	CK_ATTRIBUTE keyAttribs[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &aes, sizeof(aes) },
		{ CKA_ENCRYPT, &bTrue2, sizeof(bTrue2) },
	};
	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;
	CK_ULONG ctLen = 0;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hPuk, keyAttribs, 3, NULL_PTR, &ctLen, &hKey) ));
	std::vector<CK_BYTE> cipherText(ctLen);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hPuk, keyAttribs, 3, &cipherText[0], &ctLen, &hKey) ));

	// Ciphertext of the wrong length
	CPPUNIT_ASSERT(CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &mechanism, hPrk, keyAttribs, 3, &cipherText[0], ctLen - 1, &hKey) ) != CKR_OK);
	CPPUNIT_ASSERT(CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &mechanism, hPrk, keyAttribs, 3, &cipherText[0], 0, &hKey) ) != CKR_OK);

	// A modified ciphertext does not give the encapsulated secret
	CK_BYTE kcvEncap[64], kcvDecap[64];
	CK_ATTRIBUTE encapAttrib = { CKA_CHECK_VALUE, kcvEncap, sizeof(kcvEncap) };
	CK_ATTRIBUTE decapAttrib = { CKA_CHECK_VALUE, kcvDecap, sizeof(kcvDecap) };
	CK_OBJECT_HANDLE hEncap = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hPuk, keyAttribs, 3, &cipherText[0], &ctLen, &hEncap) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hEncap, &encapAttrib, 1) ));
	cipherText[ctLen - 1] ^= 0x01;
	CK_OBJECT_HANDLE hDecap = CK_INVALID_HANDLE;
	CK_RV rv = CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &mechanism, hPrk, keyAttribs, 3, &cipherText[0], ctLen, &hDecap) );
	if (rv == CKR_OK)
	{
		CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hDecap, &decapAttrib, 1) ));
		CPPUNIT_ASSERT(encapAttrib.ulValueLen != decapAttrib.ulValueLen || memcmp(kcvEncap, kcvDecap, encapAttrib.ulValueLen) != 0);
	}

	// An ML-KEM key does not work with the composite mechanism
	CK_OBJECT_HANDLE hMLPuk = CK_INVALID_HANDLE, hMLPrk = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateMLKEM(CKP_ML_KEM_768, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hMLPuk, hMLPrk));
	ctLen = 0;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_KEY_TYPE_INCONSISTENT), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hMLPuk, keyAttribs, 3, NULL_PTR, &ctLen, &hKey) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_KEY_TYPE_INCONSISTENT), CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &mechanism, hMLPrk, keyAttribs, 3, &cipherText[0], cipherText.size(), &hKey) ));

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** Imported composite KEM keys are checked for parameter set and value length. */
void EncapDecapTests::testCompositeImportLengths()
{
	// The traditional algorithm of this parameter set is not compiled in
	if (!Composite::supportedKem(CKP_COMP_KEM_MLKEM768_X25519)) return;

	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_CLASS publicClass = CKO_PUBLIC_KEY;
	CK_KEY_TYPE keyType = CKK_COMP_KEM;
	CK_ULONG parameterSet = CKP_COMP_KEM_MLKEM768_X25519;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;
	CK_OBJECT_HANDLE hKey = CK_INVALID_HANDLE;

	// ML-KEM-768 encapsulation key (1184) plus an X25519 public key (32)
	CK_BYTE value[1184 + 32] = { 0 };
	CK_ATTRIBUTE publicKey[] = {
		{ CKA_CLASS, &publicClass, sizeof(publicClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
		{ CKA_VALUE, value, sizeof(value) },
		{ CKA_ENCAPSULATE, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
	};
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hKey) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, hKey) ));

	publicKey[3].ulValueLen = sizeof(value) - 1;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hKey) ));
	publicKey[3].ulValueLen = sizeof(value) + 1;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hKey) ));
	publicKey[3].ulValueLen = sizeof(value);
	CK_ULONG unknownSet = 0x7fff;
	publicKey[2].pValue = &unknownSet;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_ATTRIBUTE_VALUE_INVALID), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hKey) ));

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

/** Import the published composite KEM keys and decapsulate the published ciphertexts. */
void EncapDecapTests::testCompositeKnownAnswers()
{
	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_CLASS publicClass = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS privateClass = CKO_PRIVATE_KEY;
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_KEY_TYPE keyType = CKK_COMP_KEM;
	CK_KEY_TYPE aes = CKK_AES;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;
	CK_MECHANISM mechanism = { CKM_COMP_KEM, NULL_PTR, 0 };

	for (const CompositeKemKAT& kat : compositeKemKATs)
	{
		if (!Composite::supportedKem(kat.parameterSet)) continue;
		std::string name(kat.name);
		CK_ULONG parameterSet = kat.parameterSet;
		std::vector<CK_BYTE> ek = katFromBase64(kat.ek);
		std::vector<CK_BYTE> dk = katFromBase64(kat.dk);
		std::vector<CK_BYTE> c = katFromBase64(kat.c);
		std::vector<CK_BYTE> k = katFromBase64(kat.k);
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, (size_t)32, k.size());

		CK_ATTRIBUTE publicKey[] = {
			{ CKA_CLASS, &publicClass, sizeof(publicClass) },
			{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
			{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
			{ CKA_VALUE, &ek[0], (CK_ULONG)ek.size() },
			{ CKA_ENCAPSULATE, &bTrue, sizeof(bTrue) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		};
		CK_ATTRIBUTE privateKey[] = {
			{ CKA_CLASS, &privateClass, sizeof(privateClass) },
			{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
			{ CKA_PARAMETER_SET, &parameterSet, sizeof(parameterSet) },
			{ CKA_VALUE, &dk[0], (CK_ULONG)dk.size() },
			{ CKA_DECAPSULATE, &bTrue, sizeof(bTrue) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		};
		CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, publicKey, 7, &hPuk) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, privateKey, 7, &hPrk) ));

		// CKA_PUBLIC_KEY_INFO of the imported public key is the SubjectPublicKeyInfo of the published certificate
		std::string header;
		for (const CompositeKemSpkiKAT& spki : compositeKemSpkiKATs)
			if (name == spki.name) header = spki.header;
		CPPUNIT_ASSERT_MESSAGE(name, header.size() > 0);
		std::vector<CK_BYTE> expectedInfo = katFromHex(header.c_str());
		expectedInfo.insert(expectedInfo.end(), ek.begin(), ek.end());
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

		// The published shared secret as an AES key gives the expected check value
		CK_ATTRIBUTE expectedKey[] = {
			{ CKA_CLASS, &secretClass, sizeof(secretClass) },
			{ CKA_KEY_TYPE, &aes, sizeof(aes) },
			{ CKA_VALUE, &k[0], (CK_ULONG)k.size() },
			{ CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
			{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
			{ CKA_PRIVATE, &bFalse, sizeof(bFalse) },
		};
		CK_OBJECT_HANDLE hExpected = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, expectedKey, 6, &hExpected) ));
		CK_BYTE expectedKCV[64];
		CK_ATTRIBUTE expectedAttrib = { CKA_CHECK_VALUE, expectedKCV, sizeof(expectedKCV) };
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hExpected, &expectedAttrib, 1) ));
		CPPUNIT_ASSERT_MESSAGE(name, expectedAttrib.ulValueLen > 0);

		// Decapsulate the published ciphertext
		CK_ATTRIBUTE secretAttribs[] = {
			{ CKA_CLASS, &secretClass, sizeof(secretClass) },
			{ CKA_KEY_TYPE, &aes, sizeof(aes) },
			{ CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
		};
		CK_OBJECT_HANDLE hSecret = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &mechanism, hPrk, secretAttribs, 3, &c[0], (CK_ULONG)c.size(), &hSecret) ));
		CK_BYTE kcv[64];
		CK_ATTRIBUTE kcvAttrib = { CKA_CHECK_VALUE, kcv, sizeof(kcv) };
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hSecret, &kcvAttrib, 1) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, expectedAttrib.ulValueLen, kcvAttrib.ulValueLen);
		CPPUNIT_ASSERT_MESSAGE(name, memcmp(expectedKCV, kcv, kcvAttrib.ulValueLen) == 0);

		// The published ciphertext has the size the public key announces
		CK_ULONG ctLen = 0;
		CK_OBJECT_HANDLE hEncap = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hPuk, secretAttribs, 3, NULL_PTR, &ctLen, &hEncap) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, (size_t)ctLen, c.size());

		// Encapsulating to the imported public key gives a secret the imported private key recovers
		std::vector<CK_BYTE> ct(ctLen);
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &mechanism, hPuk, secretAttribs, 3, &ct[0], &ctLen, &hEncap) ));
		CK_OBJECT_HANDLE hRecovered = CK_INVALID_HANDLE;
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &mechanism, hPrk, secretAttribs, 3, &ct[0], ctLen, &hRecovered) ));
		CK_BYTE encapKCV[64], recoveredKCV[64];
		CK_ATTRIBUTE encapAttrib = { CKA_CHECK_VALUE, encapKCV, sizeof(encapKCV) };
		CK_ATTRIBUTE recoveredAttrib = { CKA_CHECK_VALUE, recoveredKCV, sizeof(recoveredKCV) };
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hEncap, &encapAttrib, 1) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hRecovered, &recoveredAttrib, 1) ));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(name, encapAttrib.ulValueLen, recoveredAttrib.ulValueLen);
		CPPUNIT_ASSERT_MESSAGE(name, memcmp(encapKCV, recoveredKCV, encapAttrib.ulValueLen) == 0);

		CK_OBJECT_HANDLE all[] = { hPuk, hPrk, hExpected, hSecret, hEncap, hRecovered };
		for (size_t i = 0; i < sizeof(all)/sizeof(all[0]); i++)
			CPPUNIT_ASSERT_EQUAL_MESSAGE(name, CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DestroyObject(hSession, all[i]) ));
	}

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}

/** A composite KEM private key survives C_WrapKey and C_UnwrapKey: the unwrapped key decapsulates for the original public key. */
void EncapDecapTests::testCompositeWrapUnwrap()
{
	CK_ULONG parameterSet = Composite::supportedKem(CKP_COMP_KEM_MLKEM768_X25519) ? CKP_COMP_KEM_MLKEM768_X25519 : CKP_COMP_KEM_MLKEM768_RSA2048;
	CK_SESSION_HANDLE hSession = openCompositeSession();
	CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
	CK_OBJECT_CLASS privateClass = CKO_PRIVATE_KEY;
	CK_KEY_TYPE aesType = CKK_AES;
	CK_KEY_TYPE keyType = CKK_COMP_KEM;
	CK_KEY_TYPE sigType = CKK_COMP_SIG;
	CK_BBOOL bTrue = CK_TRUE;
	CK_BBOOL bFalse = CK_FALSE;
	CK_MECHANISM kemMechanism = { CKM_COMP_KEM, NULL_PTR, 0 };
	CK_MECHANISM wrapMechanism = { CKM_AES_KEY_WRAP_PAD, NULL_PTR, 0 };

	CK_BYTE aesValue[32] = { 4, 5, 6 };
	CK_ATTRIBUTE aesTemplate[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &aesType, sizeof(aesType) },
		{ CKA_VALUE, aesValue, sizeof(aesValue) },
		{ CKA_WRAP, &bTrue, sizeof(bTrue) },
		{ CKA_UNWRAP, &bTrue, sizeof(bTrue) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) }
	};
	CK_OBJECT_HANDLE hAes = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CreateObject(hSession, aesTemplate, 6, &hAes) ));

	CK_OBJECT_HANDLE hPuk = CK_INVALID_HANDLE, hPrk = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), generateComposite(parameterSet, hSession, IN_SESSION, IS_PUBLIC, IN_SESSION, IS_PRIVATE, hPuk, hPrk, CK_TRUE));

	CK_ULONG wrappedLen = 0;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrapMechanism, hAes, hPrk, NULL_PTR, &wrappedLen) ));
	std::vector<CK_BYTE> wrapped(wrappedLen);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_WrapKey(hSession, &wrapMechanism, hAes, hPrk, &wrapped[0], &wrappedLen) ));

	CK_ATTRIBUTE unwrapTemplate[] = {
		{ CKA_CLASS, &privateClass, sizeof(privateClass) },
		{ CKA_KEY_TYPE, &keyType, sizeof(keyType) },
		{ CKA_TOKEN, &bFalse, sizeof(bFalse) },
		{ CKA_PRIVATE, &bTrue, sizeof(bTrue) },
		{ CKA_DECAPSULATE, &bTrue, sizeof(bTrue) }
	};
	CK_OBJECT_HANDLE hUnwrapped = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_UnwrapKey(hSession, &wrapMechanism, hAes, &wrapped[0], wrappedLen, unwrapTemplate, 5, &hUnwrapped) ));

	CK_ULONG unwrappedSet = 0;
	CK_ATTRIBUTE setAttrib = { CKA_PARAMETER_SET, &unwrappedSet, sizeof(unwrappedSet) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hUnwrapped, &setAttrib, 1) ));
	CPPUNIT_ASSERT_EQUAL(parameterSet, unwrappedSet);

	// The SubjectPublicKeyInfo is derived from the unwrapped private key
	CK_BYTE publicInfo[8192], unwrappedInfo[8192];
	CK_ATTRIBUTE publicInfoAttrib = { CKA_PUBLIC_KEY_INFO, publicInfo, sizeof(publicInfo) };
	CK_ATTRIBUTE unwrappedInfoAttrib = { CKA_PUBLIC_KEY_INFO, unwrappedInfo, sizeof(unwrappedInfo) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hPuk, &publicInfoAttrib, 1) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hUnwrapped, &unwrappedInfoAttrib, 1) ));
	CPPUNIT_ASSERT(publicInfoAttrib.ulValueLen > 0);
	CPPUNIT_ASSERT_EQUAL(publicInfoAttrib.ulValueLen, unwrappedInfoAttrib.ulValueLen);
	CPPUNIT_ASSERT(memcmp(publicInfo, unwrappedInfo, publicInfoAttrib.ulValueLen) == 0);

	// Encapsulate to the original public key, decapsulate with the unwrapped private key
	CK_ATTRIBUTE secretAttribs[] = {
		{ CKA_CLASS, &secretClass, sizeof(secretClass) },
		{ CKA_KEY_TYPE, &aesType, sizeof(aesType) },
		{ CKA_ENCRYPT, &bTrue, sizeof(bTrue) },
	};
	CK_ULONG ctLen = 0;
	CK_OBJECT_HANDLE hEncap = CK_INVALID_HANDLE, hDecap = CK_INVALID_HANDLE;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &kemMechanism, hPuk, secretAttribs, 3, NULL_PTR, &ctLen, &hEncap) ));
	std::vector<CK_BYTE> ct(ctLen);
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_EncapsulateKey(hSession, &kemMechanism, hPuk, secretAttribs, 3, &ct[0], &ctLen, &hEncap) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_DecapsulateKey(hSession, &kemMechanism, hUnwrapped, secretAttribs, 3, &ct[0], ctLen, &hDecap) ));
	CK_BYTE encapKCV[64], decapKCV[64];
	CK_ATTRIBUTE encapAttrib = { CKA_CHECK_VALUE, encapKCV, sizeof(encapKCV) };
	CK_ATTRIBUTE decapAttrib = { CKA_CHECK_VALUE, decapKCV, sizeof(decapKCV) };
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hEncap, &encapAttrib, 1) ));
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_GetAttributeValue(hSession, hDecap, &decapAttrib, 1) ));
	CPPUNIT_ASSERT(encapAttrib.ulValueLen > 0);
	CPPUNIT_ASSERT_EQUAL(encapAttrib.ulValueLen, decapAttrib.ulValueLen);
	CPPUNIT_ASSERT(memcmp(encapKCV, decapKCV, encapAttrib.ulValueLen) == 0);

	// The wrapped KEM key is no signature key
	CK_OBJECT_HANDLE hInvalid = CK_INVALID_HANDLE;
	unwrapTemplate[1].pValue = &sigType;
	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_WRAPPED_KEY_INVALID), CRYPTOKI_F_PTR( C_UnwrapKey(hSession, &wrapMechanism, hAes, &wrapped[0], wrappedLen, unwrapTemplate, 4, &hInvalid) ));
	CPPUNIT_ASSERT_EQUAL((CK_OBJECT_HANDLE)CK_INVALID_HANDLE, hInvalid);

	CPPUNIT_ASSERT_EQUAL(CK_RV(CKR_OK), CRYPTOKI_F_PTR( C_CloseSession(hSession) ));
}
#endif
