/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeKemTests.cpp

 Contains test cases to test the composite KEM algorithms
 *****************************************************************************/

#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#include <cppunit/extensions/HelperMacros.h>
#include "CompositeKemTests.h"
#include "CryptoFactory.h"
#include "SymmetricKey.h"
#include "AsymmetricKeyPair.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include <openssl/evp.h>
#include "CompositeAlgorithm.h"
#include "CompositeKeyPair.h"
#include "CompositeKemKAT.h"
#include "CompositeTestUtil.h"

CPPUNIT_TEST_SUITE_REGISTRATION(CompositeKemTests);

static std::vector<unsigned long> allKemSets()
{
	std::vector<unsigned long> sets;
	for (unsigned long i = CKP_COMP_KEM_MLKEM768_RSA2048; i <= CKP_COMP_KEM_MLKEM1024_ECDH_P521; i++)
		if (Composite::supportedKem(i))
			sets.push_back(i);
	return sets;
}


void CompositeKemTests::setUp()
{
	composite = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::COMPOSITE);
	CPPUNIT_ASSERT(composite != NULL);
}

void CompositeKemTests::tearDown()
{
	if (composite != NULL)
		CryptoFactory::i()->recycleAsymmetricAlgorithm(composite);

	fflush(stdout);
}

void CompositeKemTests::testKemRoundTrip()
{
	for (unsigned long parameterSet : allKemSets())
	{
		const Composite::KemSet* set = Composite::findKem(parameterSet);
		CPPUNIT_ASSERT(set != NULL);

		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_KEM, parameterSet);
		CompositePublicKey* pub = pubOf(kp);
		CPPUNIT_ASSERT(pub->getKeyType() == (unsigned long)CKK_COMP_KEM);
		CPPUNIT_ASSERT(pub->getValue().size() == Composite::kemPublicKeyLength(set));
		CPPUNIT_ASSERT(privOf(kp)->getValue().size() > Composite::MLKEM_SEED_LENGTH);

		ByteString ct;
		SymmetricKey* encapsulated = NULL;
		CPPUNIT_ASSERT(composite->encapsulate(kp->getPublicKey(), ct, &encapsulated, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT(encapsulated != NULL);
		CPPUNIT_ASSERT(ct.size() == Composite::kemCipherTextLength(set));
		CPPUNIT_ASSERT(ct.size() == pub->getOutputLength());
		CPPUNIT_ASSERT(encapsulated->getKeyBits().size() == 32);

		SymmetricKey* decapsulated = NULL;
		CPPUNIT_ASSERT(composite->decapsulate(kp->getPrivateKey(), ct, &decapsulated, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT(decapsulated != NULL);
		CPPUNIT_ASSERT(decapsulated->getKeyBits() == encapsulated->getKeyBits());

		// Encapsulation is randomised
		ByteString ct2;
		SymmetricKey* encapsulated2 = NULL;
		CPPUNIT_ASSERT(composite->encapsulate(kp->getPublicKey(), ct2, &encapsulated2, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT(ct2 != ct);
		CPPUNIT_ASSERT(encapsulated2->getKeyBits() != encapsulated->getKeyBits());

		// AES keys of 256 bits
		SymmetricKey* aes = NULL;
		CPPUNIT_ASSERT(composite->decapsulate(kp->getPrivateKey(), ct, &aes, CKK_AES, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT(aes->getKeyBits() == encapsulated->getKeyBits());

		delete aes;
		delete encapsulated2;
		delete decapsulated;
		delete encapsulated;
		composite->recycleKeyPair(kp);
	}
}

void CompositeKemTests::testKemRejectsModifiedInput()
{
	for (unsigned long parameterSet : allKemSets())
	{
		const Composite::KemSet* set = Composite::findKem(parameterSet);
		size_t mlkemCtLen = Composite::mlkemCipherTextLength(set->mlkemSet);

		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_KEM, parameterSet);
		AsymmetricKeyPair* other = generate(composite, CKK_COMP_KEM, parameterSet);

		ByteString ct;
		SymmetricKey* secret = NULL;
		CPPUNIT_ASSERT(composite->encapsulate(kp->getPublicKey(), ct, &secret, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));

		// Wrong length ciphertexts
		SymmetricKey* out = NULL;
		CPPUNIT_ASSERT(!composite->decapsulate(kp->getPrivateKey(), ct.substr(0, ct.size() - 1), &out, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT(!composite->decapsulate(kp->getPrivateKey(), ct + (unsigned char)0, &out, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT(out == NULL);

		// Another private key: ML-KEM rejects implicitly, so the secret differs, or decapsulation fails
		if (composite->decapsulate(other->getPrivateKey(), ct, &out, CKK_GENERIC_SECRET, AsymMech::COMP_KEM))
		{
			CPPUNIT_ASSERT(out->getKeyBits() != secret->getKeyBits());
			delete out;
			out = NULL;
		}

		// A damaged ML-KEM ciphertext yields another secret (implicit rejection)
		if (composite->decapsulate(kp->getPrivateKey(), flipFirstBit(ct), &out, CKK_GENERIC_SECRET, AsymMech::COMP_KEM))
		{
			CPPUNIT_ASSERT(out->getKeyBits() != secret->getKeyBits());
			delete out;
			out = NULL;
		}

		// A damaged traditional ciphertext either fails (RSA-OAEP, invalid point) or yields another secret
		if (composite->decapsulate(kp->getPrivateKey(), flipLastBit(ct), &out, CKK_GENERIC_SECRET, AsymMech::COMP_KEM))
		{
			CPPUNIT_ASSERT(out->getKeyBits() != secret->getKeyBits());
			delete out;
			out = NULL;
		}
		CPPUNIT_ASSERT(mlkemCtLen < ct.size());

		delete secret;
		composite->recycleKeyPair(other);
		composite->recycleKeyPair(kp);
	}
}

// Encapsulation keys and ciphertexts of draft-ietf-lamps-pq-composite-kem appendix G
void CompositeKemTests::testKemKnownAnswers()
{
	for (const CompositeKemKAT& kat : compositeKemKATs)
	{
		if (!Composite::supportedKem(kat.parameterSet)) continue;
		CompositePublicKey pub;
		pub.setKeyType(CKK_COMP_KEM);
		pub.setParameterSet(kat.parameterSet);
		pub.setValue(fromBase64(kat.ek));

		CompositePrivateKey priv;
		priv.setKeyType(CKK_COMP_KEM);
		priv.setParameterSet(kat.parameterSet);
		priv.setValue(fromBase64(kat.dk));

		// Decapsulate the published ciphertext
		SymmetricKey* secret = NULL;
		CPPUNIT_ASSERT_MESSAGE(kat.name, composite->decapsulate(&priv, fromBase64(kat.c), &secret, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT_MESSAGE(kat.name, secret->getKeyBits() == fromBase64(kat.k));
		delete secret;

		// Encapsulate for the published key and decapsulate it again
		ByteString ct;
		SymmetricKey* encapsulated = NULL;
		SymmetricKey* decapsulated = NULL;
		CPPUNIT_ASSERT_MESSAGE(kat.name, composite->encapsulate(&pub, ct, &encapsulated, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT_MESSAGE(kat.name, composite->decapsulate(&priv, ct, &decapsulated, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
		CPPUNIT_ASSERT_MESSAGE(kat.name, encapsulated->getKeyBits() == decapsulated->getKeyBits());
		delete decapsulated;
		delete encapsulated;
	}
}

// Imported keys must hold valid components of the parameter set, in the exact encodings
void CompositeKemTests::testKemKeyChecks()
{
	CompositeAlgorithm* checker = static_cast<CompositeAlgorithm*>(composite);

	for (unsigned long parameterSet : allKemSets())
	{
		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_KEM, parameterSet);
		const ByteString ek = pubOf(kp)->getValue();
		const ByteString dk = privOf(kp)->getValue();
		CPPUNIT_ASSERT(checker->checkPublicKey(CKK_COMP_KEM, parameterSet, ek));
		CPPUNIT_ASSERT(checker->checkPrivateKey(CKK_COMP_KEM, parameterSet, dk));

		// Truncated or extended traditional keys, and a seed alone
		CPPUNIT_ASSERT(!checker->checkPublicKey(CKK_COMP_KEM, parameterSet, ek.substr(0, ek.size() - 1)));
		CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_KEM, parameterSet, dk.substr(0, dk.size() - 1)));
		CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_KEM, parameterSet, dk + ByteString("00")));
		CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_KEM, parameterSet, dk.substr(0, Composite::MLKEM_SEED_LENGTH)));

		composite->recycleKeyPair(kp);
	}

	for (const CompositeKemKAT& kat : compositeKemKATs)
	{
		if (!Composite::supportedKem(kat.parameterSet)) continue;
		CPPUNIT_ASSERT_MESSAGE(kat.name, checker->checkPublicKey(CKK_COMP_KEM, kat.parameterSet, fromBase64(kat.ek)));
		CPPUNIT_ASSERT_MESSAGE(kat.name, checker->checkPrivateKey(CKK_COMP_KEM, kat.parameterSet, fromBase64(kat.dk)));
	}

	// An ML-KEM encapsulation key with a coefficient not below q = 3329 fails the
	// modulus check: the first 12-bit coefficient is set to 0xfff
	AsymmetricKeyPair* kp = generate(composite, CKK_COMP_KEM, CKP_COMP_KEM_MLKEM768_RSA2048);
	ByteString ek = pubOf(kp)->getValue();
	ek[0] = 0xff;
	ek[1] |= 0x0f;
	CPPUNIT_ASSERT(!checker->checkPublicKey(CKK_COMP_KEM, CKP_COMP_KEM_MLKEM768_RSA2048, ek));
	composite->recycleKeyPair(kp);
}

// CKA_PUBLIC_KEY_INFO is the SubjectPublicKeyInfo of the published certificates
void CompositeKemTests::testPublicKeyInfo()
{
	for (const CompositeKemKAT& kat : compositeKemKATs)
	{
		if (!Composite::supportedKem(kat.parameterSet)) continue;
		bool found = false;
		for (const CompositeKemSpkiKAT& spki : compositeKemSpkiKATs)
		{
			if (strcmp(spki.name, kat.name) != 0) continue;
			found = true;
			ByteString ek = fromBase64(kat.ek);
			CPPUNIT_ASSERT_MESSAGE(kat.name, Composite::publicKeyInfo(CKK_COMP_KEM, kat.parameterSet, ek) == ByteString(spki.header) + ek);
		}
		CPPUNIT_ASSERT_MESSAGE(kat.name, found);
	}

	// Unknown parameter sets and key types have none
	CPPUNIT_ASSERT(Composite::publicKeyInfo(CKK_COMP_KEM, 0x7fff, bytesOf("x")).size() == 0);
	CPPUNIT_ASSERT(Composite::publicKeyInfo(CKK_ML_KEM, CKP_COMP_KEM_MLKEM768_X25519, bytesOf("x")).size() == 0);
}

// Parameter sets whose traditional algorithm is not compiled in are refused
void CompositeKemTests::testUnsupportedParameterSets()
{
	for (unsigned long parameterSet = CKP_COMP_KEM_MLKEM768_RSA2048; parameterSet <= CKP_COMP_KEM_MLKEM1024_ECDH_P521; parameterSet++)
	{
		if (Composite::supportedKem(parameterSet))
			continue;

		CPPUNIT_ASSERT(Composite::findKem(parameterSet) == NULL);
		CompositeParameters p;
		p.setKeyType(CKK_COMP_KEM);
		p.setParameterSet(parameterSet);
		AsymmetricKeyPair* kp = NULL;
		CPPUNIT_ASSERT(!composite->generateKeyPair(&kp, &p));
		CPPUNIT_ASSERT(Composite::publicKeyInfo(CKK_COMP_KEM, parameterSet, bytesOf("x")).size() == 0);
	}

	// RSA sets are always available
	CPPUNIT_ASSERT(Composite::findKem(CKP_COMP_KEM_MLKEM768_RSA2048) != NULL);
	CPPUNIT_ASSERT(Composite::findKem(CKP_COMP_KEM_MLKEM1024_RSA3072) != NULL);

	// Every set the build supports is in the table
	for (unsigned long parameterSet : allKemSets())
		CPPUNIT_ASSERT(Composite::findKem(parameterSet) != NULL);
}

// Signature operations are refused for KEM keys and the wrong mechanism for encapsulation
void CompositeKemTests::testKeyTypeIsEnforced()
{
	const ByteString message = bytesOf("message");

	AsymmetricKeyPair* kemKP = generate(composite, CKK_COMP_KEM, CKP_COMP_KEM_MLKEM768_RSA2048);

	ByteString out;
	SymmetricKey* secret = NULL;
	CPPUNIT_ASSERT(!composite->sign(kemKP->getPrivateKey(), message, out, AsymMech::COMP_SIG));
	CPPUNIT_ASSERT(!composite->verify(kemKP->getPublicKey(), message, out, AsymMech::COMP_SIG));

	// Wrong mechanism
	CPPUNIT_ASSERT(!composite->encapsulate(kemKP->getPublicKey(), out, &secret, CKK_GENERIC_SECRET, AsymMech::MLKEM));
	CPPUNIT_ASSERT(secret == NULL);

	composite->recycleKeyPair(kemKP);
}

// The PKCS#8 encoding of the published composite KEM private keys is the one of
// OpenSSL, and its OID gives back the KEM key type and parameter set
void CompositeKemTests::testKemPKCS8()
{
	for (const CompositeKemKAT& kat : compositeKemKATs)
	{
		if (!Composite::supportedKem(kat.parameterSet)) continue;
		ByteString dk = fromBase64(kat.dk);
		CompositePrivateKey key;
		key.setKeyType(CKK_COMP_KEM);
		key.setParameterSet(kat.parameterSet);
		key.setValue(dk);
		ByteString der = key.PKCS8Encode();
		CPPUNIT_ASSERT_MESSAGE(kat.name, der == opensslPrivateKeyInfo(Composite::findKem(kat.parameterSet)->oidArc, dk));

		CompositePrivateKey decoded;
		CPPUNIT_ASSERT_MESSAGE(kat.name, decoded.PKCS8Decode(der));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(kat.name, (unsigned long)CKK_COMP_KEM, decoded.getKeyType());
		CPPUNIT_ASSERT_EQUAL_MESSAGE(kat.name, kat.parameterSet, decoded.getParameterSet());
		CPPUNIT_ASSERT_MESSAGE(kat.name, decoded.getValue() == dk);
	}
}
#endif
