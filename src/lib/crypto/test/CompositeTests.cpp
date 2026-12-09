/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeTests.cpp

 Contains test cases to test the composite signature and KEM algorithms
 *****************************************************************************/

#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#include <cppunit/extensions/HelperMacros.h>
#include "CompositeTests.h"
#include "CryptoFactory.h"
#include "SymmetricKey.h"
#include "AsymmetricKeyPair.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include <openssl/evp.h>
#include "CompositeKeyPair.h"
#include "MLDSAMechanismParam.h"
#include "CompositeKAT.h"

CPPUNIT_TEST_SUITE_REGISTRATION(CompositeTests);

static std::vector<unsigned long> allSigSets()
{
	std::vector<unsigned long> sets;
	for (unsigned long i = CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256; i <= CKP_COMP_SIG_MLDSA87_ECDSA_P521_SHA512; i++)
		sets.push_back(i);
	return sets;
}

static std::vector<unsigned long> allKemSets()
{
	std::vector<unsigned long> sets;
	for (unsigned long i = CKP_COMP_KEM_MLKEM768_RSA2048; i <= CKP_COMP_KEM_MLKEM1024_ECDH_P521; i++)
		sets.push_back(i);
	return sets;
}

// Decode base64 text of the known answer tests
static ByteString fromBase64(const char* text)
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

static ByteString bytesOf(const char* text)
{
	return ByteString((const unsigned char*)text, strlen(text));
}

// PH(M) of a parameter set
static ByteString prehash(unsigned long parameterSet, const ByteString& message)
{
	const Composite::SigSet* set = Composite::findSig(parameterSet);
	CPPUNIT_ASSERT(set != NULL);

	ByteString out;
	out.resize(set->prehashLength);
	if (strcmp(set->prehash, "SHAKE256") == 0)
	{
		EVP_MD_CTX* ctx = EVP_MD_CTX_new();
		CPPUNIT_ASSERT(EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1);
		CPPUNIT_ASSERT(EVP_DigestUpdate(ctx, message.const_byte_str(), message.size()) == 1);
		CPPUNIT_ASSERT(EVP_DigestFinalXOF(ctx, out.byte_str(), out.size()) == 1);
		EVP_MD_CTX_free(ctx);
	}
	else
	{
		unsigned int len = 0;
		const EVP_MD* md = strcmp(set->prehash, "SHA256") == 0 ? EVP_sha256() : EVP_sha512();
		CPPUNIT_ASSERT(EVP_Digest(message.const_byte_str(), message.size(), out.byte_str(), &len, md, NULL) == 1);
		CPPUNIT_ASSERT(len == out.size());
	}
	return out;
}

static AsymmetricKeyPair* generate(AsymmetricAlgorithm* composite, unsigned long keyType, unsigned long parameterSet)
{
	CompositeParameters p;
	p.setKeyType(keyType);
	p.setParameterSet(parameterSet);

	AsymmetricKeyPair* kp = NULL;
	CPPUNIT_ASSERT(composite->generateKeyPair(&kp, &p));
	CPPUNIT_ASSERT(kp != NULL);
	return kp;
}

static CompositePublicKey* pubOf(AsymmetricKeyPair* kp)
{
	return static_cast<CompositePublicKey*>(kp->getPublicKey());
}

static CompositePrivateKey* privOf(AsymmetricKeyPair* kp)
{
	return static_cast<CompositePrivateKey*>(kp->getPrivateKey());
}

static ByteString flipLastBit(const ByteString& in)
{
	ByteString out = in;
	out[out.size() - 1] ^= 0x01;
	return out;
}

static ByteString flipFirstBit(const ByteString& in)
{
	ByteString out = in;
	out[0] ^= 0x01;
	return out;
}

void CompositeTests::setUp()
{
	composite = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::COMPOSITE);
	CPPUNIT_ASSERT(composite != NULL);
}

void CompositeTests::tearDown()
{
	if (composite != NULL)
		CryptoFactory::i()->recycleAsymmetricAlgorithm(composite);

	fflush(stdout);
}

void CompositeTests::testSigKeyGeneration()
{
	for (unsigned long parameterSet : allSigSets())
	{
		const Composite::SigSet* set = Composite::findSig(parameterSet);
		CPPUNIT_ASSERT(set != NULL);

		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, parameterSet);
		CompositePublicKey* pub = pubOf(kp);
		CompositePrivateKey* priv = privOf(kp);

		CPPUNIT_ASSERT(pub->getParameterSet() == parameterSet);
		CPPUNIT_ASSERT(priv->getParameterSet() == parameterSet);
		CPPUNIT_ASSERT(pub->getKeyType() == (unsigned long)CKK_COMP_SIG);

		// mldsaPK || tradPK, the RSA modulus may lose leading zero bytes
		CPPUNIT_ASSERT(pub->getValue().size() >= Composite::sigPublicKeyMinLength(set));
		CPPUNIT_ASSERT(pub->getValue().size() <= Composite::sigPublicKeyLength(set));

		// mldsaSeed || tradSK
		CPPUNIT_ASSERT(priv->getValue().size() > Composite::MLDSA_SEED_LENGTH);
		CPPUNIT_ASSERT(pub->getOutputLength() == Composite::sigMaxLength(set));

		composite->recycleKeyPair(kp);
	}

	// Unknown parameter sets cannot be generated
	CompositeParameters p;
	p.setKeyType(CKK_COMP_SIG);
	p.setParameterSet(0x99);
	AsymmetricKeyPair* kp = NULL;
	CPPUNIT_ASSERT(!composite->generateKeyPair(&kp, &p));
}

void CompositeTests::testSigSignVerify()
{
	const ByteString message = bytesOf("composite signature test message");
	const ByteString part1 = bytesOf("composite signature ");
	const ByteString part2 = bytesOf("test message");

	for (unsigned long parameterSet : allSigSets())
	{
		const Composite::SigSet* set = Composite::findSig(parameterSet);
		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, parameterSet);

		// Single-part and multi-part
		ByteString sig, sig2;
		CPPUNIT_ASSERT(composite->sign(kp->getPrivateKey(), message, sig, AsymMech::COMP_SIG));
		CPPUNIT_ASSERT(composite->signInit(kp->getPrivateKey(), AsymMech::COMP_SIG));
		CPPUNIT_ASSERT(composite->signUpdate(part1));
		CPPUNIT_ASSERT(composite->signUpdate(part2));
		CPPUNIT_ASSERT(composite->signFinal(sig2));

		CPPUNIT_ASSERT(sig.size() <= Composite::sigMaxLength(set));
		CPPUNIT_ASSERT(sig.size() > Composite::mldsaSignatureLength(set->mldsaSet));
		CPPUNIT_ASSERT(sig2.size() <= Composite::sigMaxLength(set));

		CPPUNIT_ASSERT(composite->verify(kp->getPublicKey(), message, sig, AsymMech::COMP_SIG));
		CPPUNIT_ASSERT(composite->verify(kp->getPublicKey(), message, sig2, AsymMech::COMP_SIG));

		CPPUNIT_ASSERT(composite->verifyInit(kp->getPublicKey(), AsymMech::COMP_SIG));
		CPPUNIT_ASSERT(composite->verifyUpdate(part1));
		CPPUNIT_ASSERT(composite->verifyUpdate(part2));
		CPPUNIT_ASSERT(composite->verifyFinal(sig));

		composite->recycleKeyPair(kp);
	}
}

// CKM_COMP_SIG_EXTERNAL_HASH signs PH(M), which is what CKM_COMP_SIG computes itself
void CompositeTests::testSigExternalHash()
{
	const ByteString message = bytesOf("pre-hashed composite message");

	for (unsigned long parameterSet : allSigSets())
	{
		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, parameterSet);
		ByteString ph = prehash(parameterSet, message);

		ByteString viaMessage, viaHash;
		CPPUNIT_ASSERT(composite->sign(kp->getPrivateKey(), message, viaMessage, AsymMech::COMP_SIG));
		CPPUNIT_ASSERT(composite->sign(kp->getPrivateKey(), ph, viaHash, AsymMech::COMP_SIG_EXTERNAL_HASH));

		CPPUNIT_ASSERT(composite->verify(kp->getPublicKey(), ph, viaMessage, AsymMech::COMP_SIG_EXTERNAL_HASH));
		CPPUNIT_ASSERT(composite->verify(kp->getPublicKey(), message, viaHash, AsymMech::COMP_SIG));

		// Wrong PH(M) length
		ByteString shortHash = ph.substr(0, ph.size() - 1);
		ByteString sig;
		CPPUNIT_ASSERT(!composite->sign(kp->getPrivateKey(), shortHash, sig, AsymMech::COMP_SIG_EXTERNAL_HASH));
		CPPUNIT_ASSERT(!composite->verify(kp->getPublicKey(), shortHash, viaHash, AsymMech::COMP_SIG_EXTERNAL_HASH));

		// External hash is single-part only
		CPPUNIT_ASSERT(!composite->signInit(kp->getPrivateKey(), AsymMech::COMP_SIG_EXTERNAL_HASH));

		composite->recycleKeyPair(kp);
	}
}

void CompositeTests::testSigRejectsModifiedInput()
{
	const ByteString message = bytesOf("composite signature test message");
	const ByteString ctx = bytesOf("application context");
	const ByteString otherCtx = bytesOf("another context");

	for (unsigned long parameterSet : allSigSets())
	{
		const Composite::SigSet* set = Composite::findSig(parameterSet);
		size_t mldsaSigLen = Composite::mldsaSignatureLength(set->mldsaSet);
		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, parameterSet);
		AsymmetricKeyPair* other = generate(composite, CKK_COMP_SIG, parameterSet);

		MLDSAMechanismParam withCtx(Hedge::HEDGE_PREFERRED, ctx);
		MLDSAMechanismParam wrongCtx(Hedge::HEDGE_PREFERRED, otherCtx);

		ByteString sig;
		CPPUNIT_ASSERT(composite->sign(kp->getPrivateKey(), message, sig, AsymMech::COMP_SIG, &withCtx));

		CPPUNIT_ASSERT(composite->verify(kp->getPublicKey(), message, sig, AsymMech::COMP_SIG, &withCtx));

		// Context is bound into the signature
		CPPUNIT_ASSERT(!composite->verify(kp->getPublicKey(), message, sig, AsymMech::COMP_SIG));
		CPPUNIT_ASSERT(!composite->verify(kp->getPublicKey(), message, sig, AsymMech::COMP_SIG, &wrongCtx));

		// Message, key
		CPPUNIT_ASSERT(!composite->verify(kp->getPublicKey(), flipLastBit(message), sig, AsymMech::COMP_SIG, &withCtx));
		CPPUNIT_ASSERT(!composite->verify(other->getPublicKey(), message, sig, AsymMech::COMP_SIG, &withCtx));

		// Both components are checked: damage the ML-DSA half and the traditional half separately
		CPPUNIT_ASSERT(!composite->verify(kp->getPublicKey(), message, flipFirstBit(sig), AsymMech::COMP_SIG, &withCtx));
		CPPUNIT_ASSERT(!composite->verify(kp->getPublicKey(), message, flipLastBit(sig), AsymMech::COMP_SIG, &withCtx));

		// A signature without the traditional half, and one that is too short
		CPPUNIT_ASSERT(!composite->verify(kp->getPublicKey(), message, sig.substr(0, mldsaSigLen), AsymMech::COMP_SIG, &withCtx));
		CPPUNIT_ASSERT(!composite->verify(kp->getPublicKey(), message, sig.substr(0, 10), AsymMech::COMP_SIG, &withCtx));

		// The context is limited to 255 bytes
		ByteString longCtx;
		longCtx.resize(256);
		MLDSAMechanismParam tooLong(Hedge::HEDGE_PREFERRED, longCtx);
		ByteString unused;
		CPPUNIT_ASSERT(!composite->sign(kp->getPrivateKey(), message, unused, AsymMech::COMP_SIG, &tooLong));
		longCtx.resize(255);
		MLDSAMechanismParam maxLen(Hedge::HEDGE_PREFERRED, longCtx);
		CPPUNIT_ASSERT(composite->sign(kp->getPrivateKey(), message, unused, AsymMech::COMP_SIG, &maxLen));

		composite->recycleKeyPair(other);
		composite->recycleKeyPair(kp);
	}
}

void CompositeTests::testSigSerialisation()
{
	const ByteString message = bytesOf("serialisation");

	CompositeParameters p;
	p.setKeyType(CKK_COMP_SIG);
	p.setParameterSet(CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512);
	ByteString serialisedParams = p.serialise();
	AsymmetricParameters* dParams = NULL;
	CPPUNIT_ASSERT(composite->reconstructParameters(&dParams, serialisedParams));
	CPPUNIT_ASSERT(dParams->areOfType(CompositeParameters::type));
	CPPUNIT_ASSERT(static_cast<CompositeParameters*>(dParams)->getKeyType() == (unsigned long)CKK_COMP_SIG);
	CPPUNIT_ASSERT(static_cast<CompositeParameters*>(dParams)->getParameterSet() == (unsigned long)CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512);
	composite->recycleParameters(dParams);

	AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512);
	ByteString serialisedKP = kp->serialise();
	AsymmetricKeyPair* dKP = NULL;
	CPPUNIT_ASSERT(composite->reconstructKeyPair(&dKP, serialisedKP));

	CPPUNIT_ASSERT(pubOf(dKP)->getValue() == pubOf(kp)->getValue());
	CPPUNIT_ASSERT(privOf(dKP)->getValue() == privOf(kp)->getValue());
	CPPUNIT_ASSERT(pubOf(dKP)->getParameterSet() == pubOf(kp)->getParameterSet());
	CPPUNIT_ASSERT(pubOf(dKP)->getKeyType() == (unsigned long)CKK_COMP_SIG);

	// A reconstructed key pair is usable
	ByteString sig;
	CPPUNIT_ASSERT(composite->sign(dKP->getPrivateKey(), message, sig, AsymMech::COMP_SIG));
	CPPUNIT_ASSERT(composite->verify(kp->getPublicKey(), message, sig, AsymMech::COMP_SIG));

	ByteString serialisedPub = kp->getPublicKey()->serialise();
	PublicKey* dPub = NULL;
	CPPUNIT_ASSERT(composite->reconstructPublicKey(&dPub, serialisedPub));
	CPPUNIT_ASSERT(composite->verify(dPub, message, sig, AsymMech::COMP_SIG));
	composite->recyclePublicKey(dPub);

	composite->recycleKeyPair(dKP);
	composite->recycleKeyPair(kp);
}

// Signatures and keys of RFC 10073 appendix E
void CompositeTests::testSigKnownAnswers()
{
	const ByteString message = bytesOf(compositeSigKATMessage);
	const ByteString ctx = bytesOf(compositeSigKATContext);
	MLDSAMechanismParam withCtx(Hedge::DETERMINISTIC_REQUIRED, ctx);

	for (const CompositeSigKAT& kat : compositeSigKATs)
	{
		CompositePublicKey pub;
		pub.setKeyType(CKK_COMP_SIG);
		pub.setParameterSet(kat.parameterSet);
		pub.setValue(fromBase64(kat.pk));

		CompositePrivateKey priv;
		priv.setKeyType(CKK_COMP_SIG);
		priv.setParameterSet(kat.parameterSet);
		priv.setValue(fromBase64(kat.sk));

		// Verify the published signatures
		CPPUNIT_ASSERT_MESSAGE(kat.name, composite->verify(&pub, message, fromBase64(kat.s), AsymMech::COMP_SIG));
		CPPUNIT_ASSERT_MESSAGE(kat.name, composite->verify(&pub, message, fromBase64(kat.sWithContext), AsymMech::COMP_SIG, &withCtx));
		CPPUNIT_ASSERT_MESSAGE(kat.name, !composite->verify(&pub, message, fromBase64(kat.s), AsymMech::COMP_SIG, &withCtx));
		CPPUNIT_ASSERT_MESSAGE(kat.name, !composite->verify(&pub, message, fromBase64(kat.sWithContext), AsymMech::COMP_SIG));

		// The published signature also verifies through the external hash mechanism
		CPPUNIT_ASSERT_MESSAGE(kat.name, composite->verify(&pub, prehash(kat.parameterSet, message), fromBase64(kat.s), AsymMech::COMP_SIG_EXTERNAL_HASH));

		// Sign with the published private key
		ByteString sig;
		CPPUNIT_ASSERT_MESSAGE(kat.name, composite->sign(&priv, message, sig, AsymMech::COMP_SIG, &withCtx));
		CPPUNIT_ASSERT_MESSAGE(kat.name, composite->verify(&pub, message, sig, AsymMech::COMP_SIG, &withCtx));
	}
}

void CompositeTests::testKemRoundTrip()
{
	for (unsigned long parameterSet : allKemSets())
	{
		const Composite::KemSet* set = Composite::findKem(parameterSet);
		CPPUNIT_ASSERT(set != NULL);

		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_KEM, parameterSet);
		CompositePublicKey* pub = pubOf(kp);
		CPPUNIT_ASSERT(pub->getKeyType() == (unsigned long)CKK_COMP_KEM);
		CPPUNIT_ASSERT(pub->getValue().size() >= Composite::kemPublicKeyMinLength(set));
		CPPUNIT_ASSERT(pub->getValue().size() <= Composite::kemPublicKeyLength(set));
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

void CompositeTests::testKemRejectsModifiedInput()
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
void CompositeTests::testKemKnownAnswers()
{
	for (const CompositeKemKAT& kat : compositeKemKATs)
	{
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

// CKA_PUBLIC_KEY_INFO is the SubjectPublicKeyInfo of the published certificates
void CompositeTests::testPublicKeyInfo()
{
	for (const CompositeSigKAT& kat : compositeSigKATs)
	{
		bool found = false;
		for (const CompositeSpkiKAT& spki : compositeSigSpkiKATs)
		{
			if (strcmp(spki.name, kat.name) != 0) continue;
			found = true;
			ByteString pk = fromBase64(kat.pk);
			CPPUNIT_ASSERT_MESSAGE(kat.name, Composite::publicKeyInfo(CKK_COMP_SIG, kat.parameterSet, pk) == ByteString(spki.header) + pk);
		}
		CPPUNIT_ASSERT_MESSAGE(kat.name, found);
	}

	for (const CompositeKemKAT& kat : compositeKemKATs)
	{
		bool found = false;
		for (const CompositeSpkiKAT& spki : compositeKemSpkiKATs)
		{
			if (strcmp(spki.name, kat.name) != 0) continue;
			found = true;
			ByteString ek = fromBase64(kat.ek);
			CPPUNIT_ASSERT_MESSAGE(kat.name, Composite::publicKeyInfo(CKK_COMP_KEM, kat.parameterSet, ek) == ByteString(spki.header) + ek);
		}
		CPPUNIT_ASSERT_MESSAGE(kat.name, found);
	}

	// Unknown parameter sets and key types have none
	CPPUNIT_ASSERT(Composite::publicKeyInfo(CKK_COMP_SIG, 0x7fff, bytesOf("x")).size() == 0);
	CPPUNIT_ASSERT(Composite::publicKeyInfo(CKK_ML_DSA, CKP_COMP_SIG_MLDSA44_ED25519_SHA512, bytesOf("x")).size() == 0);
}

// Signature keys do not encapsulate and KEM keys do not sign
void CompositeTests::testKeyTypeIsEnforced()
{
	const ByteString message = bytesOf("message");

	AsymmetricKeyPair* sigKP = generate(composite, CKK_COMP_SIG, CKP_COMP_SIG_MLDSA44_ED25519_SHA512);
	AsymmetricKeyPair* kemKP = generate(composite, CKK_COMP_KEM, CKP_COMP_KEM_MLKEM768_X25519);

	ByteString out;
	SymmetricKey* secret = NULL;
	CPPUNIT_ASSERT(!composite->encapsulate(sigKP->getPublicKey(), out, &secret, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
	CPPUNIT_ASSERT(!composite->decapsulate(sigKP->getPrivateKey(), out, &secret, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
	CPPUNIT_ASSERT(!composite->sign(kemKP->getPrivateKey(), message, out, AsymMech::COMP_SIG));
	CPPUNIT_ASSERT(!composite->verify(kemKP->getPublicKey(), message, out, AsymMech::COMP_SIG));
	CPPUNIT_ASSERT(secret == NULL);

	// Wrong mechanism
	CPPUNIT_ASSERT(!composite->sign(sigKP->getPrivateKey(), message, out, AsymMech::MLDSA));
	CPPUNIT_ASSERT(!composite->encapsulate(kemKP->getPublicKey(), out, &secret, CKK_GENERIC_SECRET, AsymMech::MLKEM));

	composite->recycleKeyPair(kemKP);
	composite->recycleKeyPair(sigKP);
}
#endif
