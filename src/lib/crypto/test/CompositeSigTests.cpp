/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeSigTests.cpp

 Contains test cases to test the composite signature algorithms
 *****************************************************************************/

#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#include <cppunit/extensions/HelperMacros.h>
#include "CompositeSigTests.h"
#include "CryptoFactory.h"
#include "SymmetricKey.h"
#include "AsymmetricKeyPair.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include "CompositeAlgorithm.h"
#include "CompositeKeyPair.h"
#include "MLDSAMechanismParam.h"
#include "CompositeSigKAT.h"
#include "CompositeTestUtil.h"

CPPUNIT_TEST_SUITE_REGISTRATION(CompositeSigTests);

static std::vector<unsigned long> allSigSets()
{
	std::vector<unsigned long> sets;
	for (unsigned long i = CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256; i <= CKP_COMP_SIG_MLDSA87_ECDSA_P521_SHA512; i++)
		if (Composite::supportedSig(i))
			sets.push_back(i);
	return sets;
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


void CompositeSigTests::setUp()
{
	composite = CryptoFactory::i()->getAsymmetricAlgorithm(AsymAlgo::COMPOSITE);
	CPPUNIT_ASSERT(composite != NULL);
}

void CompositeSigTests::tearDown()
{
	if (composite != NULL)
		CryptoFactory::i()->recycleAsymmetricAlgorithm(composite);

	fflush(stdout);
}

void CompositeSigTests::testSigKeyGeneration()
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

		// mldsaPK || tradPK
		CPPUNIT_ASSERT(pub->getValue().size() == Composite::sigPublicKeyLength(set));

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

void CompositeSigTests::testSigSignVerify()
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
void CompositeSigTests::testSigExternalHash()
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

void CompositeSigTests::testSigRejectsModifiedInput()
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

void CompositeSigTests::testSigSerialisation()
{
	const ByteString message = bytesOf("serialisation");

	// An EC key when the backend has ECC, an RSA key otherwise
	const unsigned long parameterSet = Composite::supportedSig(CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512) ?
		CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512 : CKP_COMP_SIG_MLDSA65_RSA3072_PSS_SHA512;

	CompositeParameters p;
	p.setKeyType(CKK_COMP_SIG);
	p.setParameterSet(parameterSet);
	ByteString serialisedParams = p.serialise();
	AsymmetricParameters* dParams = NULL;
	CPPUNIT_ASSERT(composite->reconstructParameters(&dParams, serialisedParams));
	CPPUNIT_ASSERT(dParams->areOfType(CompositeParameters::type));
	CPPUNIT_ASSERT(static_cast<CompositeParameters*>(dParams)->getKeyType() == (unsigned long)CKK_COMP_SIG);
	CPPUNIT_ASSERT(static_cast<CompositeParameters*>(dParams)->getParameterSet() == parameterSet);
	composite->recycleParameters(dParams);

	AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, parameterSet);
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
void CompositeSigTests::testSigKnownAnswers()
{
	const ByteString message = bytesOf(compositeSigKATMessage);
	const ByteString ctx = bytesOf(compositeSigKATContext);
	MLDSAMechanismParam withCtx(Hedge::DETERMINISTIC_REQUIRED, ctx);

	for (const CompositeSigKAT& kat : compositeSigKATs)
	{
		if (!Composite::supportedSig(kat.parameterSet)) continue;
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

// RSA-2048 key as RSAPublicKey and RSAPrivateKey (version 1 when it has more than two primes)
static void rsaKey(unsigned long exponent, int primes, ByteString& pub, ByteString& priv)
{
	EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
	BIGNUM* e = BN_new();
	EVP_PKEY* pkey = NULL;
	CPPUNIT_ASSERT(ctx != NULL && e != NULL && BN_set_word(e, exponent) == 1);
	CPPUNIT_ASSERT(EVP_PKEY_keygen_init(ctx) == 1);
	CPPUNIT_ASSERT(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) == 1);
	CPPUNIT_ASSERT(EVP_PKEY_CTX_set1_rsa_keygen_pubexp(ctx, e) == 1);
	CPPUNIT_ASSERT(EVP_PKEY_CTX_set_rsa_keygen_primes(ctx, primes) == 1);
	CPPUNIT_ASSERT(EVP_PKEY_keygen(ctx, &pkey) == 1);

	pub.resize(i2d_PublicKey(pkey, NULL));
	unsigned char* p = pub.byte_str();
	CPPUNIT_ASSERT(i2d_PublicKey(pkey, &p) == (int)pub.size());
	priv.resize(i2d_PrivateKey(pkey, NULL));
	p = priv.byte_str();
	CPPUNIT_ASSERT(i2d_PrivateKey(pkey, &p) == (int)priv.size());

	EVP_PKEY_free(pkey);
	BN_free(e);
	EVP_PKEY_CTX_free(ctx);
}

// Imported keys must hold valid components of the parameter set, in the exact encodings
void CompositeSigTests::testSigKeyChecks()
{
	CompositeAlgorithm* checker = static_cast<CompositeAlgorithm*>(composite);

	for (unsigned long parameterSet : allSigSets())
	{
		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, parameterSet);
		const ByteString pk = pubOf(kp)->getValue();
		const ByteString sk = privOf(kp)->getValue();
		CPPUNIT_ASSERT(checker->checkPublicKey(CKK_COMP_SIG, parameterSet, pk));
		CPPUNIT_ASSERT(checker->checkPrivateKey(CKK_COMP_SIG, parameterSet, sk));

		// Truncated or extended traditional keys, and a seed alone
		CPPUNIT_ASSERT(!checker->checkPublicKey(CKK_COMP_SIG, parameterSet, pk.substr(0, pk.size() - 1)));
		CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_SIG, parameterSet, sk.substr(0, sk.size() - 1)));
		CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_SIG, parameterSet, sk + ByteString("00")));
		CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_SIG, parameterSet, sk.substr(0, Composite::MLDSA_SEED_LENGTH)));

		composite->recycleKeyPair(kp);
	}

	for (const CompositeSigKAT& kat : compositeSigKATs)
	{
		if (!Composite::supportedSig(kat.parameterSet)) continue;
		CPPUNIT_ASSERT_MESSAGE(kat.name, checker->checkPublicKey(CKK_COMP_SIG, kat.parameterSet, fromBase64(kat.pk)));
		CPPUNIT_ASSERT_MESSAGE(kat.name, checker->checkPrivateKey(CKK_COMP_SIG, kat.parameterSet, fromBase64(kat.sk)));
	}

	// EC keys on another curve, also of the same size, and a point off the curve
	if (Composite::supportedSig(CKP_COMP_SIG_MLDSA65_ECDSA_P384_SHA512))
	{
		AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, CKP_COMP_SIG_MLDSA65_ECDSA_P384_SHA512);
		const ByteString& sk = privOf(kp)->getValue();
		CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_SIG, CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512, sk));
		CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_SIG, CKP_COMP_SIG_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512, sk));
		CPPUNIT_ASSERT(!checker->checkPublicKey(CKK_COMP_SIG, CKP_COMP_SIG_MLDSA65_ECDSA_P384_SHA512, flipLastBit(pubOf(kp)->getValue())));
		composite->recycleKeyPair(kp);
	}

	// RSA keys with another public exponent than 65537, with more than two
	// primes, or with a corrupted CRT coefficient of the same length
	AsymmetricKeyPair* kp = generate(composite, CKK_COMP_SIG, CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256);
	ByteString mldsaPub = pubOf(kp)->getValue().substr(0, Composite::mldsaPublicKeyLength(CKP_ML_DSA_44));
	ByteString seed = privOf(kp)->getValue().substr(0, Composite::MLDSA_SEED_LENGTH);
	ByteString rsaPub, rsaPriv;
	rsaKey(3, 2, rsaPub, rsaPriv);
	CPPUNIT_ASSERT(!checker->checkPublicKey(CKK_COMP_SIG, CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256, mldsaPub + rsaPub));
	CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_SIG, CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256, seed + rsaPriv));
	rsaKey(65537, 3, rsaPub, rsaPriv);
	CPPUNIT_ASSERT(checker->checkPublicKey(CKK_COMP_SIG, CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256, mldsaPub + rsaPub));
	CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_SIG, CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256, seed + rsaPriv));
	// The last byte of the RSAPrivateKey is the last byte of the CRT coefficient qInv
	CPPUNIT_ASSERT(!checker->checkPrivateKey(CKK_COMP_SIG, CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256, flipLastBit(privOf(kp)->getValue())));
	composite->recycleKeyPair(kp);
}

// CKA_PUBLIC_KEY_INFO is the SubjectPublicKeyInfo of the published certificates
void CompositeSigTests::testPublicKeyInfo()
{
	for (const CompositeSigKAT& kat : compositeSigKATs)
	{
		if (!Composite::supportedSig(kat.parameterSet)) continue;
		bool found = false;
		for (const CompositeSigSpkiKAT& spki : compositeSigSpkiKATs)
		{
			if (strcmp(spki.name, kat.name) != 0) continue;
			found = true;
			ByteString pk = fromBase64(kat.pk);
			CPPUNIT_ASSERT_MESSAGE(kat.name, Composite::publicKeyInfo(CKK_COMP_SIG, kat.parameterSet, pk) == ByteString(spki.header) + pk);
		}
		CPPUNIT_ASSERT_MESSAGE(kat.name, found);
	}

	// Unknown parameter sets and key types have none
	CPPUNIT_ASSERT(Composite::publicKeyInfo(CKK_COMP_SIG, 0x7fff, bytesOf("x")).size() == 0);
	CPPUNIT_ASSERT(Composite::publicKeyInfo(CKK_ML_DSA, CKP_COMP_SIG_MLDSA44_ED25519_SHA512, bytesOf("x")).size() == 0);
}

// Parameter sets whose traditional algorithm is not compiled in are refused
void CompositeSigTests::testUnsupportedParameterSets()
{
	for (unsigned long parameterSet = CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256; parameterSet <= CKP_COMP_SIG_MLDSA87_ECDSA_P521_SHA512; parameterSet++)
	{
		if (Composite::supportedSig(parameterSet))
			continue;

		CPPUNIT_ASSERT(Composite::findSig(parameterSet) == NULL);
		CompositeParameters p;
		p.setKeyType(CKK_COMP_SIG);
		p.setParameterSet(parameterSet);
		AsymmetricKeyPair* kp = NULL;
		CPPUNIT_ASSERT(!composite->generateKeyPair(&kp, &p));
		CPPUNIT_ASSERT(Composite::publicKeyInfo(CKK_COMP_SIG, parameterSet, bytesOf("x")).size() == 0);
	}

	// RSA sets are always available
	CPPUNIT_ASSERT(Composite::findSig(CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256) != NULL);
	CPPUNIT_ASSERT(Composite::findSig(CKP_COMP_SIG_MLDSA87_RSA4096_PSS_SHA512) != NULL);

	// Every set the build supports is in the table
	for (unsigned long parameterSet : allSigSets())
		CPPUNIT_ASSERT(Composite::findSig(parameterSet) != NULL);
}

// KEM operations are refused for signature keys and the wrong mechanism for signing
void CompositeSigTests::testKeyTypeIsEnforced()
{
	const ByteString message = bytesOf("message");

	AsymmetricKeyPair* sigKP = generate(composite, CKK_COMP_SIG, CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256);

	ByteString out;
	SymmetricKey* secret = NULL;
	CPPUNIT_ASSERT(!composite->encapsulate(sigKP->getPublicKey(), out, &secret, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
	CPPUNIT_ASSERT(!composite->decapsulate(sigKP->getPrivateKey(), out, &secret, CKK_GENERIC_SECRET, AsymMech::COMP_KEM));
	CPPUNIT_ASSERT(secret == NULL);

	// Wrong mechanism
	CPPUNIT_ASSERT(!composite->sign(sigKP->getPrivateKey(), message, out, AsymMech::MLDSA));
	CPPUNIT_ASSERT(!composite->verify(sigKP->getPublicKey(), message, out, AsymMech::MLDSA));

	composite->recycleKeyPair(sigKP);
}

// SEQUENCE with the given content
static ByteString derSequence(const ByteString& content)
{
	ByteString out;
	out += (unsigned char) 0x30;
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
	return out + content;
}

// The PKCS#8 encoding of the RFC 10073 private keys is the one of OpenSSL and decodes to
// the same key; anything but version 0, an OID without parameters and the key is refused
void CompositeSigTests::testSigPKCS8()
{
	for (const CompositeSigKAT& kat : compositeSigKATs)
	{
		if (!Composite::supportedSig(kat.parameterSet)) continue;
		ByteString sk = fromBase64(kat.sk);
		CompositePrivateKey key;
		key.setKeyType(CKK_COMP_SIG);
		key.setParameterSet(kat.parameterSet);
		key.setValue(sk);
		ByteString der = key.PKCS8Encode();
		CPPUNIT_ASSERT_MESSAGE(kat.name, der == opensslPrivateKeyInfo(Composite::findSig(kat.parameterSet)->oidArc, sk));

		CompositePrivateKey decoded;
		CPPUNIT_ASSERT_MESSAGE(kat.name, decoded.PKCS8Decode(der));
		CPPUNIT_ASSERT_EQUAL_MESSAGE(kat.name, (unsigned long)CKK_COMP_SIG, decoded.getKeyType());
		CPPUNIT_ASSERT_EQUAL_MESSAGE(kat.name, kat.parameterSet, decoded.getParameterSet());
		CPPUNIT_ASSERT_MESSAGE(kat.name, decoded.getValue() == sk);
	}

	// The RSA parameter sets are always available
	const CompositeSigKAT& kat = compositeSigKATs[0];
	CPPUNIT_ASSERT_EQUAL((unsigned long)CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256, kat.parameterSet);
	unsigned arc = Composite::findSig(kat.parameterSet)->oidArc;
	ByteString sk = fromBase64(kat.sk);
	ByteString der = opensslPrivateKeyInfo(arc, sk);
	size_t headerLength = (der[1] & 0x80) ? 2 + (der[1] & 0x7f) : 2;
	CompositePrivateKey decoded;

	CPPUNIT_ASSERT(!decoded.PKCS8Decode(ByteString()));
	CPPUNIT_ASSERT(!decoded.PKCS8Decode(der.substr(0, der.size() - 1)));
	ByteString trailing = der;
	trailing += (unsigned char) 0x00;
	CPPUNIT_ASSERT(!decoded.PKCS8Decode(trailing));

	// Up to 7 zero bytes of CKM_AES_KEY_WRAP padding are accepted only when asked for
	unsigned long keyType = 0, parameterSet = 0;
	ByteString value;
	ByteString padded = der;
	for (size_t i = 0; i < 7; i++)
		padded += (unsigned char) 0x00;
	CPPUNIT_ASSERT(!Composite::parsePrivateKeyInfo(padded, keyType, parameterSet, value));
	CPPUNIT_ASSERT(Composite::parsePrivateKeyInfo(padded, keyType, parameterSet, value, true));
	CPPUNIT_ASSERT(keyType == CKK_COMP_SIG && parameterSet == kat.parameterSet && value == sk);
	ByteString tooLong = padded;
	tooLong += (unsigned char) 0x00;
	CPPUNIT_ASSERT(!Composite::parsePrivateKeyInfo(tooLong, keyType, parameterSet, value, true));
	ByteString nonZero = der;
	nonZero += (unsigned char) 0x01;
	CPPUNIT_ASSERT(!Composite::parsePrivateKeyInfo(nonZero, keyType, parameterSet, value, true));

	ByteString version1 = der;
	version1[headerLength + 2] = 0x01;
	CPPUNIT_ASSERT(!decoded.PKCS8Decode(version1));
	// Empty attributes [0] after the key
	ByteString attributes = der.substr(headerLength);
	attributes += (unsigned char) 0xa0;
	attributes += (unsigned char) 0x00;
	CPPUNIT_ASSERT(!decoded.PKCS8Decode(derSequence(attributes)));
	CPPUNIT_ASSERT(!decoded.PKCS8Decode(opensslPrivateKeyInfo(arc, sk, V_ASN1_NULL)));
	// 36 and 67 are next to the composite arcs
	CPPUNIT_ASSERT(!decoded.PKCS8Decode(opensslPrivateKeyInfo(36, sk)));
	CPPUNIT_ASSERT(!decoded.PKCS8Decode(opensslPrivateKeyInfo(67, sk)));

	// Unknown parameter sets and key types have no encoding
	CompositePrivateKey unknown;
	unknown.setKeyType(CKK_COMP_SIG);
	unknown.setParameterSet(0x7fff);
	unknown.setValue(sk);
	CPPUNIT_ASSERT(unknown.PKCS8Encode().size() == 0);
	unknown.setKeyType(CKK_ML_DSA);
	unknown.setParameterSet(kat.parameterSet);
	CPPUNIT_ASSERT(unknown.PKCS8Encode().size() == 0);
}
#endif
