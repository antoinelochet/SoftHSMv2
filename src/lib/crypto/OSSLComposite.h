/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 OSSLComposite.h

 OpenSSL composite ML-DSA signature and composite ML-KEM implementation
 (PKCS#11 3.3 draft CKM_COMP_SIG, CKM_COMP_SIG_EXTERNAL_HASH, CKM_COMP_KEM)
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLCOMPOSITE_H
#define _SOFTHSM_V2_OSSLCOMPOSITE_H

#include "config.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include "CompositeAlgorithm.h"
#include <openssl/evp.h>

class OSSLComposite : public CompositeAlgorithm
{
public:
	OSSLComposite();
	virtual ~OSSLComposite();

	// Validation of imported keys
	virtual bool checkPublicKey(unsigned long keyType, unsigned long parameterSet, const ByteString& value);
	virtual bool checkPrivateKey(unsigned long keyType, unsigned long parameterSet, const ByteString& value);
	virtual bool derivePublicKey(unsigned long keyType, unsigned long parameterSet, const ByteString& privateValue, ByteString& publicValue);

	// Signing functions
	virtual bool sign(PrivateKey* privateKey, const ByteString& dataToSign, ByteString& signature, const AsymMech::Type mechanism, const MechanismParam* mechanismParam = NULL);
	virtual bool signInit(PrivateKey* privateKey, const AsymMech::Type mechanism, const MechanismParam* mechanismParam = NULL);
	virtual bool signUpdate(const ByteString& dataToSign);
	virtual bool signFinal(ByteString& signature);

	// Verification functions
	virtual bool verify(PublicKey* publicKey, const ByteString& originalData, const ByteString& signature, const AsymMech::Type mechanism, const MechanismParam* mechanismParam = NULL);
	virtual bool verifyInit(PublicKey* publicKey, const AsymMech::Type mechanism, const MechanismParam* mechanismParam = NULL);
	virtual bool verifyUpdate(const ByteString& originalData);
	virtual bool verifyFinal(const ByteString& signature);

	// Encryption and decryption are not supported
	virtual bool encrypt(PublicKey* publicKey, const ByteString& data, ByteString& encryptedData, const AsymMech::Type padding, const MechanismParam* mechanismParam = NULL);
	virtual bool decrypt(PrivateKey* privateKey, const ByteString& encryptedData, ByteString& data, const AsymMech::Type padding, const MechanismParam* mechanismParam = NULL);

	// Key encapsulation
	virtual bool encapsulate(PublicKey* publicKey, ByteString& cipherText, SymmetricKey** secretKey, CK_KEY_TYPE keyType, const AsymMech::Type mechanism);
	virtual bool decapsulate(PrivateKey* privateKey, const ByteString& cipherText, SymmetricKey** secretKey, CK_KEY_TYPE keyType, const AsymMech::Type mechanism);

	// Key factory
	virtual bool generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* rng = NULL);
	virtual unsigned long getMinKeySize();
	virtual unsigned long getMaxKeySize();
	virtual bool reconstructKeyPair(AsymmetricKeyPair** ppKeyPair, ByteString& serialisedData);
	virtual bool reconstructPublicKey(PublicKey** ppPublicKey, ByteString& serialisedData);
	virtual bool reconstructPrivateKey(PrivateKey** ppPrivateKey, ByteString& serialisedData);
	virtual bool reconstructParameters(AsymmetricParameters** ppParams, ByteString& serialisedData);
	virtual PublicKey* newPublicKey();
	virtual PrivateKey* newPrivateKey();
	virtual AsymmetricParameters* newParameters();

private:
	// State of a multi-part operation: PH(M) is computed incrementally
	EVP_MD_CTX* prehashCtx;
	unsigned long prehashParameterSet;
	ByteString context;
	Hedge::Type hedge;

	void resetOperation();
	bool startOperation(unsigned long keyType, unsigned long parameterSet, const MechanismParam* mechanismParam);
	bool finishPrehash(ByteString& prehash);
};

#endif
#endif // !_SOFTHSM_V2_OSSLCOMPOSITE_H
