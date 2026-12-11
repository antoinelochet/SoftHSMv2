/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeAlgorithm.h

 Interface of the composite signature and KEM algorithms of a crypto backend.
 The crypto factory returns an implementation for AsymAlgo::COMPOSITE.
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITEALGORITHM_H
#define _SOFTHSM_V2_COMPOSITEALGORITHM_H

#include "config.h"

#ifdef WITH_COMPOSITE
#include "AsymmetricAlgorithm.h"
#include "ByteString.h"

class CompositeAlgorithm : public AsymmetricAlgorithm
{
public:
	// Check the CKA_VALUE of an imported key: both components must be valid
	// keys of the parameter set, in the encodings of the composite
	// specifications. keyType is CKK_COMP_SIG or CKK_COMP_KEM.
	virtual bool checkPublicKey(unsigned long keyType, unsigned long parameterSet, const ByteString& value) = 0;
	virtual bool checkPrivateKey(unsigned long keyType, unsigned long parameterSet, const ByteString& value) = 0;

	// Public key (CKA_VALUE of the public key) of a private key value; false if it is
	// not a valid private key of the parameter set
	virtual bool derivePublicKey(unsigned long keyType, unsigned long parameterSet, const ByteString& privateValue, ByteString& publicValue) = 0;
};

#endif // WITH_COMPOSITE
#endif // !_SOFTHSM_V2_COMPOSITEALGORITHM_H
