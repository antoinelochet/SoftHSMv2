/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeKeyPair.h

 Composite key pair
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITEKEYPAIR_H
#define _SOFTHSM_V2_COMPOSITEKEYPAIR_H

#include "config.h"
#include "CompositeParameters.h"
#ifdef WITH_COMPOSITE
#include "AsymmetricKeyPair.h"
#include "CompositePublicKey.h"
#include "CompositePrivateKey.h"

class CompositeKeyPair : public AsymmetricKeyPair
{
public:
	virtual PublicKey* getPublicKey() { return &pubKey; }
	virtual const PublicKey* getConstPublicKey() const { return &pubKey; }

	virtual PrivateKey* getPrivateKey() { return &privKey; }
	virtual const PrivateKey* getConstPrivateKey() const { return &privKey; }

private:
	CompositePublicKey pubKey;
	CompositePrivateKey privKey;
};

#endif
#endif // !_SOFTHSM_V2_COMPOSITEKEYPAIR_H
