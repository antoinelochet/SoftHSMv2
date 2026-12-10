/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeSupport.h

 Which composite parameter sets this build supports. A parameter set needs
 the traditional algorithm of its component from the crypto backend; one whose
 algorithm is not compiled in is not offered: Composite::findSig() and
 Composite::findKem() return NULL for it.
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITESUPPORT_H
#define _SOFTHSM_V2_COMPOSITESUPPORT_H

#include "config.h"

#ifdef WITH_COMPOSITE
#include "cryptoki.h"

namespace Composite
{
	// Traditional algorithms of the crypto backend. RSA is always available.
#ifdef WITH_ECC
	static const bool hasEC = true;		// ECDSA and ECDH, NIST and Brainpool curves
#else
	static const bool hasEC = false;
#endif
#ifdef WITH_EDDSA
	static const bool hasEd25519 = true;
	static const bool hasEd448 = true;
#else
	static const bool hasEd25519 = false;
	static const bool hasEd448 = false;
#endif
	// X25519 and X448 are detected separately by configure and CMake
#ifdef WITH_X25519
	static const bool hasX25519 = true;
#else
	static const bool hasX25519 = false;
#endif
#ifdef WITH_X448
	static const bool hasX448 = true;
#else
	static const bool hasX448 = false;
#endif

	inline bool supportedSig(unsigned long parameterSet)
	{
		switch (parameterSet)
		{
			case CKP_COMP_SIG_MLDSA44_RSA2048_PSS_SHA256:
			case CKP_COMP_SIG_MLDSA44_RSA2048_PKCS15_SHA256:
			case CKP_COMP_SIG_MLDSA65_RSA3072_PSS_SHA512:
			case CKP_COMP_SIG_MLDSA65_RSA3072_PKCS15_SHA512:
			case CKP_COMP_SIG_MLDSA65_RSA4096_PSS_SHA512:
			case CKP_COMP_SIG_MLDSA65_RSA4096_PKCS15_SHA512:
			case CKP_COMP_SIG_MLDSA87_RSA3072_PSS_SHA512:
			case CKP_COMP_SIG_MLDSA87_RSA4096_PSS_SHA512:
				return true;
			case CKP_COMP_SIG_MLDSA44_ECDSA_P256_SHA256:
			case CKP_COMP_SIG_MLDSA65_ECDSA_P256_SHA512:
			case CKP_COMP_SIG_MLDSA65_ECDSA_P384_SHA512:
			case CKP_COMP_SIG_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512:
			case CKP_COMP_SIG_MLDSA87_ECDSA_P384_SHA512:
			case CKP_COMP_SIG_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512:
			case CKP_COMP_SIG_MLDSA87_ECDSA_P521_SHA512:
				return hasEC;
			case CKP_COMP_SIG_MLDSA44_ED25519_SHA512:
			case CKP_COMP_SIG_MLDSA65_ED25519_SHA512:
				return hasEd25519;
			case CKP_COMP_SIG_MLDSA87_ED448_SHAKE256:
				return hasEd448;
		}
		return false;
	}

	inline bool supportedKem(unsigned long parameterSet)
	{
		switch (parameterSet)
		{
			case CKP_COMP_KEM_MLKEM768_RSA2048:
			case CKP_COMP_KEM_MLKEM768_RSA3072:
			case CKP_COMP_KEM_MLKEM768_RSA4096:
			case CKP_COMP_KEM_MLKEM1024_RSA3072:
				return true;
			case CKP_COMP_KEM_MLKEM768_ECDH_P256:
			case CKP_COMP_KEM_MLKEM768_ECDH_P384:
			case CKP_COMP_KEM_MLKEM768_ECDH_BRAINPOOLP256R1:
			case CKP_COMP_KEM_MLKEM1024_ECDH_P384:
			case CKP_COMP_KEM_MLKEM1024_ECDH_BRAINPOOLP384R1:
			case CKP_COMP_KEM_MLKEM1024_ECDH_P521:
				return hasEC;
			case CKP_COMP_KEM_MLKEM768_X25519:
				return hasX25519;
			case CKP_COMP_KEM_MLKEM1024_X448:
				return hasX448;
		}
		return false;
	}
}

#endif // WITH_COMPOSITE
#endif // !_SOFTHSM_V2_COMPOSITESUPPORT_H
