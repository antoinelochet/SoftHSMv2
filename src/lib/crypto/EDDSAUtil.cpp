/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 EDDSAUtil.cpp

 EdDSA convenience functions
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "EDDSAUtil.h"
#include "log.h"
#include <string.h>
#ifdef WITH_OPENSSL
#include <openssl/opensslv.h>
#endif

// Maximum context data length allowed by CK_EDDSA_PARAMS
static const CK_ULONG maxEddsaContextDataLen = 255;

/*static*/ EDDSAUtil::CurveFamily EDDSAUtil::getCurveFamily(const ByteString& ecParams)
{
	// id-X25519, id-X448, id-Ed25519, id-Ed448: 1.3.101.{110,111,112,113}
	static const unsigned char oidPrefix[] = { 0x06, 0x03, 0x2b, 0x65 };
	// curve25519, curve448, edwards25519, edwards448 as PrintableString
	static const char* const montgomeryNames[] = { "curve25519", "curve448" };
	static const char* const edwardsNames[] = { "edwards25519", "edwards448" };

	const unsigned char* der = ecParams.const_byte_str();
	size_t len = ecParams.size();

	if (len == sizeof(oidPrefix) + 1 && memcmp(der, oidPrefix, sizeof(oidPrefix)) == 0)
	{
		switch (der[sizeof(oidPrefix)])
		{
			case 0x6e:
			case 0x6f:
				return Montgomery;
			case 0x70:
			case 0x71:
				return Edwards;
			default:
				return UnknownCurve;
		}
	}

	// PrintableString with a short form length
	if (len >= 2 && der[0] == 0x13 && der[1] == len - 2)
	{
		for (size_t i = 0; i < sizeof(montgomeryNames) / sizeof(montgomeryNames[0]); i++)
		{
			if (strlen(montgomeryNames[i]) == len - 2 && memcmp(der + 2, montgomeryNames[i], len - 2) == 0)
				return Montgomery;
		}
		for (size_t i = 0; i < sizeof(edwardsNames) / sizeof(edwardsNames[0]); i++)
		{
			if (strlen(edwardsNames[i]) == len - 2 && memcmp(der + 2, edwardsNames[i], len - 2) == 0)
				return Edwards;
		}
	}

	return UnknownCurve;
}

/*static*/ CK_RV EDDSAUtil::getEddsaParam(CK_MECHANISM_PTR pMechanism, EDDSAMechanismParam& eddsaParam, MechanismParam** mechanismParam)
{
	if (pMechanism->pParameter == NULL_PTR)
	{
		if (pMechanism->ulParameterLen != 0)
		{
			ERROR_MSG("EDDSA: No parameters supplied but ulParameterLen is %lu", (unsigned long) pMechanism->ulParameterLen);
			return CKR_MECHANISM_PARAM_INVALID;
		}

		// No parameters means the pure variant without context data
		return CKR_OK;
	}

	if (pMechanism->ulParameterLen != sizeof(CK_EDDSA_PARAMS))
	{
		ERROR_MSG("EDDSA: ulParameterLen is %lu, expected %lu", (unsigned long) pMechanism->ulParameterLen, (unsigned long) sizeof(CK_EDDSA_PARAMS));
		return CKR_MECHANISM_PARAM_INVALID;
	}

	CK_EDDSA_PARAMS* ckEddsaParams = (CK_EDDSA_PARAMS*) pMechanism->pParameter;

	if (ckEddsaParams->ulContextDataLen > maxEddsaContextDataLen)
	{
		ERROR_MSG("EDDSA: ulContextDataLen is %lu, maximum is %lu", (unsigned long) ckEddsaParams->ulContextDataLen, (unsigned long) maxEddsaContextDataLen);
		return CKR_MECHANISM_PARAM_INVALID;
	}

	if (ckEddsaParams->ulContextDataLen > 0 && ckEddsaParams->pContextData == NULL_PTR)
	{
		ERROR_MSG("EDDSA: ulContextDataLen is %lu but pContextData is NULL", (unsigned long) ckEddsaParams->ulContextDataLen);
		return CKR_MECHANISM_PARAM_INVALID;
	}

#if (defined(WITH_OPENSSL) && OPENSSL_VERSION_NUMBER < 0x30200000L)
	if (ckEddsaParams->phFlag != CK_FALSE || ckEddsaParams->ulContextDataLen > 0)
	{
		ERROR_MSG("EDDSA: Pre-hash and context data are not supported in OpenSSL < 3.2");
		return CKR_MECHANISM_PARAM_INVALID;
	}
#endif
#ifdef WITH_BOTAN
	if (ckEddsaParams->ulContextDataLen > 0)
	{
		ERROR_MSG("EDDSA: Context data is not supported in the Botan 2 EDDSA implementation");
		return CKR_MECHANISM_PARAM_INVALID;
	}
#endif

	eddsaParam.prehash = (ckEddsaParams->phFlag != CK_FALSE);
	if (ckEddsaParams->ulContextDataLen > 0)
	{
		eddsaParam.contextData = ByteString(ckEddsaParams->pContextData, ckEddsaParams->ulContextDataLen);
	}

	DEBUG_MSG("EDDSA: preHash=%s, contextDataLen=%lu", eddsaParam.prehash ? "true" : "false", (unsigned long) eddsaParam.contextData.size());

	*mechanismParam = &eddsaParam;

	return CKR_OK;
}
#endif
