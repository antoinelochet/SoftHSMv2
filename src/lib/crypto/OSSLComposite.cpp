/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 OSSLComposite.cpp

 OpenSSL composite ML-DSA signature and composite ML-KEM implementation.
 Signatures follow RFC 10073, KEMs follow draft-ietf-lamps-pq-composite-kem.
 The components are driven through the EVP interface directly.
 *****************************************************************************/

#include "config.h"
#include "OSSLComposite.h"
#ifdef WITH_COMPOSITE
#include "log.h"
#include "AESKey.h"
#include "CompositeKeyPair.h"
#include "CompositeParameters.h"
#include "MLDSAMechanismParam.h"
#include "OSSLUtil.h"
#include "cryptoki.h"
#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

using namespace Composite;

namespace
{
	// Owner of an OpenSSL object
	template <typename T, void (*Free)(T*)>
	class Own
	{
	public:
		Own(T* in = NULL) : p(in) { }
		~Own() { if (p != NULL) Free(p); }
		T* get() const { return p; }
		bool operator!() const { return p == NULL; }
	private:
		Own(const Own&);
		Own& operator=(const Own&);
		T* p;
	};

	typedef Own<EVP_PKEY, EVP_PKEY_free> PKey;
	typedef Own<EVP_PKEY_CTX, EVP_PKEY_CTX_free> PCtx;
	typedef Own<EVP_MD_CTX, EVP_MD_CTX_free> MdCtx;
	typedef Own<EVP_SIGNATURE, EVP_SIGNATURE_free> SigAlg;

	// "CompositeAlgorithmSignatures2025", RFC 10073 section 2.2
	const unsigned char sigPrefix[] =
	{
		0x43, 0x6F, 0x6D, 0x70, 0x6F, 0x73, 0x69, 0x74, 0x65, 0x41, 0x6C, 0x67, 0x6F, 0x72, 0x69, 0x74,
		0x68, 0x6D, 0x53, 0x69, 0x67, 0x6E, 0x61, 0x74, 0x75, 0x72, 0x65, 0x73, 0x32, 0x30, 0x32, 0x35
	};

	// Length of the shared secret of a composite KEM and of the RSA-OAEP transported secret
	const size_t kemSecretLength = 32;

	/*************************************************************************
	 Traditional components
	 *************************************************************************/

	bool isRSA(Trad trad)
	{
		return trad == RSA_PSS || trad == RSA_PKCS15 || trad == RSA_OAEP;
	}

	bool isEC(Trad trad)
	{
		return trad == ECDSA || trad == ECDH;
	}

	int tradEvpType(Trad trad)
	{
		switch (trad)
		{
			case RSA_PSS:
			case RSA_PKCS15:
			case RSA_OAEP:
				return EVP_PKEY_RSA;
			case ECDSA:
			case ECDH:
				return EVP_PKEY_EC;
			case ED25519:
				return EVP_PKEY_ED25519;
			case ED448:
				return EVP_PKEY_ED448;
			case X25519:
				return EVP_PKEY_X25519;
			case X448:
				return EVP_PKEY_X448;
		}
		return 0;
	}

	int curveNid(const char* name)
	{
		int nid = OBJ_sn2nid(name);
		if (nid == NID_undef) nid = EC_curve_nist2nid(name);
		return nid;
	}

	// Generate a traditional key pair in the encodings required by the composite specifications
	void derLength(ByteString& out, size_t len)
	{
		if (len < 128)
		{
			out += (unsigned char)len;
		}
		else if (len < 256)
		{
			out += (unsigned char)0x81;
			out += (unsigned char)len;
		}
		else
		{
			out += (unsigned char)0x82;
			out += (unsigned char)(len >> 8);
			out += (unsigned char)(len & 0xFF);
		}
	}

	ByteString derElement(unsigned char tag, const ByteString& content)
	{
		ByteString out;
		out += tag;
		derLength(out, content.size());
		out += content;
		return out;
	}

	// ECPrivateKey (RFC 5915) with the named curve and without the public key
	bool encodeECPrivateKey(EVP_PKEY* pkey, const Curve* curve, ByteString& out)
	{
		BIGNUM* d = NULL;
		if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &d))
			return false;

		size_t n = curve->fieldLength;
		ByteString scalar;
		scalar.resize(n);
		int written = BN_bn2binpad(d, scalar.byte_str(), (int)n);
		BN_clear_free(d);
		if (written != (int)n)
			return false;

		ASN1_OBJECT* obj = OBJ_nid2obj(curveNid(curve->name));
		if (obj == NULL)
			return false;
		int oidLen = i2d_ASN1_OBJECT(obj, NULL);
		if (oidLen <= 0)
			return false;
		ByteString oid;
		oid.resize(oidLen);
		unsigned char* p = oid.byte_str();
		i2d_ASN1_OBJECT(obj, &p);

		ByteString body = derElement(0x02, ByteString("01"));
		body += derElement(0x04, scalar);
		body += derElement(0xA0, oid);
		out = derElement(0x30, body);
		return true;
	}

	bool encodePublicKey(EVP_PKEY* pkey, Trad trad, ByteString& out)
	{
		if (isRSA(trad))
		{
			// RSAPublicKey
			int len = i2d_PublicKey(pkey, NULL);
			if (len <= 0) return false;
			out.resize(len);
			unsigned char* p = out.byte_str();
			return i2d_PublicKey(pkey, &p) == len;
		}

		size_t len = 0;
		if (isEC(trad))
		{
			// Uncompressed point
			if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len) || len == 0)
				return false;
			out.resize(len);
			return EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, out.byte_str(), len, &len) != 0;
		}

		if (!EVP_PKEY_get_raw_public_key(pkey, NULL, &len) || len == 0)
			return false;
		out.resize(len);
		return EVP_PKEY_get_raw_public_key(pkey, out.byte_str(), &len) != 0;
	}

	// Private key in the encoding of the composite specifications: RSAPrivateKey
	// version 0, ECPrivateKey without the public key, raw Ed25519, Ed448, X25519, X448
	bool encodePrivateKey(EVP_PKEY* pkey, Trad trad, const Curve* curve, ByteString& out)
	{
		if (isRSA(trad))
		{
			int len = i2d_PrivateKey(pkey, NULL);
			if (len <= 0) return false;
			out.resize(len);
			unsigned char* p = out.byte_str();
			return i2d_PrivateKey(pkey, &p) == len;
		}
		if (isEC(trad))
			return encodeECPrivateKey(pkey, curve, out);

		size_t len = 0;
		if (!EVP_PKEY_get_raw_private_key(pkey, NULL, &len) || len == 0)
			return false;
		out.resize(len);
		return EVP_PKEY_get_raw_private_key(pkey, out.byte_str(), &len) != 0;
	}

	// RFC 10073 allows to support only the RSA public exponent 65537
	bool hasExponent65537(EVP_PKEY* pkey)
	{
		BIGNUM* e = NULL;
		if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e))
			return false;
		bool ok = BN_is_word(e, 65537) != 0;
		BN_free(e);
		return ok;
	}

	// A composite RSA private key has two primes (RSAPrivateKey version 0) and
	// consistent components: n = pq, d, and the CRT values
	bool isConsistentRsaPrivateKey(EVP_PKEY* pkey)
	{
		ERR_set_mark();
		BIGNUM* factor3 = NULL;
		bool multiPrime = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR3, &factor3) != 0;
		BN_free(factor3);
		ERR_pop_to_mark();
		if (multiPrime)
			return false;

		PCtx ctx(EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
		return ctx.get() != NULL && EVP_PKEY_pairwise_check(ctx.get()) == 1;
	}

	// Key pair generation of the traditional component
	bool tradKeyGen(Trad trad, unsigned rsaBits, const Curve* curve, ByteString& pub, ByteString& priv)
	{
		EVP_PKEY* raw = NULL;
		switch (trad)
		{
			case RSA_PSS:
			case RSA_PKCS15:
			case RSA_OAEP:
				raw = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)rsaBits);
				break;
			case ECDSA:
			case ECDH:
				raw = EVP_PKEY_Q_keygen(NULL, NULL, "EC", curve->name);
				break;
			case ED25519:
				raw = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
				break;
			case ED448:
				raw = EVP_PKEY_Q_keygen(NULL, NULL, "ED448");
				break;
			case X25519:
				raw = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
				break;
			case X448:
				raw = EVP_PKEY_Q_keygen(NULL, NULL, "X448");
				break;
		}
		PKey pkey(raw);
		if (!pkey)
		{
			ERROR_MSG("Traditional key generation failed (0x%08lX)", ERR_get_error());
			return false;
		}

		return encodePublicKey(pkey.get(), trad, pub) && encodePrivateKey(pkey.get(), trad, curve, priv);
	}

	// Load the traditional private key. The caller owns the result.
	EVP_PKEY* tradLoadPrivate(Trad trad, unsigned rsaBits, const Curve* curve, const ByteString& value)
	{
		const unsigned char* p = value.const_byte_str();
		EVP_PKEY* pkey = NULL;

		if (isRSA(trad) || isEC(trad))
		{
			pkey = d2i_PrivateKey(tradEvpType(trad), NULL, &p, (long)value.size());
			if (pkey == NULL || p != value.const_byte_str() + value.size())
			{
				EVP_PKEY_free(pkey);
				return NULL;
			}
			if (isRSA(trad) && (EVP_PKEY_get_bits(pkey) != (int)rsaBits || !hasExponent65537(pkey)))
			{
				EVP_PKEY_free(pkey);
				return NULL;
			}
			if (isEC(trad))
			{
				char name[80];
				size_t nameLen = 0;
				if (!EVP_PKEY_get_group_name(pkey, name, sizeof(name), &nameLen) || curveNid(name) != curveNid(curve->name))
				{
					EVP_PKEY_free(pkey);
					return NULL;
				}
			}
			return pkey;
		}

		return EVP_PKEY_new_raw_private_key(tradEvpType(trad), NULL, value.const_byte_str(), value.size());
	}

	// Load the traditional public key. The caller owns the result.
	EVP_PKEY* tradLoadPublic(Trad trad, unsigned rsaBits, const Curve* curve, const ByteString& value)
	{
		if (value.size() == 0) return NULL;

		if (isRSA(trad))
		{
			const unsigned char* p = value.const_byte_str();
			EVP_PKEY* pkey = d2i_PublicKey(EVP_PKEY_RSA, NULL, &p, (long)value.size());
			if (pkey == NULL || p != value.const_byte_str() + value.size() ||
			    EVP_PKEY_get_bits(pkey) != (int)rsaBits || !hasExponent65537(pkey))
			{
				EVP_PKEY_free(pkey);
				return NULL;
			}
			return pkey;
		}

		if (isEC(trad))
		{
			// Uncompressed points only
			if (value.const_byte_str()[0] != 0x04) return NULL;

			OSSL_PARAM params[3];
			params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char*)curve->name, 0);
			params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void*)value.const_byte_str(), value.size());
			params[2] = OSSL_PARAM_construct_end();

			PCtx ctx(EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL));
			if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0)
				return NULL;
			EVP_PKEY* pkey = NULL;
			if (EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
				return NULL;
			return pkey;
		}

		return EVP_PKEY_new_raw_public_key(tradEvpType(trad), NULL, value.const_byte_str(), value.size());
	}

	// Hash of the traditional signature
	const EVP_MD* tradSignatureHash(const SigSet* set)
	{
		switch (set->trad)
		{
			case RSA_PSS:
			case RSA_PKCS15:
				return set->rsaBits == 4096 ? EVP_sha384() : EVP_sha256();
			case ECDSA:
				switch (set->curve->fieldLength)
				{
					case 32: return EVP_sha256();
					case 48: return EVP_sha384();
					default: return EVP_sha512();
				}
			default:
				return NULL;
		}
	}

	bool tradSign(const SigSet* set, EVP_PKEY* pkey, const ByteString& message, ByteString& signature)
	{
		const EVP_MD* md = tradSignatureHash(set);
		MdCtx ctx(EVP_MD_CTX_new());
		EVP_PKEY_CTX* pctx = NULL;
		if (!ctx || EVP_DigestSignInit(ctx.get(), &pctx, md, NULL, pkey) <= 0)
			return false;

		if (set->trad == RSA_PSS)
		{
			if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
			    EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, EVP_MD_get_size(md)) <= 0 ||
			    EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) <= 0)
				return false;
		}
		else if (set->trad == RSA_PKCS15)
		{
			if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0)
				return false;
		}

		size_t len = 0;
		if (EVP_DigestSign(ctx.get(), NULL, &len, message.const_byte_str(), message.size()) <= 0)
			return false;
		signature.resize(len);
		if (EVP_DigestSign(ctx.get(), signature.byte_str(), &len, message.const_byte_str(), message.size()) <= 0)
			return false;
		signature.resize(len);
		return true;
	}

	bool tradVerify(const SigSet* set, EVP_PKEY* pkey, const ByteString& message, const ByteString& signature)
	{
		const EVP_MD* md = tradSignatureHash(set);
		MdCtx ctx(EVP_MD_CTX_new());
		EVP_PKEY_CTX* pctx = NULL;
		if (!ctx || EVP_DigestVerifyInit(ctx.get(), &pctx, md, NULL, pkey) <= 0)
			return false;

		if (set->trad == RSA_PSS)
		{
			if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
			    EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, EVP_MD_get_size(md)) <= 0 ||
			    EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) <= 0)
				return false;
		}
		else if (set->trad == RSA_PKCS15)
		{
			if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0)
				return false;
		}

		return EVP_DigestVerify(ctx.get(), signature.const_byte_str(), signature.size(), message.const_byte_str(), message.size()) == 1;
	}

	// RSA-OAEP with SHA-256, MGF1-SHA-256 and the empty label
	bool rsaOaepInit(EVP_PKEY_CTX* ctx)
	{
		return EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
		       EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) > 0 &&
		       EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) > 0;
	}

	bool deriveSecret(EVP_PKEY* own, EVP_PKEY* peer, ByteString& secret)
	{
		PCtx ctx(EVP_PKEY_CTX_new_from_pkey(NULL, own, NULL));
		if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 || EVP_PKEY_derive_set_peer(ctx.get(), peer) <= 0)
			return false;
		size_t len = 0;
		if (EVP_PKEY_derive(ctx.get(), NULL, &len) <= 0 || len == 0)
			return false;
		secret.resize(len);
		if (EVP_PKEY_derive(ctx.get(), secret.byte_str(), &len) <= 0)
			return false;
		secret.resize(len);
		return true;
	}

	/*************************************************************************
	 ML-DSA and ML-KEM components
	 *************************************************************************/

	// Key from a seed: ML-DSA 32 bytes, ML-KEM 64 bytes
	EVP_PKEY* mlKeyFromSeed(const char* name, const ByteString& seed)
	{
		OSSL_PARAM params[2];
		params[0] = OSSL_PARAM_construct_octet_string("seed", (void*)seed.const_byte_str(), seed.size());
		params[1] = OSSL_PARAM_construct_end();

		PCtx ctx(EVP_PKEY_CTX_new_from_name(NULL, name, NULL));
		if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0)
			return NULL;
		EVP_PKEY* pkey = NULL;
		if (EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
			return NULL;
		return pkey;
	}

	EVP_PKEY* mlKeyFromPublic(const char* name, const ByteString& pub)
	{
		OSSL_PARAM params[2];
		params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void*)pub.const_byte_str(), pub.size());
		params[1] = OSSL_PARAM_construct_end();

		PCtx ctx(EVP_PKEY_CTX_new_from_name(NULL, name, NULL));
		if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0)
			return NULL;
		EVP_PKEY* pkey = NULL;
		if (EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
			return NULL;
		return pkey;
	}

	// Public key of an ML-DSA or ML-KEM key
	bool mlPublicKey(EVP_PKEY* pkey, ByteString& pub)
	{
		size_t len = 0;
		if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len) || len == 0)
			return false;
		pub.resize(len);
		return EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pub.byte_str(), len, &len) != 0;
	}

	// Generate a component key pair from a fresh random seed
	bool mlKeyGen(const char* name, size_t seedLength, ByteString& seed, ByteString& pub)
	{
		seed.resize(seedLength);
		if (RAND_bytes(seed.byte_str(), (int)seedLength) != 1)
			return false;

		PKey pkey(mlKeyFromSeed(name, seed));
		if (!pkey)
		{
			ERROR_MSG("Component key generation from seed failed (0x%08lX)", ERR_get_error());
			return false;
		}
		return mlPublicKey(pkey.get(), pub);
	}

	// ML-DSA signature of M' with the label of the composite as the ML-DSA context
	bool mldsaSign(const SigSet* set, const ByteString& seed, Hedge::Type hedge, const ByteString& message, ByteString& signature)
	{
		const char* name = OSSL::mldsaParameterSet2Name(set->mldsaSet);
		if (name == NULL) return false;

		PKey pkey(mlKeyFromSeed(name, seed));
		if (!pkey) return false;

		int deterministic = 1;
		int randomised = 0;
		OSSL_PARAM params[3], *p = params;
		*p++ = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void*)set->label, strlen(set->label));
		switch (hedge)
		{
			case Hedge::DETERMINISTIC_REQUIRED:
				*p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
				break;
			case Hedge::HEDGE_REQUIRED:
				*p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &randomised);
				break;
			default:
				break;
		}
		*p = OSSL_PARAM_construct_end();

		PCtx ctx(EVP_PKEY_CTX_new_from_pkey(NULL, pkey.get(), NULL));
		SigAlg alg(EVP_SIGNATURE_fetch(NULL, name, NULL));
		if (!ctx || !alg || EVP_PKEY_sign_message_init(ctx.get(), alg.get(), params) <= 0)
			return false;

		size_t len = 0;
		if (EVP_PKEY_sign(ctx.get(), NULL, &len, message.const_byte_str(), message.size()) <= 0)
			return false;
		signature.resize(len);
		if (EVP_PKEY_sign(ctx.get(), signature.byte_str(), &len, message.const_byte_str(), message.size()) <= 0)
			return false;
		signature.resize(len);
		return true;
	}

	bool mldsaVerify(const SigSet* set, const ByteString& pub, const ByteString& message, const ByteString& signature)
	{
		const char* name = OSSL::mldsaParameterSet2Name(set->mldsaSet);
		if (name == NULL) return false;

		PKey pkey(mlKeyFromPublic(name, pub));
		if (!pkey) return false;

		OSSL_PARAM params[2];
		params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void*)set->label, strlen(set->label));
		params[1] = OSSL_PARAM_construct_end();

		PCtx ctx(EVP_PKEY_CTX_new_from_pkey(NULL, pkey.get(), NULL));
		SigAlg alg(EVP_SIGNATURE_fetch(NULL, name, NULL));
		if (!ctx || !alg || EVP_PKEY_verify_message_init(ctx.get(), alg.get(), params) <= 0)
			return false;

		return EVP_PKEY_verify(ctx.get(), signature.const_byte_str(), signature.size(), message.const_byte_str(), message.size()) == 1;
	}

	/*************************************************************************
	 Composite signatures
	 *************************************************************************/

	const EVP_MD* prehashMd(const SigSet* set)
	{
		if (strcmp(set->prehash, "SHA256") == 0) return EVP_sha256();
		if (strcmp(set->prehash, "SHA512") == 0) return EVP_sha512();
		return EVP_shake256();
	}

	// M' = Prefix || Label || len(ctx) || ctx || PH(M)
	ByteString messageRepresentative(const SigSet* set, const ByteString& ctx, const ByteString& prehash)
	{
		ByteString m(sigPrefix, sizeof(sigPrefix));
		m += ByteString((const unsigned char*)set->label, strlen(set->label));
		m += (unsigned char)ctx.size();
		m += ctx;
		m += prehash;
		return m;
	}

	// Read the application context and the hedge variant
	bool getSignatureParameters(const MechanismParam* param, ByteString& ctx, Hedge::Type& hedge)
	{
		ctx.wipe();
		hedge = Hedge::HEDGE_PREFERRED;
		if (param == NULL) return true;

		if (!param->isOfType(MLDSAMechanismParam::type))
		{
			ERROR_MSG("Invalid mechanism parameters");
			return false;
		}
		const MLDSAMechanismParam* p = static_cast<const MLDSAMechanismParam*>(param);
		if (p->additionalContext.size() > 255)
		{
			ERROR_MSG("Invalid parameters, context length > 255");
			return false;
		}
		ctx = p->additionalContext;
		hedge = p->hedgeType;
		return true;
	}

	CompositePrivateKey* asSigPrivateKey(PrivateKey* key)
	{
		if (key == NULL || !key->isOfType(CompositePrivateKey::type)) return NULL;
		CompositePrivateKey* k = static_cast<CompositePrivateKey*>(key);
		return k->getKeyType() == CKK_COMP_SIG ? k : NULL;
	}

	CompositePublicKey* asSigPublicKey(PublicKey* key)
	{
		if (key == NULL || !key->isOfType(CompositePublicKey::type)) return NULL;
		CompositePublicKey* k = static_cast<CompositePublicKey*>(key);
		return k->getKeyType() == CKK_COMP_SIG ? k : NULL;
	}

	bool compositeSign(const CompositePrivateKey* key, const ByteString& ctx, Hedge::Type hedge, const ByteString& prehash, ByteString& signature)
	{
		const SigSet* set = findSig(key->getParameterSet());
		if (set == NULL || prehash.size() != set->prehashLength)
			return false;

		const ByteString& value = key->getValue();
		if (value.size() <= MLDSA_SEED_LENGTH)
			return false;
		ByteString seed = value.substr(0, MLDSA_SEED_LENGTH);
		ByteString tradPrivate = value.substr(MLDSA_SEED_LENGTH);

		PKey tradKey(tradLoadPrivate(set->trad, set->rsaBits, set->curve, tradPrivate));
		if (!tradKey)
		{
			ERROR_MSG("Invalid traditional private key");
			return false;
		}

		ByteString message = messageRepresentative(set, ctx, prehash);
		ByteString mldsaSignature, tradSignature;
		if (!mldsaSign(set, seed, hedge, message, mldsaSignature) ||
		    !tradSign(set, tradKey.get(), message, tradSignature))
		{
			ERROR_MSG("Composite signature failed (0x%08lX)", ERR_get_error());
			return false;
		}

		signature = mldsaSignature;
		signature += tradSignature;
		return true;
	}

	bool compositeVerify(const CompositePublicKey* key, const ByteString& ctx, const ByteString& prehash, const ByteString& signature)
	{
		const SigSet* set = findSig(key->getParameterSet());
		if (set == NULL || prehash.size() != set->prehashLength)
			return false;

		size_t mldsaPubLen = mldsaPublicKeyLength(set->mldsaSet);
		size_t mldsaSigLen = mldsaSignatureLength(set->mldsaSet);
		const ByteString& value = key->getValue();
		if (value.size() <= mldsaPubLen || signature.size() <= mldsaSigLen)
			return false;

		PKey tradKey(tradLoadPublic(set->trad, set->rsaBits, set->curve, value.substr(mldsaPubLen)));
		if (!tradKey)
			return false;

		ByteString message = messageRepresentative(set, ctx, prehash);

		// Both components must verify
		bool mldsaOk = mldsaVerify(set, value.substr(0, mldsaPubLen), message, signature.substr(0, mldsaSigLen));
		bool tradOk = tradVerify(set, tradKey.get(), message, signature.substr(mldsaSigLen));
		return mldsaOk && tradOk;
	}

	/*************************************************************************
	 Composite KEM
	 *************************************************************************/

	// ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)
	bool kemCombiner(const KemSet* set, const ByteString& mlkemSS, const ByteString& tradSS, const ByteString& tradCT, const ByteString& tradPK, ByteString& out)
	{
		MdCtx ctx(EVP_MD_CTX_new());
		if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha3_256(), NULL) != 1)
			return false;

		if (EVP_DigestUpdate(ctx.get(), mlkemSS.const_byte_str(), mlkemSS.size()) != 1 ||
		    EVP_DigestUpdate(ctx.get(), tradSS.const_byte_str(), tradSS.size()) != 1 ||
		    EVP_DigestUpdate(ctx.get(), tradCT.const_byte_str(), tradCT.size()) != 1 ||
		    EVP_DigestUpdate(ctx.get(), tradPK.const_byte_str(), tradPK.size()) != 1 ||
		    EVP_DigestUpdate(ctx.get(), set->label, set->labelLength) != 1)
			return false;

		out.resize(EVP_MAX_MD_SIZE);
		unsigned int len = 0;
		if (EVP_DigestFinal_ex(ctx.get(), out.byte_str(), &len) != 1)
			return false;
		out.resize(len);
		return true;
	}

	// Package the shared secret as the requested key type
	bool makeSecretKey(const ByteString& secret, CK_KEY_TYPE keyType, SymmetricKey** secretKey)
	{
		if (keyType == CKK_AES)
			*secretKey = new AESKey(secret.size() * 8);
		else
			*secretKey = new SymmetricKey(secret.size() * 8);

		if (!(*secretKey)->setKeyBits(secret))
		{
			delete *secretKey;
			*secretKey = NULL;
			return false;
		}
		return true;
	}

	CompositePrivateKey* asKemPrivateKey(PrivateKey* key)
	{
		if (key == NULL || !key->isOfType(CompositePrivateKey::type)) return NULL;
		CompositePrivateKey* k = static_cast<CompositePrivateKey*>(key);
		return k->getKeyType() == CKK_COMP_KEM ? k : NULL;
	}

	CompositePublicKey* asKemPublicKey(PublicKey* key)
	{
		if (key == NULL || !key->isOfType(CompositePublicKey::type)) return NULL;
		CompositePublicKey* k = static_cast<CompositePublicKey*>(key);
		return k->getKeyType() == CKK_COMP_KEM ? k : NULL;
	}

	// Components of a composite parameter set
	struct Components
	{
		const char* mlName;		// OpenSSL name of the ML-DSA or ML-KEM component
		size_t seedLength;		// Length of its seed in the private key
		size_t mlPublicLength;		// Length of its public key in the public key
		Trad trad;
		unsigned rsaBits;
		const Curve* curve;
	};

	bool getComponents(unsigned long keyType, unsigned long parameterSet, Components& out)
	{
		if (keyType == CKK_COMP_SIG)
		{
			const SigSet* set = findSig(parameterSet);
			if (set == NULL) return false;
			out.mlName = OSSL::mldsaParameterSet2Name(set->mldsaSet);
			out.seedLength = MLDSA_SEED_LENGTH;
			out.mlPublicLength = mldsaPublicKeyLength(set->mldsaSet);
			out.trad = set->trad;
			out.rsaBits = set->rsaBits;
			out.curve = set->curve;
		}
		else if (keyType == CKK_COMP_KEM)
		{
			const KemSet* set = findKem(parameterSet);
			if (set == NULL) return false;
			out.mlName = OSSL::mlkemParameterSet2Name(set->mlkemSet);
			out.seedLength = MLKEM_SEED_LENGTH;
			out.mlPublicLength = mlkemPublicKeyLength(set->mlkemSet);
			out.trad = set->trad;
			out.rsaBits = set->rsaBits;
			out.curve = set->curve;
		}
		else
		{
			return false;
		}
		return out.mlName != NULL;
	}
}

/*****************************************************************************
 OSSLComposite
 *****************************************************************************/

OSSLComposite::OSSLComposite() : prehashCtx(NULL), prehashParameterSet(0), hedge(Hedge::HEDGE_PREFERRED)
{
}

OSSLComposite::~OSSLComposite()
{
	resetOperation();
}

void OSSLComposite::resetOperation()
{
	if (prehashCtx != NULL)
	{
		EVP_MD_CTX_free(prehashCtx);
		prehashCtx = NULL;
	}
	context.wipe();
	hedge = Hedge::HEDGE_PREFERRED;
	prehashParameterSet = 0;
}

// The ML-DSA or ML-KEM public key must load (ML-KEM checks the encapsulation key)
// and the traditional public key must be valid for the parameter set
bool OSSLComposite::checkPublicKey(unsigned long keyType, unsigned long parameterSet, const ByteString& value)
{
	Components c;
	if (!getComponents(keyType, parameterSet, c) || value.size() <= c.mlPublicLength)
		return false;

	PKey mlKey(mlKeyFromPublic(c.mlName, value.substr(0, c.mlPublicLength)));
	PKey tradKey(tradLoadPublic(c.trad, c.rsaBits, c.curve, value.substr(c.mlPublicLength)));
	return mlKey.get() != NULL && tradKey.get() != NULL;
}

// Any seed is valid. The traditional private key must be valid for the parameter
// set and in the exact encoding of the composite specifications; an RSA key must
// also have two primes and consistent components.
bool OSSLComposite::checkPrivateKey(unsigned long keyType, unsigned long parameterSet, const ByteString& value)
{
	Components c;
	if (!getComponents(keyType, parameterSet, c) || value.size() <= c.seedLength)
		return false;

	ByteString tradPrivate = value.substr(c.seedLength);
	PKey tradKey(tradLoadPrivate(c.trad, c.rsaBits, c.curve, tradPrivate));
	ByteString encoded;
	bool valid = tradKey.get() != NULL && encodePrivateKey(tradKey.get(), c.trad, c.curve, encoded) && encoded == tradPrivate &&
		(!isRSA(c.trad) || isConsistentRsaPrivateKey(tradKey.get()));
	tradPrivate.wipe();
	encoded.wipe();
	return valid;
}

// mldsaPK || tradPK from mldsaSeed || tradSK (or the ML-KEM equivalents)
bool OSSLComposite::derivePublicKey(unsigned long keyType, unsigned long parameterSet, const ByteString& privateValue, ByteString& publicValue)
{
	Components c;
	if (!getComponents(keyType, parameterSet, c) || privateValue.size() <= c.seedLength)
		return false;

	PKey mlKey(mlKeyFromSeed(c.mlName, privateValue.substr(0, c.seedLength)));
	PKey tradKey(tradLoadPrivate(c.trad, c.rsaBits, c.curve, privateValue.substr(c.seedLength)));
	ByteString mlPublic, tradPublic;
	if (!mlKey || !tradKey || !mlPublicKey(mlKey.get(), mlPublic) || !encodePublicKey(tradKey.get(), c.trad, tradPublic))
		return false;

	publicValue = mlPublic + tradPublic;
	return true;
}

// Prepare a multi-part operation: parse the parameters and start PH(M)
bool OSSLComposite::startOperation(unsigned long /*keyType*/, unsigned long parameterSet, const MechanismParam* mechanismParam)
{
	const SigSet* set = findSig(parameterSet);
	if (set == NULL) return false;

	resetOperation();
	if (!getSignatureParameters(mechanismParam, context, hedge))
		return false;

	prehashCtx = EVP_MD_CTX_new();
	if (prehashCtx == NULL || EVP_DigestInit_ex(prehashCtx, prehashMd(set), NULL) != 1)
	{
		resetOperation();
		return false;
	}
	prehashParameterSet = parameterSet;
	return true;
}

// PH(M); SHAKE256 is an XOF with a 64 byte output
bool OSSLComposite::finishPrehash(ByteString& prehash)
{
	const SigSet* set = findSig(prehashParameterSet);
	if (set == NULL || prehashCtx == NULL) return false;

	prehash.resize(set->prehashLength);
	if (strcmp(set->prehash, "SHAKE256") == 0)
		return EVP_DigestFinalXOF(prehashCtx, prehash.byte_str(), prehash.size()) == 1;

	unsigned int len = 0;
	return EVP_DigestFinal_ex(prehashCtx, prehash.byte_str(), &len) == 1 && len == prehash.size();
}

bool OSSLComposite::sign(PrivateKey* privateKey, const ByteString& dataToSign, ByteString& signature, const AsymMech::Type mechanism, const MechanismParam* mechanismParam)
{
	if (mechanism != AsymMech::COMP_SIG_EXTERNAL_HASH)
		return AsymmetricAlgorithm::sign(privateKey, dataToSign, signature, mechanism, mechanismParam);

	// The data is PH(M)
	CompositePrivateKey* key = asSigPrivateKey(privateKey);
	if (key == NULL) return false;

	ByteString ctx;
	Hedge::Type hedgeType;
	if (!getSignatureParameters(mechanismParam, ctx, hedgeType))
		return false;

	return compositeSign(key, ctx, hedgeType, dataToSign, signature);
}

bool OSSLComposite::signInit(PrivateKey* privateKey, const AsymMech::Type mechanism, const MechanismParam* mechanismParam)
{
	CompositePrivateKey* key = asSigPrivateKey(privateKey);
	if (mechanism != AsymMech::COMP_SIG || key == NULL)
		return false;

	if (!startOperation(CKK_COMP_SIG, key->getParameterSet(), mechanismParam))
		return false;

	if (!AsymmetricAlgorithm::signInit(privateKey, mechanism, mechanismParam))
	{
		resetOperation();
		return false;
	}
	return true;
}

bool OSSLComposite::signUpdate(const ByteString& dataToSign)
{
	if (!AsymmetricAlgorithm::signUpdate(dataToSign))
		return false;

	if (prehashCtx == NULL || EVP_DigestUpdate(prehashCtx, dataToSign.const_byte_str(), dataToSign.size()) != 1)
	{
		ByteString dummy;
		AsymmetricAlgorithm::signFinal(dummy);
		resetOperation();
		return false;
	}
	return true;
}

bool OSSLComposite::signFinal(ByteString& signature)
{
	CompositePrivateKey* key = asSigPrivateKey(currentPrivateKey);
	ByteString ctx = context;
	Hedge::Type hedgeType = hedge;

	if (!AsymmetricAlgorithm::signFinal(signature))
		return false;

	ByteString prehash;
	bool rv = key != NULL && finishPrehash(prehash) && compositeSign(key, ctx, hedgeType, prehash, signature);
	resetOperation();
	return rv;
}

bool OSSLComposite::verify(PublicKey* publicKey, const ByteString& originalData, const ByteString& signature, const AsymMech::Type mechanism, const MechanismParam* mechanismParam)
{
	if (mechanism != AsymMech::COMP_SIG_EXTERNAL_HASH)
		return AsymmetricAlgorithm::verify(publicKey, originalData, signature, mechanism, mechanismParam);

	// The data is PH(M)
	CompositePublicKey* key = asSigPublicKey(publicKey);
	if (key == NULL) return false;

	ByteString ctx;
	Hedge::Type hedgeType;
	if (!getSignatureParameters(mechanismParam, ctx, hedgeType))
		return false;

	return compositeVerify(key, ctx, originalData, signature);
}

bool OSSLComposite::verifyInit(PublicKey* publicKey, const AsymMech::Type mechanism, const MechanismParam* mechanismParam)
{
	CompositePublicKey* key = asSigPublicKey(publicKey);
	if (mechanism != AsymMech::COMP_SIG || key == NULL)
		return false;

	if (!startOperation(CKK_COMP_SIG, key->getParameterSet(), mechanismParam))
		return false;

	if (!AsymmetricAlgorithm::verifyInit(publicKey, mechanism, mechanismParam))
	{
		resetOperation();
		return false;
	}
	return true;
}

bool OSSLComposite::verifyUpdate(const ByteString& originalData)
{
	if (!AsymmetricAlgorithm::verifyUpdate(originalData))
		return false;

	if (prehashCtx == NULL || EVP_DigestUpdate(prehashCtx, originalData.const_byte_str(), originalData.size()) != 1)
	{
		AsymmetricAlgorithm::verifyFinal(context);
		resetOperation();
		return false;
	}
	return true;
}

bool OSSLComposite::verifyFinal(const ByteString& signature)
{
	CompositePublicKey* key = asSigPublicKey(currentPublicKey);
	ByteString ctx = context;

	if (!AsymmetricAlgorithm::verifyFinal(signature))
		return false;

	ByteString prehash;
	bool rv = key != NULL && finishPrehash(prehash) && compositeVerify(key, ctx, prehash, signature);
	resetOperation();
	return rv;
}

bool OSSLComposite::encrypt(PublicKey* /*publicKey*/, const ByteString& /*data*/, ByteString& /*encryptedData*/, const AsymMech::Type /*padding*/, const MechanismParam* /*mechanismParam*/)
{
	return false;
}

bool OSSLComposite::decrypt(PrivateKey* /*privateKey*/, const ByteString& /*encryptedData*/, ByteString& /*data*/, const AsymMech::Type /*padding*/, const MechanismParam* /*mechanismParam*/)
{
	return false;
}

bool OSSLComposite::encapsulate(PublicKey* publicKey, ByteString& cipherText, SymmetricKey** secretKey, CK_KEY_TYPE keyType, const AsymMech::Type mechanism)
{
	CompositePublicKey* key = asKemPublicKey(publicKey);
	if (mechanism != AsymMech::COMP_KEM || key == NULL || secretKey == NULL)
		return false;

	const KemSet* set = findKem(key->getParameterSet());
	const char* mlkemName = set != NULL ? OSSL::mlkemParameterSet2Name(set->mlkemSet) : NULL;
	if (mlkemName == NULL) return false;

	size_t mlkemPubLen = mlkemPublicKeyLength(set->mlkemSet);
	const ByteString& value = key->getValue();
	if (value.size() <= mlkemPubLen) return false;
	ByteString tradPK = value.substr(mlkemPubLen);

	// ML-KEM component
	PKey mlkemKey(mlKeyFromPublic(mlkemName, value.substr(0, mlkemPubLen)));
	if (!mlkemKey) return false;

	PCtx mctx(EVP_PKEY_CTX_new_from_pkey(NULL, mlkemKey.get(), NULL));
	if (!mctx || EVP_PKEY_encapsulate_init(mctx.get(), NULL) <= 0)
		return false;
	size_t mlkemCtLen = 0, mlkemSsLen = 0;
	if (EVP_PKEY_encapsulate(mctx.get(), NULL, &mlkemCtLen, NULL, &mlkemSsLen) <= 0)
		return false;
	ByteString mlkemCT, mlkemSS;
	mlkemCT.resize(mlkemCtLen);
	mlkemSS.resize(mlkemSsLen);
	if (EVP_PKEY_encapsulate(mctx.get(), mlkemCT.byte_str(), &mlkemCtLen, mlkemSS.byte_str(), &mlkemSsLen) <= 0)
		return false;
	mlkemCT.resize(mlkemCtLen);
	mlkemSS.resize(mlkemSsLen);

	// Traditional component
	PKey tradKey(tradLoadPublic(set->trad, set->rsaBits, set->curve, tradPK));
	if (!tradKey)
	{
		ERROR_MSG("Invalid traditional public key");
		return false;
	}

	ByteString tradSS, tradCT;
	if (set->trad == RSA_OAEP)
	{
		// RSA-OAEP promoted to a KEM: encrypt a random shared secret
		tradSS.resize(kemSecretLength);
		if (RAND_bytes(tradSS.byte_str(), (int)kemSecretLength) != 1)
			return false;

		PCtx rctx(EVP_PKEY_CTX_new_from_pkey(NULL, tradKey.get(), NULL));
		if (!rctx || EVP_PKEY_encrypt_init(rctx.get()) <= 0 || !rsaOaepInit(rctx.get()))
			return false;
		size_t len = 0;
		if (EVP_PKEY_encrypt(rctx.get(), NULL, &len, tradSS.const_byte_str(), tradSS.size()) <= 0)
			return false;
		tradCT.resize(len);
		if (EVP_PKEY_encrypt(rctx.get(), tradCT.byte_str(), &len, tradSS.const_byte_str(), tradSS.size()) <= 0)
			return false;
		tradCT.resize(len);
	}
	else
	{
		// DHKEM: ephemeral key pair, the ciphertext is the ephemeral public key
		EVP_PKEY* raw = NULL;
		if (set->trad == ECDH)
			raw = EVP_PKEY_Q_keygen(NULL, NULL, "EC", set->curve->name);
		else if (set->trad == X25519)
			raw = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
		else
			raw = EVP_PKEY_Q_keygen(NULL, NULL, "X448");
		PKey ephemeral(raw);
		if (!ephemeral || !encodePublicKey(ephemeral.get(), set->trad, tradCT) ||
		    !deriveSecret(ephemeral.get(), tradKey.get(), tradSS))
			return false;
	}

	ByteString secret;
	if (!kemCombiner(set, mlkemSS, tradSS, tradCT, tradPK, secret))
		return false;

	if (!makeSecretKey(secret, keyType, secretKey))
		return false;

	cipherText = mlkemCT;
	cipherText += tradCT;
	return true;
}

bool OSSLComposite::decapsulate(PrivateKey* privateKey, const ByteString& cipherText, SymmetricKey** secretKey, CK_KEY_TYPE keyType, const AsymMech::Type mechanism)
{
	CompositePrivateKey* key = asKemPrivateKey(privateKey);
	if (mechanism != AsymMech::COMP_KEM || key == NULL || secretKey == NULL)
		return false;

	const KemSet* set = findKem(key->getParameterSet());
	const char* mlkemName = set != NULL ? OSSL::mlkemParameterSet2Name(set->mlkemSet) : NULL;
	if (mlkemName == NULL) return false;

	const ByteString& value = key->getValue();
	if (value.size() <= MLKEM_SEED_LENGTH) return false;
	ByteString mlkemSeed = value.substr(0, MLKEM_SEED_LENGTH);

	size_t mlkemCtLen = mlkemCipherTextLength(set->mlkemSet);
	if (cipherText.size() != kemCipherTextLength(set))
	{
		ERROR_MSG("Invalid composite ciphertext length");
		return false;
	}
	ByteString mlkemCT = cipherText.substr(0, mlkemCtLen);
	ByteString tradCT = cipherText.substr(mlkemCtLen);

	// ML-KEM component
	PKey mlkemKey(mlKeyFromSeed(mlkemName, mlkemSeed));
	if (!mlkemKey) return false;

	PCtx mctx(EVP_PKEY_CTX_new_from_pkey(NULL, mlkemKey.get(), NULL));
	if (!mctx || EVP_PKEY_decapsulate_init(mctx.get(), NULL) <= 0)
		return false;
	size_t mlkemSsLen = 0;
	if (EVP_PKEY_decapsulate(mctx.get(), NULL, &mlkemSsLen, mlkemCT.const_byte_str(), mlkemCT.size()) <= 0)
		return false;
	ByteString mlkemSS;
	mlkemSS.resize(mlkemSsLen);
	if (EVP_PKEY_decapsulate(mctx.get(), mlkemSS.byte_str(), &mlkemSsLen, mlkemCT.const_byte_str(), mlkemCT.size()) <= 0)
		return false;
	mlkemSS.resize(mlkemSsLen);

	// Traditional component. The public key is needed by the combiner and is derived from the private key.
	PKey tradKey(tradLoadPrivate(set->trad, set->rsaBits, set->curve, value.substr(MLKEM_SEED_LENGTH)));
	if (!tradKey)
	{
		ERROR_MSG("Invalid traditional private key");
		return false;
	}
	ByteString tradPK;
	if (!encodePublicKey(tradKey.get(), set->trad, tradPK))
		return false;

	ByteString tradSS;
	if (set->trad == RSA_OAEP)
	{
		PCtx rctx(EVP_PKEY_CTX_new_from_pkey(NULL, tradKey.get(), NULL));
		if (!rctx || EVP_PKEY_decrypt_init(rctx.get()) <= 0 || !rsaOaepInit(rctx.get()))
			return false;
		size_t len = 0;
		if (EVP_PKEY_decrypt(rctx.get(), NULL, &len, tradCT.const_byte_str(), tradCT.size()) <= 0)
			return false;
		tradSS.resize(len);
		if (EVP_PKEY_decrypt(rctx.get(), tradSS.byte_str(), &len, tradCT.const_byte_str(), tradCT.size()) <= 0)
			return false;
		tradSS.resize(len);
		if (tradSS.size() != kemSecretLength)
			return false;
	}
	else
	{
		PKey ephemeral(tradLoadPublic(set->trad, set->rsaBits, set->curve, tradCT));
		if (!ephemeral || !deriveSecret(tradKey.get(), ephemeral.get(), tradSS))
			return false;
	}

	ByteString secret;
	if (!kemCombiner(set, mlkemSS, tradSS, tradCT, tradPK, secret))
		return false;

	return makeSecretKey(secret, keyType, secretKey);
}

bool OSSLComposite::generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* /*rng*/)
{
	if (ppKeyPair == NULL || parameters == NULL || !parameters->areOfType(CompositeParameters::type))
	{
		ERROR_MSG("Invalid parameters supplied for composite key generation");
		return false;
	}

	CompositeParameters* params = static_cast<CompositeParameters*>(parameters);
	unsigned long keyType = params->getKeyType();
	Components c;
	if (!getComponents(keyType, params->getParameterSet(), c))
		return false;

	// Both component keys are freshly generated
	ByteString seed, mlPublic, tradPublic, tradPrivate;
	if (!mlKeyGen(c.mlName, c.seedLength, seed, mlPublic) ||
	    !tradKeyGen(c.trad, c.rsaBits, c.curve, tradPublic, tradPrivate))
		return false;

	CompositeKeyPair* kp = new CompositeKeyPair();
	CompositePublicKey* pub = static_cast<CompositePublicKey*>(kp->getPublicKey());
	CompositePrivateKey* priv = static_cast<CompositePrivateKey*>(kp->getPrivateKey());

	pub->setKeyType(keyType);
	pub->setParameterSet(params->getParameterSet());
	pub->setValue(mlPublic + tradPublic);

	priv->setKeyType(keyType);
	priv->setParameterSet(params->getParameterSet());
	priv->setValue(seed + tradPrivate);

	*ppKeyPair = kp;
	return true;
}

unsigned long OSSLComposite::getMinKeySize()
{
	unsigned long sigMin, sigMax, kemMin, kemMax;
	sigPublicKeyRange(sigMin, sigMax);
	kemPublicKeyRange(kemMin, kemMax);
	return sigMin < kemMin ? sigMin : kemMin;
}

unsigned long OSSLComposite::getMaxKeySize()
{
	unsigned long sigMin, sigMax, kemMin, kemMax;
	sigPublicKeyRange(sigMin, sigMax);
	kemPublicKeyRange(kemMin, kemMax);
	return sigMax > kemMax ? sigMax : kemMax;
}

bool OSSLComposite::reconstructKeyPair(AsymmetricKeyPair** ppKeyPair, ByteString& serialisedData)
{
	if (ppKeyPair == NULL || serialisedData.size() == 0)
		return false;

	ByteString dPub = ByteString::chainDeserialise(serialisedData);
	ByteString dPriv = ByteString::chainDeserialise(serialisedData);

	CompositeKeyPair* kp = new CompositeKeyPair();
	if (!static_cast<CompositePublicKey*>(kp->getPublicKey())->deserialise(dPub) ||
	    !static_cast<CompositePrivateKey*>(kp->getPrivateKey())->deserialise(dPriv))
	{
		delete kp;
		return false;
	}

	*ppKeyPair = kp;
	return true;
}

bool OSSLComposite::reconstructPublicKey(PublicKey** ppPublicKey, ByteString& serialisedData)
{
	if (ppPublicKey == NULL || serialisedData.size() == 0)
		return false;

	CompositePublicKey* pub = new CompositePublicKey();
	if (!pub->deserialise(serialisedData))
	{
		delete pub;
		return false;
	}

	*ppPublicKey = pub;
	return true;
}

bool OSSLComposite::reconstructPrivateKey(PrivateKey** ppPrivateKey, ByteString& serialisedData)
{
	if (ppPrivateKey == NULL || serialisedData.size() == 0)
		return false;

	CompositePrivateKey* priv = new CompositePrivateKey();
	if (!priv->deserialise(serialisedData))
	{
		delete priv;
		return false;
	}

	*ppPrivateKey = priv;
	return true;
}

bool OSSLComposite::reconstructParameters(AsymmetricParameters** ppParams, ByteString& serialisedData)
{
	if (ppParams == NULL || serialisedData.size() == 0)
		return false;

	CompositeParameters* params = new CompositeParameters();
	if (!params->deserialise(serialisedData))
	{
		delete params;
		return false;
	}

	*ppParams = params;
	return true;
}

PublicKey* OSSLComposite::newPublicKey()
{
	return new CompositePublicKey();
}

PrivateKey* OSSLComposite::newPrivateKey()
{
	return new CompositePrivateKey();
}

AsymmetricParameters* OSSLComposite::newParameters()
{
	return new CompositeParameters();
}
#endif
