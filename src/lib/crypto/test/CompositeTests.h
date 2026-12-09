/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeTests.h

 Contains test cases to test the composite signature and KEM algorithms
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITETESTS_H
#define _SOFTHSM_V2_COMPOSITETESTS_H

#include <cppunit/extensions/HelperMacros.h>
#include "AsymmetricAlgorithm.h"

class CompositeTests : public CppUnit::TestFixture
{
	CPPUNIT_TEST_SUITE(CompositeTests);
	CPPUNIT_TEST(testSigKeyGeneration);
	CPPUNIT_TEST(testSigSignVerify);
	CPPUNIT_TEST(testSigExternalHash);
	CPPUNIT_TEST(testSigRejectsModifiedInput);
	CPPUNIT_TEST(testSigSerialisation);
	CPPUNIT_TEST(testSigKnownAnswers);
	CPPUNIT_TEST(testKemRoundTrip);
	CPPUNIT_TEST(testKemRejectsModifiedInput);
	CPPUNIT_TEST(testKemKnownAnswers);
	CPPUNIT_TEST(testPublicKeyInfo);
	CPPUNIT_TEST(testKeyTypeIsEnforced);
	CPPUNIT_TEST_SUITE_END();

public:
	CompositeTests() : composite(NULL) {}
	void testSigKeyGeneration();
	void testSigSignVerify();
	void testSigExternalHash();
	void testSigRejectsModifiedInput();
	void testSigSerialisation();
	void testSigKnownAnswers();
	void testKemRoundTrip();
	void testKemRejectsModifiedInput();
	void testKemKnownAnswers();
	void testPublicKeyInfo();
	void testKeyTypeIsEnforced();

	void setUp();
	void tearDown();

private:
	AsymmetricAlgorithm* composite;
};

#endif // !_SOFTHSM_V2_COMPOSITETESTS_H
