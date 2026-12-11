/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeSigTests.h

 Contains test cases to test the composite signature algorithms
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITESIGTESTS_H
#define _SOFTHSM_V2_COMPOSITESIGTESTS_H

#include <cppunit/extensions/HelperMacros.h>
#include "AsymmetricAlgorithm.h"

class CompositeSigTests : public CppUnit::TestFixture
{
	CPPUNIT_TEST_SUITE(CompositeSigTests);
	CPPUNIT_TEST(testSigKeyGeneration);
	CPPUNIT_TEST(testSigSignVerify);
	CPPUNIT_TEST(testSigExternalHash);
	CPPUNIT_TEST(testSigRejectsModifiedInput);
	CPPUNIT_TEST(testSigSerialisation);
	CPPUNIT_TEST(testSigKnownAnswers);
	CPPUNIT_TEST(testSigKeyChecks);
	CPPUNIT_TEST(testPublicKeyInfo);
	CPPUNIT_TEST(testUnsupportedParameterSets);
	CPPUNIT_TEST(testSigPKCS8);
	CPPUNIT_TEST(testKeyTypeIsEnforced);
	CPPUNIT_TEST_SUITE_END();

public:
	CompositeSigTests() : composite(NULL) {}
	void testSigKeyGeneration();
	void testSigSignVerify();
	void testSigExternalHash();
	void testSigRejectsModifiedInput();
	void testSigSerialisation();
	void testSigKnownAnswers();
	void testSigKeyChecks();
	void testPublicKeyInfo();
	void testUnsupportedParameterSets();
	void testSigPKCS8();
	void testKeyTypeIsEnforced();

	void setUp();
	void tearDown();

private:
	AsymmetricAlgorithm* composite;
};

#endif // !_SOFTHSM_V2_COMPOSITESIGTESTS_H
