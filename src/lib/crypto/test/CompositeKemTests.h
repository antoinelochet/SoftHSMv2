/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*****************************************************************************
 CompositeKemTests.h

 Contains test cases to test the composite KEM algorithms
 *****************************************************************************/

#ifndef _SOFTHSM_V2_COMPOSITEKEMTESTS_H
#define _SOFTHSM_V2_COMPOSITEKEMTESTS_H

#include <cppunit/extensions/HelperMacros.h>
#include "AsymmetricAlgorithm.h"

class CompositeKemTests : public CppUnit::TestFixture
{
	CPPUNIT_TEST_SUITE(CompositeKemTests);
	CPPUNIT_TEST(testKemRoundTrip);
	CPPUNIT_TEST(testKemRejectsModifiedInput);
	CPPUNIT_TEST(testKemKnownAnswers);
	CPPUNIT_TEST(testKemKeyChecks);
	CPPUNIT_TEST(testPublicKeyInfo);
	CPPUNIT_TEST(testUnsupportedParameterSets);
	CPPUNIT_TEST(testKeyTypeIsEnforced);
	CPPUNIT_TEST(testKemPKCS8);
	CPPUNIT_TEST_SUITE_END();

public:
	CompositeKemTests() : composite(NULL) {}
	void testKemRoundTrip();
	void testKemRejectsModifiedInput();
	void testKemKnownAnswers();
	void testKemKeyChecks();
	void testPublicKeyInfo();
	void testUnsupportedParameterSets();
	void testKeyTypeIsEnforced();
	void testKemPKCS8();

	void setUp();
	void tearDown();

private:
	AsymmetricAlgorithm* composite;
};

#endif // !_SOFTHSM_V2_COMPOSITEKEMTESTS_H
