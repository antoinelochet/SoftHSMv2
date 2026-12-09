MAINTAINERCLEANFILES = 		$(srcdir)/Makefile.in

TESTS_ENVIRONMENT =		top_builddir='$(top_builddir)' top_srcdir='$(top_srcdir)' srcdir='$(srcdir)' builddir='$(builddir)'

TESTS = 			mldsa44-import-key-test.sh mlkem512-import-key-test.sh p11prov-test.sh \
				x25519-import-key-test.sh x448-import-key-test.sh

check_SCRIPTS =			$(TESTS)

check_PROGRAMS =		ec-montgomery-check

AM_CPPFLAGS =			-I$(srcdir)/../../common \
				-I$(srcdir)/../../../lib/pkcs11

ec_montgomery_check_SOURCES =	ec-montgomery-check.cpp \
				../../common/library.cpp

AUTOMAKE_OPTIONS =		subdir-objects

EXTRA_DIST =			$(srcdir)/CMakeLists.txt \
				$(srcdir)/test-common.sh \
				$(srcdir)/import-key-test-common.sh \
				$(srcdir)/mldsa44-import-key-test.sh \
				$(srcdir)/import-montgomery-key-test-common.sh \
				$(srcdir)/ec-montgomery-check.cpp \
				$(srcdir)/x25519-import-key-test.sh \
				$(srcdir)/x448-import-key-test.sh \
				$(srcdir)/mlkem512-import-key-test.sh \
				$(srcdir)/p11prov-test.sh
