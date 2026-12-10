AC_DEFUN([ACX_OPENSSL_X448],[
	AC_MSG_CHECKING(for OpenSSL X448 support)

	tmp_CPPFLAGS=$CPPFLAGS
	tmp_LIBS=$LIBS

	CPPFLAGS="$CPPFLAGS $CRYPTO_INCLUDES"
	LIBS="$CRYPTO_LIBS $LIBS"

	AC_LANG_PUSH([C])
	AC_CACHE_VAL([acx_cv_lib_openssl_x448_support],[
		acx_cv_lib_openssl_x448_support=no
		AC_RUN_IFELSE([
			AC_LANG_SOURCE([[
				#include <openssl/evp.h>
				#include <openssl/objects.h>
				int main()
				{
					EVP_PKEY_CTX *ctx;

					ctx = EVP_PKEY_CTX_new_id(NID_X448, NULL);
					if (ctx == NULL)
						return 1;
					return 0;
				}
			]])
		],[
			AC_MSG_RESULT([Found X448])
			acx_cv_lib_openssl_x448_support=yes
		],[
			AC_MSG_RESULT([Cannot find X448])
			acx_cv_lib_openssl_x448_support=no
		],[
			AC_MSG_WARN([Cannot test, X448])
			acx_cv_lib_openssl_x448_support=yes
		])
	])
	AC_LANG_POP([C])

	CPPFLAGS=$tmp_CPPFLAGS
	LIBS=$tmp_LIBS
	have_lib_openssl_x448_support="${acx_cv_lib_openssl_x448_support}"
])
