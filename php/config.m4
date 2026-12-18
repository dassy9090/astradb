PHP_ARG_ENABLE([astradb],
  [whether to enable AstraDB support],
  [AS_HELP_STRING([--enable-astradb], [Enable AstraDB support])],
  [no])

if test "$PHP_ASTRADB" != "no"; then
  PHP_REQUIRE_CXX()
  PHP_CXX_COMPILE_STDCXX([17], [mandatory], [ASTRADB_STDCXX])

  PKG_CHECK_MODULES([ASTRADB_CRYPTO], [openssl >= 1.1.1])
  PHP_EVAL_INCLINE([$ASTRADB_CRYPTO_CFLAGS])
  PHP_EVAL_LIBLINE([$ASTRADB_CRYPTO_LIBS], [ASTRADB_SHARED_LIBADD])
  PHP_ADD_LIBRARY([stdc++], 1, [ASTRADB_SHARED_LIBADD])
  PHP_SUBST([ASTRADB_SHARED_LIBADD])

  PHP_ADD_INCLUDE([$ext_srcdir/include])
  PHP_ADD_INCLUDE([$ext_srcdir/src])

  ASTRADB_CXX_SOURCES="src/api.cpp src/db.cpp src/node.cpp src/file.cpp src/crypto.cpp src/readers.cpp src/net.cpp src/remote.cpp"
  ASTRADB_CXX_FLAGS="$ASTRADB_STDCXX -Wall -fvisibility=hidden -DZEND_ENABLE_STATIC_TSRMLS_CACHE=1"

  PHP_NEW_EXTENSION([astradb], [astradb.c], [$ext_shared], , [-Wall -DZEND_ENABLE_STATIC_TSRMLS_CACHE=1])
  PHP_ADD_EXTENSION_DEP([astradb], [spl])
  PHP_ADD_BUILD_DIR([$ext_builddir/src])

  if test "$ext_shared" = "no"; then
    PHP_ADD_SOURCES(PHP_EXT_DIR([astradb]), [$ASTRADB_CXX_SOURCES], [$ASTRADB_CXX_FLAGS])
  else
    PHP_ADD_SOURCES_X(PHP_EXT_DIR([astradb]), [$ASTRADB_CXX_SOURCES], [$ASTRADB_CXX_FLAGS], [shared_objects_astradb], [yes])
  fi
fi