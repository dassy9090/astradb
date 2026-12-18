#ifndef PHP_ASTRADB_H
#define PHP_ASTRADB_H

extern zend_module_entry astradb_module_entry;
#define phpext_astradb_ptr &astradb_module_entry

#define PHP_ASTRADB_VERSION "1.0.0"

#if defined(ZTS) && defined(COMPILE_DL_ASTRADB)
ZEND_TSRMLS_CACHE_EXTERN()
#endif

#endif