#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "ext/standard/info.h"
#include "zend_exceptions.h"
#include "zend_attributes.h"
#include "ext/spl/spl_exceptions.h"

#include "php_astradb.h"
#include "astradb.h"

static zend_class_entry *astradb_ce;
static zend_class_entry *astradb_exception_ce;
static zend_object_handlers astradb_handlers;

typedef struct {
    astra_db *db;
    char *pending_buf;   /* freed later if PHP bails out mid copy */
    astra_list pending_list;
    zend_object std;
} astradb_obj;

static inline astradb_obj *astradb_from(zend_object *o) {
    return (astradb_obj *)((char *)o - XtOffsetOf(astradb_obj, std));
}
#define Z_ASTRADB_P(zv) astradb_from(Z_OBJ_P(zv))

static void drop_pending(astradb_obj *obj) {
    if (obj->pending_buf) {
        astra_free(obj->pending_buf);
        obj->pending_buf = NULL;
    }
    astra_list_free(&obj->pending_list);
}

static zend_object *astradb_create(zend_class_entry *ce) {
    astradb_obj *obj = zend_object_alloc(sizeof(astradb_obj), ce);
    obj->db = NULL;
    obj->pending_buf = NULL;
    obj->pending_list.items = NULL;
    obj->pending_list.count = 0;
    zend_object_std_init(&obj->std, ce);
    object_properties_init(&obj->std, ce);
    obj->std.handlers = &astradb_handlers;
    return &obj->std;
}

static void astradb_free(zend_object *o) {
    astradb_obj *obj = astradb_from(o);
    drop_pending(obj);
    if (obj->db) {
        astra_close(obj->db);
        obj->db = NULL;
    }
    zend_object_std_dtor(o);
}

static void throw_rc(astradb_obj *obj, int rc) {
    const char *msg = obj && obj->db ? astra_errmsg(obj->db) : "";
    if (!msg || !*msg) msg = "AstraDB error";
    zend_throw_exception(astradb_exception_ce, msg, rc);
}

static astra_db *need_db(zval *self) {
    astradb_obj *obj = Z_ASTRADB_P(self);
    if (!obj->db) {
        zend_throw_exception(astradb_exception_ce, "database is closed", ASTRA_ESTATE);
        return NULL;
    }
    return obj->db;
}

static int hexval(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_key(const zend_string *s, uint8_t out[ASTRA_KEY_BYTES]) {
    size_t i;
    if (ZSTR_LEN(s) == ASTRA_KEY_BYTES) {
        memcpy(out, ZSTR_VAL(s), ASTRA_KEY_BYTES);
        return 1;
    }
    if (ZSTR_LEN(s) != ASTRA_KEY_BYTES * 2) return 0;
    for (i = 0; i < ASTRA_KEY_BYTES; i++) {
        int hi = hexval((unsigned char)ZSTR_VAL(s)[2 * i]);
        int lo = hexval((unsigned char)ZSTR_VAL(s)[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            ZEND_SECURE_ZERO(out, ASTRA_KEY_BYTES);
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int opt_bool(HashTable *ht, const char *name, int def, int *ok) {
    zval *zv = zend_hash_str_find(ht, name, strlen(name));
    if (!zv) return def;
    if (Z_TYPE_P(zv) == IS_TRUE) return 1;
    if (Z_TYPE_P(zv) == IS_FALSE) return 0;
    zend_value_error("Option \"%s\" must be a bool", name);
    *ok = 0;
    return def;
}

static zend_long opt_long(HashTable *ht, const char *name, zend_long def, zend_long min, zend_long max, int *ok) {
    zval *zv = zend_hash_str_find(ht, name, strlen(name));
    if (!zv) return def;
    if (Z_TYPE_P(zv) != IS_LONG || Z_LVAL_P(zv) < min || Z_LVAL_P(zv) > max) {
        zend_value_error("Option \"%s\" must be an int from " ZEND_LONG_FMT " to " ZEND_LONG_FMT, name, min, max);
        *ok = 0;
        return def;
    }
    return Z_LVAL_P(zv);
}

static zend_string *opt_str(HashTable *ht, const char *name, int *ok) {
    zval *zv = zend_hash_str_find(ht, name, strlen(name));
    if (!zv || Z_TYPE_P(zv) == IS_NULL) return NULL;
    if (Z_TYPE_P(zv) != IS_STRING) {
        zend_value_error("Option \"%s\" must be a string", name);
        *ok = 0;
        return NULL;
    }
    return Z_STR_P(zv);
}

static int only_known(HashTable *ht, const char *const *known) {
    zend_string *k;
    ZEND_HASH_FOREACH_STR_KEY(ht, k) {
        const char *const *p;
        int hit = 0;
        if (!k) {
            zend_value_error("Options must use string keys");
            return 0;
        }
        for (p = known; *p; p++) {
            if (ZSTR_LEN(k) == strlen(*p) && memcmp(ZSTR_VAL(k), *p, ZSTR_LEN(k)) == 0) {
                hit = 1;
                break;
            }
        }
        if (!hit) {
            zend_value_error("Unknown option \"%s\"", ZSTR_VAL(k));
            return 0;
        }
    } ZEND_HASH_FOREACH_END();
    return 1;
}

PHP_METHOD(AstraDB, __construct) {
    zend_string *path, *key;
    HashTable *opts = NULL;
    static const char *const known[] = {"create", "readonly", "timeout", "sync", NULL};
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    uint8_t raw[ASTRA_KEY_BYTES];
    unsigned flags = 0;
    zend_long timeout = 5000;
    int ok = 1, rc;
    char err[256];

    ZEND_PARSE_PARAMETERS_START(2, 3)
        Z_PARAM_PATH_STR(path)
        Z_PARAM_STR(key)
        Z_PARAM_OPTIONAL
        Z_PARAM_ARRAY_HT(opts)
    ZEND_PARSE_PARAMETERS_END();

    if (obj->db) {
        zend_throw_exception(astradb_exception_ce, "database is already open", ASTRA_ESTATE);
        RETURN_THROWS();
    }
    if (ZSTR_LEN(path) == 0) {
        zend_argument_value_error(1, "must not be empty");
        RETURN_THROWS();
    }
    if (opts) {
        if (!only_known(opts, known)) RETURN_THROWS();
        int create = opt_bool(opts, "create", 1, &ok);
        int readonly = ok ? opt_bool(opts, "readonly", 0, &ok) : 0;
        int sync = ok ? opt_bool(opts, "sync", 1, &ok) : 1;
        if (ok) timeout = opt_long(opts, "timeout", 5000, 0, 600000, &ok);
        if (!ok) RETURN_THROWS();
        if (create) flags |= ASTRA_CREATE;
        if (readonly) flags |= ASTRA_READONLY;
        if (!sync) flags |= ASTRA_NOSYNC;
    } else {
        flags |= ASTRA_CREATE;
    }
    if (php_check_open_basedir_ex(ZSTR_VAL(path), 0)) {
        zend_throw_exception(astradb_exception_ce, "path is outside open_basedir", ASTRA_EARG);
        RETURN_THROWS();
    }
    if (!parse_key(key, raw)) {
        zend_argument_value_error(2, "must be 32 bytes, or 64 hex characters");
        RETURN_THROWS();
    }

    rc = astra_open(ZSTR_VAL(path), raw, flags, (int)timeout, &obj->db, err, sizeof err);
    ZEND_SECURE_ZERO(raw, sizeof raw);
    if (rc != ASTRA_OK) {
        obj->db = NULL;
        zend_throw_exception(astradb_exception_ce, err[0] ? err : "could not open database", rc);
        RETURN_THROWS();
    }
}

PHP_METHOD(AstraDB, connect) {
    zend_string *servers, *token, *ca = NULL;
    HashTable *opts = NULL;
    static const char *const known[] = {"tls", "tls_ca", "admin", "replica_ok", "timeout", NULL};
    astradb_obj *obj;
    astra_db *db = NULL;
    unsigned flags = 0;
    zend_long timeout = 5000;
    int ok = 1, rc;
    char err[512];

    ZEND_PARSE_PARAMETERS_START(2, 3)
        Z_PARAM_STR(servers)
        Z_PARAM_STR(token)
        Z_PARAM_OPTIONAL
        Z_PARAM_ARRAY_HT(opts)
    ZEND_PARSE_PARAMETERS_END();

    if (ZSTR_LEN(servers) == 0 || memchr(ZSTR_VAL(servers), '\0', ZSTR_LEN(servers))) {
        zend_argument_value_error(1, "must be a server address like unix:/run/astrad/astrad.sock");
        RETURN_THROWS();
    }
    if (opts) {
        if (!only_known(opts, known)) RETURN_THROWS();
        if (opt_bool(opts, "tls", 0, &ok)) flags |= ASTRA_TLS;
        if (ok && opt_bool(opts, "admin", 0, &ok)) flags |= ASTRA_ADMIN;
        if (ok && opt_bool(opts, "replica_ok", 0, &ok)) flags |= ASTRA_ANY_ROLE;
        if (ok) timeout = opt_long(opts, "timeout", 5000, 100, 600000, &ok);
        if (ok) ca = opt_str(opts, "tls_ca", &ok);
        if (!ok) RETURN_THROWS();
    }
    if (ca) {
        if (ZSTR_LEN(ca) == 0 || memchr(ZSTR_VAL(ca), '\0', ZSTR_LEN(ca))) {
            zend_value_error("Option \"tls_ca\" must be a file path");
            RETURN_THROWS();
        }
        if (php_check_open_basedir_ex(ZSTR_VAL(ca), 0)) {
            zend_throw_exception(astradb_exception_ce, "tls_ca is outside open_basedir", ASTRA_EARG);
            RETURN_THROWS();
        }
    }

    rc = astra_connect(ZSTR_VAL(servers), ZSTR_VAL(token), ZSTR_LEN(token), ca ? ZSTR_VAL(ca) : NULL, flags,
                       (int)timeout, &db, err, sizeof err);
    if (rc != ASTRA_OK) {
        zend_throw_exception(astradb_exception_ce, err[0] ? err : "could not connect", rc);
        RETURN_THROWS();
    }
    object_init_ex(return_value, astradb_ce);
    obj = Z_ASTRADB_P(return_value);
    obj->db = db;
}

PHP_METHOD(AstraDB, get) {
    zend_string *table, *key;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    char *val = NULL;
    size_t len = 0;
    int rc;

    ZEND_PARSE_PARAMETERS_START(2, 2)
        Z_PARAM_STR(table)
        Z_PARAM_STR(key)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    drop_pending(obj);
    rc = astra_get(db, ZSTR_VAL(table), ZSTR_LEN(table), ZSTR_VAL(key), ZSTR_LEN(key), &val, &len);
    if (rc == ASTRA_NOTFOUND) RETURN_NULL();
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
    obj->pending_buf = val;
    RETVAL_STRINGL(val, len);
    drop_pending(obj);
}

PHP_METHOD(AstraDB, has) {
    zend_string *table, *key;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    int rc;

    ZEND_PARSE_PARAMETERS_START(2, 2)
        Z_PARAM_STR(table)
        Z_PARAM_STR(key)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_has(db, ZSTR_VAL(table), ZSTR_LEN(table), ZSTR_VAL(key), ZSTR_LEN(key));
    if (rc == ASTRA_OK) RETURN_TRUE;
    if (rc == ASTRA_NOTFOUND) RETURN_FALSE;
    throw_rc(obj, rc);
    RETURN_THROWS();
}

PHP_METHOD(AstraDB, put) {
    zend_string *table, *key, *val;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    int rc;

    ZEND_PARSE_PARAMETERS_START(3, 3)
        Z_PARAM_STR(table)
        Z_PARAM_STR(key)
        Z_PARAM_STR(val)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_put(db, ZSTR_VAL(table), ZSTR_LEN(table), ZSTR_VAL(key), ZSTR_LEN(key), ZSTR_VAL(val), ZSTR_LEN(val));
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
}

PHP_METHOD(AstraDB, delete) {
    zend_string *table, *key;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    int rc;

    ZEND_PARSE_PARAMETERS_START(2, 2)
        Z_PARAM_STR(table)
        Z_PARAM_STR(key)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_del(db, ZSTR_VAL(table), ZSTR_LEN(table), ZSTR_VAL(key), ZSTR_LEN(key));
    if (rc == ASTRA_OK) RETURN_TRUE;
    if (rc == ASTRA_NOTFOUND) RETURN_FALSE;
    throw_rc(obj, rc);
    RETURN_THROWS();
}

PHP_METHOD(AstraDB, count) {
    zend_string *table;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    uint64_t n = 0;
    int rc;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(table)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_count(db, ZSTR_VAL(table), ZSTR_LEN(table), &n);
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
    RETURN_LONG(n > (uint64_t)ZEND_LONG_MAX ? ZEND_LONG_MAX : (zend_long)n);
}

static zend_string *prefix_end(const zend_string *p) {
    size_t n = ZSTR_LEN(p);
    zend_string *out;
    while (n > 0 && (unsigned char)ZSTR_VAL(p)[n - 1] == 0xff) n--;
    if (n == 0) return NULL;
    out = zend_string_init(ZSTR_VAL(p), n, 0);
    ZSTR_VAL(out)[n - 1] = (char)((unsigned char)ZSTR_VAL(out)[n - 1] + 1);
    return out;
}

PHP_METHOD(AstraDB, scan) {
    zend_string *table;
    HashTable *opts = NULL;
    static const char *const known[] = {"start", "end", "prefix", "limit", "reverse", "keys_only", NULL};
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    zend_string *start = NULL, *end = NULL, *prefix = NULL, *pend = NULL;
    zend_long limit = 1000;
    int reverse = 0, keys_only = 0, ok = 1, rc;
    size_t i;

    ZEND_PARSE_PARAMETERS_START(1, 2)
        Z_PARAM_STR(table)
        Z_PARAM_OPTIONAL
        Z_PARAM_ARRAY_HT(opts)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    if (opts) {
        if (!only_known(opts, known)) RETURN_THROWS();
        start = opt_str(opts, "start", &ok);
        if (ok) end = opt_str(opts, "end", &ok);
        if (ok) prefix = opt_str(opts, "prefix", &ok);
        if (ok) limit = opt_long(opts, "limit", 1000, 1, 100000, &ok);
        if (ok) reverse = opt_bool(opts, "reverse", 0, &ok);
        if (ok) keys_only = opt_bool(opts, "keys_only", 0, &ok);
        if (!ok) RETURN_THROWS();
    }
    if (prefix) {
        if (start || end) {
            zend_value_error("Use either \"prefix\" or \"start\"/\"end\", not both");
            RETURN_THROWS();
        }
        if (ZSTR_LEN(prefix) > 0) {
            start = prefix;
            end = pend = prefix_end(prefix);
        }
    }

    drop_pending(obj);
    rc = astra_scan(db, ZSTR_VAL(table), ZSTR_LEN(table), start ? ZSTR_VAL(start) : NULL, start ? ZSTR_LEN(start) : 0,
                    end ? ZSTR_VAL(end) : NULL, end ? ZSTR_LEN(end) : 0, (size_t)limit, reverse, keys_only,
                    &obj->pending_list);
    if (pend) zend_string_release(pend);
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }

    array_init_size(return_value, (uint32_t)obj->pending_list.count);
    for (i = 0; i < obj->pending_list.count; i++) {
        astra_item *it = &obj->pending_list.items[i];
        if (keys_only) {
            add_next_index_stringl(return_value, it->key, it->key_len);
        } else {
            zval pair;
            array_init_size(&pair, 2);
            add_next_index_stringl(&pair, it->key, it->key_len);
            add_next_index_stringl(&pair, it->value, it->value_len);
            add_next_index_zval(return_value, &pair);
        }
    }
    drop_pending(obj);
}

PHP_METHOD(AstraDB, tables) {
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    size_t i;
    int rc;

    ZEND_PARSE_PARAMETERS_NONE();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    drop_pending(obj);
    rc = astra_tables(db, &obj->pending_list);
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
    array_init_size(return_value, (uint32_t)obj->pending_list.count);
    for (i = 0; i < obj->pending_list.count; i++) {
        add_next_index_stringl(return_value, obj->pending_list.items[i].key, obj->pending_list.items[i].key_len);
    }
    drop_pending(obj);
}

PHP_METHOD(AstraDB, createTable) {
    zend_string *table;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    int rc;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(table)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_create_table(db, ZSTR_VAL(table), ZSTR_LEN(table));
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
}

PHP_METHOD(AstraDB, drop) {
    zend_string *table;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    int rc;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(table)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_drop(db, ZSTR_VAL(table), ZSTR_LEN(table));
    if (rc == ASTRA_OK) RETURN_TRUE;
    if (rc == ASTRA_NOTFOUND) RETURN_FALSE;
    throw_rc(obj, rc);
    RETURN_THROWS();
}

PHP_METHOD(AstraDB, begin) {
    bool write = 1;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    int rc;

    ZEND_PARSE_PARAMETERS_START(0, 1)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(write)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_begin(db, write ? 1 : 0);
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
}

PHP_METHOD(AstraDB, commit) {
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    int rc;

    ZEND_PARSE_PARAMETERS_NONE();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_commit(db);
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
}

PHP_METHOD(AstraDB, rollback) {
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    int rc;

    ZEND_PARSE_PARAMETERS_NONE();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_rollback(db);
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
}

PHP_METHOD(AstraDB, inTransaction) {
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    ZEND_PARSE_PARAMETERS_NONE();
    RETURN_BOOL(obj->db && astra_in_txn(obj->db) != 0);
}

PHP_METHOD(AstraDB, transaction) {
    zend_fcall_info fci;
    zend_fcall_info_cache fcc;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    zval retval, self;
    int rc;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_FUNC(fci, fcc)
    ZEND_PARSE_PARAMETERS_END();
    if (!need_db(ZEND_THIS)) RETURN_THROWS();

    /* in server mode a commit can lose a race; run the callback again a few times */
    for (int attempt = 1;; attempt++) {
        rc = astra_begin(obj->db, 1);
        if (rc != ASTRA_OK) {
            throw_rc(obj, rc);
            RETURN_THROWS();
        }

        ZVAL_UNDEF(&retval);
        ZVAL_COPY(&self, ZEND_THIS);
        fci.retval = &retval;
        fci.params = &self;
        fci.param_count = 1;
        fci.named_params = NULL;

        if (zend_call_function(&fci, &fcc) == FAILURE || EG(exception)) {
            if (obj->db) astra_rollback(obj->db);
            zval_ptr_dtor(&retval);
            zval_ptr_dtor(&self);
            if (!EG(exception)) zend_throw_exception(astradb_exception_ce, "callback could not be called", ASTRA_ESTATE);
            RETURN_THROWS();
        }
        zval_ptr_dtor(&self);

        if (!obj->db || astra_in_txn(obj->db) != 2) {
            zval_ptr_dtor(&retval);
            zend_throw_exception(astradb_exception_ce, "the callback must not commit, roll back or close", ASTRA_ESTATE);
            RETURN_THROWS();
        }
        rc = astra_commit(obj->db);
        if (rc == ASTRA_OK) break;
        astra_rollback(obj->db);
        zval_ptr_dtor(&retval);
        if (rc != ASTRA_ECONFLICT || attempt >= 5) {
            throw_rc(obj, rc);
            RETURN_THROWS();
        }
    }
    if (Z_TYPE(retval) == IS_UNDEF) RETURN_NULL();
    RETURN_COPY_VALUE(&retval);
}

PHP_METHOD(AstraDB, check) {
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    astra_report rep;
    zval problems;
    size_t i;
    int rc;

    ZEND_PARSE_PARAMETERS_NONE();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    rc = astra_check(db, &rep);
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
    array_init(return_value);
    add_assoc_bool(return_value, "ok", rep.ok != 0);
    add_assoc_long(return_value, "pages", (zend_long)rep.pages);
    add_assoc_long(return_value, "tree_pages", (zend_long)rep.tree_pages);
    add_assoc_long(return_value, "value_pages", (zend_long)rep.overflow_pages);
    add_assoc_long(return_value, "free_list_pages", (zend_long)rep.freelist_pages);
    add_assoc_long(return_value, "free_pages", (zend_long)rep.free_pages);
    add_assoc_long(return_value, "leaked_pages", (zend_long)rep.leaked_pages);
    add_assoc_long(return_value, "tables", (zend_long)rep.tables);
    add_assoc_long(return_value, "records", (zend_long)rep.records);
    add_assoc_long(return_value, "last_txn", (zend_long)rep.last_txn);
    array_init_size(&problems, (uint32_t)rep.problem_count);
    for (i = 0; i < rep.problem_count; i++) add_next_index_string(&problems, rep.problems[i]);
    add_assoc_zval(return_value, "problems", &problems);
    astra_report_free(&rep);
}

PHP_METHOD(AstraDB, backup) {
    zend_string *path, *key = NULL;
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    astra_db *db;
    uint8_t raw[ASTRA_KEY_BYTES];
    int rc;

    ZEND_PARSE_PARAMETERS_START(1, 2)
        Z_PARAM_PATH_STR(path)
        Z_PARAM_OPTIONAL
        Z_PARAM_STR_OR_NULL(key)
    ZEND_PARSE_PARAMETERS_END();
    if (!(db = need_db(ZEND_THIS))) RETURN_THROWS();

    if (ZSTR_LEN(path) == 0) {
        zend_argument_value_error(1, "must not be empty");
        RETURN_THROWS();
    }
    if (php_check_open_basedir_ex(ZSTR_VAL(path), 0)) {
        zend_throw_exception(astradb_exception_ce, "path is outside open_basedir", ASTRA_EARG);
        RETURN_THROWS();
    }
    if (key && !parse_key(key, raw)) {
        zend_argument_value_error(2, "must be 32 bytes, or 64 hex characters");
        RETURN_THROWS();
    }
    rc = astra_backup(db, ZSTR_VAL(path), key ? raw : NULL);
    ZEND_SECURE_ZERO(raw, sizeof raw);
    if (rc != ASTRA_OK) {
        throw_rc(obj, rc);
        RETURN_THROWS();
    }
}

PHP_METHOD(AstraDB, close) {
    astradb_obj *obj = Z_ASTRADB_P(ZEND_THIS);
    ZEND_PARSE_PARAMETERS_NONE();
    drop_pending(obj);
    if (obj->db) {
        astra_close(obj->db);
        obj->db = NULL;
    }
}

ZEND_BEGIN_ARG_INFO_EX(ai_construct, 0, 0, 2)
    ZEND_ARG_TYPE_INFO(0, path, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, key, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, options, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(ai_connect, 0, 2, AstraDB, 0)
    ZEND_ARG_TYPE_INFO(0, servers, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, token, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, options, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_get, 0, 2, IS_STRING, 1)
    ZEND_ARG_TYPE_INFO(0, table, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, key, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_has, 0, 2, _IS_BOOL, 0)
    ZEND_ARG_TYPE_INFO(0, table, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, key, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define ai_delete ai_has

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_put, 0, 3, IS_VOID, 0)
    ZEND_ARG_TYPE_INFO(0, table, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, key, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, value, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_count, 0, 1, IS_LONG, 0)
    ZEND_ARG_TYPE_INFO(0, table, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_scan, 0, 1, IS_ARRAY, 0)
    ZEND_ARG_TYPE_INFO(0, table, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, options, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_array, 0, 0, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_table_void, 0, 1, IS_VOID, 0)
    ZEND_ARG_TYPE_INFO(0, table, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_table_bool, 0, 1, _IS_BOOL, 0)
    ZEND_ARG_TYPE_INFO(0, table, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_begin, 0, 0, IS_VOID, 0)
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, write, _IS_BOOL, 0, "true")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_void, 0, 0, IS_VOID, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_bool, 0, 0, _IS_BOOL, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_transaction, 0, 1, IS_MIXED, 0)
    ZEND_ARG_TYPE_INFO(0, callback, IS_CALLABLE, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(ai_backup, 0, 1, IS_VOID, 0)
    ZEND_ARG_TYPE_INFO(0, path, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, newKey, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

static const zend_function_entry astradb_methods[] = {
    PHP_ME(AstraDB, __construct, ai_construct, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, connect, ai_connect, ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(AstraDB, get, ai_get, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, has, ai_has, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, put, ai_put, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, delete, ai_delete, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, count, ai_count, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, scan, ai_scan, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, tables, ai_array, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, createTable, ai_table_void, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, drop, ai_table_bool, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, begin, ai_begin, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, commit, ai_void, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, rollback, ai_void, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, inTransaction, ai_bool, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, transaction, ai_transaction, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, check, ai_array, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, backup, ai_backup, ZEND_ACC_PUBLIC)
    PHP_ME(AstraDB, close, ai_void, ZEND_ACC_PUBLIC)
    PHP_FE_END
};

PHP_MINIT_FUNCTION(astradb) {
    zend_class_entry ce;

    INIT_CLASS_ENTRY(ce, "AstraDBException", NULL);
    astradb_exception_ce = zend_register_internal_class_ex(&ce, spl_ce_RuntimeException);

    INIT_CLASS_ENTRY(ce, "AstraDB", astradb_methods);
    astradb_ce = zend_register_internal_class_ex(&ce, NULL);
    astradb_ce->ce_flags |= ZEND_ACC_FINAL | ZEND_ACC_NOT_SERIALIZABLE;
    astradb_ce->create_object = astradb_create;

    memcpy(&astradb_handlers, zend_get_std_object_handlers(), sizeof astradb_handlers);
    astradb_handlers.offset = XtOffsetOf(astradb_obj, std);
    astradb_handlers.free_obj = astradb_free;
    astradb_handlers.clone_obj = NULL;

#if PHP_VERSION_ID >= 80200
    /* keep keys out of stack traces */
    zend_add_parameter_attribute(
        zend_hash_str_find_ptr(&astradb_ce->function_table, "__construct", sizeof("__construct") - 1), 1,
        ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);
    zend_add_parameter_attribute(zend_hash_str_find_ptr(&astradb_ce->function_table, "backup", sizeof("backup") - 1),
                                 1, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);
    zend_add_parameter_attribute(zend_hash_str_find_ptr(&astradb_ce->function_table, "connect", sizeof("connect") - 1),
                                 1, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);
#endif
    return SUCCESS;
}

PHP_MINFO_FUNCTION(astradb) {
    php_info_print_table_start();
    php_info_print_table_row(2, "AstraDB support", "enabled");
    php_info_print_table_row(2, "Extension version", PHP_ASTRADB_VERSION);
    php_info_print_table_row(2, "Engine version", astra_version());
    php_info_print_table_end();
}

static const zend_module_dep astradb_deps[] = {
    ZEND_MOD_REQUIRED("spl")
    ZEND_MOD_END
};

zend_module_entry astradb_module_entry = {
    STANDARD_MODULE_HEADER_EX,
    NULL,
    astradb_deps,
    "astradb",
    NULL,
    PHP_MINIT(astradb),
    NULL,
    NULL,
    NULL,
    PHP_MINFO(astradb),
    PHP_ASTRADB_VERSION,
    STANDARD_MODULE_PROPERTIES
};

#ifdef COMPILE_DL_ASTRADB
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(astradb)
#endif