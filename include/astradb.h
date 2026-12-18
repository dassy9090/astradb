/* AstraDB C API. A handle is not thread safe, use one per thread.*/
#ifndef ASTRADB_H
#define ASTRADB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ASTRA_OK 0
#define ASTRA_NOTFOUND 1
#define ASTRA_EIO (-1)
#define ASTRA_ECORRUPT (-2)
#define ASTRA_EKEY (-3)
#define ASTRA_EBUSY (-4)
#define ASTRA_EARG (-5)
#define ASTRA_ESTATE (-6)
#define ASTRA_ENOMEM (-7)
#define ASTRA_EFULL (-8)
#define ASTRA_ECONFLICT (-9) /* server mode: another write got there first, run the transaction again */

#define ASTRA_KEY_BYTES 32
#define ASTRA_MAX_KEY 512
#define ASTRA_MAX_TABLE 64
#define ASTRA_MAX_VALUE (16u * 1024u * 1024u)

#define ASTRA_CREATE 1u
#define ASTRA_READONLY 2u
#define ASTRA_NOSYNC 4u

/* astra_connect flags */
#define ASTRA_TLS 1u       /* tls even on loopback tcp */
#define ASTRA_ADMIN 2u     /* token is the admin token */
#define ASTRA_ANY_ROLE 4u  /* a replica will do (reads only) */

typedef struct astra_db astra_db;

typedef struct astra_item {
    char *key;
    size_t key_len;
    char *value;
    size_t value_len;
} astra_item;

typedef struct astra_list {
    astra_item *items;
    size_t count;
} astra_list;

typedef struct astra_report {
    int ok;
    uint64_t pages, tree_pages, overflow_pages, freelist_pages, free_pages, leaked_pages;
    uint64_t tables, records, last_txn;
    char **problems;
    size_t problem_count;
} astra_report;

const char *astra_version(void);

int astra_open(const char *path, const uint8_t key[ASTRA_KEY_BYTES], unsigned flags, int timeout_ms,
               astra_db **out, char *err, size_t err_len);
/* servers: "unix:/run/astrad/astrad.sock" or "tcp:10.0.0.5:7420,tcp:10.0.0.6:7420" */
int astra_connect(const char *servers, const char *token, size_t token_len, const char *tls_ca, unsigned flags,
                  int timeout_ms, astra_db **out, char *err, size_t err_len);
void astra_close(astra_db *db);
const char *astra_errmsg(const astra_db *db);

int astra_begin(astra_db *db, int write);
int astra_commit(astra_db *db);
int astra_rollback(astra_db *db);
int astra_in_txn(const astra_db *db);

int astra_get(astra_db *db, const char *table, size_t table_len, const char *key, size_t key_len, char **val,
              size_t *val_len);
int astra_has(astra_db *db, const char *table, size_t table_len, const char *key, size_t key_len);
int astra_put(astra_db *db, const char *table, size_t table_len, const char *key, size_t key_len, const char *val,
              size_t val_len);
int astra_del(astra_db *db, const char *table, size_t table_len, const char *key, size_t key_len);
int astra_count(astra_db *db, const char *table, size_t table_len, uint64_t *out);

/* start is inclusive, end is not; length 0 means open */
int astra_scan(astra_db *db, const char *table, size_t table_len, const char *start, size_t start_len,
               const char *end, size_t end_len, size_t limit, int reverse, int keys_only, astra_list *out);
int astra_tables(astra_db *db, astra_list *out);
int astra_create_table(astra_db *db, const char *table, size_t table_len);
int astra_drop(astra_db *db, const char *table, size_t table_len);

int astra_check(astra_db *db, astra_report *out);
int astra_backup(astra_db *db, const char *path, const uint8_t new_key[ASTRA_KEY_BYTES]);

void astra_free(void *p);
void astra_list_free(astra_list *list);
void astra_report_free(astra_report *rep);

#ifdef __cplusplus
}
#endif

#endif