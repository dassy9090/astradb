// no cpp exception may leave this file
#include "astradb.h"

#include <cstdlib>
#include <cstring>
#include <new>
#include <string>

#include "crypto.h"
#include "db.h"
#ifndef _WIN32
#include "remote.h"
#endif

using astra::Db;
using astra::Error;

struct astra_db {
    astra::Store* db = nullptr;
    bool remote = false;
    std::string err;
    uint8_t key[ASTRA_KEY_BYTES] = {};
};

namespace {

void set_err(astra_db* h, const char* msg) {
    try {
        h->err = msg;
    } catch (...) {
        h->err.clear();
    }
}

void copy_err(char* buf, size_t len, const char* msg) {
    if (!buf || !len) return;
    size_t n = std::strlen(msg);
    if (n >= len) n = len - 1;
    std::memcpy(buf, msg, n);
    buf[n] = '\0';
}

template <class F>
int guard(astra_db* h, F&& f) {
    if (!h || !h->db) return ASTRA_EARG;
    try {
        int rc = f();
        if (rc == ASTRA_OK || rc == ASTRA_NOTFOUND) h->err.clear();
        return rc;
    } catch (const Error& e) {
        set_err(h, e.what());
        return e.code;
    } catch (const std::bad_alloc&) {
        set_err(h, "out of memory");
        return ASTRA_ENOMEM;
    } catch (const std::exception& e) {
        set_err(h, e.what());
        return ASTRA_EIO;
    } catch (...) {
        set_err(h, "unknown error");
        return ASTRA_EIO;
    }
}

std::string str(const char* p, size_t n) {
    if (n == 0) return std::string();
    if (!p) throw Error(Error::ARG, "missing buffer");
    return std::string(p, n);
}

char* dup_bytes(const std::string& s) {
    char* p = static_cast<char*>(std::malloc(s.size() + 1));
    if (!p) throw std::bad_alloc();
    if (!s.empty()) std::memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

void free_items(astra_item* items, size_t n) {
    if (!items) return;
    for (size_t i = 0; i < n; i++) {
        std::free(items[i].key);
        std::free(items[i].value);
    }
    std::free(items);
}

astra_item* alloc_items(size_t n) {
    void* p = std::calloc(n ? n : 1, sizeof(astra_item));
    if (!p) throw std::bad_alloc();
    return static_cast<astra_item*>(p);
}

}

extern "C" {

const char* astra_version(void) { return "1.0.0"; }

int astra_open(const char* path, const uint8_t key[ASTRA_KEY_BYTES], unsigned flags, int timeout_ms,
               astra_db** out, char* err, size_t err_len) {
    if (err && err_len) err[0] = '\0';
    if (!out) return ASTRA_EARG;
    *out = nullptr;
    if (!path || !key) {
        copy_err(err, err_len, "missing path or key");
        return ASTRA_EARG;
    }
    if (flags & ~(ASTRA_CREATE | ASTRA_READONLY | ASTRA_NOSYNC)) {
        copy_err(err, err_len, "unknown open flags");
        return ASTRA_EARG;
    }
    astra_db* h = nullptr;
    try {
        h = new astra_db();
        std::memcpy(h->key, key, ASTRA_KEY_BYTES);
        astra::Options o;
        o.create = (flags & ASTRA_CREATE) != 0;
        o.readonly = (flags & ASTRA_READONLY) != 0;
        o.sync = (flags & ASTRA_NOSYNC) == 0;
        o.timeout_ms = timeout_ms;
        h->db = new Db(path, key, o);
        *out = h;
        return ASTRA_OK;
    } catch (const Error& e) {
        copy_err(err, err_len, e.what());
        astra_close(h);
        return e.code;
    } catch (const std::bad_alloc&) {
        copy_err(err, err_len, "out of memory");
        astra_close(h);
        return ASTRA_ENOMEM;
    } catch (const std::exception& e) {
        copy_err(err, err_len, e.what());
        astra_close(h);
        return ASTRA_EIO;
    } catch (...) {
        copy_err(err, err_len, "unknown error");
        astra_close(h);
        return ASTRA_EIO;
    }
}

int astra_connect(const char* servers, const char* token, size_t token_len, const char* tls_ca, unsigned flags,
                  int timeout_ms, astra_db** out, char* err, size_t err_len) {
    if (err && err_len) err[0] = '\0';
    if (!out) return ASTRA_EARG;
    *out = nullptr;
#ifdef _WIN32
    (void)servers, (void)token, (void)token_len, (void)tls_ca, (void)flags, (void)timeout_ms;
    copy_err(err, err_len, "server mode is not built on Windows");
    return ASTRA_EARG;
#else
    if (!servers || !*servers || !token) {
        copy_err(err, err_len, "missing server or token");
        return ASTRA_EARG;
    }
    if (flags & ~(ASTRA_TLS | ASTRA_ADMIN | ASTRA_ANY_ROLE)) {
        copy_err(err, err_len, "unknown connect flags");
        return ASTRA_EARG;
    }
    if (timeout_ms < 100 || timeout_ms > 600000) {
        copy_err(err, err_len, "timeout must be 100 to 600000 ms");
        return ASTRA_EARG;
    }
    astra_db* h = nullptr;
    astra::RemoteOptions o;
    try {
        std::string list(servers);
        size_t pos = 0;
        while (pos <= list.size()) {
            size_t comma = list.find(',', pos);
            if (comma == std::string::npos) comma = list.size();
            std::string s = list.substr(pos, comma - pos);
            size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t");
            if (a != std::string::npos) o.servers.push_back(s.substr(a, b - a + 1));
            pos = comma + 1;
        }
        if (o.servers.size() > 16) throw Error(Error::ARG, "at most 16 servers");
        o.token.assign(token, token_len);
        if (tls_ca) o.tls_ca = tls_ca;
        o.tls = (flags & ASTRA_TLS) != 0;
        o.admin = (flags & ASTRA_ADMIN) != 0;
        o.any_role = (flags & ASTRA_ANY_ROLE) != 0;
        o.timeout_ms = timeout_ms;
        h = new astra_db();
        h->remote = true;
        h->db = new astra::Remote(o);
        astra::secure_zero(&o.token[0], o.token.size());
        *out = h;
        return ASTRA_OK;
    } catch (const Error& e) {
        copy_err(err, err_len, e.what());
        if (!o.token.empty()) astra::secure_zero(&o.token[0], o.token.size());
        astra_close(h);
        return e.code;
    } catch (const std::bad_alloc&) {
        copy_err(err, err_len, "out of memory");
        if (!o.token.empty()) astra::secure_zero(&o.token[0], o.token.size());
        astra_close(h);
        return ASTRA_ENOMEM;
    } catch (const std::exception& e) {
        copy_err(err, err_len, e.what());
        if (!o.token.empty()) astra::secure_zero(&o.token[0], o.token.size());
        astra_close(h);
        return ASTRA_EIO;
    } catch (...) {
        copy_err(err, err_len, "unknown error");
        if (!o.token.empty()) astra::secure_zero(&o.token[0], o.token.size());
        astra_close(h);
        return ASTRA_EIO;
    }
#endif
}

void astra_close(astra_db* h) {
    if (!h) return;
    try {
        delete h->db;
    } catch (...) {
    }
    h->db = nullptr;
    astra::secure_zero(h->key, sizeof h->key);
    delete h;
}

const char* astra_errmsg(const astra_db* h) {
    if (!h) return "no database handle";
    return h->err.c_str();
}

int astra_begin(astra_db* h, int write) {
    return guard(h, [&] {
        h->db->begin(write != 0);
        return ASTRA_OK;
    });
}

int astra_commit(astra_db* h) {
    return guard(h, [&] {
        h->db->commit();
        return ASTRA_OK;
    });
}

int astra_rollback(astra_db* h) {
    return guard(h, [&] {
        h->db->rollback();
        return ASTRA_OK;
    });
}

int astra_in_txn(const astra_db* h) {
    if (!h || !h->db) return 0;
    if (!h->db->in_txn()) return 0;
    return h->db->in_write() ? 2 : 1;
}

int astra_get(astra_db* h, const char* table, size_t table_len, const char* key, size_t key_len, char** val,
              size_t* val_len) {
    return guard(h, [&] {
        if (!val || !val_len) throw Error(Error::ARG, "missing output");
        *val = nullptr;
        *val_len = 0;
        std::string v;
        if (!h->db->get(str(table, table_len), str(key, key_len), v)) return ASTRA_NOTFOUND;
        *val = dup_bytes(v);
        *val_len = v.size();
        return ASTRA_OK;
    });
}

int astra_has(astra_db* h, const char* table, size_t table_len, const char* key, size_t key_len) {
    return guard(h, [&] {
        return h->db->has(str(table, table_len), str(key, key_len)) ? ASTRA_OK : ASTRA_NOTFOUND;
    });
}

int astra_put(astra_db* h, const char* table, size_t table_len, const char* key, size_t key_len, const char* val,
              size_t val_len) {
    return guard(h, [&] {
        if (val_len > ASTRA_MAX_VALUE) throw Error(Error::ARG, "value is over 16 MB");
        h->db->put(str(table, table_len), str(key, key_len), str(val, val_len));
        return ASTRA_OK;
    });
}

int astra_del(astra_db* h, const char* table, size_t table_len, const char* key, size_t key_len) {
    return guard(h, [&] {
        return h->db->del(str(table, table_len), str(key, key_len)) ? ASTRA_OK : ASTRA_NOTFOUND;
    });
}

int astra_count(astra_db* h, const char* table, size_t table_len, uint64_t* out) {
    return guard(h, [&] {
        if (!out) throw Error(Error::ARG, "missing output");
        *out = h->db->count(str(table, table_len));
        return ASTRA_OK;
    });
}

int astra_scan(astra_db* h, const char* table, size_t table_len, const char* start, size_t start_len,
               const char* end, size_t end_len, size_t limit, int reverse, int keys_only, astra_list* out) {
    return guard(h, [&] {
        if (!out) throw Error(Error::ARG, "missing output");
        out->items = nullptr;
        out->count = 0;
        auto rows = h->db->scan(str(table, table_len), str(start, start_len), str(end, end_len), limit,
                                reverse != 0, keys_only != 0);
        astra_item* items = alloc_items(rows.size());
        size_t done = 0;
        try {
            for (; done < rows.size(); done++) {
                items[done].key = dup_bytes(rows[done].first);
                items[done].key_len = rows[done].first.size();
                if (!keys_only) {
                    items[done].value = dup_bytes(rows[done].second);
                    items[done].value_len = rows[done].second.size();
                }
            }
        } catch (...) {
            free_items(items, done + 1);
            throw;
        }
        out->items = items;
        out->count = rows.size();
        return ASTRA_OK;
    });
}

int astra_tables(astra_db* h, astra_list* out) {
    return guard(h, [&] {
        if (!out) throw Error(Error::ARG, "missing output");
        out->items = nullptr;
        out->count = 0;
        auto names = h->db->tables();
        astra_item* items = alloc_items(names.size());
        size_t done = 0;
        try {
            for (; done < names.size(); done++) {
                items[done].key = dup_bytes(names[done]);
                items[done].key_len = names[done].size();
            }
        } catch (...) {
            free_items(items, done + 1);
            throw;
        }
        out->items = items;
        out->count = names.size();
        return ASTRA_OK;
    });
}

int astra_create_table(astra_db* h, const char* table, size_t table_len) {
    return guard(h, [&] {
        h->db->create_table(str(table, table_len));
        return ASTRA_OK;
    });
}

int astra_drop(astra_db* h, const char* table, size_t table_len) {
    return guard(h, [&] { return h->db->drop(str(table, table_len)) ? ASTRA_OK : ASTRA_NOTFOUND; });
}

int astra_check(astra_db* h, astra_report* out) {
    return guard(h, [&] {
        if (!out) throw Error(Error::ARG, "missing output");
        std::memset(out, 0, sizeof *out);
        astra::CheckReport r = h->db->check();
        size_t n = r.problems.size();
        char** probs = nullptr;
        if (n) {
            probs = static_cast<char**>(std::calloc(n, sizeof(char*)));
            if (!probs) throw std::bad_alloc();
            try {
                for (size_t i = 0; i < n; i++) probs[i] = dup_bytes(r.problems[i]);
            } catch (...) {
                for (size_t i = 0; i < n; i++) std::free(probs[i]);
                std::free(probs);
                throw;
            }
        }
        out->ok = r.ok ? 1 : 0;
        out->pages = r.pages;
        out->tree_pages = r.tree_pages;
        out->overflow_pages = r.overflow_pages;
        out->freelist_pages = r.freelist_pages;
        out->free_pages = r.free_pages;
        out->leaked_pages = r.leaked_pages;
        out->tables = r.tables;
        out->records = r.records;
        out->last_txn = r.last_txn;
        out->problems = probs;
        out->problem_count = n;
        return ASTRA_OK;
    });
}

int astra_backup(astra_db* h, const char* path, const uint8_t new_key[ASTRA_KEY_BYTES]) {
    // final
    return guard(h, [&] {
        if (!path || !*path) throw Error(Error::ARG, "missing backup path");
        h->db->backup(path, new_key ? new_key : h->remote ? nullptr : h->key);
        return ASTRA_OK;
    });
}

void astra_free(void* p) { std::free(p); }

void astra_list_free(astra_list* list) {
    if (!list) return;
    free_items(list->items, list->count);
    list->items = nullptr;
    list->count = 0;
}

void astra_report_free(astra_report* rep) {
    if (!rep) return;
    for (size_t i = 0; i < rep->problem_count; i++) std::free(rep->problems[i]);
    std::free(rep->problems);
    rep->problems = nullptr;
    rep->problem_count = 0;
}

}