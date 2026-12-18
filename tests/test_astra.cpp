#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "astradb.h"
#include "crypto.h"
#include "db.h"

#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace astra;

static int failures = 0;
static int checks = 0;
static std::string dir;

#define CHECK(cond)                                                              \
    do {                                                                         \
        checks++;                                                                \
        if (!(cond)) {                                                           \
            failures++;                                                          \
            std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                        \
    } while (0)

#define CHECK_THROWS(code, expr)                     \
    do {                                             \
        bool thrown_ = false;                        \
        try {                                        \
            expr;                                    \
        } catch (const Error& e_) {                  \
            thrown_ = e_.code == (code);             \
            if (!thrown_)                            \
                std::fprintf(stderr, "  got: %s\n", e_.what()); \
        }                                            \
        CHECK(thrown_ && #expr);                     \
    } while (0)

static const uint8_t KEY[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

                                
static const uint8_t KEY2[32] = {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
                                 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 7};

static std::string path(const char* name) {
    std::string p = dir + "/" + name;
    std::remove(p.c_str());
    return p;
}

static std::unique_ptr<Db> open_db(const std::string& p, const uint8_t* key = KEY, int timeout = 2000) {
    Options o;
    o.timeout_ms = timeout;
    return std::unique_ptr<Db>(new Db(p, key, o));
}

static void expect_clean(Db& db) {
    CheckReport r = db.check();
    for (const auto& p : r.problems) std::fprintf(stderr, "  problem: %s\n", p.c_str());
    CHECK(r.ok);
    CHECK(r.leaked_pages == 0);
}

static void test_basic() {
    std::string p = path("basic.adb");
    auto db = open_db(p);
    std::string v;
    CHECK(!db->get("members", "1", v));
    CHECK(db->count("members") == 0);
    db->put("members", "1", "alice");
    db->put("members", "2", "bob");
    CHECK(db->get("members", "1", v) && v == "alice");
    CHECK(db->has("members", "2"));
    CHECK(db->count("members") == 2);
    db->put("members", "1", "alice2");
    CHECK(db->count("members") == 2);
    CHECK(db->get("members", "1", v) && v == "alice2");
    CHECK(db->del("members", "1"));
    CHECK(!db->del("members", "1"));
    CHECK(db->count("members") == 1);
    db->put("members", "empty", "");
    CHECK(db->get("members", "empty", v) && v.empty());
    std::string bin("a\0b\xff", 4);
    db->put("members", bin, bin);
    CHECK(db->get("members", bin, v) && v == bin);
    auto t = db->tables();
    CHECK(t.size() == 1 && t[0] == "members");
    expect_clean(*db);

    db.reset();
    db = open_db(p);
    CHECK(db->get("members", "2", v) && v == "bob");
    CHECK(db->count("members") == 3);
    expect_clean(*db);
}

static void test_validation() {
    auto db = open_db(path("valid.adb"));
    CHECK_THROWS(Error::ARG, db->put("t", "", "x"));
    CHECK_THROWS(Error::ARG, db->put("t", std::string(513, 'k'), "x"));
    db->put("t", std::string(512, 'k'), "ok");
    CHECK_THROWS(Error::ARG, db->put("", "k", "x"));
    CHECK_THROWS(Error::ARG, db->put("bad name", "k", "x"));
    CHECK_THROWS(Error::ARG, db->put("../etc", "k", "x"));
    CHECK_THROWS(Error::ARG, db->put(std::string(65, 't'), "k", "x"));
    CHECK_THROWS(Error::ARG, db->put("t", "k", std::string(MAX_VALUE + 1, 'v')));
    CHECK_THROWS(Error::ARG, db->scan("t", "", "", 0, false, false));
    CHECK_THROWS(Error::ARG, db->scan("t", "", "", 100001, false, false));
    CHECK_THROWS(Error::STATE, db->commit());
}

static void test_values() {
    auto db = open_db(path("values.adb"));
    std::mt19937 rng(7);
    std::vector<size_t> sizes = {0, 1, 1023, 1024, 1025, OVF_CAP - 1, OVF_CAP, OVF_CAP + 1, 100000, MAX_VALUE};
    for (size_t s : sizes) {
        std::string v(s, '\0');
        for (auto& c : v) c = static_cast<char>(rng());
        std::string k = "v" + std::to_string(s);
        db->put("blobs", k, v);
        std::string got;
        CHECK(db->get("blobs", k, got) && got == v);
    }
    db->put("blobs", "x", std::string(5000, 'a'));
    db->put("blobs", "x", "small");
    db->put("blobs", "x", std::string(9000, 'b'));
    std::string got;
    CHECK(db->get("blobs", "x", got) && got == std::string(9000, 'b'));
    expect_clean(*db);
    CHECK(db->del("blobs", "v" + std::to_string(MAX_VALUE)));
    expect_clean(*db);
}

static std::string rand_key(std::mt19937& rng) {
    static const char abc[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    size_t len = 1 + rng() % 24;
    if (rng() % 50 == 0) len = 100 + rng() % 412;
    std::string k(len, 'a');
    for (auto& c : k) c = abc[rng() % 36];
    return k;
}

static std::string rand_value(std::mt19937& rng) {
    size_t len = rng() % 200;
    if (rng() % 20 == 0) len = 900 + rng() % 9000;
    std::string v(len, 'x');
    for (auto& c : v) c = static_cast<char>('a' + rng() % 26);
    return v;
}

static void compare_scan(Db& db, const std::map<std::string, std::string>& m, std::mt19937& rng) {
    auto all = db.scan("t", "", "", 100000, false, false);
    CHECK(all.size() == m.size());
    size_t i = 0;
    bool same = true;
    for (const auto& kv : m) {
        if (i >= all.size() || all[i].first != kv.first || all[i].second != kv.second) same = false;
        i++;
    }
    CHECK(same);
    auto back = db.scan("t", "", "", 100000, true, true);
    CHECK(back.size() == m.size());
    same = true;
    i = 0;
    for (auto it = m.rbegin(); it != m.rend(); ++it, ++i) {
        if (i >= back.size() || back[i].first != it->first) same = false;
    }
    CHECK(same);
    for (int r = 0; r < 30; r++) {
        std::string a = rand_key(rng), b = rand_key(rng);
        if (b < a) std::swap(a, b);
        size_t limit = 1 + rng() % 50;
        bool rev = rng() % 2;
        auto got = db.scan("t", a, b, limit, rev, false);
        std::vector<std::string> want;
        if (!rev) {
            for (auto it = m.lower_bound(a); it != m.end() && it->first < b && want.size() < limit; ++it)
                want.push_back(it->first);
        } else {
            auto it = m.lower_bound(b);
            while (it != m.begin() && want.size() < limit) {
                --it;
                if (it->first < a) break;
                want.push_back(it->first);
            }
        }
        bool ok = got.size() == want.size();
        for (size_t j = 0; ok && j < want.size(); j++) ok = got[j].first == want[j];
        CHECK(ok);
    }
}

static void test_random_model() {
    std::string p = path("model.adb");
    auto db = open_db(p);
    std::map<std::string, std::string> m;
    std::mt19937 rng(12345);
    for (int round = 0; round < 40; round++) {
        bool in_txn = rng() % 2;
        if (in_txn) db->begin(true);
        std::map<std::string, std::string> before = m;
        int ops = in_txn ? 50 + rng() % 600 : 20 + rng() % 60;
        for (int i = 0; i < ops; i++) {
            int op = rng() % 10;
            if (op < 6) {
                std::string k = rand_key(rng), v = rand_value(rng);
                db->put("t", k, v);
                m[k] = v;
            } else if (!m.empty()) {
                auto it = m.begin();
                std::advance(it, rng() % m.size());
                std::string k = it->first;
                CHECK(db->del("t", k));
                m.erase(k);
            }
        }
        if (in_txn) {
            if (rng() % 4 == 0) {
                db->rollback();
                m = before;
            } else {
                db->commit();
            }
        }
        CHECK(db->count("t") == m.size());
        if (round % 5 == 0) {
            db.reset();
            db = open_db(p);
        }
        if (round % 8 == 0) expect_clean(*db);
    }
    compare_scan(*db, m, rng);
    bool all_ok = true;
    for (const auto& kv : m) {
        std::string v;
        if (!db->get("t", kv.first, v) || v != kv.second) all_ok = false;
    }
    CHECK(all_ok);
    for (const auto& kv : m) db->del("t", kv.first);
    CHECK(db->count("t") == 0);
    CHECK(db->scan("t", "", "", 10, false, true).empty());
    expect_clean(*db);
}

static void test_sequential_and_reuse() {
    std::string p = path("seq.adb");
    auto db = open_db(p);
    char k[16];
    db->begin(true);
    for (int i = 0; i < 30000; i++) {
        std::snprintf(k, sizeof k, "%08d", i);
        db->put("log", k, "entry number " + std::to_string(i));
    }
    db->commit();
    CHECK(db->count("log") == 30000);
    expect_clean(*db);
    auto first = db->check();
    CHECK(db->drop("log"));
    CHECK(!db->drop("log"));
    CHECK(db->tables().empty());
    expect_clean(*db);
    db->begin(true);
    for (int i = 0; i < 30000; i++) {
        std::snprintf(k, sizeof k, "%08d", i);
        db->put("log", k, "entry number " + std::to_string(i));
    }
    db->commit();
    auto second = db->check();
    CHECK(second.pages <= first.pages + 8);
    expect_clean(*db);
}

static void test_transactions() {
    std::string p = path("txn.adb");
    auto db = open_db(p);
    db->put("a", "k", "1");
    db->begin(true);
    db->put("a", "k", "2");
    db->put("b", "k", "new");
    std::string v;
    CHECK(db->get("a", "k", v) && v == "2");
    db->rollback();
    CHECK(db->get("a", "k", v) && v == "1");
    CHECK(!db->has("b", "k"));
    CHECK(db->tables().size() == 1);

    db->begin(false);
    CHECK_THROWS(Error::STATE, db->put("a", "k", "3"));
    CHECK_THROWS(Error::STATE, db->begin(true));
    db->commit();

    db->begin(true);
    db->create_table("empty");
    db->commit();
    auto t = db->tables();
    CHECK(t.size() == 2 && t[1] == "empty");
    CHECK(db->count("empty") == 0);
    expect_clean(*db);

    db->begin(true);
    CHECK(db->drop("a"));
    db->put("a", "fresh", "yes");
    db->commit();
    CHECK(db->count("a") == 1 && db->get("a", "fresh", v));
    expect_clean(*db);
}

static void test_snapshots() {
    std::string p = path("snap.adb");
    auto w = open_db(p);
    auto r = open_db(p);
    w->put("t", "k", "1");
    r->begin(false);
    // heavy churn while the snapshot is open; its pages must stay intact
    for (int i = 0; i < 200; i++) w->put("t", "k" + std::to_string(i), std::string(2000, 'z'));
    for (int i = 0; i < 200; i += 2) w->del("t", "k" + std::to_string(i));
    w->put("t", "k", "2");
    std::string v;
    CHECK(r->get("t", "k", v) && v == "1");
    CHECK(r->count("t") == 1);
    CHECK(r->scan("t", "", "", 1000, false, true).size() == 1);
    r->commit();
    CHECK(r->get("t", "k", v) && v == "2");
    CHECK(r->count("t") == 101);
    expect_clean(*w);

    // a writer holding its lock does not block readers
    w->begin(true);
    w->put("t", "k", "3");
    auto quick = open_db(p, KEY, 50);
    CHECK(quick->get("t", "k", v) && v == "2");
    w->commit();
    CHECK(quick->get("t", "k", v) && v == "3");
}

static void flip_bytes(const std::string& p, uint64_t off, size_t n) {
    std::fstream f(p, std::ios::in | std::ios::out | std::ios::binary);
    f.seekg(static_cast<std::streamoff>(off));
    std::vector<char> buf(n);
    f.read(buf.data(), static_cast<std::streamsize>(n));
    for (auto& c : buf) c = static_cast<char>(c ^ 0x5a);
    f.seekp(static_cast<std::streamoff>(off));
    f.write(buf.data(), static_cast<std::streamsize>(n));
}

static void test_crash_and_damage() {
    std::string p = path("crash.adb");
    uint64_t txn = 0;
    {
        auto db = open_db(p);
        db->put("t", "x", "old");
        db->put("t", "x", "new");
        txn = db->check().last_txn;
    }
    // torn meta write
    flip_bytes(p, (PG_META_A + txn % 2) * PAGE + 100, 64);
    {
        auto db = open_db(p);
        std::string v;
        CHECK(db->get("t", "x", v) && v == "old");
        expect_clean(*db);
        db->put("t", "x", "again");
    }
    {
        auto db = open_db(p);
        std::string v;
        CHECK(db->get("t", "x", v) && v == "again");
        expect_clean(*db);
    }

    std::string q = path("damage.adb");
    {
        auto db = open_db(q);
        db->begin(true);
        for (int i = 0; i < 2000; i++) db->put("t", "key" + std::to_string(i), std::string(100, 'v'));
        db->commit();
    }
    flip_bytes(q, (PG_FIRST_DATA + 2) * PAGE + 500, 8);
    {
        auto db = open_db(q);
        bool thrown = false;
        try {
            db->scan("t", "", "", 100000, false, false);
        } catch (const Error& e) {
            thrown = e.code == Error::CORRUPT;
        }
        CHECK(thrown);
        CHECK(!db->check().ok);
    }

    std::string r = path("keys.adb");
    open_db(r)->put("t", "k", "v");
    CHECK_THROWS(Error::BADKEY, open_db(r, KEY2));
    flip_bytes(r, 50, 4);
    CHECK_THROWS(Error::BADKEY, open_db(r));

    std::string junk = path("junk.adb");
    {
        std::ofstream f(junk, std::ios::binary);
        f << std::string(PAGE * 3, 'j');
    }
    CHECK_THROWS(Error::ARG, open_db(junk));

    Options ro;
    ro.create = false;
    std::string missing = path("missing.adb");
    CHECK_THROWS(Error::IO, (void)Db(missing, KEY, ro));
}

static void test_readonly_and_backup() {
    std::string p = path("src.adb");
    {
        auto db = open_db(p);
        db->begin(true);
        for (int i = 0; i < 5000; i++) db->put("users", "u" + std::to_string(i), std::to_string(i * 7));
        db->put("files", "big", std::string(300000, 'z'));
        db->create_table("nothing");
        db->commit();
        for (int i = 0; i < 5000; i += 2) db->del("users", "u" + std::to_string(i));

        std::string b = path("copy.adb");
        db->backup(b, KEY2);
        CHECK_THROWS(Error::ARG, db->backup(b, KEY2));
        auto copy = open_db(b, KEY2);
        CHECK(copy->count("users") == 2500);
        CHECK(copy->tables().size() == 3);
        std::string v;
        CHECK(copy->get("files", "big", v) && v.size() == 300000);
        CHECK(copy->get("users", "u4999", v) && v == std::to_string(4999 * 7));
        expect_clean(*copy);
        CHECK(copy->check().pages < db->check().pages);
        CHECK_THROWS(Error::BADKEY, open_db(b, KEY));
    }
    Options o;
    o.readonly = true;
    Db ro(p, KEY, o);
    std::string v;
    CHECK(ro.get("users", "u1", v) && v == "7");
    CHECK_THROWS(Error::STATE, ro.put("users", "u1", "x"));
    CHECK_THROWS(Error::STATE, ro.begin(true));
}

static void test_c_api() {
    std::string p = path("capi.adb");
    astra_db* h = nullptr;
    char err[128];
    CHECK(astra_open(p.c_str(), KEY, ASTRA_CREATE, 1000, &h, err, sizeof err) == ASTRA_OK);
    CHECK(astra_put(h, "t", 1, "k", 1, "v", 1) == ASTRA_OK);
    char* val = nullptr;
    size_t len = 0;
    CHECK(astra_get(h, "t", 1, "k", 1, &val, &len) == ASTRA_OK && len == 1 && val[0] == 'v');
    astra_free(val);
    CHECK(astra_get(h, "t", 1, "nope", 4, &val, &len) == ASTRA_NOTFOUND);
    CHECK(astra_put(h, "t", 1, "", 0, "v", 1) == ASTRA_EARG);
    CHECK(std::strlen(astra_errmsg(h)) > 0);
    CHECK(astra_put(h, "t", 1, nullptr, 3, "v", 1) == ASTRA_EARG);
    astra_list l;
    CHECK(astra_scan(h, "t", 1, nullptr, 0, nullptr, 0, 10, 0, 0, &l) == ASTRA_OK && l.count == 1);
    astra_list_free(&l);
    astra_report rep;
    CHECK(astra_check(h, &rep) == ASTRA_OK && rep.ok);
    astra_report_free(&rep);
    CHECK(astra_begin(h, 1) == ASTRA_OK);
    CHECK(astra_in_txn(h) == 2);
    astra_close(h);

    h = nullptr;
    CHECK(astra_open(p.c_str(), KEY2, 0, 1000, &h, err, sizeof err) == ASTRA_EKEY && h == nullptr);
    CHECK(std::strlen(err) > 0);
    CHECK(astra_open(p.c_str(), KEY, 99, 1000, &h, err, sizeof err) == ASTRA_EARG);
}

#ifndef _WIN32
static void test_processes() {
    std::string p = path("procs.adb");
    open_db(p)->put("c", "n", "0");

    pid_t holder = fork();
    if (holder == 0) {
        auto db = open_db(p);
        db->begin(true);
        usleep(600000);
        db->rollback();
        _exit(0);
    }
    usleep(150000);
    {
        auto db = open_db(p, KEY, 100);
        CHECK_THROWS(Error::BUSY, db->put("c", "x", "y"));
        std::string v0;
        CHECK(db->get("c", "n", v0) && v0 == "0");   // reads go through meanwhile
    }
    int st = 0;
    waitpid(holder, &st, 0);

    const int procs = 6, each = 150;
    std::vector<pid_t> kids;
    for (int i = 0; i < procs; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            int bad = 0;
            auto db = open_db(p, KEY, 20000);
            for (int j = 0; j < each; j++) {
                db->begin(true);
                std::string v;
                if (!db->get("c", "n", v)) bad++;
                db->put("c", "n", std::to_string(std::stoi(v) + 1));
                db->put("log", std::to_string(i) + ":" + std::to_string(j), std::string(50 + j, 'x'));
                db->commit();
                if (j % 10 == 0) {
                    db->begin(false);
                    db->get("c", "n", v);
                    db->commit();
                }
            }
            _exit(bad ? 1 : 0);
        }
        kids.push_back(pid);
    }
    bool kids_ok = true;
    for (pid_t k : kids) {
        waitpid(k, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) kids_ok = false;
    }
    CHECK(kids_ok);
    auto db = open_db(p);
    std::string v;
    CHECK(db->get("c", "n", v) && v == std::to_string(procs * each));
    CHECK(db->count("log") == static_cast<uint64_t>(procs * each));
    expect_clean(*db);
}
#endif

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <temp dir>\n", argv[0]);
        return 2;
    }
    dir = argv[1];
    struct Case {
        const char* name;
        std::function<void()> fn;
    } cases[] = {
        {"basic", test_basic},
        {"validation", test_validation},
        {"values", test_values},
        {"transactions", test_transactions},
        {"random model", test_random_model},
        {"snapshots", test_snapshots},
        {"sequential and reuse", test_sequential_and_reuse},
        {"crash and damage", test_crash_and_damage},
        {"readonly and backup", test_readonly_and_backup},
        {"c api", test_c_api},
#ifndef _WIN32
        {"processes", test_processes},
#endif
    };
    for (auto& c : cases) {
        int before = failures;
        std::printf("%-24s", c.name);
        std::fflush(stdout);
        try {
            c.fn();
        } catch (const std::exception& e) {
            failures++;
            std::fprintf(stderr, "  unexpected exception: %s\n", e.what());
        }
        std::printf("%s\n", failures == before ? "ok" : "FAILED");
    }
    std::printf("\n%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
