#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "remote.h"
#include "server.h"

using namespace astra;

static int failures = 0;
static std::atomic<int> checks{0};
static std::string dir;

#define CHECK(cond)                                                              \
    do {                                                                         \
        checks++;                                                                \
        if (!(cond)) {                                                           \
            failures++;                                                          \
            std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                        \
    } while (0)

#define CHECK_THROWS(code, expr)                                    \
    do {                                                            \
        bool thrown_ = false;                                       \
        try {                                                       \
            expr;                                                   \
        } catch (const Error& e_) {                                 \
            thrown_ = e_.code == (code);                            \
            if (!thrown_) std::fprintf(stderr, "  got: %s\n", e_.what()); \
        }                                                           \
        CHECK(thrown_ && #expr);                                    \
    } while (0)

static const uint8_t KEY[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static const std::string USER(40, 'u'), ADMIN(40, 'a'), REPL(40, 'r');

static bool wait_for(const std::function<bool()>& f, int ms = 20000) {
    auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < end) {
        try {
            if (f()) return true;
        } catch (...) {
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return false;
}

struct Daemon {
    ServerConfig cfg;
    std::unique_ptr<Server> srv;
    std::thread th;

    Daemon(const std::string& name, uint8_t role, const std::vector<std::string>& peers, bool fresh = true) {
        cfg.db_path = dir + "/" + name + ".adb";
        cfg.log_dir = dir + "/" + name + "-log";
        cfg.listen.push_back(addr(name));
        std::memcpy(cfg.key, KEY, 32);
        cfg.tokens.user = USER;
        cfg.tokens.admin = ADMIN;
        cfg.tokens.replica = REPL;
        cfg.role = role;
        cfg.peers = peers;
        cfg.read_handles = 4;
        if (fresh) {
            std::string cmd = "rm -rf '" + cfg.db_path + "' '" + cfg.db_path + "-readers' '" + cfg.log_dir + "'";
            if (std::system(cmd.c_str()) != 0) std::fprintf(stderr, "  could not clean %s\n", name.c_str());
        }
    }
    ~Daemon() { stop(); }

    static std::string addr(const std::string& name) { return "unix:" + dir + "/" + name + ".sock"; }

    void start() {
        srv.reset(new Server(cfg));
        th = std::thread([this] { srv->run(); });
        std::string sock = cfg.listen[0].substr(5);
        wait_for([&] {
            struct stat st;
            return stat(sock.c_str(), &st) == 0;
        }, 5000);
    }
    void stop() {
        if (!srv) return;
        srv->stop();
        th.join();
        srv.reset();
    }
};

static std::unique_ptr<Remote> client(const std::string& servers, bool any_role = false, bool admin = false) {
    RemoteOptions o;
    size_t pos = 0;
    while (pos <= servers.size()) {
        size_t c = servers.find(',', pos);
        if (c == std::string::npos) c = servers.size();
        o.servers.push_back(servers.substr(pos, c - pos));
        pos = c + 1;
    }
    o.token = admin ? ADMIN : USER;
    o.admin = admin;
    o.any_role = any_role;
    return std::unique_ptr<Remote>(new Remote(o));
}

struct Status {
    uint8_t role = 0;
    uint64_t epoch = 0, lsn = 0;
};

static Status status(const std::string& addr) {
    auto c = net::dial(net::parse_addr(addr), nullptr, 3000);
    uint8_t r;
    uint64_t e;
    client_handshake(*c, proto::AUTH_ADMIN, ADMIN, r, e);
    proto::Out q;
    q.u8(proto::STATUS);
    c->send(q.data());
    std::string buf;
    if (!c->recv(buf, 1u << 20)) fail(Error::IO, "closed");
    proto::In in(buf);
    if (in.u8() != proto::OK) fail(Error::IO, "status failed");
    Status s;
    s.role = in.u8();
    s.epoch = in.u64();
    s.lsn = in.u64();
    return s;
}

static uint64_t promote(const std::string& addr) {
    auto c = net::dial(net::parse_addr(addr), nullptr, 10000);
    uint8_t r;
    uint64_t e;
    client_handshake(*c, proto::AUTH_ADMIN, ADMIN, r, e);
    proto::Out q;
    q.u8(proto::PROMOTE);
    c->send(q.data());
    std::string buf;
    if (!c->recv(buf, 1024)) fail(Error::IO, "closed");
    proto::In in(buf);
    if (in.u8() != proto::OK) fail(Error::IO, "promote failed");
    return in.u64();
}

static void test_basic() {
    Daemon p("basic", proto::PRIMARY, {});
    p.start();
    auto db = client(Daemon::addr("basic"));
    db->put("users", "alice", "1");
    db->put("users", "bob", "2");
    std::string v;
    CHECK(db->get("users", "alice", v) && v == "1");
    CHECK(!db->get("users", "carol", v));
    CHECK(db->has("users", "bob"));
    CHECK(db->count("users") == 2);
    CHECK(db->del("users", "bob"));
    CHECK(!db->del("users", "bob"));
    CHECK(db->count("users") == 1);
    db->create_table("empty");
    auto t = db->tables();
    CHECK(t.size() == 2 && t[0] == "empty" && t[1] == "users");
    CHECK(db->drop("empty"));
    CHECK(!db->drop("empty"));
    auto rows = db->scan("users", "", "", 10, false, false);
    CHECK(rows.size() == 1 && rows[0].first == "alice" && rows[0].second == "1");
    std::string big(3u << 20, 'x');
    db->put("users", "big", big);
    CHECK(db->get("users", "big", v) && v == big);

    CHECK_THROWS(Error::ARG, db->put("_astra.sys", "lsn", "x"));
    CHECK_THROWS(Error::ARG, db->get("_astra.sys", "lsn", v));
    CHECK_THROWS(Error::ARG, db->put("bad name", "k", "v"));
    CHECK_THROWS(Error::ARG, db->scan("users", "", "", 0, false, false));

    RemoteOptions bad;
    bad.servers.push_back(Daemon::addr("basic"));
    bad.token = std::string(40, 'x');
    CHECK_THROWS(Error::BADKEY, Remote r(bad));
    bad.token = ADMIN;   // right token, wrong kind
    CHECK_THROWS(Error::BADKEY, Remote r(bad));
    CHECK_THROWS(Error::BADKEY, db->check());

    auto adm = client(Daemon::addr("basic"), false, true);
    CHECK(adm->check().ok);

    // the server survives a restart and replays nothing twice
    db.reset();
    adm.reset();
    p.stop();
    p.start();
    db = client(Daemon::addr("basic"));
    CHECK(db->get("users", "alice", v) && v == "1");
    CHECK(db->count("users") == 2);
}

// every call inside a remote write transaction must answer like a local one
static void test_overlay_model() {
    Daemon p("model", proto::PRIMARY, {});
    p.start();
    auto db = client(Daemon::addr("model"));
    std::string ref_path = dir + "/model-ref.adb";
    std::remove(ref_path.c_str());
    std::remove((ref_path + "-readers").c_str());
    Options o;
    Db ref(ref_path, KEY, o);

    std::mt19937 rng(7);
    auto key = [&] { return "k" + std::to_string(rng() % 40); };
    const char* tables[] = {"a", "b"};
    for (int round = 0; round < 60; round++) {
        db->begin(true);
        ref.begin(true);
        for (int step = 0; step < 30; step++) {
            std::string t = tables[rng() % 2], k = key(), v;
            switch (rng() % 9) {
            case 0:
            case 1: {
                std::string val = std::to_string(rng());
                db->put(t, k, val);
                ref.put(t, k, val);
                break;
            }
            case 2:
                CHECK(db->del(t, k) == ref.del(t, k));
                break;
            case 3: {
                std::string a, b;
                bool fa = db->get(t, k, a), fb = ref.get(t, k, b);
                CHECK(fa == fb && a == b);
                break;
            }
            case 4:
                CHECK(db->count(t) == ref.count(t));
                break;
            case 5: {
                std::string s = rng() % 2 ? key() : "", e = rng() % 2 ? key() : "";
                size_t lim = 1 + rng() % 15;
                bool rev = rng() % 2, ko = rng() % 2;
                CHECK(db->scan(t, s, e, lim, rev, ko) == ref.scan(t, s, e, lim, rev, ko));
                break;
            }
            case 6:
                if (rng() % 6 == 0) CHECK(db->drop(t) == ref.drop(t));
                break;
            case 7:
                CHECK(db->tables() == ref.tables());
                break;
            case 8:
                CHECK(db->has(t, k) == ref.has(t, k));
                break;
            }
        }
        if (rng() % 4 == 0) {
            db->rollback();
            ref.rollback();
        } else {
            db->commit();
            ref.commit();
        }
        for (const char* t : tables) {
            CHECK(db->count(t) == ref.count(t));
            CHECK(db->scan(t, "", "", 100, false, false) == ref.scan(t, "", "", 100, false, false));
        }
    }
}

static void test_conflicts() {
    Daemon p("conflict", proto::PRIMARY, {});
    p.start();
    auto a = client(Daemon::addr("conflict"));
    auto b = client(Daemon::addr("conflict"));
    std::string v;
    a->put("t", "x", "1");

    a->begin(true);
    CHECK(a->get("t", "x", v) && v == "1");
    b->put("t", "x", "2");
    a->put("t", "y", "from a");
    CHECK_THROWS(Error::CONFLICT, a->commit());
    CHECK(!a->in_txn());
    CHECK(!b->get("t", "y", v));

    a->begin(true);
    a->get("t", "x", v);
    b->put("t", "other", "1");   // not something a read
    a->put("t", "y", "ok");
    a->commit();
    CHECK(b->get("t", "y", v) && v == "ok");

    a->begin(true);
    a->scan("t", "a", "c", 100, false, true);
    b->put("t", "b", "new row in the range");
    a->put("t", "z", "1");
    CHECK_THROWS(Error::CONFLICT, a->commit());

    a->begin(true);
    a->count("t");
    b->del("t", "other");
    a->put("t", "z", "1");
    CHECK_THROWS(Error::CONFLICT, a->commit());

    // a read transaction keeps its snapshot
    a->begin(false);
    CHECK(a->get("t", "x", v) && v == "2");
    b->put("t", "x", "3");
    CHECK(a->get("t", "x", v) && v == "2");
    CHECK_THROWS(Error::STATE, a->put("t", "x", "4"));
    a->commit();
    CHECK(a->get("t", "x", v) && v == "3");
}

static void test_many_writers() {
    Daemon p("many", proto::PRIMARY, {});
    p.start();
    std::vector<std::thread> ts;
    std::atomic<int> errors{0};
    for (int i = 0; i < 8; i++) {
        ts.emplace_back([i, &errors] {
            try {
                auto db = client(Daemon::addr("many"));
                for (int j = 0; j < 200; j++) db->put("rows", std::to_string(i) + ":" + std::to_string(j), "v");
                // read, add one, write back; conflicts are retried like the PHP side does
                for (int j = 0; j < 50; j++) {
                    for (int attempt = 0;; attempt++) {
                        db->begin(true);
                        std::string v;
                        long n = db->get("ctr", "n", v) ? std::stol(v) : 0;
                        db->put("ctr", "n", std::to_string(n + 1));
                        try {
                            db->commit();
                            break;
                        } catch (const Error& e) {
                            if (e.code != Error::CONFLICT || attempt > 200) throw;
                        }
                    }
                }
            } catch (const std::exception& e) {
                std::fprintf(stderr, "  writer: %s\n", e.what());
                errors++;
            }
        });
    }
    for (auto& t : ts) t.join();
    CHECK(errors == 0);
    auto db = client(Daemon::addr("many"));
    std::string v;
    CHECK(db->count("rows") == 1600);
    CHECK(db->get("ctr", "n", v) && v == "400");
}

static void test_bad_input() {
    Daemon p("fuzz", proto::PRIMARY, {});
    p.start();
    std::mt19937 rng(3);
    // junk before the handshake
    for (int i = 0; i < 20; i++) {
        auto c = net::dial(net::parse_addr(Daemon::addr("fuzz")), nullptr, 2000);
        std::string junk(rng() % 200, '\0');
        for (auto& ch : junk) ch = static_cast<char>(rng());
        try {
            std::string hello;
            c->recv(hello, 1024);
            c->send(junk);
            std::string reply;
            CHECK(!c->recv(reply, 1024));
        } catch (const Error&) {
        }
    }
    // junk after it
    for (int i = 0; i < 200; i++) {
        auto c = net::dial(net::parse_addr(Daemon::addr("fuzz")), nullptr, 2000);
        uint8_t r;
        uint64_t e;
        client_handshake(*c, proto::AUTH_USER, USER, r, e);
        std::string junk(1 + rng() % 64, '\0');
        for (auto& ch : junk) ch = static_cast<char>(rng());
        junk[0] = static_cast<char>(proto::GET + rng() % 25);
        try {
            c->send(junk);
            std::string reply;
            if (c->recv(reply, proto::MAX_FRAME)) CHECK(!reply.empty());
        } catch (const Error&) {
        }
    }
    // a cut short request gets an error and the connection stays usable
    {
        auto c = net::dial(net::parse_addr(Daemon::addr("fuzz")), nullptr, 2000);
        uint8_t r;
        uint64_t e;
        client_handshake(*c, proto::AUTH_USER, USER, r, e);
        try {
            c->send(std::string("\x0a", 1));
            std::string reply;
            CHECK(c->recv(reply, 1024) && reply[0] == static_cast<char>(proto::ERR));
        } catch (const Error&) {
            CHECK(false);
        }
    }
    auto db = client(Daemon::addr("fuzz"));
    db->put("still", "here", "yes");
    std::string v;
    CHECK(db->get("still", "here", v) && v == "yes");
}

static void test_replication() {
    std::string pa = Daemon::addr("prim"), ra = Daemon::addr("repl");
    Daemon p("prim", proto::PRIMARY, {ra});
    Daemon r("repl", proto::REPLICA, {pa});
    p.start();
    auto db = client(pa);
    for (int i = 0; i < 300; i++) db->put("before", std::to_string(i), std::string(100 + i, 'b'));
    r.start();

    for (int i = 0; i < 100; i++) db->put("after", std::to_string(i), "a");
    db->drop("before");
    db->put("before", "back", "1");
    std::string v;
    CHECK(wait_for([&] {
        auto rd = client(ra, true);
        return rd->count("after") == 100 && rd->count("before") == 1;
    }));
    {
        auto rd = client(ra, true);
        CHECK_THROWS(Error::BUSY, rd->put("x", "y", "z"));
        CHECK_THROWS(Error::IO, client(ra));   // only a replica there
    }

    // failover: the replica takes over, the old primary steps down and follows
    uint64_t ep = promote(ra);
    CHECK(ep >= 2);
    CHECK(wait_for([&] { return status(pa).role == proto::REPLICA; }));
    auto both = client(pa + "," + ra);
    both->put("after", "post", "failover");
    CHECK(wait_for([&] {
        auto rd = client(pa, true);
        std::string got;
        return rd->get("after", "post", got) && got == "failover";
    }));
    Status sp = status(pa), sr = status(ra);
    CHECK(sr.role == proto::PRIMARY && sp.role == proto::REPLICA);
    CHECK(sp.epoch == sr.epoch);

    // restarting the old primary keeps it a replica
    both.reset();
    db.reset();
    p.stop();
    p.start();
    CHECK(wait_for([&] { return status(pa).role == proto::REPLICA && status(pa).lsn == status(ra).lsn; }));
}

int main(int argc, char** argv) {
    if (argc < 2 || argv[1][0] != '/') {
        std::fprintf(stderr, "usage: %s <absolute temp dir>\n", argv[0]);
        return 2;
    }
    dir = argv[1];
    struct Case {
        const char* name;
        std::function<void()> fn;
    } cases[] = {
        {"basic", test_basic},
        {"overlay model", test_overlay_model},
        {"conflicts", test_conflicts},
        {"many writers", test_many_writers},
        {"bad input", test_bad_input},
        {"replication", test_replication},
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
    std::printf("\n%d checks, %d failed\n", checks.load(), failures);
    return failures ? 1 : 0;
}
