// key comes from --key-file or ASTRADB_KEY, never from argv
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include "crypto.h"
#include "db.h"
#include "net.h"
#include "session.h"

using namespace astra;

namespace {

void usage() {
    std::fputs(
        "usage: astra keygen\n"
        "       astra <command> <db> [args] [--key-file FILE]\n"
        "\n"
        "commands:\n"
        "  check <db>                      verify every page and report\n"
        "  tables <db>                     list tables with record counts\n"
        "  get <db> <table> <key>          print a value (raw bytes)\n"
        "  put <db> <table> <key> [value]  store a value; reads stdin without one\n"
        "  del <db> <table> <key>\n"
        "  scan <db> <table> [prefix]      list keys\n"
        "  backup <db> <new file> [--new-key-file FILE]\n"
        "\n"
        "  status <server> --token-file FILE     role, epoch and replicas of an astrad\n"
        "  promote <server> --token-file FILE    make a replica the primary\n"
        "    server: unix:/run/astrad/astrad.sock or tcp:host:port, admin token,\n"
        "    --tls-ca FILE to check the server's certificate\n"
        "\n"
        "key: --key-file FILE, or ASTRADB_KEY in the environment (64 hex characters)\n",
        stderr);
}

std::unique_ptr<net::Conn> admin_conn(const std::string& server, const std::string& token_file,
                                      const std::string& ca) {
    std::ifstream f(token_file, std::ios::binary);
    if (!f) fail(Error::ARG, "cannot read the token file");
    std::string token((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    while (!token.empty() && (token.back() == '\n' || token.back() == '\r' || token.back() == ' ')) token.pop_back();
    net::Addr a = net::parse_addr(server);
    SSL_CTX* tls = nullptr;
    if (!a.unix_sock && (!ca.empty() || !net::is_loopback(a))) tls = net::client_tls(ca);
    std::unique_ptr<net::Conn> c;
    try {
        c = net::dial(a, tls, 10000);
        uint8_t role;
        uint64_t epoch;
        client_handshake(*c, proto::AUTH_ADMIN, token, role, epoch);
    } catch (...) {
        secure_zero(&token[0], token.size());
        c.reset();
        net::free_tls(tls);
        throw;
    }
    secure_zero(&token[0], token.size());
    // the SSL object keeps its own reference to the context
    net::free_tls(tls);
    return c;
}

proto::In admin_call(net::Conn& c, uint8_t type, std::string& buf) {
    proto::Out r;
    r.u8(type);
    c.send(r.data());
    if (!c.recv(buf, 1u << 20)) fail(Error::IO, "server closed the connection");
    proto::In in(buf);
    uint8_t st = in.u8();
    if (st == proto::ERR) {
        in.i32();
        fail(Error::IO, in.str(1000));
    }
    if (st != proto::OK) fail(Error::IO, "unexpected reply");
    return in;
}

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_hex_key(std::string s, uint8_t out[32]) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    if (s.size() != 64) return false;
    for (size_t i = 0; i < 32; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    secure_zero(&s[0], s.size());
    return true;
}

bool load_key(const std::string& file, uint8_t out[32]) {
    if (!file.empty()) {
        std::ifstream f(file, std::ios::binary);
        if (!f) return false;
        std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (s.size() == 32) {
            std::memcpy(out, s.data(), 32);
            secure_zero(&s[0], s.size());
            return true;
        }
        return parse_hex_key(s, out);
    }
    const char* env = std::getenv("ASTRADB_KEY");
    return env && parse_hex_key(env, out);
}

std::string printable(const std::string& s) {
    static const char hex[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : s) {
        if (c >= 0x20 && c < 0x7f && c != '\\') {
            out += static_cast<char>(c);
        } else {
            out += "\\x";
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    }
    return out;
}

std::string prefix_end(std::string p) {
    while (!p.empty() && static_cast<unsigned char>(p.back()) == 0xff) p.pop_back();
    if (!p.empty()) p.back() = static_cast<char>(static_cast<unsigned char>(p.back()) + 1);
    return p;
}

}

int main(int argc, char** argv) {
    std::vector<std::string> args;
    std::string key_file, new_key_file, token_file, tls_ca;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if ((a == "--key-file" || a == "--new-key-file") && i + 1 < argc) {
            (a == "--key-file" ? key_file : new_key_file) = argv[++i];
        } else if (a == "--token-file" && i + 1 < argc) {
            token_file = argv[++i];
        } else if (a == "--tls-ca" && i + 1 < argc) {
            tls_ca = argv[++i];
        } else {
            args.push_back(a);
        }
    }
    if (args.empty()) {
        usage();
        return 2;
    }

    try {
        const std::string& cmd = args[0];
        if (cmd == "keygen") {
            uint8_t k[32];
            random_bytes(k, sizeof k);
            for (uint8_t b : k) std::printf("%02x", b);
            std::printf("\n");
            secure_zero(k, sizeof k);
            return 0;
        }
        if (args.size() < 2) {
            usage();
            return 2;
        }
        if ((cmd == "status" || cmd == "promote") && args.size() == 2) {
            if (token_file.empty()) {
                std::fputs("astra: --token-file with the admin token is needed\n", stderr);
                return 2;
            }
            auto c = admin_conn(args[1], token_file, tls_ca);
            std::string buf;
            if (cmd == "promote") {
                proto::In in = admin_call(*c, proto::PROMOTE, buf);
                std::printf("primary now, epoch %llu\n", (unsigned long long)in.u64());
                return 0;
            }
            proto::In in = admin_call(*c, proto::STATUS, buf);
            uint8_t role = in.u8();
            uint64_t epoch = in.u64(), lsn = in.u64(), first = in.u64(), last = in.u64();
            in.str(64);
            bool split = in.u8() != 0;
            std::string follow = in.str(4096);
            std::printf("role %s, epoch %llu, applied %llu, log %llu..%llu\n",
                        role == proto::PRIMARY ? "primary" : "replica", (unsigned long long)epoch,
                        (unsigned long long)lsn, (unsigned long long)first, (unsigned long long)last);
            if (split) std::printf("warning: another primary has the same epoch, writes are held\n");
            if (!follow.empty()) std::printf("following %s\n", printable(follow).c_str());
            uint32_t n = in.u32();
            for (uint32_t i = 0; i < n; i++) {
                std::string peer = in.str(4096);
                uint64_t acked = in.u64();
                std::printf("replica %s at %llu (%llu behind)\n", printable(peer).c_str(), (unsigned long long)acked,
                            (unsigned long long)(lsn > acked ? lsn - acked : 0));
            }
            return 0;
        }
        uint8_t key[32];
        if (!load_key(key_file, key)) {
            std::fputs("astra: no usable key (use --key-file or ASTRADB_KEY)\n", stderr);
            return 2;
        }
        Options o;
        o.create = cmd == "put";
        o.readonly = cmd == "check" || cmd == "tables" || cmd == "get" || cmd == "scan" || cmd == "backup";
        Db db(args[1], key, o);

        if (cmd == "check" && args.size() == 2) {
            CheckReport r = db.check();
            std::printf("pages %llu, tree %llu, values %llu, free %llu (+%llu list pages), leaked %llu\n",
                        (unsigned long long)r.pages, (unsigned long long)r.tree_pages,
                        (unsigned long long)r.overflow_pages, (unsigned long long)r.free_pages,
                        (unsigned long long)r.freelist_pages, (unsigned long long)r.leaked_pages);
            std::printf("tables %llu, records %llu, last commit %llu\n", (unsigned long long)r.tables,
                        (unsigned long long)r.records, (unsigned long long)r.last_txn);
            for (const auto& p : r.problems) std::printf("problem: %s\n", printable(p).c_str());
            std::printf("%s\n", r.ok ? "ok" : "DAMAGED");
            secure_zero(key, sizeof key);
            return r.ok ? 0 : 1;
        }
        if (cmd == "tables" && args.size() == 2) {
            for (const auto& t : db.tables())
                std::printf("%s\t%llu\n", t.c_str(), (unsigned long long)db.count(t));
        } else if (cmd == "get" && args.size() == 4) {
            std::string v;
            if (!db.get(args[2], args[3], v)) {
                std::fputs("not found\n", stderr);
                return 1;
            }
            std::fwrite(v.data(), 1, v.size(), stdout);
        } else if (cmd == "put" && (args.size() == 4 || args.size() == 5)) {
            std::string v;
            if (args.size() == 5) {
                v = args[4];
            } else {
                v.assign(std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>());
            }
            db.put(args[2], args[3], v);
        } else if (cmd == "del" && args.size() == 4) {
            if (!db.del(args[2], args[3])) {
                std::fputs("not found\n", stderr);
                return 1;
            }
        } else if (cmd == "scan" && (args.size() == 3 || args.size() == 4)) {
            std::string start = args.size() == 4 ? args[3] : std::string();
            std::string end = start.empty() ? std::string() : prefix_end(start);
            auto rows = db.scan(args[2], start, end, 100000, false, true);
            for (const auto& r : rows) std::printf("%s\n", printable(r.first).c_str());
            if (rows.size() == 100000) std::fputs("(stopped after 100000 keys)\n", stderr);
        } else if (cmd == "backup" && args.size() == 3) {
            uint8_t nk[32];
            if (!new_key_file.empty()) {
                if (!load_key(new_key_file, nk)) {
                    std::fputs("astra: unreadable --new-key-file\n", stderr);
                    return 2;
                }
            } else {
                std::memcpy(nk, key, 32);
            }
            db.backup(args[2], nk);
            secure_zero(nk, sizeof nk);
        } else {
            usage();
            return 2;
        }
        secure_zero(key, sizeof key);
        return 0;
    } catch (const Error& e) {
        std::fprintf(stderr, "astra: %s\n", e.what());
        return 1;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "astra: %s\n", e.what());
        return 1;
    }
}
