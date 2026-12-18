// astrad: serves one AstraDB file over a unix socket or tls
//   astrad /etc/astradb/astrad.conf

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

#include "server.h"

using namespace astra;

namespace {

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}

// secrets must belong to us and be closed to everyone else
std::string read_secret(const std::string& path, size_t max) {
    int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) fail(Error::ARG, "cannot open " + path + ": " + std::strerror(errno));
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        fail(Error::ARG, path + " is not a regular file");
    }
    if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        ::close(fd);
        fail(Error::ARG, path + " must be owned by this user with mode 600 or 400");
    }
    std::string s(max + 1, '\0');
    size_t got = 0;
    while (got < s.size()) {
        ssize_t r = ::read(fd, &s[got], s.size() - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += static_cast<size_t>(r);
    }
    ::close(fd);
    if (got > max) {
        secure_zero(&s[0], s.size());
        fail(Error::ARG, path + " is too large");
    }
    s.resize(got);
    std::string t = trim(s);
    secure_zero(&s[0], s.size());
    return t;
}

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void load_key(const std::string& path, uint8_t out[32]) {
    std::string hex = read_secret(path, 256);
    bool ok = hex.size() == 64;
    for (size_t i = 0; ok && i < 32; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) ok = false;
        else out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    secure_zero(&hex[0], hex.size());
    if (!ok) fail(Error::ARG, path + " must hold 64 hex characters");
}

std::string load_token(const std::string& path) {
    std::string t = read_secret(path, 1024);
    if (t.size() < 32) fail(Error::ARG, path + " must hold at least 32 characters (use astra keygen)");
    return t;
}

int to_int(const std::string& k, const std::string& v, long lo, long hi) {
    char* end = nullptr;
    errno = 0;
    long n = std::strtol(v.c_str(), &end, 10);
    if (errno || end == v.c_str() || *end || n < lo || n > hi)
        fail(Error::ARG, k + " must be a number from " + std::to_string(lo) + " to " + std::to_string(hi));
    return static_cast<int>(n);
}

std::vector<std::string> split_list(const std::string& v) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos <= v.size()) {
        size_t c = v.find(',', pos);
        if (c == std::string::npos) c = v.size();
        std::string s = trim(v.substr(pos, c - pos));
        if (!s.empty()) out.push_back(s);
        pos = c + 1;
    }
    return out;
}

ServerConfig load_config(const std::string& path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) fail(Error::ARG, "cannot read " + path);
    if (st.st_mode & 022) fail(Error::ARG, path + " must not be writable by group or others");

    std::ifstream f(path);
    if (!f) fail(Error::ARG, "cannot read " + path);
    ServerConfig c;
    std::string key_file, user_tok, admin_tok, replica_tok, role = "primary";
    std::string line;
    int n = 0;
    while (std::getline(f, line)) {
        n++;
        if (line.size() > 4096) fail(Error::ARG, path + ":" + std::to_string(n) + " line too long");
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        size_t eq = t.find('=');
        if (eq == std::string::npos) fail(Error::ARG, path + ":" + std::to_string(n) + " expected name = value");
        std::string k = trim(t.substr(0, eq)), v = trim(t.substr(eq + 1));
        if (k == "db") c.db_path = v;
        else if (k == "key_file") key_file = v;
        else if (k == "listen") c.listen.push_back(v);
        else if (k == "tls_cert") c.tls_cert = v;
        else if (k == "tls_key") c.tls_key = v;
        else if (k == "tls_ca") c.tls_ca = v;
        else if (k == "user_token_file") user_tok = v;
        else if (k == "admin_token_file") admin_tok = v;
        else if (k == "replica_token_file") replica_tok = v;
        else if (k == "log_dir") c.log_dir = v;
        else if (k == "log_keep_mb") c.log_keep_bytes = static_cast<uint64_t>(to_int(k, v, 64, 1 << 20)) << 20;
        else if (k == "role") role = v;
        else if (k == "peers") c.peers = split_list(v);
        else if (k == "sync_replicas") c.sync_replicas = to_int(k, v, 0, 16);
        else if (k == "sync_timeout_ms") c.sync_timeout_ms = to_int(k, v, 10, 600000);
        else if (k == "read_handles") c.read_handles = to_int(k, v, 1, 256);
        else if (k == "max_conns") c.max_conns = to_int(k, v, 1, 100000);
        else if (k == "idle_timeout_s") c.idle_timeout_ms = to_int(k, v, 1, 86400) * 1000;
        else if (k == "read_hold_s") c.read_hold_ms = to_int(k, v, 1, 3600) * 1000;
        else if (k == "request_mem_mb") c.request_mem_bytes = static_cast<uint64_t>(to_int(k, v, 128, 1 << 20)) << 20;
        else fail(Error::ARG, path + ":" + std::to_string(n) + " unknown setting " + k);
    }

    if (c.db_path.empty() || c.db_path[0] != '/') fail(Error::ARG, "db must be an absolute path");
    if (key_file.empty()) fail(Error::ARG, "key_file is required");
    if (c.listen.empty()) fail(Error::ARG, "at least one listen line is required");
    if (user_tok.empty()) fail(Error::ARG, "user_token_file is required");
    if (c.tls_cert.empty() != c.tls_key.empty()) fail(Error::ARG, "tls_cert and tls_key go together");
    if (role == "primary") c.role = proto::PRIMARY;
    else if (role == "replica") c.role = proto::REPLICA;
    else fail(Error::ARG, "role must be primary or replica");
    if (!c.peers.empty() && replica_tok.empty()) fail(Error::ARG, "peers need replica_token_file");
    if (c.role == proto::REPLICA && c.peers.empty()) fail(Error::ARG, "a replica needs peers to find its primary");
    if (c.sync_replicas > 0 && c.peers.empty()) fail(Error::ARG, "sync_replicas needs peers");
    for (const auto& p : c.peers) net::parse_addr(p);
    if (c.log_dir.empty()) c.log_dir = c.db_path + "-log";

    load_key(key_file, c.key);
    c.tokens.user = load_token(user_tok);
    if (!admin_tok.empty()) c.tokens.admin = load_token(admin_tok);
    if (!replica_tok.empty()) c.tokens.replica = load_token(replica_tok);
    if (c.tokens.user == c.tokens.admin || (!c.tokens.replica.empty() && c.tokens.replica == c.tokens.user))
        fail(Error::ARG, "each token must be different");
    return c;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: astrad /path/to/astrad.conf\n";
        return 2;
    }
    umask(077);

    // signals go to one thread only, so the rest can block in peace
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGHUP);
    sigaddset(&set, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);

    try {
        ServerConfig cfg = load_config(argv[1]);
        Server srv(cfg);
        secure_zero(cfg.key, sizeof cfg.key);
        for (std::string* t : {&cfg.tokens.user, &cfg.tokens.admin, &cfg.tokens.replica}) {
            if (!t->empty()) secure_zero(&(*t)[0], t->size());
        }
        std::thread sig([&] {
            for (;;) {
                int s = 0;
                if (sigwait(&set, &s) != 0) continue;
                if (s == SIGTERM || s == SIGINT) {
                    srv.stop();
                    return;
                }
            }
        });
        try {
            srv.run();
        } catch (...) {
            pthread_kill(sig.native_handle(), SIGTERM);
            sig.join();
            throw;
        }
        pthread_kill(sig.native_handle(), SIGTERM);
        sig.join();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "astrad: " << e.what() << "\n";
        return 1;
    }
}
