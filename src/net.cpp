#include "net.h"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "format.h"
#include "proto.h"

namespace astra {
namespace net {

namespace {

// SSL_write can raise SIGPIPE
// swallow it without touching the process handler


class NoSigpipe {
public:
    NoSigpipe() {
        sigemptyset(&set_);
        sigaddset(&set_, SIGPIPE);
        sigset_t pend;
        sigpending(&pend);
        was_pending_ = sigismember(&pend, SIGPIPE) == 1;
        pthread_sigmask(SIG_BLOCK, &set_, &old_);
    }
    ~NoSigpipe() {
        if (!was_pending_) {
            sigset_t pend;
            sigpending(&pend);
            if (sigismember(&pend, SIGPIPE) == 1) {
                struct timespec zero = {0, 0};
                sigtimedwait(&set_, nullptr, &zero);
            }
        }
        pthread_sigmask(SIG_SETMASK, &old_, nullptr);
    }

private:
    sigset_t set_, old_;
    bool was_pending_ = false;
};

std::string ssl_error() {
    unsigned long e = ERR_get_error();
    if (!e) return "tls error";
    char buf[256];
    ERR_error_string_n(e, buf, sizeof buf);
    ERR_clear_error();
    return buf;
}

std::string peer_name(const sockaddr_storage& ss) {
    char buf[INET6_ADDRSTRLEN] = "?";
    if (ss.ss_family == AF_INET)
        inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(ss).sin_addr, buf, sizeof buf);
    else if (ss.ss_family == AF_INET6)
        inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(ss).sin6_addr, buf, sizeof buf);
    else
        return "unix";
    return buf;
}

void set_timeouts(int fd, int ms) {
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

}  // namespace

Addr parse_addr(const std::string& s) {
    Addr a;
    a.text = s;
    if (s.compare(0, 5, "unix:") == 0) {
        a.unix_sock = true;
        a.path = s.substr(5);
        if (a.path.empty() || a.path[0] != '/' || a.path.size() >= sizeof(sockaddr_un::sun_path))
            fail(Error::ARG, "unix socket path must be absolute and short: " + s);
        return a;
    }
    if (s.compare(0, 4, "tcp:") != 0) fail(Error::ARG, "address must start with unix: or tcp: " + s);
    std::string rest = s.substr(4);
    size_t colon;
    if (!rest.empty() && rest[0] == '[') {
        size_t close = rest.find(']');
        if (close == std::string::npos || close + 1 >= rest.size() || rest[close + 1] != ':')
            fail(Error::ARG, "bad address: " + s);
        a.host = rest.substr(1, close - 1);
        colon = close + 1;
    } else {
        colon = rest.rfind(':');
        if (colon == std::string::npos) fail(Error::ARG, "address needs a port: " + s);
        a.host = rest.substr(0, colon);
    }
    a.port = rest.substr(colon + 1);
    if (a.host.empty() || a.port.empty() || a.port.size() > 5 || a.port.find_first_not_of("0123456789") != std::string::npos)
        fail(Error::ARG, "bad address: " + s);
    int p = std::stoi(a.port);
    if (p < 1 || p > 65535) fail(Error::ARG, "bad port: " + s);
    return a;
}

bool is_loopback(const Addr& a) {
    if (a.unix_sock) return true;
    if (a.host == "localhost" || a.host == "::1") return true;
    return a.host.compare(0, 4, "127.") == 0;
}

Conn::Conn(int fd, SSL* ssl, std::string peer) : fd_(fd), ssl_(ssl), peer_(std::move(peer)) {}

Conn::~Conn() {
    if (ssl_) {
        NoSigpipe guard;
        SSL_shutdown(ssl_);
        SSL_free(ssl_);
    }
    if (fd_ >= 0) ::close(fd_);
}

void Conn::write_all(const void* p, size_t n) {
    NoSigpipe guard;
    auto* b = static_cast<const uint8_t*>(p);
    while (n) {
        int chunk = n > (1u << 30) ? (1 << 30) : static_cast<int>(n);
        ssize_t w;
        if (ssl_) {
            w = SSL_write(ssl_, b, chunk);
            if (w <= 0) fail(Error::IO, "connection lost while sending (" + ssl_error() + ")");
        } else {
            w = ::send(fd_, b, static_cast<size_t>(chunk), MSG_NOSIGNAL);
            if (w < 0) {
                if (errno == EINTR) continue;
                fail(Error::IO, std::string("connection lost while sending: ") + std::strerror(errno));
            }
        }
        b += w;
        n -= static_cast<size_t>(w);
    }
}

bool Conn::read_all(void* p, size_t n, bool eof_ok) {
    auto* b = static_cast<uint8_t*>(p);
    size_t got = 0;
    while (got < n) {
        size_t want = n - got;
        int chunk = want > (1u << 30) ? (1 << 30) : static_cast<int>(want);
        ssize_t r;
        if (ssl_) {
            r = SSL_read(ssl_, b + got, chunk);
            if (r <= 0) {
                int e = SSL_get_error(ssl_, static_cast<int>(r));
                if (e == SSL_ERROR_ZERO_RETURN || (e == SSL_ERROR_SYSCALL && r == 0)) r = 0;
                else fail(Error::IO, "connection lost while reading (" + ssl_error() + ")");
            }
        } else {
            r = ::recv(fd_, b + got, static_cast<size_t>(chunk), 0);
            if (r < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) fail(Error::IO, "timed out waiting for the other side");
                fail(Error::IO, std::string("connection lost while reading: ") + std::strerror(errno));
            }
        }
        if (r == 0) {
            if (got == 0 && eof_ok) return false;
            fail(Error::IO, "connection closed mid message");
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

void Conn::send(const std::string& payload) {
    if (payload.size() > proto::MAX_FRAME) fail(Error::ARG, "message too large");
    std::string frame(4, '\0');
    put32(reinterpret_cast<uint8_t*>(&frame[0]), static_cast<uint32_t>(payload.size()));
    frame += payload;
    write_all(frame.data(), frame.size());
}

bool Conn::recv_len(uint32_t& len, uint32_t max) {
    uint8_t hdr[4];
    if (!read_all(hdr, 4, true)) return false;
    len = get32(hdr);
    if (len > max) fail(Error::ARG, "message too large");
    return true;
}

void Conn::recv_body(std::string& payload, uint32_t len) {
    payload.assign(len, '\0');
    if (len) read_all(&payload[0], len, false);
}

bool Conn::recv(std::string& payload, uint32_t max) {
    uint32_t len;
    if (!recv_len(len, max)) return false;
    recv_body(payload, len);
    return true;
}

bool Conn::readable(int timeout_ms) {
    if (ssl_ && SSL_pending(ssl_) > 0) return true;
    struct pollfd pfd;
    pfd.fd = fd_;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int r;
    do {
        r = poll(&pfd, 1, timeout_ms);
    } while (r < 0 && errno == EINTR);
    return r > 0;
}

// between requests the server never speaks first, so anything readable means
// the connection was closed or is out of step
bool Conn::closed_by_peer() { return readable(0); }

void Conn::set_timeout(int ms) { set_timeouts(fd_, ms); }

void Conn::shutdown() noexcept {
    if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
}

SSL_CTX* server_tls(const std::string& cert, const std::string& key) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) fail(Error::NOMEM, "cannot create tls context");
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_RENEGOTIATION |
                                 SSL_OP_NO_TICKET);
    // no post handshake tickets: an idle connection must stay silent
    SSL_CTX_set_num_tickets(ctx, 0);
    if (SSL_CTX_use_certificate_chain_file(ctx, cert.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key.c_str(), SSL_FILETYPE_PEM) != 1 || SSL_CTX_check_private_key(ctx) != 1) {
        std::string why = ssl_error();
        SSL_CTX_free(ctx);
        fail(Error::ARG, "tls certificate or key not usable: " + why);
    }
    return ctx;
}

SSL_CTX* client_tls(const std::string& ca) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) fail(Error::NOMEM, "cannot create tls context");
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    int ok = ca.empty() ? SSL_CTX_set_default_verify_paths(ctx) : SSL_CTX_load_verify_locations(ctx, ca.c_str(), nullptr);
    if (ok != 1) {
        std::string why = ssl_error();
        SSL_CTX_free(ctx);
        fail(Error::ARG, "tls ca not usable: " + why);
    }
    return ctx;
}

void free_tls(SSL_CTX* ctx) noexcept {
    if (ctx) SSL_CTX_free(ctx);
}

int listen_on(const Addr& a) {
    if (a.unix_sock) {
        struct stat st;
        if (lstat(a.path.c_str(), &st) == 0) {
            if (!S_ISSOCK(st.st_mode)) fail(Error::ARG, "refusing to replace a non socket at " + a.path);
            ::unlink(a.path.c_str());
        }
        int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) fail(Error::IO, "cannot create socket");
        sockaddr_un sa;
        std::memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        std::memcpy(sa.sun_path, a.path.c_str(), a.path.size());
        mode_t old = umask(0117);
        int rc = ::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa);
        umask(old);
        if (rc != 0 || ::listen(fd, 256) != 0) {
            ::close(fd);
            fail(Error::IO, "cannot listen on " + a.text + ": " + std::strerror(errno));
        }
        return fd;
    }
    addrinfo hints;
    std::memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    addrinfo* res = nullptr;
    if (getaddrinfo(a.host.c_str(), a.port.c_str(), &hints, &res) != 0 || !res)
        fail(Error::ARG, "cannot resolve " + a.text);
    int fd = ::socket(res->ai_family, res->ai_socktype | SOCK_CLOEXEC, res->ai_protocol);
    int one = 1;
    if (fd >= 0) setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (fd < 0 || ::bind(fd, res->ai_addr, res->ai_addrlen) != 0 || ::listen(fd, 256) != 0) {
        int e = errno;
        if (fd >= 0) ::close(fd);
        freeaddrinfo(res);
        fail(Error::IO, "cannot listen on " + a.text + ": " + std::strerror(e));
    }
    freeaddrinfo(res);
    return fd;
}

std::unique_ptr<Conn> accept_conn(int lfd, int timeout_ms) {
    sockaddr_storage ss;
    socklen_t len = sizeof ss;
    int fd = ::accept4(lfd, reinterpret_cast<sockaddr*>(&ss), &len, SOCK_CLOEXEC);
    if (fd < 0) return nullptr;
    set_timeouts(fd, timeout_ms);
    if (ss.ss_family != AF_UNIX) {
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    }
    return std::unique_ptr<Conn>(new Conn(fd, nullptr, peer_name(ss)));
}

void Conn::tls_accept(SSL_CTX* ctx) {
    if (ssl_ || !ctx || is_unix()) return;
    NoSigpipe guard;
    SSL* ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, fd_) != 1 || SSL_accept(ssl) != 1) {
        if (ssl) SSL_free(ssl);
        ERR_clear_error();
        fail(Error::IO, "tls handshake failed");
    }
    ssl_ = ssl;
}

std::unique_ptr<Conn> dial(const Addr& a, SSL_CTX* tls, int timeout_ms) {
    int fd = -1;
    if (a.unix_sock) {
        fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) fail(Error::IO, "cannot create socket");
        set_timeouts(fd, timeout_ms);
        sockaddr_un sa;
        std::memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        std::memcpy(sa.sun_path, a.path.c_str(), a.path.size());
        if (::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa) != 0) {
            int e = errno;
            ::close(fd);
            fail(Error::IO, "cannot connect to " + a.text + ": " + std::strerror(e));
        }
        return std::unique_ptr<Conn>(new Conn(fd, nullptr, "unix"));
    }
    if (!tls && !is_loopback(a)) fail(Error::ARG, "refusing to talk to " + a.text + " without tls");

    addrinfo hints;
    std::memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    addrinfo* res = nullptr;
    if (getaddrinfo(a.host.c_str(), a.port.c_str(), &hints, &res) != 0 || !res)
        fail(Error::IO, "cannot resolve " + a.text);
    int err = 0;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        set_timeouts(fd, timeout_ms);
        if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        err = errno;
        ::close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) fail(Error::IO, "cannot connect to " + a.text + ": " + std::strerror(err));
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);

    SSL* ssl = nullptr;
    if (tls) {
        ssl = SSL_new(tls);
        unsigned char ipbuf[16];
        bool is_ip = inet_pton(AF_INET, a.host.c_str(), ipbuf) == 1 || inet_pton(AF_INET6, a.host.c_str(), ipbuf) == 1;
        bool ok = ssl && SSL_set_fd(ssl, fd) == 1;
        if (ok && is_ip) ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), a.host.c_str()) == 1;
        if (ok && !is_ip) ok = SSL_set1_host(ssl, a.host.c_str()) == 1 && SSL_set_tlsext_host_name(ssl, a.host.c_str()) == 1;
        NoSigpipe guard;
        if (ok) ok = SSL_connect(ssl) == 1 && SSL_get_verify_result(ssl) == X509_V_OK;
        if (!ok) {
            std::string why = ssl_error();
            if (ssl) SSL_free(ssl);
            ::close(fd);
            fail(Error::IO, "tls handshake with " + a.text + " failed: " + why);
        }
    }
    return std::unique_ptr<Conn>(new Conn(fd, ssl, a.host));
}

void hmac256(const std::string& key, const std::string& msg, uint8_t out[32]) {
    unsigned int len = 0;
    if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char*>(msg.data()),
              msg.size(), out, &len) ||
        len != 32)
        fail(Error::IO, "hmac failed");
}

std::string sha256(const std::string& data) {
    unsigned char out[32];
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), out, &len, EVP_sha256(), nullptr) != 1 || len != 32)
        fail(Error::IO, "sha256 failed");
    return std::string(reinterpret_cast<char*>(out), 32);
}

bool same(const uint8_t* a, const uint8_t* b, size_t n) { return CRYPTO_memcmp(a, b, n) == 0; }

}  // namespace net
}  // namespace astra
