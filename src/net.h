#pragma once

#include <cstdint>
#include <memory>
#include <string>

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;

namespace astra {
namespace net {

// "unix:/path" or "tcp:host:port" ("tcp:[::1]:7420" for IPv6)
struct Addr {
    bool unix_sock = false;
    std::string path, host, port;
    std::string text;
};
Addr parse_addr(const std::string& s);
bool is_loopback(const Addr& a);

class Conn {
public:
    Conn(int fd, SSL* ssl, std::string peer);
    ~Conn();
    Conn(const Conn&) = delete;
    Conn& operator=(const Conn&) = delete;

    void send(const std::string& payload);
    // false on a clean close before any byte of the frame
    bool recv(std::string& payload, uint32_t max);
    bool recv_len(uint32_t& len, uint32_t max);
    void recv_body(std::string& payload, uint32_t len);
    bool readable(int timeout_ms);
    bool closed_by_peer();
    void set_timeout(int ms);
    void shutdown() noexcept;
    void tls_accept(SSL_CTX* ctx);
    bool is_unix() const { return peer_ == "unix"; }
    const std::string& peer() const { return peer_; }

private:
    void write_all(const void* p, size_t n);
    bool read_all(void* p, size_t n, bool eof_ok);

    int fd_;
    SSL* ssl_;
    std::string peer_;
};

SSL_CTX* server_tls(const std::string& cert, const std::string& key);
SSL_CTX* client_tls(const std::string& ca);
void free_tls(SSL_CTX* ctx) noexcept;

int listen_on(const Addr& a);
// plain accept; call tls_accept on the connection's own thread
std::unique_ptr<Conn> accept_conn(int lfd, int timeout_ms);
std::unique_ptr<Conn> dial(const Addr& a, SSL_CTX* tls, int timeout_ms);

void hmac256(const std::string& key, const std::string& msg, uint8_t out[32]);
std::string sha256(const std::string& data);
bool same(const uint8_t* a, const uint8_t* b, size_t n);

}  // namespace net
}  // namespace astra
