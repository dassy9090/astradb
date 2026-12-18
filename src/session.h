#pragma once

#include <cstring>
#include <string>

#include "crypto.h"
#include "net.h"
#include "proto.h"

namespace astra {

// Both sides prove they know the token without sending it.
inline std::string auth_msg(const char* label, uint8_t kind, const uint8_t* a, const uint8_t* b) {
    std::string m(label);
    m.push_back(static_cast<char>(kind));
    m.append(reinterpret_cast<const char*>(a), 32);
    m.append(reinterpret_cast<const char*>(b), 32);
    return m;
}

struct Tokens {
    std::string user, admin, replica;
    const std::string& of(uint8_t kind) const {
        return kind == proto::AUTH_ADMIN ? admin : kind == proto::AUTH_REPLICA ? replica : user;
    }
};

// returns the kind the client proved, throws on anything else
inline uint8_t server_handshake(net::Conn& c, uint8_t role, uint64_t epoch, const Tokens& tokens) {
    uint8_t sn[32];
    random_bytes(sn, sizeof sn);
    proto::Out hello;
    hello.u8(proto::HELLO);
    hello.raw(proto::MAGIC, sizeof proto::MAGIC);
    hello.u8(role);
    hello.u64(epoch);
    hello.raw(sn, sizeof sn);
    c.send(hello.data());

    std::string msg;
    if (!c.recv(msg, 1024)) fail(Error::IO, "closed during handshake");
    proto::In in(msg);
    if (in.u8() != proto::AUTH) fail(Error::ARG, "expected auth");
    uint8_t kind = in.u8();
    uint8_t cn[32], mac[32];
    in.raw(cn, sizeof cn);
    in.raw(mac, sizeof mac);
    in.end();
    if (kind > proto::AUTH_REPLICA) fail(Error::ARG, "unknown auth kind");
    const std::string& token = tokens.of(kind);
    if (token.empty()) fail(Error::ARG, "auth kind not enabled");
    uint8_t want[32];
    net::hmac256(token, auth_msg("astra auth", kind, sn, cn), want);
    if (!net::same(want, mac, 32)) fail(Error::BADKEY, "bad token");

    uint8_t proof[32];
    net::hmac256(token, auth_msg("astra server", kind, cn, sn), proof);
    proto::Out ok;
    ok.u8(proto::AUTH_OK);
    ok.raw(proof, sizeof proof);
    c.send(ok.data());
    return kind;
}

inline void client_handshake(net::Conn& c, uint8_t kind, const std::string& token, uint8_t& role, uint64_t& epoch) {
    std::string msg;
    if (!c.recv(msg, 1024)) fail(Error::IO, "server closed during handshake");
    proto::In in(msg);
    char magic[sizeof proto::MAGIC];
    if (in.u8() != proto::HELLO) fail(Error::IO, "not an astrad server");
    in.raw(magic, sizeof magic);
    if (std::memcmp(magic, proto::MAGIC, sizeof magic) != 0) fail(Error::IO, "not an astrad server");
    role = in.u8();
    epoch = in.u64();
    uint8_t sn[32], cn[32], mac[32];
    in.raw(sn, sizeof sn);
    in.end();
    random_bytes(cn, sizeof cn);
    net::hmac256(token, auth_msg("astra auth", kind, sn, cn), mac);
    proto::Out auth;
    auth.u8(proto::AUTH);
    auth.u8(kind);
    auth.raw(cn, sizeof cn);
    auth.raw(mac, sizeof mac);
    c.send(auth.data());

    if (!c.recv(msg, 1024)) fail(Error::BADKEY, "server rejected the token");
    proto::In ok(msg);
    if (ok.u8() != proto::AUTH_OK) fail(Error::BADKEY, "server rejected the token");
    uint8_t proof[32], want[32];
    ok.raw(proof, sizeof proof);
    ok.end();
    net::hmac256(token, auth_msg("astra server", kind, cn, sn), want);
    if (!net::same(proof, want, 32)) fail(Error::BADKEY, "server could not prove it knows the token");
}

}  // namespace astra
