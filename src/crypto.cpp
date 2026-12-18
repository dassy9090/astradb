#include "crypto.h"

#include <climits>
#include <cstring>
#include <memory>

#include "format.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif
#else
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

namespace astra {

#ifdef _WIN32

namespace {
struct Cng {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
};

void fill_info(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO& info, const uint8_t* nonce,
               const uint8_t* aad, size_t aad_len, uint8_t* tag) {
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonce);
    info.cbNonce = 12;
    info.pbAuthData = const_cast<PUCHAR>(aad);
    info.cbAuthData = static_cast<ULONG>(aad_len);
    info.pbTag = tag;
    info.cbTag = 16;
}
}

void random_bytes(uint8_t* out, size_t n) {
    while (n) {
        ULONG k = n > 0x10000000 ? 0x10000000 : static_cast<ULONG>(n);
        if (!NT_SUCCESS(BCryptGenRandom(nullptr, out, k, BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
            fail(Error::IO, "system random source failed");
        out += k;
        n -= k;
    }
}

void secure_zero(void* p, size_t n) { SecureZeroMemory(p, n); }

Aead::Aead(const uint8_t key[32]) {
    std::memcpy(key_, key, 32);
    auto* c = new Cng();
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&c->alg, BCRYPT_AES_ALGORITHM, nullptr, 0)) ||
        !NT_SUCCESS(BCryptSetProperty(c->alg, BCRYPT_CHAINING_MODE,
                                      reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                      sizeof(BCRYPT_CHAIN_MODE_GCM), 0)) ||
        !NT_SUCCESS(BCryptGenerateSymmetricKey(c->alg, &c->key, nullptr, 0, key_, 32, 0))) {
        if (c->key) BCryptDestroyKey(c->key);
        if (c->alg) BCryptCloseAlgorithmProvider(c->alg, 0);
        delete c;
        secure_zero(key_, sizeof key_);
        fail(Error::IO, "could not set up AES-GCM");
    }
    impl_ = c;
}

Aead::~Aead() {
    auto* c = static_cast<Cng*>(impl_);
    if (c) {
        BCryptDestroyKey(c->key);
        BCryptCloseAlgorithmProvider(c->alg, 0);
        delete c;
    }
    secure_zero(key_, sizeof key_);
}

void Aead::seal(const uint8_t nonce[12], const uint8_t* aad, size_t aad_len,
                const uint8_t* plain, size_t n, uint8_t* cipher, uint8_t tag[16]) const {
    auto* c = static_cast<Cng*>(impl_);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    fill_info(info, nonce, aad, aad_len, tag);
    ULONG out = 0;
    NTSTATUS s = BCryptEncrypt(c->key, const_cast<PUCHAR>(plain), static_cast<ULONG>(n), &info,
                               nullptr, 0, cipher, static_cast<ULONG>(n), &out, 0);
    if (!NT_SUCCESS(s) || out != n) fail(Error::IO, "page encryption failed");
}

bool Aead::open(const uint8_t nonce[12], const uint8_t* aad, size_t aad_len,
                const uint8_t* cipher, size_t n, const uint8_t tag[16], uint8_t* plain) const {
    auto* c = static_cast<Cng*>(impl_);
    uint8_t t[16];
    std::memcpy(t, tag, 16);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    fill_info(info, nonce, aad, aad_len, t);
    ULONG out = 0;
    NTSTATUS s = BCryptDecrypt(c->key, const_cast<PUCHAR>(cipher), static_cast<ULONG>(n), &info,
                               nullptr, 0, plain, static_cast<ULONG>(n), &out, 0);
    if (!NT_SUCCESS(s) || out != n) {
        secure_zero(plain, n);
        return false;
    }
    return true;
}

#else

namespace {
struct CtxFree {
    void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); }
};
using Ctx = std::unique_ptr<EVP_CIPHER_CTX, CtxFree>;

Ctx new_ctx() {
    Ctx c(EVP_CIPHER_CTX_new());
    if (!c) fail(Error::NOMEM, "out of memory (cipher context)");
    return c;
}
}

void random_bytes(uint8_t* out, size_t n) {
    while (n) {
        int k = n > INT_MAX ? INT_MAX : static_cast<int>(n);
        if (RAND_bytes(out, k) != 1) fail(Error::IO, "system random source failed");
        out += k;
        n -= static_cast<size_t>(k);
    }
}

void secure_zero(void* p, size_t n) { OPENSSL_cleanse(p, n); }

Aead::Aead(const uint8_t key[32]) { std::memcpy(key_, key, 32); }

Aead::~Aead() { secure_zero(key_, sizeof key_); }

void Aead::seal(const uint8_t nonce[12], const uint8_t* aad, size_t aad_len,
                const uint8_t* plain, size_t n, uint8_t* cipher, uint8_t tag[16]) const {
    if (n > INT_MAX || aad_len > INT_MAX) fail(Error::ARG, "block too large to encrypt");
    Ctx c = new_ctx();
    int len = 0, fin = 0;
    if (EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_EncryptInit_ex(c.get(), nullptr, nullptr, key_, nonce) != 1 ||
        (aad_len && EVP_EncryptUpdate(c.get(), nullptr, &len, aad, static_cast<int>(aad_len)) != 1) ||
        EVP_EncryptUpdate(c.get(), cipher, &len, plain, static_cast<int>(n)) != 1 ||
        EVP_EncryptFinal_ex(c.get(), cipher + len, &fin) != 1 ||
        static_cast<size_t>(len + fin) != n ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
        fail(Error::IO, "page encryption failed");
    }
}

bool Aead::open(const uint8_t nonce[12], const uint8_t* aad, size_t aad_len,
                const uint8_t* cipher, size_t n, const uint8_t tag[16], uint8_t* plain) const {
    if (n > INT_MAX || aad_len > INT_MAX) return false;
    Ctx c = new_ctx();
    uint8_t t[16];
    std::memcpy(t, tag, 16);
    int len = 0, fin = 0;
    bool ok = EVP_DecryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(c.get(), nullptr, nullptr, key_, nonce) == 1 &&
              (!aad_len || EVP_DecryptUpdate(c.get(), nullptr, &len, aad, static_cast<int>(aad_len)) == 1) &&
              EVP_DecryptUpdate(c.get(), plain, &len, cipher, static_cast<int>(n)) == 1 &&
              EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, t) == 1 &&
              EVP_DecryptFinal_ex(c.get(), plain + len, &fin) == 1 &&
              static_cast<size_t>(len + fin) == n;
    if (!ok) secure_zero(plain, n);
    return ok;
}

#endif

}