#pragma once

#include <cstddef>
#include <cstdint>

namespace astra {

void random_bytes(uint8_t* out, size_t n);
void secure_zero(void* p, size_t n);

class Aead {
public:
    explicit Aead(const uint8_t key[32]);
    ~Aead();
    Aead(const Aead&) = delete;
    Aead& operator=(const Aead&) = delete;

    void seal(const uint8_t nonce[12], const uint8_t* aad, size_t aad_len,
              const uint8_t* plain, size_t n, uint8_t* cipher, uint8_t tag[16]) const;
    bool open(const uint8_t nonce[12], const uint8_t* aad, size_t aad_len,
              const uint8_t* cipher, size_t n, const uint8_t tag[16], uint8_t* plain) const;

private:
    uint8_t key_[32];
    void* impl_ = nullptr;
};

}
