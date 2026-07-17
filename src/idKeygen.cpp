// One-off utility. Build and run once, then discard/delete the binary.
// g++ idKeygen.cpp -lsodium -o idKeygen

#include <sodium.h>
#include <cstdio>

int main() {
    if (sodium_init() < 0) {
        std::fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    unsigned char seed[crypto_sign_SEEDBYTES];
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    unsigned char sk[crypto_sign_SECRETKEYBYTES];

    randombytes_buf(seed, sizeof(seed));
    crypto_sign_seed_keypair(pk, sk, seed);

    char seedB64[sodium_base64_ENCODED_LEN(sizeof(seed), sodium_base64_VARIANT_ORIGINAL)];
    char pkB64[sodium_base64_ENCODED_LEN(sizeof(pk), sodium_base64_VARIANT_ORIGINAL)];

    sodium_bin2base64(seedB64, sizeof(seedB64), seed, sizeof(seed), sodium_base64_VARIANT_ORIGINAL);
    sodium_bin2base64(pkB64, sizeof(pkB64), pk, sizeof(pk), sodium_base64_VARIANT_ORIGINAL);

    std::printf("Add this to the SERVER's .env (keep it secret):\n");
    std::printf("  SERVER_IDENTITY_SEED_B64=%s\n\n", seedB64);

    std::printf("Hardcode this in the CLIENT source (safe to be public):\n");
    std::printf("  %s\n", pkB64);

    sodium_memzero(seed, sizeof(seed));
    sodium_memzero(sk, sizeof(sk));
    return 0;
}