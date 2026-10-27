// idKeygen.cpp
// Build once: g++ idKeygen.cpp -lsodium -o idKeygen
// Run once, copy the printed line into .env, then delete this binary.
//
//   ./idKeygen             the server identity seed, for a new server
//
// The data key is no longer made here: the server makes it on its first start
// and keeps it in server.key, wrapped under the passphrase typed at its console.

#include <sodium.h>
#include <cstdio>
#include <cstring>

int main(int argc, char* argv[]) {
    if (sodium_init() < 0) {
        std::fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    if (argc > 1 && std::strcmp(argv[1], "--data-key") == 0) {
        std::fprintf(stderr, "No data key is needed any more: the server makes one on its first start and keeps it\n"
                             "in server.key, wrapped under the passphrase you choose at its console.\n");
        return 1;
    }
    if (argc > 1) {
        std::fprintf(stderr, "usage: %s\n", argv[0]);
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

    std::printf("Add this line to the server's .env, keep it secret:\n");
    std::printf("  SERVER_IDENTITY_SEED_B64=%s\n\n", seedB64);

    std::printf("This is the server's public identity, shown to users as a fingerprint on first connect.\n");
    std::printf("You do not need to store this anywhere, clients discover and pin it themselves:\n");
    std::printf("  %s\n\n", pkB64);

    sodium_memzero(seed, sizeof(seed));
    sodium_memzero(sk, sizeof(sk));
    sodium_memzero(seedB64, sizeof(seedB64));
    return 0;
}
