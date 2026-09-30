// idKeygen.cpp
// Build once: g++ idKeygen.cpp -lsodium -o idKeygen
// Run once, copy the printed lines into .env, then delete this binary.
//
//   ./idKeygen             server identity seed and data key, for a new server
//   ./idKeygen --data-key  the data key alone, for a server that already has
//                          its identity (generating a new one would make every
//                          client refuse to connect)

#include <sodium.h>
#include <cstdio>
#include <cstring>

namespace {
    void printDataKey() {
        unsigned char key[32];
        randombytes_buf(key, sizeof(key));

        char keyB64[sodium_base64_ENCODED_LEN(sizeof(key), sodium_base64_VARIANT_ORIGINAL)];
        sodium_bin2base64(keyB64, sizeof(keyB64), key, sizeof(key), sodium_base64_VARIANT_ORIGINAL);

        std::printf("Add this line to the server's .env, keep it secret:\n");
        std::printf("  DATA_KEY_B64=%s\n\n", keyB64);
        std::printf("Usernames and bios are stored encrypted under it. Keep a copy wherever the\n");
        std::printf("database's backups are kept: a backup is unreadable without it, and so is\n");
        std::printf("the database if it is lost. Never replace it on a server that has accounts.\n");

        sodium_memzero(key, sizeof(key));
        sodium_memzero(keyB64, sizeof(keyB64));
    }
}

int main(int argc, char* argv[]) {
    if (sodium_init() < 0) {
        std::fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    if (argc > 1 && std::strcmp(argv[1], "--data-key") == 0) {
        printDataKey();
        return 0;
    }
    if (argc > 1) {
        std::fprintf(stderr, "usage: %s [--data-key]\n", argv[0]);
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

    printDataKey();

    sodium_memzero(seed, sizeof(seed));
    sodium_memzero(sk, sizeof(sk));
    sodium_memzero(seedB64, sizeof(seedB64));
    return 0;
}
