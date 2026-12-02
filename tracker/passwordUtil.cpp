#include "tracker.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <sstream>
#include <iomanip>
#include <iostream>

using namespace std;

// Generate a 16-byte random salt and return it as a 32-char hex string
string generateSalt() {
    unsigned char raw[16];
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        cerr << "[Security] RAND_bytes failed, falling back to weak random" << endl;
        // Fallback — not cryptographically secure but better than nothing
        for (int i = 0; i < 16; ++i) raw[i] = (unsigned char)(rand() % 256);
    }
    ostringstream oss;
    for (int i = 0; i < 16; ++i) {
        oss << hex << setw(2) << setfill('0') << (int)raw[i];
    }
    return oss.str();
}

// 100000 iterations of PBKDF2-HMAC-SHA256. Slow on purpose.
// The salt string is stored and used as the salt bytes. It is not a secret.
static const int kPbkdf2Iterations = 100000;

string hashPassword(const string& password, const string& salt) {
    unsigned char out[32];
    if (PKCS5_PBKDF2_HMAC(password.data(), (int)password.size(),
                          reinterpret_cast<const unsigned char*>(salt.data()), (int)salt.size(),
                          kPbkdf2Iterations, EVP_sha256(), sizeof(out), out) != 1) {
        cerr << "[Security] PBKDF2 failed" << endl;
        return "";
    }
    ostringstream oss;
    for (size_t i = 0; i < sizeof(out); ++i) {
        oss << hex << setw(2) << setfill('0') << (int)out[i];
    }
    return oss.str();
}

bool passwordMatches(const string& password, const string& salt, const string& expectedHex) {
    string got = hashPassword(password, salt);
    if (got.empty() || got.size() != expectedHex.size()) return false;
    return CRYPTO_memcmp(got.data(), expectedHex.data(), got.size()) == 0;
}
