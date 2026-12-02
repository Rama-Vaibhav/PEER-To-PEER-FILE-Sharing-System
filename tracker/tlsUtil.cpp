#include "tracker.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <iostream>

using namespace std;

// Global SSL contexts (defined here, declared extern in tracker.h)
SSL_CTX* g_serverSSLCtx = nullptr;   // for accepting client connections

void initOpenSSL() {
    // OpenSSL 3.x auto-initializes; this explicit call is a safe no-op on 1.1.0+
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, nullptr);
}

// Create an SSL_CTX for the server role (tracker accepting client connections)
// Loads the server certificate and private key
SSL_CTX* initServerSSLCtx(const string& certPath, const string& keyPath) {
    const SSL_METHOD* method = TLS_server_method();
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        cerr << "[TLS] Failed to create server SSL_CTX" << endl;
        exit(EXIT_FAILURE);
    }

    // Set minimum TLS version to 1.2
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (SSL_CTX_use_certificate_file(ctx, certPath.c_str(), SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr);
        cerr << "[TLS] Failed to load server certificate: " << certPath << endl;
        exit(EXIT_FAILURE);
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, keyPath.c_str(), SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr);
        cerr << "[TLS] Failed to load server private key: " << keyPath << endl;
        exit(EXIT_FAILURE);
    }
    if (!SSL_CTX_check_private_key(ctx)) {
        cerr << "[TLS] Server private key does not match certificate" << endl;
        exit(EXIT_FAILURE);
    }

    cout << "\033[32m[TLS] Server SSL context initialized\033[0m" << endl;
    return ctx;
}

// Wrap accepted socket fd in SSL for server side. Returns SSL* or nullptr on failure.
SSL* acceptSSL(SSL_CTX* ctx, int clientFd) {
    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        ERR_print_errors_fp(stderr);
        return nullptr;
    }
    SSL_set_fd(ssl, clientFd);

    if (SSL_accept(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        return nullptr;
    }
    return ssl;
}
