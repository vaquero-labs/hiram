// C++17 consumer verifying `sdk/c/hiram.h` extern "C" compatibility and RAII cleanup.
#include "hiram.h"

#include <cstring>
#include <iostream>
#include <string>

struct ScopedBuffer {
    hiram_buffer_t raw{nullptr, 0};
    ~ScopedBuffer() { hiram_free_buffer(&raw); }
};

struct ScopedError {
    hiram_error_t raw{0, 0, 0, 0, nullptr, nullptr};
    ~ScopedError() { hiram_free_error(&raw); }
};

int main(int argc, char **argv) {
    if (argc < 4) {
        std::cerr << "Usage: " << argv[0] << " <base_url> <token> <existing_key>\n";
        return 2;
    }
    if (hiram_abi_version_major() != HIRAM_ABI_VERSION_MAJOR ||
        hiram_abi_version_minor() != HIRAM_ABI_VERSION_MINOR) {
        std::cerr << "ABI version mismatch\n";
        return 1;
    }

    const std::string url(argv[1]);
    const std::string token(argv[2]);
    const std::string key(argv[3]);

    hiram_client_t *client = nullptr;
    ScopedError err;
    if (hiram_client_new_http(url.c_str(), url.size(), token.c_str(), token.size(), 10000, &client, &err.raw) != HIRAM_OK) {
        std::cerr << "Failed to create client\n";
        return 1;
    }

    ScopedBuffer caps;
    if (hiram_capabilities(client, &caps.raw, &err.raw) != HIRAM_OK) {
        std::cerr << "Failed to fetch capabilities\n";
        return 1;
    }

    ScopedBuffer op;
    if (hiram_lookup(client, key.c_str(), key.size(), &op.raw, &err.raw) != HIRAM_OK) {
        std::cerr << "Failed to lookup key " << key << "\n";
        return 1;
    }
    std::string body(reinterpret_cast<const char *>(op.raw.data), op.raw.len);
    if (body.find("\"status\":\"succeeded\"") == std::string::npos) {
        std::cerr << "Unexpected lookup body: " << body << "\n";
        return 1;
    }

    if (hiram_client_release(client) != HIRAM_OK) {
        std::cerr << "Failed to release client\n";
        return 1;
    }
    if (hiram_client_release(client) != HIRAM_ERR_INVALID_HANDLE) {
        std::cerr << "Expected double-release to fail safely\n";
        return 1;
    }
    std::cout << "C++17 ABI consumer passed.\n";
    return 0;
}
