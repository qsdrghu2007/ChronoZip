#include "api.h"

#include <filesystem>
#include <iostream>
#include <stdexcept>

int main() {
    try {
        const Path keyfile =
            std::filesystem::temp_directory_path() / L"chronozip-crypto-test.ckey";
        std::error_code ignored;
        std::filesystem::remove(keyfile, ignored);

        Pub X{};
        const Key key = createKey(keyfile, X);
        const int64_t slot = 1'700'000'000 / 30;
        const std::string code = token(keyfile, slot);
        const std::string next_code = token(keyfile, slot + 1);

        if (code.size() != 64) {
            throw std::runtime_error("token length is not 64");
        }
        if (code == next_code) {
            throw std::runtime_error("different time slots produced same token");
        }
        if (recover(X, code, slot) != key) {
            throw std::runtime_error("recovered key does not match");
        }
        if (recover(X, code, slot + 1) == key) {
            throw std::runtime_error("different time slot recovered same key");
        }

        std::filesystem::remove(keyfile, ignored);
        std::cout << "crypto tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
