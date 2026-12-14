#include "api.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr std::int64_t kSlotSeconds = 30;

std::int64_t currentSlot() {
    return static_cast<std::int64_t>(std::time(nullptr)) / kSlotSeconds;
}

void writeText(const fs::path& path, const std::string& text) {
    fs::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        throw std::runtime_error("failed to create test input");
    }
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    if (!output) {
        throw std::runtime_error("failed to write test input");
    }
}

std::string readText(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("failed to open extracted test file");
    }
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<std::wstring> pathsBelow(const fs::path& root) {
    std::vector<std::wstring> paths;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        paths.push_back(fs::relative(entry.path(), root).generic_wstring());
    }
    std::sort(paths.begin(), paths.end());
    return paths;
}

} // namespace

int main() {
    try {
        const auto stamp = std::chrono::high_resolution_clock::now()
                               .time_since_epoch()
                               .count();
        const fs::path base =
            fs::current_path() /
            fs::path(L"chronozip_check_" + std::to_wstring(stamp));
        const fs::path source = base / L"测试来源";
        const fs::path emptyDirectory = source / L"空目录";
        const fs::path input = source / L"子目录" / L"中文.txt";
        const std::string expected =
            "ChronoZip 中文路径与流式分块测试\n"
            "可重复内容：压缩率验证。\n";

        fs::create_directories(emptyDirectory);
        writeText(input, expected);

        for (const int level : {0, 6, 99}) {
            const fs::path archive =
                base / fs::path(L"归档_" + std::to_wstring(level) + L".chz");
            const fs::path output =
                base / fs::path(L"解压_" + std::to_wstring(level));
            const fs::path keyfile =
                base / fs::path(L"时间密钥_" + std::to_wstring(level) +
                                L".ckey");
            pack(source, archive, keyfile, level, {});
            const std::string code =
                token(keyfile, level == 6 ? currentSlot() - 1 : currentSlot());
            require(!code.empty(), "token returned an empty string");
            unpack(archive, output, code, {});

            const std::vector<std::wstring> expectedTree{
                L"测试来源",
                L"测试来源/子目录",
                L"测试来源/子目录/中文.txt",
                L"测试来源/空目录"};
            require(pathsBelow(output) == expectedTree,
                    "restored directory structure does not match");
            require(readText(output / L"测试来源" / L"子目录" / L"中文.txt") ==
                        expected,
                    "file contents do not match");
            std::cout << "PASS level " << level
                      << (level == 6 ? " (slot-1)" : "") << '\n';
        }

        const fs::path wrongDestination = base / L"错误口令应删除";
        bool rejected = false;
        try {
            unpack(base / L"归档_0.chz", wrongDestination, "wrong-code", {});
        } catch (const std::runtime_error&) {
            rejected = true;
        }
        require(rejected, "wrong time code was accepted");
        require(!fs::exists(wrongDestination),
                "failed extraction left a partial folder");

        const auto baseUtf8 = base.u8string();
        std::cout << "ALL PASS\n"
                  << std::string(reinterpret_cast<const char*>(baseUtf8.data()),
                                 baseUtf8.size())
                  << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
