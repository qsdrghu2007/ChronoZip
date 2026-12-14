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
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    if (!output) {
        throw std::runtime_error("failed to write test input");
    }
}

std::string readText(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("failed to read extracted file");
    }
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template <typename Action>
void requireFailure(Action action, const std::string& message) {
    try {
        action();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error(message);
}

std::vector<std::wstring> pathsBelow(const fs::path& root) {
    std::vector<std::wstring> paths;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        paths.push_back(fs::relative(entry.path(), root).generic_wstring());
    }
    std::sort(paths.begin(), paths.end());
    return paths;
}

bool secretCleared(const Session& session) {
    return std::all_of(session.secret.begin(), session.secret.end(),
                       [](unsigned char byte) { return byte == 0; });
}

void requireRestored(const fs::path& output, const std::string& expected) {
    const std::vector<std::wstring> expectedTree{
        L"测试来源", L"测试来源/子目录",
        L"测试来源/子目录/中文.txt", L"测试来源/空目录"};
    require(pathsBelow(output) == expectedTree,
            "restored tree does not match");
    require(readText(output / L"测试来源" / L"子目录" / L"中文.txt") ==
                expected,
            "restored contents do not match");
}

} // namespace

int main() {
    try {
        const auto stamp = std::chrono::high_resolution_clock::now()
                               .time_since_epoch()
                               .count();
        const fs::path base =
            fs::temp_directory_path() /
            fs::path(L"chronozip_challenge_" + std::to_wstring(stamp));
        const fs::path source = base / L"测试来源";
        const fs::path input = source / L"子目录" / L"中文.txt";
        const std::string expected =
            "ChronoZip challenge and legacy dual-mode test\n";
        fs::create_directories(source / L"空目录");
        writeText(input, expected);

        const fs::path legacyArchive = base / L"legacy.czip";
        const fs::path legacyKey = base / L"legacy.ckey";
        pack(source, legacyArchive, legacyKey, 0, {}, false);
        require(!isChallengeArchive(legacyArchive),
                "legacy archive marked as challenge");
        requireFailure([&] { (void)readOwner(legacyArchive); },
                       "legacy readOwner did not fail");
        unpack(legacyArchive, base / L"legacy-out",
               token(legacyKey, currentSlot()), {});
        requireRestored(base / L"legacy-out", expected);

        const fs::path challengeArchive = base / L"challenge.czip";
        const fs::path challengeKey = base / L"challenge.ckey";
        pack(source, challengeArchive, challengeKey, 6, {}, true);
        require(isChallengeArchive(challengeArchive),
                "challenge archive was not marked");

        const Pub owner = readOwner(challengeArchive);
        Session first;
        const std::string firstRequest = beginRequest(owner, first);
        Session second;
        const std::string secondRequest = beginRequest(owner, second);
        require(firstRequest != secondRequest,
                "two immediate requests were identical");

        const std::string firstResponse =
            authorize(challengeKey, firstRequest);
        const fs::path challengeOut = base / L"challenge-out";
        unpack(challengeArchive, challengeOut, firstResponse, {}, &first);
        requireRestored(challengeOut, expected);
        require(secretCleared(first),
                "successful unpack did not clear session");

        const fs::path replayOut = base / L"replay-out";
        requireFailure(
            [&] {
                unpack(challengeArchive, replayOut, firstResponse, {},
                       &second);
            },
            "old response was accepted by a new session");
        require(!fs::exists(replayOut),
                "replay attempt left an extraction folder");

        const fs::path otherSource = base / L"另一个来源";
        writeText(otherSource / L"内容.txt", "other archive");
        const fs::path otherArchive = base / L"other.czip";
        const fs::path otherKey = base / L"other.ckey";
        pack(otherSource, otherArchive, otherKey, 0, {}, true);

        Session wrongArchiveSession;
        const std::string wrongArchiveRequest =
            beginRequest(owner, wrongArchiveSession);
        const std::string wrongArchiveResponse =
            authorize(challengeKey, wrongArchiveRequest);
        const fs::path wrongArchiveOut = base / L"wrong-archive-out";
        requireFailure(
            [&] {
                unpack(otherArchive, wrongArchiveOut, wrongArchiveResponse, {},
                       &wrongArchiveSession);
            },
            "response was accepted by the wrong archive");
        require(!fs::exists(wrongArchiveOut),
                "wrong archive attempt left an extraction folder");

        const fs::path wrongPrivateKey = base / L"wrong-private.ckey";
        Pub wrongOwner{};
        (void)createChallengeKey(wrongPrivateKey, wrongOwner);
        Session wrongKeySession;
        const std::string wrongKeyRequest =
            beginRequest(owner, wrongKeySession);
        requireFailure(
            [&] { (void)authorize(wrongPrivateKey, wrongKeyRequest); },
            "wrong private key authorized a request");

        Session expired;
        const std::string expiredRequest = beginRequest(owner, expired);
        const std::string expiredResponse =
            authorize(challengeKey, expiredRequest);
        expired.expires =
            std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
        const fs::path expiredOut = base / L"expired-out";
        requireFailure(
            [&] {
                unpack(challengeArchive, expiredOut, expiredResponse, {},
                       &expired);
            },
            "expired session was accepted");
        require(!fs::exists(expiredOut),
                "expired attempt left an extraction folder");

        std::cout << "ALL CHALLENGE TESTS PASS\n" << base.string() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
