#include "api.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <fstream>
#include <functional>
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
        throw std::runtime_error("failed to read test file");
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

struct ExpectedFile {
    fs::path relativePath;
    std::string contents;
};

void requireRestored(const fs::path& output,
                     const std::vector<std::wstring>& expectedTree,
                     const std::vector<ExpectedFile>& files) {
    std::vector<std::wstring> sortedExpected = expectedTree;
    std::sort(sortedExpected.begin(), sortedExpected.end());
    require(pathsBelow(output) == sortedExpected,
            "restored multi-root tree does not match");
    for (const ExpectedFile& file : files) {
        require(readText(output / file.relativePath) == file.contents,
                "restored file contents do not match");
    }
}

} // namespace

int main() {
    try {
        const auto stamp = std::chrono::high_resolution_clock::now()
                               .time_since_epoch()
                               .count();
        const fs::path base =
            fs::current_path() /
            fs::path(L"chronozip_multi_check_" + std::to_wstring(stamp));

        const fs::path spacedFile = base / L"中文 空格 文件.txt";
        const fs::path firstSame = base / L"目录甲" / L"同名 文件.txt";
        const fs::path secondSame = base / L"目录乙" / L"同名 文件.txt";
        const fs::path project = base / L"项目 文件夹";
        const fs::path otherProject = base / L"另一处" / L"项目 文件夹";
        const fs::path emptyDir = base / L"独立 空目录";

        const std::string bigBody(700 * 1024, 'M');
        const std::string firstContents = bigBody + "\n甲\n";
        const std::string secondContents = bigBody + "\n乙\n";
        const std::string nestedContents =
            "ChronoZip 中文路径、空格与多根目录测试\n";
        const std::string otherContents = "另一个同名顶层目录\n";

        writeText(spacedFile, "中文空格文件\n");
        writeText(firstSame, firstContents);
        writeText(secondSame, secondContents);
        writeText(project / L"顶层.txt", "项目根文件\n");
        writeText(project / L"深层" / L"说明 文档.txt", nestedContents);
        fs::create_directories(project / L"空 目录");
        writeText(otherProject / L"内容.txt", otherContents);
        fs::create_directories(otherProject / L"空 子目录");
        fs::create_directories(emptyDir);

        const std::vector<fs::path> sources{
            spacedFile,
            firstSame,
            base / L"目录甲" / L".." / L"目录甲" / L"同名 文件.txt",
            secondSame,
            project,
            otherProject,
            emptyDir,
        };
        const std::vector<std::wstring> expectedTree{
            L"中文 空格 文件.txt",
            L"同名 文件.txt",
            L"同名 文件 (2).txt",
            L"项目 文件夹",
            L"项目 文件夹/深层",
            L"项目 文件夹/深层/说明 文档.txt",
            L"项目 文件夹/空 目录",
            L"项目 文件夹/顶层.txt",
            L"项目 文件夹 (2)",
            L"项目 文件夹 (2)/内容.txt",
            L"项目 文件夹 (2)/空 子目录",
            L"独立 空目录",
        };
        const std::vector<ExpectedFile> expectedFiles{
            {L"中文 空格 文件.txt", "中文空格文件\n"},
            {L"同名 文件.txt", firstContents},
            {L"同名 文件 (2).txt", secondContents},
            {L"项目 文件夹/顶层.txt", "项目根文件\n"},
            {L"项目 文件夹/深层/说明 文档.txt", nestedContents},
            {L"项目 文件夹 (2)/内容.txt", otherContents},
        };

        const fs::path legacyArchive = base / L"多文件.czip";
        const fs::path legacyKey = base / L"多文件.ckey";
        std::vector<int> progressValues;
        std::string progressError;
        packMany(sources, legacyArchive, legacyKey, 0,
                 [&](int value) {
                     if (!progressValues.empty() &&
                         value < progressValues.back()) {
                         progressError = "progress moved backwards";
                     }
                     progressValues.push_back(value);
                 },
                 false);
        require(progressError.empty(), progressError);
        require(!progressValues.empty() && progressValues.front() == 0 &&
                    progressValues.back() == 100,
                "multi-source progress did not cover 0..100");
        require(std::any_of(progressValues.begin(), progressValues.end(),
                            [](int value) { return value > 0 && value < 100; }),
                "multi-source progress did not report cumulative work");
        require(!isChallengeArchive(legacyArchive),
                "legacy multi-source archive marked as challenge");

        const fs::path legacyOut = base / L"解压-时间码";
        unpack(legacyArchive, legacyOut, token(legacyKey, currentSlot()), {});
        requireRestored(legacyOut, expectedTree, expectedFiles);

        const fs::path challengeArchive = base / L"多文件-挑战.czip";
        const fs::path challengeKey = base / L"多文件-挑战.ckey";
        packMany(sources, challengeArchive, challengeKey, 6, {}, true);
        require(isChallengeArchive(challengeArchive),
                "challenge multi-source archive was not marked");
        const Pub owner = readOwner(challengeArchive);
        Session session;
        const std::string request = beginRequest(owner, session);
        const std::string response = authorize(challengeKey, request);
        const fs::path challengeOut = base / L"解压-挑战";
        unpack(challengeArchive, challengeOut, response, {}, &session);
        requireRestored(challengeOut, expectedTree, expectedFiles);
        require(pathsBelow(legacyOut) == pathsBelow(challengeOut),
                "two modes restored different trees");

        const fs::path emptyArchive = base / L"空列表.czip";
        const fs::path emptyKey = base / L"空列表.ckey";
        requireFailure([&] { packMany({}, emptyArchive, emptyKey, 0, {}); },
                       "empty source list was accepted");
        require(!fs::exists(emptyArchive) && !fs::exists(emptyKey),
                "empty source failure left files behind");

        const fs::path aliasArchive = base / L"同路径" / L".." / L"别名.czip";
        const fs::path aliasKey = base / L"别名.czip";
        fs::create_directories(base / L"同路径");
        requireFailure(
            [&] { packMany({spacedFile}, aliasArchive, aliasKey, 0, {}); },
            "archive and key alias paths were accepted");
        require(!fs::exists(aliasKey),
                "alias conflict created a key file");

        const fs::path nestedOutput = otherProject / L"不应出现.czip";
        const fs::path nestedKey = base / L"不应出现.ckey";
        requireFailure(
            [&] {
                packMany({spacedFile, otherProject}, nestedOutput, nestedKey, 0,
                         {});
            },
            "output inside a later source directory was accepted");
        require(!fs::exists(nestedOutput) && !fs::exists(nestedKey),
                "output-inside-source failure left files behind");

        const fs::path nestedKeyPath = project / L"不应出现.ckey";
        requireFailure(
            [&] {
                packMany({spacedFile, project},
                         base / L"目录冲突输出.czip", nestedKeyPath, 0, {});
            },
            "key inside a later source directory was accepted");
        require(!fs::exists(nestedKeyPath),
                "key-inside-source failure created a key file");

        const std::string originalSecond = readText(secondSame);
        const fs::path fileConflictArchive = base / L"源文件冲突.czip";
        requireFailure(
            [&] {
                packMany({spacedFile, secondSame}, fileConflictArchive,
                         secondSame, 0, {});
            },
            "key equal to a later source file was accepted");
        require(!fs::exists(fileConflictArchive) &&
                    readText(secondSame) == originalSecond,
                "key-source conflict modified inputs or created output");

        const std::string originalFirst = readText(firstSame);
        requireFailure(
            [&] {
                packMany({firstSame, secondSame}, firstSame,
                         base / L"源文件输出冲突.ckey", 0, {});
            },
            "archive output equal to a source file was accepted");
        require(readText(firstSame) == originalFirst,
                "archive-source conflict modified the source file");

        const fs::path existingArchive = base / L"已有输出.czip";
        writeText(existingArchive, "do not overwrite archive");
        const fs::path unusedKey = base / L"已有输出.ckey";
        requireFailure(
            [&] {
                packMany({spacedFile}, existingArchive, unusedKey, 0, {});
            },
            "existing archive output was overwritten");
        require(readText(existingArchive) == "do not overwrite archive" &&
                    !fs::exists(unusedKey),
                "existing archive conflict changed files");

        const fs::path existingKey = base / L"已有私钥.ckey";
        writeText(existingKey, "do not overwrite key");
        const fs::path unusedArchive = base / L"已有私钥.czip";
        requireFailure(
            [&] {
                packMany({spacedFile}, unusedArchive, existingKey, 0, {});
            },
            "existing key file was overwritten");
        require(readText(existingKey) == "do not overwrite key" &&
                    !fs::exists(unusedArchive),
                "existing key conflict changed files");

        const auto baseUtf8 = base.u8string();
        std::cout << "ALL MULTI-SOURCE TESTS PASS\n"
                  << std::string(reinterpret_cast<const char*>(baseUtf8.data()),
                                 baseUtf8.size())
                  << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
