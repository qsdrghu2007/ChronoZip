#pragma once
#include <filesystem>
#include <functional>
#include <string>
#include <array>
#include <cstdint>
#include <ctime>
#include <vector>
using Path = std::filesystem::path;
using Key = std::array<unsigned char,32>;
using Pub = std::array<unsigned char,96>;
using Progress = std::function<void(int)>; // 0..100
#include <chrono>
struct Session {
    Key secret{};
    Pub owner{};
    std::string request;
    std::chrono::steady_clock::time_point expires{};
    void clear();
    ~Session(){clear();}
};
bool isChallengeKey(const Path& keyfile);
int requestMinutes(const Pub& owner);
Key createChallengeKey(const Path& keyfile, Pub& owner, int minutes=5);
bool isChallengeArchive(const Path& archive);
Pub readOwner(const Path& archive);
std::string beginRequest(const Pub& owner, Session& session);
std::string authorize(const Path& keyfile, const std::string& request);
Key redeem(const Pub& owner, const Session& session, const std::string& response);
Key createKey(const Path& keyfile, Pub& X);
std::string token(const Path& keyfile, int64_t slot);
Key recover(const Pub& X, const std::string& code, int64_t slot);
void pack(const Path& src, const Path& archive, const Path& keyfile, int level, Progress progress, bool challenge=false, int minutes=5); // 0 store, 1 3 6 15 zstd, 99 lzma2
void packMany(const std::vector<Path>& sources, const Path& archive, const Path& keyfile, int level, Progress progress, bool challenge=false, int minutes=5);
void unpack(const Path& archive, const Path& destNewFolder, const std::string& code, Progress progress, Session* session=nullptr);


