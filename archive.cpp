#include "api.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <lzma.h>
#include <zstd.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr std::array<unsigned char, 8> kArchiveMagic{
    'C', 'H', 'R', 'Z', 'I', 'P', '0', '1'};
constexpr std::array<unsigned char, 8> kStreamMagic{
    'C', 'H', 'Z', 'S', 'T', 'R', '0', '1'};
constexpr std::array<unsigned char, 8> kStreamEnd{
    'C', 'H', 'Z', 'E', 'N', 'D', '0', '1'};
constexpr std::uint16_t kArchiveVersion = 1;
constexpr std::uint32_t kChunkSize = 1024U * 1024U;
constexpr std::uint32_t kFrameFinalFlag = 0x80000000U;
constexpr std::uint32_t kFrameLengthMask = 0x7FFFFFFFU;
constexpr std::size_t kTagSize = 16;
constexpr std::size_t kSaltSize = 16;
constexpr std::size_t kNoncePrefixSize = 8;
constexpr std::size_t kHeaderSize =
    8 + 2 + 1 + 1 + 8 + sizeof(Pub) + kSaltSize + kNoncePrefixSize;
constexpr std::int64_t kSlotSeconds = 30;
constexpr unsigned char kChallengeFlag = 1;
constexpr unsigned char kRecordTypeDirectory = 1;
constexpr unsigned char kRecordTypeFile = 2;
constexpr unsigned char kRecordTypeEnd = 31;

using Bytes = std::vector<unsigned char>;
using Emit = std::function<void(const unsigned char*, std::size_t)>;
using Produce = std::function<void(const Emit&)>;

[[noreturn]] void fail(const std::string& message) {
    throw std::runtime_error(message);
}

std::string utf8String(const fs::path& path) {
    const auto text = path.u8string();
    return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}

fs::path utf8Path(std::string_view text) {
    std::u8string value;
    value.reserve(text.size());
    for (unsigned char ch : text) {
        value.push_back(static_cast<char8_t>(ch));
    }
    return fs::path(value);
}

void appendU16(Bytes& out, std::uint16_t value) {
    out.push_back(static_cast<unsigned char>(value >> 8));
    out.push_back(static_cast<unsigned char>(value));
}

void appendU32(Bytes& out, std::uint32_t value) {
    out.push_back(static_cast<unsigned char>(value >> 24));
    out.push_back(static_cast<unsigned char>(value >> 16));
    out.push_back(static_cast<unsigned char>(value >> 8));
    out.push_back(static_cast<unsigned char>(value));
}

void appendU64(Bytes& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<unsigned char>(value >> shift));
    }
}

std::uint16_t readU16(const unsigned char* data) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8) | data[1]);
}

std::uint32_t readU32(const unsigned char* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) |
           static_cast<std::uint32_t>(data[3]);
}

std::uint64_t readU64(const unsigned char* data) {
    std::uint64_t value = 0;
    for (int index = 0; index < 8; ++index) {
        value = (value << 8) | data[index];
    }
    return value;
}

void writeBytes(HANDLE out, const unsigned char* data, std::size_t size) {
    while (size > 0) {
        const DWORD amount = static_cast<DWORD>(
            std::min<std::size_t>(size, std::numeric_limits<DWORD>::max()));
        DWORD written = 0;
        if (!WriteFile(out, data, amount, &written, nullptr) ||
            written != amount) {
            fail("failed to write archive data");
        }
        data += amount;
        size -= amount;
    }
}

void writeU32(HANDLE out, std::uint32_t value) {
    Bytes bytes;
    appendU32(bytes, value);
    writeBytes(out, bytes.data(), bytes.size());
}

void readExact(std::istream& in, unsigned char* data, std::size_t size,
               const char* what) {
    in.read(reinterpret_cast<char*>(data), static_cast<std::streamsize>(size));
    if (static_cast<std::size_t>(in.gcount()) != size) {
        fail(std::string("truncated archive: ") + what);
    }
}

bool readExactOrEof(std::istream& in, unsigned char* data, std::size_t size) {
    in.read(reinterpret_cast<char*>(data), static_cast<std::streamsize>(size));
    const auto got = static_cast<std::size_t>(in.gcount());
    if (got == 0 && in.eof()) {
        return false;
    }
    if (got != size) {
        fail("truncated archive frame");
    }
    return true;
}

void report(const Progress& progress, int value) {
    if (progress) {
        progress(std::clamp(value, 0, 100));
    }
}

std::int64_t currentSlot() {
    return static_cast<std::int64_t>(std::time(nullptr)) / kSlotSeconds;
}

bool isInside(const fs::path& candidate, const fs::path& directory) {
    std::error_code error;
    const auto resolvedCandidate = fs::weakly_canonical(candidate, error);
    if (error) {
        return false;
    }
    error.clear();
    const auto resolvedDirectory = fs::weakly_canonical(directory, error);
    if (error) {
        return false;
    }
    // Compare complete Windows path components, including the drive or UNC root.
    auto part = resolvedCandidate.begin();
    for (const auto& parent : resolvedDirectory) {
        if (parent.empty()) continue;
        if (part == resolvedCandidate.end() ||
            CompareStringOrdinal(part->c_str(), -1, parent.c_str(), -1, TRUE) != CSTR_EQUAL)
            return false;
        ++part;
    }
    return true;
}

bool samePath(const fs::path& left, const fs::path& right) {
    const auto& a = left.native();
    const auto& b = right.native();
    return CompareStringOrdinal(
               a.c_str(), static_cast<int>(a.size()),
               b.c_str(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

struct OrdinalIgnoreCaseLess {
    bool operator()(const fs::path& left, const fs::path& right) const {
        const auto& a = left.native();
        const auto& b = right.native();
        return CompareStringOrdinal(
                   a.c_str(), static_cast<int>(a.size()),
                   b.c_str(), static_cast<int>(b.size()), TRUE) ==
               CSTR_LESS_THAN;
    }
};

fs::path normalizedAbsolute(const fs::path& path) {
    std::error_code error;
    const fs::path absolute = fs::absolute(path, error);
    if (error) {
        fail("could not resolve path");
    }
    const fs::path resolved = fs::weakly_canonical(absolute, error);
    return error ? absolute.lexically_normal() : resolved;
}

Key deriveArchiveKey(const Key& master, const unsigned char* salt) {
    static constexpr std::array<unsigned char, 30> context{
        'C', 'h', 'r', 'o', 'n', 'o', 'Z', 'i', 'p', ' ',
        'A', 'E', 'S', '-', '2', '5', '6', '-', 'G', 'C',
        'M', ' ', 'v', '1', ' ', 'k', 'e', 'y', 'd', 'f'};
    std::array<unsigned char, kSaltSize + context.size()> input{};
    std::copy(salt, salt + kSaltSize, input.begin());
    std::copy(context.begin(), context.end(), input.begin() + kSaltSize);

    Key output{};
    unsigned int length = 0;
    if (HMAC(EVP_sha256(), master.data(), static_cast<int>(master.size()),
             input.data(), input.size(), output.data(), &length) == nullptr ||
        length != output.size()) {
        fail("could not derive archive key");
    }
    return output;
}

struct Header {
    unsigned char algorithm = 0;
    bool challenge = false;
    std::int64_t slot = 0;
    Pub publicKey{};
    std::array<unsigned char, kSaltSize> salt{};
    std::array<unsigned char, kNoncePrefixSize> noncePrefix{};
    Bytes bytes;
};

Header makeHeader(unsigned char algorithm, std::int64_t slot,
                  const Pub& publicKey, bool challenge) {
    Header header;
    header.algorithm = algorithm;
    header.challenge = challenge;
    header.slot = slot;
    header.publicKey = publicKey;
    if (RAND_bytes(header.salt.data(), static_cast<int>(header.salt.size())) != 1 ||
        RAND_bytes(header.noncePrefix.data(),
                   static_cast<int>(header.noncePrefix.size())) != 1) {
        fail("OpenSSL random number generation failed");
    }

    header.bytes.reserve(kHeaderSize);
    header.bytes.insert(header.bytes.end(), kArchiveMagic.begin(),
                        kArchiveMagic.end());
    appendU16(header.bytes, kArchiveVersion);
    header.bytes.push_back(header.algorithm);
    header.bytes.push_back(challenge ? kChallengeFlag : 0);
    appendU64(header.bytes, static_cast<std::uint64_t>(header.slot));
    header.bytes.insert(header.bytes.end(), header.publicKey.begin(),
                        header.publicKey.end());
    header.bytes.insert(header.bytes.end(), header.salt.begin(),
                        header.salt.end());
    header.bytes.insert(header.bytes.end(), header.noncePrefix.begin(),
                        header.noncePrefix.end());
    if (header.bytes.size() != kHeaderSize) {
        fail("internal archive header size mismatch");
    }
    return header;
}

Header readHeader(std::istream& in) {
    Bytes raw(kHeaderSize);
    readExact(in, raw.data(), raw.size(), "header");
    if (!std::equal(kArchiveMagic.begin(), kArchiveMagic.end(), raw.begin())) {
        fail("not a ChronoZip archive");
    }
    if (readU16(raw.data() + 8) != kArchiveVersion) {
        fail("unsupported ChronoZip archive version");
    }
    if (raw[11] != 0 && raw[11] != kChallengeFlag) {
        fail("unsupported ChronoZip archive flags");
    }

    Header header;
    header.algorithm = raw[10];
    header.challenge = raw[11] == kChallengeFlag;
    if (header.algorithm != 0 && header.algorithm != 1 &&
        header.algorithm != 3 && header.algorithm != 6 &&
        header.algorithm != 15 && header.algorithm != 99) {
        fail("unsupported compression algorithm");
    }
    header.slot = static_cast<std::int64_t>(readU64(raw.data() + 12));
    std::copy_n(raw.begin() + 20, sizeof(Pub), header.publicKey.begin());
    std::copy_n(raw.begin() + 20 + sizeof(Pub), kSaltSize, header.salt.begin());
    std::copy_n(raw.begin() + 20 + sizeof(Pub) + kSaltSize, kNoncePrefixSize,
                header.noncePrefix.begin());
    header.bytes = std::move(raw);
    return header;
}

class ArchiveWriter {
public:
    ArchiveWriter(const fs::path& output, Header header, const Key& master)
        : header_(std::move(header)),
          context_(EVP_CIPHER_CTX_new()) {
        if (!context_) {
            fail("could not initialize AES-256-GCM");
        }
        const auto archiveKey = deriveArchiveKey(master, header_.salt.data());
        if (EVP_EncryptInit_ex(context_, EVP_aes_256_gcm(), nullptr,
                              archiveKey.data(), nullptr) != 1) {
            fail("could not initialize AES-256-GCM encoder");
        }
        output_ = CreateFileW(output.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (output_ == INVALID_HANDLE_VALUE) {
            fail("could not create a new archive output");
        }
        try {
            writeBytes(output_, header_.bytes.data(), header_.bytes.size());
        } catch (...) {
            CloseHandle(output_);
            output_ = INVALID_HANDLE_VALUE;
            std::error_code error;
            fs::remove(output, error);
            throw;
        }
    }

    ArchiveWriter(const ArchiveWriter&) = delete;
    ArchiveWriter& operator=(const ArchiveWriter&) = delete;

    ~ArchiveWriter() {
        if (output_ != INVALID_HANDLE_VALUE) {
            CloseHandle(output_);
        }
        if (context_ != nullptr) {
            EVP_CIPHER_CTX_free(context_);
        }
    }

    void writeFrame(const unsigned char* data, std::size_t size, bool final) {
        if (finished_) {
            fail("internal error: archive already finalized");
        }
        if (!final && (size == 0 || size > kChunkSize)) {
            fail("internal error: invalid archive frame size");
        }
        if (final && size > kChunkSize) {
            fail("internal error: invalid final archive frame size");
        }

        const std::uint32_t plainLength =
            (final ? kFrameFinalFlag : 0U) |
            static_cast<std::uint32_t>(size);
        const std::size_t encryptedPayload = size + kTagSize;
        Bytes nonce(12);
        std::copy(header_.noncePrefix.begin(), header_.noncePrefix.end(),
                  nonce.begin());
        for (int index = 0; index < 4; ++index) {
            nonce[8 + index] =
                static_cast<unsigned char>(sequence_ >> (24 - index * 8));
        }

        Bytes aad = header_.bytes;
        appendU64(aad, sequence_);
        appendU32(aad, plainLength);

        Bytes ciphertext(encryptedPayload);
        int outputLength = 0;
        if (EVP_EncryptInit_ex(context_, nullptr, nullptr, nullptr,
                              nonce.data()) != 1 ||
            EVP_EncryptUpdate(context_, nullptr, &outputLength, aad.data(),
                              static_cast<int>(aad.size())) != 1) {
            fail("AES-256-GCM encryption setup failed");
        }

        int totalLength = 0;
        if (size > 0) {
            if (EVP_EncryptUpdate(context_, ciphertext.data(), &outputLength,
                                  data, static_cast<int>(size)) != 1) {
                fail("AES-256-GCM encryption failed");
            }
            totalLength = outputLength;
        }
        if (EVP_EncryptFinal_ex(context_, ciphertext.data() + totalLength,
                                &outputLength) != 1) {
            fail("AES-256-GCM encryption finalization failed");
        }
        totalLength += outputLength;
        if (static_cast<std::size_t>(totalLength) + kTagSize !=
            ciphertext.size()) {
            fail("internal AES-256-GCM output size mismatch: plain " +
                 std::to_string(size) + ", encrypted output " +
                 std::to_string(totalLength));
        }
        if (EVP_CIPHER_CTX_ctrl(context_, EVP_CTRL_GCM_GET_TAG,
                                static_cast<int>(kTagSize),
                                ciphertext.data() + totalLength) != 1) {
            fail("could not obtain AES-256-GCM tag");
        }

        writeU32(output_, plainLength);
        writeU32(output_, static_cast<std::uint32_t>(ciphertext.size()));
        writeBytes(output_, ciphertext.data(), ciphertext.size());
        ++sequence_;
        if (final) {
            finished_ = true;
            if (!CloseHandle(output_)) {
                output_ = INVALID_HANDLE_VALUE;
                fail("could not finalize archive output");
            }
            output_ = INVALID_HANDLE_VALUE;
        }
    }

private:
    HANDLE output_ = INVALID_HANDLE_VALUE;
    Header header_;
    EVP_CIPHER_CTX* context_ = nullptr;
    std::uint64_t sequence_ = 0;
    bool finished_ = false;
};

class ChunkSink {
public:
    explicit ChunkSink(ArchiveWriter& writer)
        : writer_(writer), buffer_(kChunkSize) {}

    void consume(const unsigned char* data, std::size_t size) {
        while (size > 0) {
            const std::size_t room = buffer_.size() - used_;
            const std::size_t take = std::min(room, size);
            std::copy_n(data, take, buffer_.begin() + used_);
            data += take;
            size -= take;
            used_ += take;
            if (used_ == buffer_.size()) {
                writer_.writeFrame(buffer_.data(), used_, false);
                used_ = 0;
            }
        }
    }

    void finish() {
        writer_.writeFrame(buffer_.data(), used_, true);
        used_ = 0;
    }

private:
    ArchiveWriter& writer_;
    Bytes buffer_;
    std::size_t used_ = 0;
};

void encodeStore(const Produce& produce, ChunkSink& sink) {
    produce([&sink](const unsigned char* data, std::size_t size) {
        sink.consume(data, size);
    });
}

void encodeZstd(int level, const Produce& produce, ChunkSink& sink) {
    std::unique_ptr<ZSTD_CStream, decltype(&ZSTD_freeCStream)> stream(
        ZSTD_createCStream(), ZSTD_freeCStream);
    if (!stream) {
        fail("could not create Zstandard stream");
    }

    auto check = [](std::size_t result) {
        if (ZSTD_isError(result)) {
            fail(std::string("Zstandard error: ") +
                 ZSTD_getErrorName(result));
        }
    };
    check(ZSTD_initCStream(stream.get(), level));
    check(ZSTD_CCtx_setParameter(stream.get(), ZSTD_c_checksumFlag, 1));
    const unsigned int hardwareThreads = std::thread::hardware_concurrency();
    const int workers = static_cast<int>(std::max(1U, hardwareThreads));
    check(ZSTD_CCtx_setParameter(stream.get(), ZSTD_c_nbWorkers, workers));

    Bytes output(kChunkSize);
    produce([&](const unsigned char* data, std::size_t size) {
        ZSTD_inBuffer input{data, size, 0};
        while (input.pos < input.size) {
            ZSTD_outBuffer block{output.data(), output.size(), 0};
            const std::size_t result =
                ZSTD_compressStream2(stream.get(), &block, &input,
                                     ZSTD_e_continue);
            check(result);
            if (block.pos > 0) {
                sink.consume(output.data(), block.pos);
            }
        }
    });

    std::size_t remaining = 1;
    while (remaining != 0) {
        ZSTD_inBuffer input{nullptr, 0, 0};
        ZSTD_outBuffer block{output.data(), output.size(), 0};
        remaining =
            ZSTD_compressStream2(stream.get(), &block, &input, ZSTD_e_end);
        check(remaining);
        if (block.pos > 0) {
            sink.consume(output.data(), block.pos);
        }
    }
}

void encodeLzma2(const Produce& produce, ChunkSink& sink) {
    lzma_stream stream = LZMA_STREAM_INIT;
    const auto initResult = lzma_easy_encoder(
        &stream, 9U | LZMA_PRESET_EXTREME, LZMA_CHECK_CRC64);
    if (initResult != LZMA_OK) {
        fail("could not initialize LZMA2 extreme encoder");
    }

    auto endStream = [&]() { lzma_end(&stream); };
    try {
        Bytes output(kChunkSize);
        produce([&](const unsigned char* data, std::size_t size) {
            stream.next_in = data;
            stream.avail_in = size;
            while (stream.avail_in > 0) {
                stream.next_out = output.data();
                stream.avail_out = output.size();
                const auto result = lzma_code(&stream, LZMA_RUN);
                if (result != LZMA_OK) {
                    fail("LZMA2 compression failed");
                }
                const std::size_t produced = output.size() - stream.avail_out;
                if (produced > 0) {
                    sink.consume(output.data(), produced);
                }
            }
        });

        lzma_ret result = LZMA_OK;
        while (result != LZMA_STREAM_END) {
            stream.next_in = nullptr;
            stream.avail_in = 0;
            stream.next_out = output.data();
            stream.avail_out = output.size();
            result = lzma_code(&stream, LZMA_FINISH);
            if (result != LZMA_OK && result != LZMA_STREAM_END) {
                fail("LZMA2 compression finalization failed");
            }
            const std::size_t produced = output.size() - stream.avail_out;
            if (produced > 0) {
                sink.consume(output.data(), produced);
            }
        }
    } catch (...) {
        endStream();
        throw;
    }
    endStream();
}

struct Entry {
    fs::path source;
    std::string archivePath;
    bool directory = false;
    std::uint64_t size = 0;
};

std::string normalizedRootName(const fs::path& source) {
    std::string name = source.filename().empty()
                           ? std::string("root")
                           : utf8String(source.filename());
    std::replace(name.begin(), name.end(), '\\', '/');
    return name;
}

fs::path allocateRootName(const fs::path& source,
                          std::set<fs::path, OrdinalIgnoreCaseLess>& usedNames) {
    fs::path base = source.filename();
    if (base.empty()) {
        base = L"root";
    }
    fs::path candidate = base;
    for (std::uint64_t index = 2;; ++index) {
        if (usedNames.insert(candidate).second) {
            break;
        }
        const std::wstring suffix =
            L" (" + std::to_wstring(index) + L")";
        candidate = base.has_extension()
                        ? fs::path(base.stem().wstring() + suffix +
                                   base.extension().wstring())
                        : fs::path(base.wstring() + suffix);
    }
    return candidate;
}

std::vector<Entry> collectEntries(const fs::path& source,
                                  std::uint64_t& totalBytes) {
    std::vector<Entry> entries;
    totalBytes = 0;
    std::error_code error;

    if (fs::is_regular_file(source, error)) {
        if (error) {
            fail("could not inspect source file");
        }
        entries.push_back(
            {source, normalizedRootName(source), false,
             static_cast<std::uint64_t>(fs::file_size(source, error))});
        if (error) {
            fail("could not read source file size");
        }
        totalBytes = entries.front().size;
        return entries;
    }
    if (!fs::is_directory(source, error) || error) {
        fail("source must be a regular file or directory");
    }

    const std::string root = normalizedRootName(source);
    entries.push_back({source, root, true, 0});
    fs::recursive_directory_iterator iterator(
        source, fs::directory_options::skip_permission_denied, error);
    const fs::recursive_directory_iterator end;
    if (error) {
        fail("could not enumerate source directory");
    }
    while (iterator != end) {
        const fs::directory_entry entry = *iterator;
        error.clear();
        if (entry.is_symlink(error)) {
            iterator.increment(error);
            if (error) {
                fail("could not enumerate source directory");
            }
            continue;
        }
        error.clear();
        const bool directory = entry.is_directory(error);
        const bool regular = !directory && entry.is_regular_file(error);
        if (error) {
            fail("could not inspect source entry");
        }
        if (directory || regular) {
            const auto relative = fs::relative(entry.path(), source, error);
            if (error || relative.empty()) {
                fail("could not make a source path relative");
            }
            auto archivePath =
                root + "/" + utf8String(relative.generic_u8string());
            std::replace(archivePath.begin(), archivePath.end(), '\\', '/');
            std::uint64_t size = 0;
            if (regular) {
                size = static_cast<std::uint64_t>(entry.file_size(error));
                if (error) {
                    fail("could not read a source file size");
                }
                totalBytes += size;
            }
            entries.push_back(
                {entry.path(), std::move(archivePath), directory, size});
        }
        iterator.increment(error);
        if (error) {
            fail("could not enumerate source directory");
        }
    }

    std::sort(entries.begin(), entries.end(),
              [](const Entry& left, const Entry& right) {
                  return left.archivePath < right.archivePath;
              });
    return entries;
}

class RawProducer {
public:
    RawProducer(const std::vector<Entry>& entries, std::uint64_t totalBytes,
                const Progress& progress)
        : entries_(entries), totalBytes_(totalBytes), progress_(progress) {}

    void run(const Emit& emit) {
        emit(kStreamMagic.data(), kStreamMagic.size());
        for (const Entry& entry : entries_) {
            const unsigned char type =
                entry.directory ? kRecordTypeDirectory : kRecordTypeFile;
            emit(&type, 1);
            if (entry.archivePath.empty() ||
                entry.archivePath.size() >
                    std::numeric_limits<std::uint16_t>::max()) {
                fail("source path is too long for the archive format");
            }
            Bytes pathLength;
            appendU16(pathLength, static_cast<std::uint16_t>(
                                      entry.archivePath.size()));
            emit(pathLength.data(), pathLength.size());
            emit(reinterpret_cast<const unsigned char*>(
                     entry.archivePath.data()),
                 entry.archivePath.size());

            if (entry.directory) {
                continue;
            }

            Bytes sizeBytes;
            appendU64(sizeBytes, entry.size);
            emit(sizeBytes.data(), sizeBytes.size());

            std::ifstream input(entry.source, std::ios::binary);
            if (!input) {
                fail("could not open source file: " + utf8String(entry.source));
            }
            Bytes buffer(kChunkSize);
            std::uint64_t emittedForFile = 0;
            while (emittedForFile < entry.size) {
                const std::size_t wanted = static_cast<std::size_t>(
                    std::min<std::uint64_t>(buffer.size(),
                                            entry.size - emittedForFile));
                input.read(reinterpret_cast<char*>(buffer.data()),
                           static_cast<std::streamsize>(wanted));
                const auto got = static_cast<std::size_t>(input.gcount());
                if (got != wanted) {
                    fail("source file changed or could not be read: " +
                         utf8String(entry.source));
                }
                emit(buffer.data(), got);
                emittedForFile += got;
                processedBytes_ += got;
                if (totalBytes_ != 0) {
                    report(progress_,
                           static_cast<int>((processedBytes_ * 100) /
                                            totalBytes_));
                }
            }
        }

        emit(&kRecordTypeEnd, 1);
        emit(kStreamEnd.data(), kStreamEnd.size());
        report(progress_, 100);
    }

private:
    const std::vector<Entry>& entries_;
    std::uint64_t totalBytes_ = 0;
    std::uint64_t processedBytes_ = 0;
    const Progress& progress_;
};

class Decoder {
public:
    virtual ~Decoder() = default;
    virtual void consume(const unsigned char* data, std::size_t size) = 0;
    virtual void finish() = 0;
};

class StoreDecoder final : public Decoder {
public:
    explicit StoreDecoder(
        const std::function<void(const unsigned char*, std::size_t)>& callback)
        : callback_(callback) {}

    void consume(const unsigned char* data, std::size_t size) override {
        callback_(data, size);
    }
    void finish() override {}

private:
    std::function<void(const unsigned char*, std::size_t)> callback_;
};

class ZstdDecoder final : public Decoder {
public:
    explicit ZstdDecoder(
        const std::function<void(const unsigned char*, std::size_t)>& callback)
        : stream_(ZSTD_createDStream(), ZSTD_freeDStream),
          callback_(callback),
          output_(kChunkSize) {
        if (!stream_) {
            fail("could not create Zstandard decoder");
        }
        const auto result = ZSTD_initDStream(stream_.get());
        if (ZSTD_isError(result)) {
            fail(std::string("Zstandard decoder error: ") +
                 ZSTD_getErrorName(result));
        }
    }

    void consume(const unsigned char* data, std::size_t size) override {
        if (finished_) {
            if (size != 0) {
                fail("unexpected data after the Zstandard stream");
            }
            return;
        }
        ZSTD_inBuffer input{data, size, 0};
        while (input.pos < input.size) {
            ZSTD_outBuffer block{output_.data(), output_.size(), 0};
            const std::size_t result =
                ZSTD_decompressStream(stream_.get(), &block, &input);
            if (ZSTD_isError(result)) {
                fail(std::string("invalid Zstandard data: ") +
                     ZSTD_getErrorName(result));
            }
            if (block.pos > 0) {
                callback_(output_.data(), block.pos);
            }
            if (result == 0 && input.pos != input.size) {
                fail("multiple Zstandard streams are not supported");
            }
            finished_ = result == 0;
        }
    }

    void finish() override {
        if (!finished_) {
            fail("truncated Zstandard stream");
        }
    }

private:
    std::unique_ptr<ZSTD_DStream, decltype(&ZSTD_freeDStream)> stream_;
    std::function<void(const unsigned char*, std::size_t)> callback_;
    Bytes output_;
    bool finished_ = false;
};

class LzmaDecoder final : public Decoder {
public:
    explicit LzmaDecoder(
        const std::function<void(const unsigned char*, std::size_t)>& callback)
        : stream_(LZMA_STREAM_INIT), callback_(callback), output_(kChunkSize) {
        const auto result = lzma_stream_decoder(
            &stream_, std::numeric_limits<std::uint64_t>::max(), 0);
        if (result != LZMA_OK) {
            fail("could not initialize LZMA2 decoder");
        }
        initialized_ = true;
    }

    LzmaDecoder(const LzmaDecoder&) = delete;
    LzmaDecoder& operator=(const LzmaDecoder&) = delete;

    ~LzmaDecoder() override {
        if (initialized_) {
            lzma_end(&stream_);
        }
    }

    void consume(const unsigned char* data, std::size_t size) override {
        if (finished_) {
            if (size != 0) {
                fail("unexpected data after the LZMA2 stream");
            }
            return;
        }
        stream_.next_in = data;
        stream_.avail_in = size;
        while (stream_.avail_in > 0 && !finished_) {
            stream_.next_out = output_.data();
            stream_.avail_out = output_.size();
            const auto result = lzma_code(&stream_, LZMA_RUN);
            if (result != LZMA_OK && result != LZMA_STREAM_END) {
                fail("invalid LZMA2 data");
            }
            const std::size_t produced = output_.size() - stream_.avail_out;
            if (produced > 0) {
                callback_(output_.data(), produced);
            }
            if (result == LZMA_STREAM_END) {
                finished_ = true;
                if (stream_.avail_in != 0) {
                    fail("multiple LZMA2 streams are not supported");
                }
            }
        }
    }

    void finish() override {
        while (!finished_) {
            stream_.next_in = nullptr;
            stream_.avail_in = 0;
            stream_.next_out = output_.data();
            stream_.avail_out = output_.size();
            const auto result = lzma_code(&stream_, LZMA_FINISH);
            if (result != LZMA_OK && result != LZMA_STREAM_END) {
                fail("truncated LZMA2 stream");
            }
            const std::size_t produced = output_.size() - stream_.avail_out;
            if (produced > 0) {
                callback_(output_.data(), produced);
            }
            if (result == LZMA_STREAM_END) {
                finished_ = true;
            }
        }
    }

private:
    lzma_stream stream_;
    std::function<void(const unsigned char*, std::size_t)> callback_;
    Bytes output_;
    bool initialized_ = false;
    bool finished_ = false;
};

class Extractor {
public:
    explicit Extractor(fs::path destination)
        : destination_(std::move(destination)) {
        fs::create_directories(destination_);
    }

    Extractor(const Extractor&) = delete;
    Extractor& operator=(const Extractor&) = delete;

    ~Extractor() {
        file_.close();
    }

    void consume(const unsigned char* data, std::size_t size) {
        if (size == 0) {
            return;
        }
        if (position_ > 4U * kChunkSize) {
            buffer_.erase(
                buffer_.begin(),
                buffer_.begin() + static_cast<std::ptrdiff_t>(position_));
            position_ = 0;
        }
        buffer_.insert(buffer_.end(), data, data + size);
        process();
    }

    void finish() {
        process();
        if (state_ != State::Done || position_ != buffer_.size()) {
            fail("archive data stream ended before its trailer");
        }
        file_.flush();
        if (!file_) {
            fail("could not finalize extracted file");
        }
        file_.close();
    }

private:
    enum class State {
        Magic,
        Type,
        PathLength,
        Path,
        FileSize,
        FileData,
        EndMagic,
        Done
    };

    std::size_t available() const {
        return buffer_.size() - position_;
    }

    fs::path safeArchivePath(const std::string& value) {
        if (value.empty() || value.find('\0') != std::string::npos ||
            value.find('\\') != std::string::npos ||
            value.find(':') != std::string::npos) {
            fail("archive contains an unsafe path");
        }
        const fs::path relative = utf8Path(value);
        if (relative.is_absolute() || relative.has_root_path()) {
            fail("archive contains an absolute path");
        }
        for (const auto& component : relative) {
            if (component == "." || component == ".." || component.empty()) {
                fail("archive contains a path traversal component");
            }
        }
        const fs::path output = destination_ / relative;
        if (!isInside(output, destination_)) {
            fail("archive path escapes the extraction folder");
        }
        return output;
    }

    void process() {
        while (true) {
            switch (state_) {
            case State::Magic:
                if (available() < kStreamMagic.size()) {
                    return;
                }
                if (!std::equal(
                        kStreamMagic.begin(), kStreamMagic.end(),
                        buffer_.begin() +
                            static_cast<std::ptrdiff_t>(position_))) {
                    fail("invalid ChronoZip data stream");
                }
                position_ += kStreamMagic.size();
                state_ = State::Type;
                break;

            case State::Type:
                if (available() < 1) {
                    return;
                }
                if (buffer_[position_] == kRecordTypeDirectory ||
                    buffer_[position_] == kRecordTypeFile) {
                    entryType_ = buffer_[position_++];
                    entryPath_.clear();
                    state_ = State::PathLength;
                } else if (buffer_[position_] == kRecordTypeEnd) {
                    ++position_;
                    state_ = State::EndMagic;
                } else {
                    fail("unknown record type in archive data stream");
                }
                break;

            case State::PathLength:
                if (available() < 2) {
                    return;
                }
                pathLength_ = readU16(buffer_.data() + position_);
                position_ += 2;
                if (pathLength_ == 0) {
                    fail("archive contains an empty path");
                }
                state_ = State::Path;
                break;

            case State::Path:
                if (available() < pathLength_) {
                    return;
                }
                entryPath_.assign(
                    reinterpret_cast<const char*>(buffer_.data() + position_),
                    pathLength_);
                position_ += pathLength_;
                outputPath_ = safeArchivePath(entryPath_);
                if (entryType_ == kRecordTypeDirectory) {
                    fs::create_directories(outputPath_);
                    state_ = State::Type;
                } else {
                    state_ = State::FileSize;
                }
                break;

            case State::FileSize:
                if (available() < 8) {
                    return;
                }
                remaining_ = readU64(buffer_.data() + position_);
                position_ += 8;
                if (fs::exists(outputPath_)) {
                    fail("duplicate or conflicting archive path");
                }
                fs::create_directories(outputPath_.parent_path());
                file_.open(outputPath_, std::ios::binary | std::ios::trunc);
                if (!file_) {
                    fail("could not create extracted file");
                }
                if (remaining_ == 0) {
                    file_.close();
                    if (!file_) {
                        fail("could not write extracted file");
                    }
                    state_ = State::Type;
                } else {
                    state_ = State::FileData;
                }
                break;

            case State::FileData: {
                if (remaining_ == 0) {
                    file_.close();
                    if (!file_) {
                        fail("could not write extracted file");
                    }
                    state_ = State::Type;
                    break;
                }
                if (available() == 0) {
                    return;
                }
                const std::size_t take = static_cast<std::size_t>(
                    std::min<std::uint64_t>(remaining_, available()));
                file_.write(
                    reinterpret_cast<const char*>(buffer_.data() + position_),
                    static_cast<std::streamsize>(take));
                if (!file_) {
                    fail("could not write extracted file");
                }
                remaining_ -= take;
                position_ += take;
                break;
            }

            case State::EndMagic:
                if (available() < kStreamEnd.size()) {
                    return;
                }
                if (!std::equal(
                        kStreamEnd.begin(), kStreamEnd.end(),
                        buffer_.begin() +
                            static_cast<std::ptrdiff_t>(position_))) {
                    fail("invalid ChronoZip data stream trailer");
                }
                position_ += kStreamEnd.size();
                state_ = State::Done;
                break;

            case State::Done:
                if (available() != 0) {
                    fail("unexpected bytes after archive data stream trailer");
                }
                return;
            }
        }
    }

    fs::path destination_;
    Bytes buffer_;
    std::size_t position_ = 0;
    State state_ = State::Magic;
    unsigned char entryType_ = 0;
    std::uint16_t pathLength_ = 0;
    std::string entryPath_;
    fs::path outputPath_;
    std::uint64_t remaining_ = 0;
    std::ofstream file_;
};

std::unique_ptr<Decoder> makeDecoder(
    unsigned char algorithm,
    const std::function<void(const unsigned char*, std::size_t)>& callback) {
    switch (algorithm) {
    case 0:
        return std::make_unique<StoreDecoder>(callback);
    case 1:
    case 3:
    case 6:
    case 15:
        return std::make_unique<ZstdDecoder>(callback);
    case 99:
        return std::make_unique<LzmaDecoder>(callback);
    default:
        fail("unsupported compression algorithm");
    }
}

bool firstFrameAuthenticates(const fs::path& archive, const Header& header,
                             const Key& master) {
    std::ifstream input(archive, std::ios::binary);
    if (!input) {
        fail("could not open archive");
    }
    const Header parsed = readHeader(input);
    if (parsed.bytes != header.bytes) {
        fail("archive header changed while opening");
    }

    std::array<unsigned char, 8> frameHeader{};
    if (!readExactOrEof(input, frameHeader.data(), frameHeader.size())) {
        fail("truncated archive: authenticated end frame is missing");
    }
    const std::uint32_t plainLength = readU32(frameHeader.data());
    const std::uint32_t encryptedLength = readU32(frameHeader.data() + 4);
    const std::uint32_t actualPlainLength =
        plainLength & kFrameLengthMask;
    if (actualPlainLength > kChunkSize ||
        encryptedLength != actualPlainLength + kTagSize) {
        fail("invalid archive frame size");
    }

    Bytes encrypted(encryptedLength);
    readExact(input, encrypted.data(), encrypted.size(), "encrypted frame");
    Bytes nonce(12);
    std::copy(header.noncePrefix.begin(), header.noncePrefix.end(),
              nonce.begin());
    Bytes aad = header.bytes;
    appendU64(aad, 0);
    appendU32(aad, plainLength);

    const auto archiveKey = deriveArchiveKey(master, header.salt.data());
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context ||
        EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr,
                           archiveKey.data(), nullptr) != 1 ||
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr, nullptr,
                           nonce.data()) != 1) {
        fail("could not initialize AES-256-GCM decoder");
    }

    int outputLength = 0;
    if (EVP_DecryptUpdate(context.get(), nullptr, &outputLength, aad.data(),
                          static_cast<int>(aad.size())) != 1) {
        fail("AES-256-GCM decryption setup failed");
    }
    Bytes plain(actualPlainLength);
    int totalLength = 0;
    if (actualPlainLength > 0 &&
        EVP_DecryptUpdate(context.get(), plain.data(), &outputLength,
                          encrypted.data(),
                          static_cast<int>(actualPlainLength)) != 1) {
        return false;
    }
    if (actualPlainLength > 0) {
        totalLength = outputLength;
    }
    if (EVP_CIPHER_CTX_ctrl(
            context.get(), EVP_CTRL_GCM_SET_TAG,
            static_cast<int>(kTagSize),
            encrypted.data() + actualPlainLength) != 1) {
        fail("could not set AES-256-GCM authentication tag");
    }
    if (EVP_DecryptFinal_ex(context.get(), plain.data() + totalLength,
                            &outputLength) != 1) {
        return false;
    }
    totalLength += outputLength;
    return totalLength == static_cast<int>(actualPlainLength);
}

void decryptArchive(const fs::path& archive, const Header& header,
                    const Key& master, Decoder& decoder,
                    const Progress& progress) {
    std::ifstream input(archive, std::ios::binary);
    if (!input) {
        fail("could not open archive");
    }
    const Header parsed = readHeader(input);
    if (parsed.bytes != header.bytes) {
        fail("archive header changed while opening");
    }

    std::error_code error;
    const std::uint64_t archiveSize = fs::file_size(archive, error);
    if (error) {
        fail("could not determine archive size");
    }
    const auto archiveKey = deriveArchiveKey(master, header.salt.data());
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context ||
        EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr,
                           archiveKey.data(), nullptr) != 1) {
        fail("could not initialize AES-256-GCM decoder");
    }

    std::uint64_t sequence = 0;
    while (true) {
        std::array<unsigned char, 8> frameHeader{};
        if (!readExactOrEof(input, frameHeader.data(), frameHeader.size())) {
            fail("truncated archive: authenticated end frame is missing");
        }
        const std::uint32_t plainLength = readU32(frameHeader.data());
        const std::uint32_t encryptedLength = readU32(frameHeader.data() + 4);
        const bool final = (plainLength & kFrameFinalFlag) != 0;
        const std::uint32_t actualPlainLength =
            plainLength & kFrameLengthMask;
        if (actualPlainLength > kChunkSize ||
            encryptedLength != actualPlainLength + kTagSize) {
            fail("invalid archive frame size");
        }

        Bytes encrypted(encryptedLength);
        readExact(input, encrypted.data(), encrypted.size(), "encrypted frame");

        Bytes nonce(12);
        std::copy(header.noncePrefix.begin(), header.noncePrefix.end(),
                  nonce.begin());
        for (int index = 0; index < 4; ++index) {
            nonce[8 + index] =
                static_cast<unsigned char>(sequence >> (24 - index * 8));
        }
        Bytes aad = header.bytes;
        appendU64(aad, sequence);
        appendU32(aad, plainLength);

        Bytes plain(actualPlainLength);
        int outputLength = 0;
        if (EVP_DecryptInit_ex(context.get(), nullptr, nullptr, nullptr,
                              nonce.data()) != 1 ||
            EVP_DecryptUpdate(context.get(), nullptr, &outputLength, aad.data(),
                              static_cast<int>(aad.size())) != 1) {
            fail("AES-256-GCM decryption setup failed");
        }
        int totalLength = 0;
        if (actualPlainLength > 0) {
            if (EVP_DecryptUpdate(
                    context.get(), plain.data(), &outputLength,
                    encrypted.data(),
                    static_cast<int>(actualPlainLength)) != 1) {
                fail("invalid time code or damaged archive");
            }
            totalLength = outputLength;
        }
        if (EVP_CIPHER_CTX_ctrl(
                context.get(), EVP_CTRL_GCM_SET_TAG,
                static_cast<int>(kTagSize),
                encrypted.data() + actualPlainLength) != 1) {
            fail("could not set AES-256-GCM authentication tag");
        }
        if (EVP_DecryptFinal_ex(context.get(), plain.data() + totalLength,
                                &outputLength) != 1) {
            fail("invalid time code or damaged archive");
        }
        totalLength += outputLength;
        if (totalLength != static_cast<int>(actualPlainLength)) {
            fail("AES-256-GCM plaintext size mismatch");
        }
        if (actualPlainLength > 0) {
            decoder.consume(plain.data(), plain.size());
        }
        ++sequence;

        if (final) {
            if (input.peek() != std::char_traits<char>::eof()) {
                fail("unexpected data after authenticated archive end");
            }
            break;
        }

        const auto consumed = static_cast<std::uint64_t>(input.tellg());
        if (archiveSize == 0) {
            fail("could not track archive progress");
        }
        report(progress, static_cast<int>((consumed * 100) / archiveSize));
    }

    decoder.finish();
    report(progress, 100);
}

} // namespace

bool isChallengeArchive(const Path& archive) {
    std::ifstream input(fs::absolute(archive), std::ios::binary);
    if (!input) {
        fail("could not open archive");
    }
    return readHeader(input).challenge;
}

Pub readOwner(const Path& archive) {
    std::ifstream input(fs::absolute(archive), std::ios::binary);
    if (!input) {
        fail("could not open archive");
    }
    const Header header = readHeader(input);
    if (!header.challenge) {
        fail("archive does not use challenge mode");
    }
    return header.publicKey;
}

void packMany(const std::vector<Path>& sources, const Path& archive,
              const Path& keyfile, int level, Progress progress, bool challenge,
              int minutes) {
    if (level != 0 && level != 1 && level != 3 && level != 6 &&
        level != 15 && level != 99) {
        fail("unsupported compression level");
    }
    if (sources.empty()) {
        fail("at least one source is required");
    }

    std::error_code error;
    const fs::path output = normalizedAbsolute(archive);
    const fs::path key = normalizedAbsolute(keyfile);
    if (fs::exists(output, error) || error) {
        fail("archive output already exists: " + utf8String(output));
    }
    if (samePath(output, key)) {
        fail("archive output and key file must be different paths");
    }

    std::vector<fs::path> uniqueSources;
    uniqueSources.reserve(sources.size());
    std::set<fs::path, OrdinalIgnoreCaseLess> seenSources;
    for (const Path& src : sources) {
        error.clear();
        const fs::path source = normalizedAbsolute(src);
        if (!fs::exists(source, error) || error) {
            fail("source does not exist");
        }
        if (!seenSources.insert(source).second) {
            continue;
        }

        error.clear();
        const bool sourceIsDirectory = fs::is_directory(source, error);
        if (error) {
            fail("could not inspect source");
        }
        if (sourceIsDirectory && isInside(output, source))
            fail("请把压缩包保存到源文件夹之外。当前路径：" + utf8String(output));
        if (sourceIsDirectory && isInside(key, source))
            fail("请把私钥保存到源文件夹之外。当前路径：" + utf8String(key));
        if (!sourceIsDirectory && samePath(output, source)) {
            fail("archive output must differ from the source file");
        }
        if (!sourceIsDirectory && samePath(key, source)) {
            fail("private key must differ from the source file");
        }
        uniqueSources.push_back(source);
    }

    bool outputMayBeOurs = false;
    bool keyCreated = false;
    try {
        std::uint64_t totalBytes = 0;
        std::vector<Entry> entries;
        std::set<fs::path, OrdinalIgnoreCaseLess> usedRootNames;
        for (const fs::path& source : uniqueSources) {
            std::uint64_t sourceBytes = 0;
            auto sourceEntries = collectEntries(source, sourceBytes);
            totalBytes += sourceBytes;

            const std::string oldRoot = normalizedRootName(source);
            const std::string newRoot =
                utf8String(allocateRootName(source, usedRootNames));
            for (Entry& entry : sourceEntries) {
                if (entry.archivePath == oldRoot) {
                    entry.archivePath = newRoot;
                } else if (entry.archivePath.size() > oldRoot.size() &&
                           entry.archivePath.compare(0, oldRoot.size(), oldRoot) == 0 &&
                           entry.archivePath[oldRoot.size()] == '/') {
                    entry.archivePath.replace(0, oldRoot.size(), newRoot);
                }
                entries.push_back(std::move(entry));
            }
        }
        report(progress, 0);

        Pub publicKey{};
        Key master = challenge
                         ? createChallengeKey(key, publicKey, minutes)
                         : createKey(key, publicKey);
        keyCreated = true;
        Header header = makeHeader(static_cast<unsigned char>(level),
                                   currentSlot(), publicKey, challenge);
        ArchiveWriter writer(output, std::move(header), master);
        outputMayBeOurs = true;
        ChunkSink sink(writer);
        RawProducer producer(entries, totalBytes, progress);
        const Produce produce = [&producer](const Emit& emit) {
            producer.run(emit);
        };

        if (level == 0) {
            encodeStore(produce, sink);
        } else if (level == 99) {
            encodeLzma2(produce, sink);
        } else {
            encodeZstd(level, produce, sink);
        }
        sink.finish();
    } catch (...) {
        error.clear();
        if (outputMayBeOurs && fs::is_regular_file(output, error)) {
            error.clear();
            fs::remove(output, error);
        }
        if (keyCreated) {
            error.clear();
            if (fs::is_regular_file(key, error)) {
                error.clear();
                fs::remove(key, error);
            }
        }
        throw;
    }
}

void pack(const Path& src, const Path& archive, const Path& keyfile, int level,
          Progress progress, bool challenge, int minutes) {
    packMany({src}, archive, keyfile, level, progress, challenge, minutes);
}

void unpack(const Path& archive, const Path& destNewFolder,
            const std::string& code, Progress progress, Session* session) {
    const fs::path archivePath = fs::absolute(archive);
    const fs::path destination = fs::absolute(destNewFolder);
    std::error_code error;
    if (!fs::exists(archivePath, error) || error) {
        fail("archive does not exist");
    }
    error.clear();
    if (fs::exists(destination, error) || error) {
        fail("extraction folder already exists");
    }

    bool destinationCreated = false;
    try {
        std::ifstream headerInput(archivePath, std::ios::binary);
        if (!headerInput) {
            fail("could not open archive");
        }
        const Header header = readHeader(headerInput);

        Key master{};
        if (header.challenge) {
            if (session == nullptr) {
                fail("challenge archive requires an active session");
            }
            master = redeem(header.publicKey, *session, code);
            if (!firstFrameAuthenticates(archivePath, header, master)) {
                fail("invalid challenge response or damaged archive");
            }
            session->clear();
        } else {
            bool recovered = false;
            const std::int64_t slot = currentSlot();
            for (const std::int64_t candidate : {slot, slot - 1}) {
                try {
                    Key candidateKey =
                        recover(header.publicKey, code, candidate);
                    if (firstFrameAuthenticates(archivePath, header,
                                                candidateKey)) {
                        master = candidateKey;
                        recovered = true;
                        break;
                    }
                } catch (const std::exception&) {
                }
            }
            if (!recovered) {
                fail("invalid or expired time code");
            }
        }

        error.clear();
        if (!fs::create_directory(destination, error) || error) {
            fail("could not create a new extraction folder");
        }
        destinationCreated = true;
        Extractor extractor(destination);
        auto decoder = makeDecoder(
            header.algorithm,
            [&extractor](const unsigned char* data, std::size_t size) {
                extractor.consume(data, size);
            });
        report(progress, 0);
        decryptArchive(archivePath, header, master, *decoder, progress);
        extractor.finish();
    } catch (...) {
        if (destinationCreated) {
            error.clear();
            fs::remove_all(destination, error);
        }
        throw;
    }
}


