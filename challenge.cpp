#include "api.h"

#include <windows.h>
#include <wincrypt.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr std::array<unsigned char, 8> kChallengeKeyMagic{
    'C', 'Z', 'K', 'C', 'H', 'A', 'L', '1'};
constexpr std::array<unsigned char, 8> kChallengePrivateMagic{
    'C', 'Z', 'K', 'C', 'R', 'A', 'W', '1'};
constexpr uint32_t kChallengeFormatVersion = 1;
constexpr size_t kKeyFileHeaderSize = 8 + 4 + 4;
constexpr size_t kLegacyPrivatePayloadSize = 8 + 4 + 32 + 32;
constexpr size_t kMinutesPayloadSize = 2;
constexpr int kDefaultRequestMinutes = 5;
constexpr int kMinRequestMinutes = 1;
constexpr int kMaxRequestMinutes = 600;
constexpr size_t kRequestSize = 1 + 32 + 16 + 8;
constexpr size_t kRequestTextSize = 76;
constexpr size_t kResponseNonceSize = 12;
constexpr size_t kResponseCipherSize = 32;
constexpr size_t kResponseTagSize = 16;
constexpr size_t kResponseSize =
    kResponseNonceSize + kResponseCipherSize + kResponseTagSize;
constexpr size_t kResponseTextSize = 80;

constexpr unsigned char kHkdfInfo[] =
    "ChronoZip/Challenge/X25519/AES-256-GCM/request-wrap/v1";
constexpr char kDpapiEntropy[] =
    "ChronoZip/Challenge/DPAPI/key-material/v1";

[[noreturn]] void fail(const char* message) {
    throw std::runtime_error(message);
}

class SecureBytes {
public:
    explicit SecureBytes(size_t size) : bytes_(size) {}

    ~SecureBytes() {
        if (!bytes_.empty()) {
            OPENSSL_cleanse(bytes_.data(), bytes_.size());
        }
    }

    SecureBytes(const SecureBytes&) = delete;
    SecureBytes& operator=(const SecureBytes&) = delete;

    SecureBytes(SecureBytes&& other) noexcept
        : bytes_(std::move(other.bytes_)) {}

    SecureBytes& operator=(SecureBytes&& other) noexcept {
        if (this != &other) {
            if (!bytes_.empty()) {
                OPENSSL_cleanse(bytes_.data(), bytes_.size());
            }
            bytes_ = std::move(other.bytes_);
        }
        return *this;
    }

    unsigned char* data() noexcept { return bytes_.data(); }
    const unsigned char* data() const noexcept { return bytes_.data(); }
    size_t size() const noexcept { return bytes_.size(); }

private:
    std::vector<unsigned char> bytes_;
};

struct SecureKey {
    Key value{};

    SecureKey() = default;
    SecureKey(const SecureKey&) = delete;
    SecureKey& operator=(const SecureKey&) = delete;

    SecureKey(SecureKey&& other) noexcept : value(other.value) {
        OPENSSL_cleanse(other.value.data(), other.value.size());
        other.value.fill(0);
    }

    SecureKey& operator=(SecureKey&& other) noexcept {
        if (this != &other) {
            OPENSSL_cleanse(value.data(), value.size());
            value = other.value;
            OPENSSL_cleanse(other.value.data(), other.value.size());
            other.value.fill(0);
        }
        return *this;
    }

    ~SecureKey() {
        OPENSSL_cleanse(value.data(), value.size());
    }
};

struct PrivateMaterial {
    SecureKey secret;
    SecureKey master;
    int minutes = kDefaultRequestMinutes;
};

struct ParsedRequest {
    Key ephemeralPublic{};
    std::array<unsigned char, 16> ownerTag{};
    uint64_t unixSeconds = 0;
};

struct PkeyDeleter {
    void operator()(EVP_PKEY* key) const noexcept {
        EVP_PKEY_free(key);
    }
};

struct PkeyContextDeleter {
    void operator()(EVP_PKEY_CTX* context) const noexcept {
        EVP_PKEY_CTX_free(context);
    }
};

struct CipherContextDeleter {
    void operator()(EVP_CIPHER_CTX* context) const noexcept {
        EVP_CIPHER_CTX_free(context);
    }
};

using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using PkeyContextPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyContextDeleter>;
using CipherContextPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherContextDeleter>;

void append_u32_le(std::vector<unsigned char>& output, uint32_t value) {
    output.push_back(static_cast<unsigned char>(value));
    output.push_back(static_cast<unsigned char>(value >> 8));
    output.push_back(static_cast<unsigned char>(value >> 16));
    output.push_back(static_cast<unsigned char>(value >> 24));
}

uint16_t read_u16_le(const unsigned char* input) {
    return static_cast<uint16_t>(
        static_cast<uint16_t>(input[0]) |
        (static_cast<uint16_t>(input[1]) << 8));
}

uint32_t read_u32_le(const unsigned char* input) {
    return static_cast<uint32_t>(input[0]) |
           (static_cast<uint32_t>(input[1]) << 8) |
           (static_cast<uint32_t>(input[2]) << 16) |
           (static_cast<uint32_t>(input[3]) << 24);
}

void append_u64_be(std::vector<unsigned char>& output, uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<unsigned char>(value >> shift));
    }
}

uint64_t read_u64_be(const unsigned char* input) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) {
        value = (value << 8) | static_cast<uint64_t>(input[index]);
    }
    return value;
}

std::vector<unsigned char> read_file(const Path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        fail("无法打开密钥文件");
    }

    input.seekg(0, std::ios::end);
    const std::streamoff length = input.tellg();
    if (length < 0) {
        fail("无法读取密钥文件大小");
    }
    if (static_cast<uint64_t>(length) > std::numeric_limits<uint32_t>::max()) {
        fail("密钥文件过大");
    }
    input.seekg(0, std::ios::beg);

    std::vector<unsigned char> bytes(static_cast<size_t>(length));
    if (!bytes.empty()) {
        input.read(reinterpret_cast<char*>(bytes.data()),
                   static_cast<std::streamsize>(bytes.size()));
        if (!input) {
            fail("无法读取密钥文件");
        }
    }
    return bytes;
}

void write_file_new(const Path& path,
                    const std::vector<unsigned char>& bytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        fail("无法新建密钥文件，目标路径已存在或不可写");
    }

    if (bytes.size() > std::numeric_limits<DWORD>::max()) {
        CloseHandle(file);
        DeleteFileW(path.c_str());
        fail("密钥文件过大");
    }

    DWORD written = 0;
    const DWORD amount = static_cast<DWORD>(bytes.size());
    const BOOL writeOk =
        WriteFile(file, bytes.data(), amount, &written, nullptr);
    const BOOL flushOk = writeOk && written == amount
                             ? FlushFileBuffers(file)
                             : FALSE;
    CloseHandle(file);
    if (!writeOk || written != amount || !flushOk) {
        DeleteFileW(path.c_str());
        fail("无法写入密钥文件");
    }
}

std::vector<unsigned char> dpapi_protect(const SecureBytes& plaintext) {
    if (plaintext.size() > std::numeric_limits<DWORD>::max()) {
        fail("DPAPI 数据过大");
    }

    DATA_BLOB input{
        static_cast<DWORD>(plaintext.size()),
        const_cast<BYTE*>(
            reinterpret_cast<const BYTE*>(plaintext.data()))};
    DATA_BLOB entropy{
        static_cast<DWORD>(sizeof(kDpapiEntropy)),
        const_cast<BYTE*>(
            reinterpret_cast<const BYTE*>(kDpapiEntropy))};
    DATA_BLOB output{};
    if (!CryptProtectData(&input, L"ChronoZip challenge key material",
                          &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        fail("DPAPI 加密失败");
    }

    std::vector<unsigned char> result(output.pbData,
                                      output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}

SecureBytes dpapi_unprotect(const unsigned char* data, size_t length) {
    if (length > std::numeric_limits<DWORD>::max()) {
        fail("DPAPI 数据过大");
    }

    DATA_BLOB input{
        static_cast<DWORD>(length),
        const_cast<BYTE*>(reinterpret_cast<const BYTE*>(data))};
    DATA_BLOB entropy{
        static_cast<DWORD>(sizeof(kDpapiEntropy)),
        const_cast<BYTE*>(
            reinterpret_cast<const BYTE*>(kDpapiEntropy))};
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        fail("DPAPI 解密失败，密钥文件不属于当前用户或已损坏");
    }

    SecureBytes result(output.cbData);
    if (output.cbData != 0) {
        std::memcpy(result.data(), output.pbData, output.cbData);
    }
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}

void fill_random(unsigned char* data, size_t length) {
    if (length > std::numeric_limits<int>::max() ||
        RAND_priv_bytes(data, static_cast<int>(length)) != 1) {
        fail("安全随机数生成失败");
    }
}

void generate_x25519(Key& secret, Key& publicKey) {
    PkeyContextPtr context(
        EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1) {
        fail("X25519 密钥生成初始化失败");
    }

    EVP_PKEY* rawKey = nullptr;
    if (EVP_PKEY_keygen(context.get(), &rawKey) != 1) {
        fail("X25519 密钥生成失败");
    }
    PkeyPtr key(rawKey);

    size_t secretSize = secret.size();
    size_t publicSize = publicKey.size();
    if (EVP_PKEY_get_raw_private_key(key.get(), secret.data(),
                                     &secretSize) != 1 ||
        secretSize != secret.size() ||
        EVP_PKEY_get_raw_public_key(key.get(), publicKey.data(),
                                    &publicSize) != 1 ||
        publicSize != publicKey.size()) {
        OPENSSL_cleanse(secret.data(), secret.size());
        fail("X25519 密钥编码失败");
    }
}

PkeyPtr private_key(const Key& secret) {
    EVP_PKEY* key =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                     secret.data(), secret.size());
    if (!key) {
        fail("X25519 私钥导入失败");
    }
    return PkeyPtr(key);
}

PkeyPtr public_key(const Key& publicKey) {
    EVP_PKEY* key =
        EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                    publicKey.data(), publicKey.size());
    if (!key) {
        fail("X25519 公钥导入失败");
    }
    return PkeyPtr(key);
}

Pub public_from_private(const Key& secret) {
    PkeyPtr key = private_key(secret);
    Pub result{};
    size_t size = 32;
    if (EVP_PKEY_get_raw_public_key(key.get(), result.data(), &size) != 1 ||
        size != 32) {
        fail("X25519 公钥派生失败");
    }
    return result;
}

void set_request_minutes(Pub& owner, int minutes) {
    owner[32] = 0;
    owner[33] = 0;
    if (minutes != kDefaultRequestMinutes) {
        owner[32] = static_cast<unsigned char>(minutes);
        owner[33] = static_cast<unsigned char>(minutes >> 8);
    }
}

bool decode_request_minutes(const Pub& owner, int& minutes) noexcept {
    if (!std::all_of(owner.begin() + 34, owner.end(),
                     [](unsigned char byte) { return byte == 0; })) {
        return false;
    }
    const uint16_t encoded = read_u16_le(owner.data() + 32);
    if (encoded == 0) {
        minutes = kDefaultRequestMinutes;
        return true;
    }
    if (encoded < kMinRequestMinutes || encoded > kMaxRequestMinutes) {
        return false;
    }
    minutes = static_cast<int>(encoded);
    return true;
}

SecureKey x25519_shared(const Key& secret, const Key& peer) {
    if (std::all_of(peer.begin(), peer.end(),
                    [](unsigned char byte) { return byte == 0; })) {
        fail("X25519 对端公钥无效");
    }

    PkeyPtr own = private_key(secret);
    PkeyPtr remote = public_key(peer);
    PkeyContextPtr context(EVP_PKEY_CTX_new(own.get(), nullptr));
    if (!context ||
        EVP_PKEY_derive_init(context.get()) != 1 ||
        EVP_PKEY_derive_set_peer(context.get(), remote.get()) != 1) {
        fail("X25519 密钥协商初始化失败");
    }

    SecureKey shared;
    size_t size = shared.value.size();
    if (EVP_PKEY_derive(context.get(), shared.value.data(), &size) != 1 ||
        size != shared.value.size() ||
        std::all_of(shared.value.begin(), shared.value.end(),
                    [](unsigned char byte) { return byte == 0; })) {
        fail("X25519 共享密钥无效");
    }
    return shared;
}

std::array<unsigned char, 16> owner_tag(const Pub& owner) {
    std::array<unsigned char, 32> digest{};
    unsigned int length = 0;
    if (EVP_Digest(owner.data(), owner.size(), digest.data(), &length,
                   EVP_sha256(), nullptr) != 1 ||
        length != digest.size()) {
        fail("SHA-256 计算失败");
    }

    std::array<unsigned char, 16> result{};
    std::copy_n(digest.begin(), result.size(), result.begin());
    OPENSSL_cleanse(digest.data(), digest.size());
    return result;
}

SecureKey derive_wrap_key(const Key& shared, const Pub& owner,
                          const std::string& request) {
    PkeyContextPtr context(
        EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
    if (!context ||
        EVP_PKEY_derive_init(context.get()) != 1 ||
        EVP_PKEY_CTX_set_hkdf_md(context.get(), EVP_sha256()) != 1 ||
        EVP_PKEY_CTX_set1_hkdf_salt(context.get(), owner.data(),
                                    owner.size()) != 1 ||
        EVP_PKEY_CTX_set1_hkdf_key(context.get(), shared.data(),
                                   shared.size()) != 1 ||
        EVP_PKEY_CTX_add1_hkdf_info(context.get(), kHkdfInfo,
                                    sizeof(kHkdfInfo) - 1) != 1 ||
        EVP_PKEY_CTX_add1_hkdf_info(
            context.get(),
            reinterpret_cast<const unsigned char*>(request.data()),
            request.size()) != 1) {
        fail("HKDF-SHA256 密钥派生失败");
    }

    SecureKey result;
    size_t length = result.value.size();
    if (EVP_PKEY_derive(context.get(), result.value.data(), &length) != 1 ||
        length != result.value.size()) {
        fail("HKDF-SHA256 密钥长度错误");
    }
    return result;
}

std::string base64url_encode(const unsigned char* data, size_t size) {
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    std::string output;
    output.reserve((size * 4 + 2) / 3);
    for (size_t index = 0; index < size; index += 3) {
        const size_t remaining = size - index;
        uint32_t value = static_cast<uint32_t>(data[index]) << 16;
        if (remaining > 1) {
            value |= static_cast<uint32_t>(data[index + 1]) << 8;
        }
        if (remaining > 2) {
            value |= static_cast<uint32_t>(data[index + 2]);
        }

        output.push_back(alphabet[(value >> 18) & 63U]);
        output.push_back(alphabet[(value >> 12) & 63U]);
        if (remaining > 1) {
            output.push_back(alphabet[(value >> 6) & 63U]);
        }
        if (remaining > 2) {
            output.push_back(alphabet[value & 63U]);
        }
    }
    return output;
}

int base64url_value(unsigned char value) {
    if (value >= 'A' && value <= 'Z') {
        return value - 'A';
    }
    if (value >= 'a' && value <= 'z') {
        return value - 'a' + 26;
    }
    if (value >= '0' && value <= '9') {
        return value - '0' + 52;
    }
    if (value == '-') {
        return 62;
    }
    if (value == '_') {
        return 63;
    }
    return -1;
}

std::vector<unsigned char> base64url_decode(std::string_view text,
                                            size_t expectedSize) {
    if (expectedSize % 3 != 0 ||
        text.size() != (expectedSize / 3) * 4) {
        fail("Base64URL 文本长度无效");
    }

    std::vector<unsigned char> output;
    output.reserve(expectedSize);
    for (size_t index = 0; index < text.size(); index += 4) {
        uint32_t value = 0;
        for (size_t offset = 0; offset < 4; ++offset) {
            const int digit =
                base64url_value(static_cast<unsigned char>(text[index + offset]));
            if (digit < 0) {
                fail("Base64URL 文本包含非法字符");
            }
            value = (value << 6) | static_cast<uint32_t>(digit);
        }
        output.push_back(static_cast<unsigned char>(value >> 16));
        output.push_back(static_cast<unsigned char>(value >> 8));
        output.push_back(static_cast<unsigned char>(value));
    }
    return output;
}

ParsedRequest parse_request(const std::string& request) {
    const std::vector<unsigned char> bytes =
        base64url_decode(request, kRequestSize);

    ParsedRequest parsed;
    if (bytes[0] != 1) {
        fail("请求版本不受支持");
    }
    std::copy_n(bytes.begin() + 1, parsed.ephemeralPublic.size(),
                parsed.ephemeralPublic.begin());
    std::copy_n(bytes.begin() + 33, parsed.ownerTag.size(),
                parsed.ownerTag.begin());
    parsed.unixSeconds = read_u64_be(bytes.data() + 49);
    return parsed;
}

PrivateMaterial read_private_material(const Path& keyfile) {
    const std::vector<unsigned char> file = read_file(keyfile);
    if (file.size() < kKeyFileHeaderSize ||
        !std::equal(kChallengeKeyMagic.begin(), kChallengeKeyMagic.end(),
                    file.begin()) ||
        read_u32_le(file.data() + 8) != kChallengeFormatVersion) {
        fail("挑战密钥文件格式不受支持或文件已损坏");
    }

    const uint32_t encryptedSize = read_u32_le(file.data() + 12);
    if (encryptedSize == 0 ||
        static_cast<size_t>(encryptedSize) !=
            file.size() - kKeyFileHeaderSize) {
        fail("挑战密钥文件加密载荷已损坏");
    }

    SecureBytes plaintext =
        dpapi_unprotect(file.data() + kKeyFileHeaderSize, encryptedSize);
    if ((plaintext.size() != kLegacyPrivatePayloadSize &&
         plaintext.size() !=
             kLegacyPrivatePayloadSize + kMinutesPayloadSize) ||
        !std::equal(kChallengePrivateMagic.begin(),
                    kChallengePrivateMagic.end(), plaintext.data()) ||
        read_u32_le(plaintext.data() + 8) != kChallengeFormatVersion) {
        fail("挑战密钥文件明文载荷格式无效");
    }

    PrivateMaterial material;
    if (plaintext.size() ==
        kLegacyPrivatePayloadSize + kMinutesPayloadSize) {
        material.minutes = static_cast<int>(
            read_u16_le(plaintext.data() + kLegacyPrivatePayloadSize));
        if (material.minutes == kDefaultRequestMinutes ||
            material.minutes < kMinRequestMinutes ||
            material.minutes > kMaxRequestMinutes) {
            fail("挑战密钥文件有效期编码无效");
        }
    }
    std::copy_n(plaintext.data() + 12, material.secret.value.size(),
                material.secret.value.begin());
    std::copy_n(plaintext.data() + 44, material.master.value.size(),
                material.master.value.begin());
    if (std::all_of(material.secret.value.begin(),
                    material.secret.value.end(),
                    [](unsigned char byte) { return byte == 0; })) {
        fail("挑战密钥文件中的 X25519 私钥无效");
    }
    return material;
}

uint64_t current_unix_seconds() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto seconds =
        std::chrono::duration_cast<std::chrono::seconds>(now).count();
    if (seconds < 0) {
        fail("系统时间无效");
    }
    return static_cast<uint64_t>(seconds);
}

std::array<unsigned char, kResponseSize>
encrypt_master(const Key& master, const Key& wrapKey,
               const std::string& request) {
    std::array<unsigned char, kResponseSize> response{};
    unsigned char* nonce = response.data();
    unsigned char* ciphertext = response.data() + kResponseNonceSize;
    unsigned char* tag = ciphertext + kResponseCipherSize;
    fill_random(nonce, kResponseNonceSize);

    CipherContextPtr context(EVP_CIPHER_CTX_new());
    if (!context ||
        EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(),
                           nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                            kResponseNonceSize, nullptr) != 1 ||
        EVP_EncryptInit_ex(context.get(), nullptr, nullptr,
                           wrapKey.data(), nonce) != 1) {
        fail("AES-256-GCM 加密初始化失败");
    }

    int length = 0;
    if (EVP_EncryptUpdate(
            context.get(), nullptr, &length,
            reinterpret_cast<const unsigned char*>(request.data()),
            static_cast<int>(request.size())) != 1) {
        fail("AES-256-GCM 请求绑定失败");
    }

    int cipherLength = 0;
    if (EVP_EncryptUpdate(context.get(), ciphertext, &length,
                          master.data(),
                          static_cast<int>(master.size())) != 1) {
        fail("AES-256-GCM 加密失败");
    }
    cipherLength += length;
    if (EVP_EncryptFinal_ex(context.get(), ciphertext + cipherLength,
                            &length) != 1) {
        fail("AES-256-GCM 加密收尾失败");
    }
    cipherLength += length;
    if (cipherLength != static_cast<int>(kResponseCipherSize) ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG,
                            kResponseTagSize, tag) != 1) {
        fail("AES-256-GCM 认证标签生成失败");
    }
    return response;
}

Key decrypt_master(const std::string& responseText, const Key& wrapKey,
                   const std::string& request) {
    const std::vector<unsigned char> response =
        base64url_decode(responseText, kResponseSize);
    const unsigned char* nonce = response.data();
    const unsigned char* ciphertext = response.data() + kResponseNonceSize;
    unsigned char* tag = const_cast<unsigned char*>(
        ciphertext + kResponseCipherSize);

    CipherContextPtr context(EVP_CIPHER_CTX_new());
    if (!context ||
        EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(),
                           nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                            kResponseNonceSize, nullptr) != 1 ||
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr,
                           wrapKey.data(), nonce) != 1) {
        fail("AES-256-GCM 解密初始化失败");
    }

    int length = 0;
    if (EVP_DecryptUpdate(
            context.get(), nullptr, &length,
            reinterpret_cast<const unsigned char*>(request.data()),
            static_cast<int>(request.size())) != 1) {
        fail("AES-256-GCM 请求绑定校验失败");
    }

    Key master{};
    int plainLength = 0;
    if (EVP_DecryptUpdate(context.get(), master.data(), &length,
                          ciphertext,
                          static_cast<int>(kResponseCipherSize)) != 1) {
        fail("AES-256-GCM 解密失败");
    }
    plainLength += length;
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG,
                            kResponseTagSize, tag) != 1 ||
        EVP_DecryptFinal_ex(context.get(), master.data() + plainLength,
                            &length) != 1 ||
        plainLength + length != static_cast<int>(master.size())) {
        OPENSSL_cleanse(master.data(), master.size());
        fail("响应认证失败，响应不属于当前请求或已损坏");
    }
    return master;
}

bool valid_challenge_owner(const Pub& owner) {
    int minutes = kDefaultRequestMinutes;
    return !std::all_of(owner.begin(), owner.begin() + 32,
                        [](unsigned char byte) { return byte == 0; }) &&
           decode_request_minutes(owner, minutes);
}

}  // namespace

void Session::clear() {
    OPENSSL_cleanse(secret.data(), secret.size());
    secret.fill(0);
    owner.fill(0);
    request.clear();
    expires = std::chrono::steady_clock::time_point{};
}

bool isChallengeKey(const Path& keyfile) {
    std::ifstream input(keyfile, std::ios::binary);
    if (!input) {
        return false;
    }

    std::array<unsigned char, kChallengeKeyMagic.size()> magic{};
    input.read(reinterpret_cast<char*>(magic.data()),
               static_cast<std::streamsize>(magic.size()));
    return input &&
           std::equal(kChallengeKeyMagic.begin(), kChallengeKeyMagic.end(),
                      magic.begin());
}

int requestMinutes(const Pub& owner) {
    int minutes = kDefaultRequestMinutes;
    if (!decode_request_minutes(owner, minutes)) {
        fail("压缩包有效期设置无效");
    }
    return minutes;
}

Key createChallengeKey(const Path& keyfile, Pub& owner, int minutes) {
    if (minutes < kMinRequestMinutes || minutes > kMaxRequestMinutes) {
        fail("有效期必须在 1 到 600 分钟之间");
    }

    owner.fill(0);
    PrivateMaterial material;
    material.minutes = minutes;
    Key publicKey{};
    generate_x25519(material.secret.value, publicKey);
    std::copy(publicKey.begin(), publicKey.end(), owner.begin());
    set_request_minutes(owner, minutes);
    fill_random(material.master.value.data(), material.master.value.size());

    const size_t payloadSize =
        minutes == kDefaultRequestMinutes
            ? kLegacyPrivatePayloadSize
            : kLegacyPrivatePayloadSize + kMinutesPayloadSize;
    SecureBytes plaintext(payloadSize);
    std::copy(kChallengePrivateMagic.begin(), kChallengePrivateMagic.end(),
              plaintext.data());
    plaintext.data()[8] = static_cast<unsigned char>(kChallengeFormatVersion);
    plaintext.data()[9] =
        static_cast<unsigned char>(kChallengeFormatVersion >> 8);
    plaintext.data()[10] =
        static_cast<unsigned char>(kChallengeFormatVersion >> 16);
    plaintext.data()[11] =
        static_cast<unsigned char>(kChallengeFormatVersion >> 24);
    std::copy(material.secret.value.begin(), material.secret.value.end(),
              plaintext.data() + 12);
    std::copy(material.master.value.begin(), material.master.value.end(),
              plaintext.data() + 44);
    if (payloadSize != kLegacyPrivatePayloadSize) {
        plaintext.data()[kLegacyPrivatePayloadSize] =
            static_cast<unsigned char>(minutes);
        plaintext.data()[kLegacyPrivatePayloadSize + 1] =
            static_cast<unsigned char>(minutes >> 8);
    }

    const std::vector<unsigned char> encrypted = dpapi_protect(plaintext);
    std::vector<unsigned char> file;
    file.reserve(kKeyFileHeaderSize + encrypted.size());
    file.insert(file.end(), kChallengeKeyMagic.begin(),
                kChallengeKeyMagic.end());
    append_u32_le(file, kChallengeFormatVersion);
    append_u32_le(file, static_cast<uint32_t>(encrypted.size()));
    file.insert(file.end(), encrypted.begin(), encrypted.end());
    write_file_new(keyfile, file);

    return material.master.value;
}

std::string beginRequest(const Pub& owner, Session& session) {
    session.clear();
    if (!valid_challenge_owner(owner)) {
        fail("挑战模式公钥无效");
    }

    Key ephemeralSecret{};
    Key ephemeralPublic{};
    generate_x25519(ephemeralSecret, ephemeralPublic);
    const auto tag = owner_tag(owner);
    const uint64_t timestamp = current_unix_seconds();
    const int minutes = requestMinutes(owner);

    std::vector<unsigned char> requestBytes;
    requestBytes.reserve(kRequestSize);
    requestBytes.push_back(1);
    requestBytes.insert(requestBytes.end(), ephemeralPublic.begin(),
                        ephemeralPublic.end());
    requestBytes.insert(requestBytes.end(), tag.begin(), tag.end());
    append_u64_be(requestBytes, timestamp);

    session.secret = ephemeralSecret;
    OPENSSL_cleanse(ephemeralSecret.data(), ephemeralSecret.size());
    session.owner = owner;
    session.request =
        base64url_encode(requestBytes.data(), requestBytes.size());
    session.expires =
        std::chrono::steady_clock::now() + std::chrono::minutes(minutes);
    return session.request;
}

std::string authorize(const Path& keyfile, const std::string& request) {
    const ParsedRequest parsed = parse_request(request);
    PrivateMaterial material = read_private_material(keyfile);

    Pub owner = public_from_private(material.secret.value);
    set_request_minutes(owner, material.minutes);
    if (owner_tag(owner) != parsed.ownerTag) {
        fail("请求不属于这个挑战密钥文件");
    }

    const uint64_t now = current_unix_seconds();
    const uint64_t lifetime =
        static_cast<uint64_t>(material.minutes) * 60;
    if (parsed.unixSeconds > now ||
        now - parsed.unixSeconds >= lifetime) {
        fail("请求时间无效或已过期");
    }

    SecureKey shared =
        x25519_shared(material.secret.value, parsed.ephemeralPublic);
    SecureKey wrapKey =
        derive_wrap_key(shared.value, owner, request);
    const auto encrypted =
        encrypt_master(material.master.value, wrapKey.value, request);
    return base64url_encode(encrypted.data(), encrypted.size());
}

Key redeem(const Pub& owner, const Session& session,
           const std::string& response) {
    if (session.request.size() != kRequestTextSize ||
        session.secret == Key{} ||
        session.owner != owner) {
        fail("请求会话无效或不属于这个压缩包");
    }
    if (std::chrono::steady_clock::now() >= session.expires) {
        fail("请求会话已过期，请重新生成请求码");
    }

    const ParsedRequest parsed = parse_request(session.request);
    if (owner_tag(owner) != parsed.ownerTag) {
        fail("请求会话与压缩包公钥不匹配");
    }

    Key ownerPublic{};
    std::copy_n(owner.begin(), ownerPublic.size(), ownerPublic.begin());
    SecureKey shared = x25519_shared(session.secret, ownerPublic);
    SecureKey wrapKey =
        derive_wrap_key(shared.value, owner, session.request);
    return decrypt_master(response, wrapKey.value, session.request);
}

