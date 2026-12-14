#include "api.h"

#include <windows.h>
#include <wincrypt.h>

#include <blst.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr std::array<unsigned char, 8> kFileMagic{
    'C', 'Z', 'K', 'F', 'I', 'L', 'E', '\0'};
constexpr std::array<unsigned char, 8> kPrivateMagic{
    'C', 'Z', 'K', 'P', 'R', 'I', 'V', '\0'};
constexpr uint32_t kFormatVersion = 1;
constexpr size_t kFileHeaderSize = 8 + 4 + 96 + 4;

constexpr unsigned char kHkdfInfo[] =
    "ChronoZip/BLS12-381/BB-derived-key/v1";
constexpr unsigned char kHkdfSalt[] =
    "ChronoZip/HKDF-SHA256/pairing-salt/v1";
constexpr unsigned char kDpapiEntropy[] =
    "ChronoZip/DPAPI/private-scalars/v1";

class SecureBytes {
public:
    explicit SecureBytes(size_t size) : data_(size) {}
    ~SecureBytes() {
        if (!data_.empty()) {
            OPENSSL_cleanse(data_.data(), data_.size());
        }
    }

    SecureBytes(const SecureBytes&) = delete;
    SecureBytes& operator=(const SecureBytes&) = delete;
    SecureBytes(SecureBytes&& other) noexcept
        : data_(std::move(other.data_)) {}
    SecureBytes& operator=(SecureBytes&& other) noexcept {
        if (this != &other) {
            if (!data_.empty()) {
                OPENSSL_cleanse(data_.data(), data_.size());
            }
            data_ = std::move(other.data_);
        }
        return *this;
    }

    unsigned char* data() { return data_.data(); }
    const unsigned char* data() const { return data_.data(); }
    size_t size() const { return data_.size(); }

private:
    std::vector<unsigned char> data_;
};

void put_u32_le(std::vector<unsigned char>& out, uint32_t value) {
    out.push_back(static_cast<unsigned char>(value));
    out.push_back(static_cast<unsigned char>(value >> 8));
    out.push_back(static_cast<unsigned char>(value >> 16));
    out.push_back(static_cast<unsigned char>(value >> 24));
}

uint32_t get_u32_le(const unsigned char* in) {
    return static_cast<uint32_t>(in[0]) |
           (static_cast<uint32_t>(in[1]) << 8) |
           (static_cast<uint32_t>(in[2]) << 16) |
           (static_cast<uint32_t>(in[3]) << 24);
}

std::vector<unsigned char> read_file(const Path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot open key file");
    }
    in.seekg(0, std::ios::end);
    const std::streamoff size = in.tellg();
    if (size < 0) {
        throw std::runtime_error("cannot determine key file size");
    }
    in.seekg(0, std::ios::beg);
    std::vector<unsigned char> bytes(static_cast<size_t>(size));
    if (!bytes.empty() &&
        !in.read(reinterpret_cast<char*>(bytes.data()), size)) {
        throw std::runtime_error("cannot read key file");
    }
    return bytes;
}

void write_file_new(const Path& path,
                    const std::vector<unsigned char>& bytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("cannot create key file");
    }

    DWORD written = 0;
    const DWORD amount = static_cast<DWORD>(bytes.size());
    const BOOL ok = WriteFile(file, bytes.data(), amount, &written, nullptr);
    if (!ok || written != amount || !FlushFileBuffers(file)) {
        CloseHandle(file);
        DeleteFileW(path.c_str());
        throw std::runtime_error("cannot write key file");
    }
    CloseHandle(file);
}

std::vector<unsigned char> dpapi_protect(const unsigned char* data,
                                         size_t length) {
    DATA_BLOB input{
        static_cast<DWORD>(length),
        const_cast<BYTE*>(reinterpret_cast<const BYTE*>(data))};
    DATA_BLOB entropy{
        static_cast<DWORD>(sizeof(kDpapiEntropy)),
        const_cast<BYTE*>(reinterpret_cast<const BYTE*>(kDpapiEntropy))};
    DATA_BLOB output{};
    if (!CryptProtectData(&input, L"ChronoZip private key", &entropy,
                          nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                          &output)) {
        throw std::runtime_error("DPAPI encryption failed");
    }
    std::vector<unsigned char> result(output.pbData,
                                      output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}

SecureBytes dpapi_unprotect(const unsigned char* data, size_t length) {
    DATA_BLOB input{
        static_cast<DWORD>(length),
        const_cast<BYTE*>(reinterpret_cast<const BYTE*>(data))};
    DATA_BLOB entropy{
        static_cast<DWORD>(sizeof(kDpapiEntropy)),
        const_cast<BYTE*>(reinterpret_cast<const BYTE*>(kDpapiEntropy))};
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        throw std::runtime_error("DPAPI decryption failed");
    }
    SecureBytes result(output.cbData);
    std::memcpy(result.data(), output.pbData, output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}

void random_scalar(blst_scalar& out) {
    std::array<unsigned char, 32> entropy{};
    if (RAND_priv_bytes(entropy.data(), entropy.size()) != 1) {
        throw std::runtime_error("secure random generation failed");
    }
    blst_keygen(&out, entropy.data(), entropy.size(), nullptr, 0);
    OPENSSL_cleanse(entropy.data(), entropy.size());
}

void scalar_from_slot(int64_t slot, blst_scalar& out) {
    std::array<unsigned char, 32> encoded{};
    const uint64_t bits = static_cast<uint64_t>(slot);
    for (size_t i = 0; i < 8; ++i) {
        encoded[31 - i] = static_cast<unsigned char>(bits >> (i * 8));
    }
    const bool sign = slot < 0;
    std::fill(encoded.begin(), encoded.begin() + 24,
              sign ? 0xff : 0x00);
    blst_scalar_from_bendian(&out, encoded.data());
}

Key hkdf_key(const blst_fp12& pairing) {
    constexpr size_t kFpBytes = 48;
    constexpr size_t kPairingBytes = 12 * kFpBytes;
    std::array<unsigned char, kPairingBytes> encoded{};
    const auto* fp = reinterpret_cast<const blst_fp*>(&pairing);
    for (size_t i = 0; i < 12; ++i) {
        blst_bendian_from_fp(encoded.data() + i * kFpBytes, &fp[i]);
    }
    if (std::all_of(encoded.begin(), encoded.end(),
                    [](unsigned char byte) { return byte == 0; })) {
        throw std::runtime_error("pairing serialization produced zero");
    }

    EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!context) {
        throw std::runtime_error("HKDF initialization failed");
    }

    Key key{};
    bool ok =
        EVP_PKEY_derive_init(context) == 1 &&
        EVP_PKEY_CTX_set_hkdf_md(context, EVP_sha256()) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_salt(context, kHkdfSalt,
                                   sizeof(kHkdfSalt) - 1) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_key(context, encoded.data(), encoded.size()) ==
            1 &&
        EVP_PKEY_CTX_add1_hkdf_info(context, kHkdfInfo,
                                   sizeof(kHkdfInfo) - 1) == 1;

    size_t key_length = key.size();
    if (ok) {
        ok = EVP_PKEY_derive(context, key.data(), &key_length) == 1 &&
             key_length == key.size();
    }
    EVP_PKEY_CTX_free(context);
    OPENSSL_cleanse(encoded.data(), encoded.size());
    if (!ok) {
        throw std::runtime_error("HKDF derivation failed");
    }
    return key;
}

blst_fp12 pairing_value(const blst_p1& p1, const blst_p2& p2) {
    blst_p1_affine p1_affine{};
    blst_p2_affine p2_affine{};
    blst_p1_to_affine(&p1_affine, &p1);
    blst_p2_to_affine(&p2_affine, &p2);

    blst_fp12 value{};
    blst_miller_loop(&value, &p2_affine, &p1_affine);
    blst_final_exp(&value, &value);
    return value;
}

std::array<unsigned char, 48> derive_token(const blst_scalar& x,
                                           const blst_scalar& s,
                                           int64_t slot) {
    blst_scalar time{};
    scalar_from_slot(slot, time);

    blst_scalar denominator{};
    if (!blst_sk_add_n_check(&denominator, &x, &time)) {
        throw std::runtime_error("time slot is not derivable");
    }
    blst_scalar inverse{};
    blst_sk_inverse(&inverse, &denominator);

    blst_scalar coefficient{};
    if (!blst_sk_mul_n_check(&coefficient, &s, &inverse)) {
        throw std::runtime_error("time token coefficient is zero");
    }
    blst_p1 token_point{};
    blst_p1_mult(&token_point, blst_p1_generator(), coefficient.b, 255);
    std::array<unsigned char, 48> token{};
    blst_p1_compress(token.data(), &token_point);

    OPENSSL_cleanse(&time, sizeof(time));
    OPENSSL_cleanse(&denominator, sizeof(denominator));
    OPENSSL_cleanse(&inverse, sizeof(inverse));
    OPENSSL_cleanse(&coefficient, sizeof(coefficient));
    OPENSSL_cleanse(&token_point, sizeof(token_point));
    return token;
}

std::string base64url_encode(const unsigned char* data, size_t size) {
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((size * 4 + 2) / 3);
    for (size_t i = 0; i < size; i += 3) {
        uint32_t value = static_cast<uint32_t>(data[i]) << 16;
        const size_t remaining = std::min<size_t>(2, size - i - 1);
        if (remaining >= 1) {
            value |= static_cast<uint32_t>(data[i + 1]) << 8;
        }
        if (remaining >= 2) {
            value |= data[i + 2];
        }
        out.push_back(alphabet[(value >> 18) & 63]);
        out.push_back(alphabet[(value >> 12) & 63]);
        if (remaining >= 1) {
            out.push_back(alphabet[(value >> 6) & 63]);
        }
        if (remaining >= 2) {
            out.push_back(alphabet[value & 63]);
        }
    }
    return out;
}

int base64url_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

std::array<unsigned char, 48> base64url_decode_token(const std::string& code) {
    if (code.size() != 64) {
        throw std::runtime_error("token must be 64 Base64URL characters");
    }
    std::array<unsigned char, 48> out{};
    size_t output_index = 0;
    for (size_t i = 0; i < code.size(); i += 4) {
        uint32_t value = 0;
        for (size_t j = 0; j < 4; ++j) {
            const int digit = base64url_value(code[i + j]);
            if (digit < 0) {
                throw std::runtime_error("token contains invalid characters");
            }
            value = (value << 6) | static_cast<uint32_t>(digit);
        }
        out[output_index++] = static_cast<unsigned char>(value >> 16);
        out[output_index++] = static_cast<unsigned char>(value >> 8);
        out[output_index++] = static_cast<unsigned char>(value);
    }
    return out;
}

struct PrivateKey {
    blst_scalar x{};
    blst_scalar s{};

    ~PrivateKey() {
        OPENSSL_cleanse(&x, sizeof(x));
        OPENSSL_cleanse(&s, sizeof(s));
    }
};

PrivateKey load_private_key(const Path& keyfile, Pub& X) {
    std::vector<unsigned char> file = read_file(keyfile);
    if (file.size() < kFileHeaderSize ||
        !std::equal(kFileMagic.begin(), kFileMagic.end(), file.begin()) ||
        get_u32_le(file.data() + 8) != kFormatVersion) {
        throw std::runtime_error("unsupported or corrupt key file");
    }

    std::copy_n(file.begin() + 12, X.size(), X.begin());
    const uint32_t encrypted_size = get_u32_le(file.data() + 108);
    if (encrypted_size == 0 ||
        encrypted_size != file.size() - kFileHeaderSize) {
        throw std::runtime_error("corrupt encrypted key payload");
    }

    SecureBytes plain = dpapi_unprotect(file.data() + kFileHeaderSize,
                                        encrypted_size);
    constexpr size_t kPlainSize = 8 + 4 + 32 + 32;
    if (plain.size() != kPlainSize ||
        !std::equal(kPrivateMagic.begin(), kPrivateMagic.end(), plain.data()) ||
        get_u32_le(plain.data() + 8) != kFormatVersion) {
        throw std::runtime_error("unsupported or corrupt private key payload");
    }

    PrivateKey key;
    std::array<unsigned char, 32> x_big_endian{};
    std::array<unsigned char, 32> s_big_endian{};
    std::memcpy(x_big_endian.data(), plain.data() + 12, 32);
    std::memcpy(s_big_endian.data(), plain.data() + 44, 32);
    blst_scalar_from_bendian(&key.x, x_big_endian.data());
    blst_scalar_from_bendian(&key.s, s_big_endian.data());
    OPENSSL_cleanse(x_big_endian.data(), x_big_endian.size());
    OPENSSL_cleanse(s_big_endian.data(), s_big_endian.size());
    if (!blst_sk_check(&key.x) || !blst_sk_check(&key.s)) {
        throw std::runtime_error("private key scalars are invalid");
    }

    blst_p2 expected{};
    blst_sk_to_pk_in_g2(&expected, &key.x);
    std::array<unsigned char, 96> expected_bytes{};
    blst_p2_compress(expected_bytes.data(), &expected);
    if (!std::equal(expected_bytes.begin(), expected_bytes.end(), X.begin())) {
        throw std::runtime_error("key file public key does not match private key");
    }
    OPENSSL_cleanse(expected_bytes.data(), expected_bytes.size());
    return key;
}

}  // namespace

Key createKey(const Path& keyfile, Pub& X) {
    PrivateKey key;
    random_scalar(key.x);
    random_scalar(key.s);

    blst_p2 public_point{};
    blst_p2_mult(&public_point, blst_p2_generator(), key.x.b, 255);
    blst_p2_compress(X.data(), &public_point);

    std::array<unsigned char, 32> x_big_endian{};
    std::array<unsigned char, 32> s_big_endian{};
    blst_bendian_from_scalar(x_big_endian.data(), &key.x);
    blst_bendian_from_scalar(s_big_endian.data(), &key.s);

    std::vector<unsigned char> plain;
    plain.reserve(8 + 4 + 64);
    plain.insert(plain.end(), kPrivateMagic.begin(), kPrivateMagic.end());
    put_u32_le(plain, kFormatVersion);
    plain.insert(plain.end(), x_big_endian.begin(), x_big_endian.end());
    plain.insert(plain.end(), s_big_endian.begin(), s_big_endian.end());
    OPENSSL_cleanse(x_big_endian.data(), x_big_endian.size());
    OPENSSL_cleanse(s_big_endian.data(), s_big_endian.size());

    std::vector<unsigned char> encrypted =
        dpapi_protect(plain.data(), plain.size());
    OPENSSL_cleanse(plain.data(), plain.size());

    std::vector<unsigned char> file;
    file.reserve(kFileHeaderSize + encrypted.size());
    file.insert(file.end(), kFileMagic.begin(), kFileMagic.end());
    put_u32_le(file, kFormatVersion);
    file.insert(file.end(), X.begin(), X.end());
    put_u32_le(file, static_cast<uint32_t>(encrypted.size()));
    file.insert(file.end(), encrypted.begin(), encrypted.end());

    blst_p1 scaled_generator{};
    blst_p1_mult(&scaled_generator, blst_p1_generator(), key.s.b, 255);
    const blst_fp12 pairing =
        pairing_value(scaled_generator, *blst_p2_generator());
    const Key result = hkdf_key(pairing);

    write_file_new(keyfile, file);
    OPENSSL_cleanse(file.data(), file.size());
    OPENSSL_cleanse(encrypted.data(), encrypted.size());
    OPENSSL_cleanse(&public_point, sizeof(public_point));
    OPENSSL_cleanse(&scaled_generator, sizeof(scaled_generator));
    return result;
}

std::string token(const Path& keyfile, int64_t slot) {
    Pub X{};
    PrivateKey key = load_private_key(keyfile, X);
    const auto derived = derive_token(key.x, key.s, slot);
    return base64url_encode(derived.data(), derived.size());
}

Key recover(const Pub& X, const std::string& code, int64_t slot) {
    blst_p2_affine public_affine{};
    if (blst_p2_uncompress(&public_affine, X.data()) != BLST_SUCCESS ||
        blst_p2_affine_is_inf(&public_affine) ||
        !blst_p2_affine_in_g2(&public_affine)) {
        throw std::runtime_error("invalid public key");
    }

    const auto token_bytes = base64url_decode_token(code);
    blst_p1_affine token_affine{};
    if (blst_p1_uncompress(&token_affine, token_bytes.data()) != BLST_SUCCESS ||
        blst_p1_affine_is_inf(&token_affine) ||
        !blst_p1_affine_in_g1(&token_affine)) {
        throw std::runtime_error("invalid time token");
    }

    blst_scalar time{};
    scalar_from_slot(slot, time);
    blst_p2 time_point{};
    blst_p2_mult(&time_point, blst_p2_generator(), time.b, 255);

    blst_p2 public_point{};
    blst_p2_from_affine(&public_point, &public_affine);
    blst_p2 verification_key{};
    blst_p2_add_or_double(&verification_key, &public_point, &time_point);

    blst_p1 token_point{};
    blst_p1_from_affine(&token_point, &token_affine);
    const blst_fp12 pairing = pairing_value(token_point, verification_key);
    const Key result = hkdf_key(pairing);

    OPENSSL_cleanse(&time, sizeof(time));
    OPENSSL_cleanse(&time_point, sizeof(time_point));
    OPENSSL_cleanse(&public_point, sizeof(public_point));
    OPENSSL_cleanse(&verification_key, sizeof(verification_key));
    OPENSSL_cleanse(&token_point, sizeof(token_point));
    return result;
}
