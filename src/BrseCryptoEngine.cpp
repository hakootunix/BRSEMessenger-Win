#include "BrseCryptoEngine.hpp"
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <random>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <cstring>

namespace brse {

namespace {

std::string base64Encode(const uint8_t* data, size_t len) {
    if (!data || len == 0) return "";
    DWORD outLen = 0;
    if (!CryptBinaryToStringA(data, static_cast<DWORD>(len), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &outLen)) {
        return "";
    }
    std::string out(outLen, '\0');
    if (!CryptBinaryToStringA(data, static_cast<DWORD>(len), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &outLen)) {
        return "";
    }
    if (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

std::vector<uint8_t> base64Decode(const std::string& b64) {
    if (b64.empty()) return {};
    DWORD outLen = 0;
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()), CRYPT_STRING_BASE64, nullptr, &outLen, nullptr, nullptr)) {
        return {};
    }
    std::vector<uint8_t> out(outLen);
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()), CRYPT_STRING_BASE64, out.data(), &outLen, nullptr, nullptr)) {
        return {};
    }
    out.resize(outLen);
    return out;
}

std::vector<uint8_t> deriveRoomKey(const std::string& roomId) {
    std::string pass = "BRSE-DEFAULT-KEY::" + roomId;
    const std::string salt = "BRSE-LABS-E2EE-SALT-2026";
    std::vector<uint8_t> derived(32, 0);

    BCRYPT_ALG_HANDLE hPrf = nullptr;
    if (BCryptOpenAlgorithmProvider(&hPrf, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return {};
    }

    NTSTATUS status = BCryptDeriveKeyPBKDF2(
        hPrf,
        reinterpret_cast<PUCHAR>(const_cast<char*>(pass.data())),
        static_cast<ULONG>(pass.size()),
        reinterpret_cast<PUCHAR>(const_cast<char*>(salt.data())),
        static_cast<ULONG>(salt.size()),
        100000ULL,
        derived.data(),
        static_cast<ULONG>(derived.size()),
        0
    );

    BCryptCloseAlgorithmProvider(hPrf, 0);
    if (status != 0) return {};
    return derived;
}

} // namespace

std::string CryptoEngine::sha256Hex(const std::string& input) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    uint8_t hash[32] = {0};

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return "";
    if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
        BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())), static_cast<ULONG>(input.size()), 0);
        BCryptFinishHash(hHash, hash, sizeof(hash), 0);
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);

    std::ostringstream oss;
    for (int i = 0; i < 32; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
    }
    return oss.str();
}

std::string CryptoEngine::generateUuidV4() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint64_t> dis;

    uint64_t part1 = dis(gen);
    uint64_t part2 = dis(gen);

    part1 = (part1 & 0xFFFFFFFFFFFF0FFFULL) | 0x0000000000004000ULL;
    part2 = (part2 & 0x3FFFFFFFFFFFFFFFULL) | 0x8000000000000000ULL;

    std::ostringstream oss;
    oss << std::hex << std::setfill('0')
        << std::setw(8) << (part1 >> 32) << "-"
        << std::setw(4) << ((part1 >> 16) & 0xFFFF) << "-"
        << std::setw(4) << (part1 & 0xFFFF) << "-"
        << std::setw(4) << (part2 >> 48) << "-"
        << std::setw(12) << (part2 & 0xFFFFFFFFFFFFULL);
    return oss.str();
}

std::string CryptoEngine::normalizeAlias(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c == '@') continue;
        if (std::isspace(c)) {
            out.push_back('_');
        } else if (std::isalnum(c) || c == '.' || c == '_' || c == '-') {
            out.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    return out;
}

bool CryptoEngine::isErpAlertJson(const std::string& payload) {
    auto first = payload.find_first_not_of(" \t\r\n");
    if (first == std::string::npos || payload[first] != '{') return false;
    return payload.find("\"alert_id\"") != std::string::npos &&
           payload.find("\"title\"") != std::string::npos;
}

std::string CryptoEngine::encryptBrsePayload(const std::string& plain, const std::string& roomId) {
    auto key = deriveRoomKey(roomId);
    if (key.size() != 32) return plain;

    uint8_t iv[12] = {0};
    if (BCryptGenRandom(nullptr, iv, sizeof(iv), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return plain;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return plain;
    BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)), sizeof(BCRYPT_CHAIN_MODE_GCM), 0);

    if (BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, key.data(), static_cast<ULONG>(key.size()), 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return plain;
    }

    uint8_t tag[16] = {0};
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = iv;
    authInfo.cbNonce = sizeof(iv);
    authInfo.pbTag = tag;
    authInfo.cbTag = sizeof(tag);

    std::vector<uint8_t> cipher(plain.size());
    ULONG cbResult = 0;
    NTSTATUS status = BCryptEncrypt(
        hKey,
        reinterpret_cast<PUCHAR>(const_cast<char*>(plain.data())),
        static_cast<ULONG>(plain.size()),
        &authInfo,
        nullptr,
        0,
        cipher.empty() ? nullptr : cipher.data(),
        static_cast<ULONG>(cipher.size()),
        &cbResult,
        0
    );

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (status != 0) return plain;

    std::vector<uint8_t> cipherAndTag;
    cipherAndTag.reserve(cipher.size() + sizeof(tag));
    cipherAndTag.insert(cipherAndTag.end(), cipher.begin(), cipher.end());
    cipherAndTag.insert(cipherAndTag.end(), tag, tag + sizeof(tag));

    return "enc:v1:" + base64Encode(iv, sizeof(iv)) + ":" + base64Encode(cipherAndTag.data(), cipherAndTag.size());
}

CryptoResult CryptoEngine::decryptBrsePayload(const std::string& raw, const std::string& roomId) {
    const std::string prefix = "enc:v1:";
    if (raw.rfind(prefix, 0) != 0) {
        return {raw, false};
    }

    std::string body = raw.substr(prefix.size());
    auto sep = body.find(':');
    if (sep == std::string::npos) return {"[Mensagem Cifrada E2EE]", true};

    auto iv = base64Decode(body.substr(0, sep));
    auto cipherAndTag = base64Decode(body.substr(sep + 1));
    if (iv.size() != 12 || cipherAndTag.size() < 16) {
        return {"[Mensagem Cifrada E2EE]", true};
    }

    size_t cipherLen = cipherAndTag.size() - 16;
    std::vector<uint8_t> cipher(cipherAndTag.begin(), cipherAndTag.begin() + cipherLen);
    uint8_t tag[16];
    std::memcpy(tag, cipherAndTag.data() + cipherLen, 16);

    auto key = deriveRoomKey(roomId);
    if (key.size() != 32) return {"[Mensagem Cifrada E2EE]", true};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return {"[Mensagem Cifrada E2EE]", true};
    BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)), sizeof(BCRYPT_CHAIN_MODE_GCM), 0);

    if (BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, key.data(), static_cast<ULONG>(key.size()), 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {"[Mensagem Cifrada E2EE]", true};
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = iv.data();
    authInfo.cbNonce = static_cast<ULONG>(iv.size());
    authInfo.pbTag = tag;
    authInfo.cbTag = sizeof(tag);

    std::vector<uint8_t> clear(cipherLen);
    ULONG cbResult = 0;
    NTSTATUS status = BCryptDecrypt(
        hKey,
        cipher.empty() ? nullptr : cipher.data(),
        static_cast<ULONG>(cipher.size()),
        &authInfo,
        nullptr,
        0,
        clear.empty() ? nullptr : clear.data(),
        static_cast<ULONG>(clear.size()),
        &cbResult,
        0
    );

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (status != 0) return {"[Mensagem Cifrada E2EE]", true};
    return {std::string(reinterpret_cast<char*>(clear.data()), cbResult), true};
}

} // namespace brse
