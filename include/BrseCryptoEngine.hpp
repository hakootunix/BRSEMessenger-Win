#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace brse {

struct CryptoResult {
    std::string text;
    bool encrypted;
};

class CryptoEngine {
public:
    static std::string sha256Hex(const std::string& input);
    static std::string generateUuidV4();
    static std::string normalizeAlias(const std::string& raw);
    static bool isErpAlertJson(const std::string& payload);

    // Compatível bit-a-bit com BRSEMessenger-Mac (enc:v1:<iv_b64>:<cipher+tag_b64>)
    static std::string encryptBrsePayload(const std::string& plain, const std::string& roomId);
    static CryptoResult decryptBrsePayload(const std::string& raw, const std::string& roomId);
};

} // namespace brse
