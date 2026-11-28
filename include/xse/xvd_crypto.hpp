#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace xse {

class XvdCrypto {
public:
    using Tweak = std::array<uint8_t, 16>;

    static bool DecryptAesXts(
        const std::vector<uint8_t>& key,
        const Tweak& tweak,
        const std::vector<uint8_t>& ciphertext,
        std::vector<uint8_t>& plaintext,
        std::string& error
    );

    static bool EncryptAesXts(
        const std::vector<uint8_t>& key,
        const Tweak& tweak,
        const std::vector<uint8_t>& plaintext,
        std::vector<uint8_t>& ciphertext,
        std::string& error
    );
};

}
