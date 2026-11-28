#define NOMINMAX
#define WIN32_LEAN_AND_MEAN

#include "xse/xvd_crypto.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <limits>
#include <memory>

#pragma comment(lib, "bcrypt.lib")

namespace xse {
namespace {

class AesEcb {
public:
    AesEcb() = default;

    ~AesEcb() {
        Close();
    }

    AesEcb(const AesEcb&) = delete;
    AesEcb& operator=(const AesEcb&) = delete;

    bool Initialize(const uint8_t* key, size_t keySize, std::string& error) {
        NTSTATUS status = BCryptOpenAlgorithmProvider(
            &algorithm_,
            BCRYPT_AES_ALGORITHM,
            nullptr,
            0
        );

        if (!BCRYPT_SUCCESS(status)) {
            error = "BCryptOpenAlgorithmProvider failed";
            return false;
        }

        status = BCryptSetProperty(
            algorithm_,
            BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(
                const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)
            ),
            sizeof(BCRYPT_CHAIN_MODE_ECB),
            0
        );

        if (!BCRYPT_SUCCESS(status)) {
            error = "Cannot configure AES ECB";
            return false;
        }

        ULONG objectLength = 0;
        ULONG resultLength = 0;

        status = BCryptGetProperty(
            algorithm_,
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&objectLength),
            sizeof(objectLength),
            &resultLength,
            0
        );

        if (!BCRYPT_SUCCESS(status) || objectLength == 0) {
            error = "Cannot obtain AES key object size";
            return false;
        }

        keyObject_.resize(objectLength);

        status = BCryptGenerateSymmetricKey(
            algorithm_,
            &keyHandle_,
            keyObject_.data(),
            objectLength,
            const_cast<PUCHAR>(key),
            static_cast<ULONG>(keySize),
            0
        );

        if (!BCRYPT_SUCCESS(status)) {
            error = "BCryptGenerateSymmetricKey failed";
            return false;
        }

        return true;
    }

    bool Encrypt(
        const uint8_t input[16],
        uint8_t output[16],
        std::string& error
    ) {
        ULONG written = 0;

        NTSTATUS status = BCryptEncrypt(
            keyHandle_,
            const_cast<PUCHAR>(input),
            16,
            nullptr,
            nullptr,
            0,
            output,
            16,
            &written,
            0
        );

        if (!BCRYPT_SUCCESS(status) || written != 16) {
            error = "AES block encryption failed";
            return false;
        }

        return true;
    }

    bool Decrypt(
        const uint8_t input[16],
        uint8_t output[16],
        std::string& error
    ) {
        ULONG written = 0;

        NTSTATUS status = BCryptDecrypt(
            keyHandle_,
            const_cast<PUCHAR>(input),
            16,
            nullptr,
            nullptr,
            0,
            output,
            16,
            &written,
            0
        );

        if (!BCRYPT_SUCCESS(status) || written != 16) {
            error = "AES block decryption failed";
            return false;
        }

        return true;
    }

private:
    void Close() {
        if (keyHandle_) {
            BCryptDestroyKey(keyHandle_);
            keyHandle_ = nullptr;
        }

        if (algorithm_) {
            BCryptCloseAlgorithmProvider(algorithm_, 0);
            algorithm_ = nullptr;
        }

        keyObject_.clear();
    }

    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_KEY_HANDLE keyHandle_ = nullptr;
    std::vector<uint8_t> keyObject_;
};

void XorBlock(
    const uint8_t* a,
    const uint8_t* b,
    uint8_t* output
) {
    for (size_t i = 0; i < 16; ++i)
        output[i] = a[i] ^ b[i];
}

void MultiplyTweak(uint8_t tweak[16]) {
    uint8_t carry = 0;

    for (size_t i = 0; i < 16; ++i) {
        const uint8_t nextCarry = tweak[i] >> 7;

        tweak[i] = static_cast<uint8_t>(
            (tweak[i] << 1) | carry
        );

        carry = nextCarry;
    }

    if (carry)
        tweak[0] ^= 0x87;
}

bool CryptXts(
    bool decrypt,
    const std::vector<uint8_t>& key,
    const XvdCrypto::Tweak& dataUnit,
    const std::vector<uint8_t>& input,
    std::vector<uint8_t>& output,
    std::string& error
) {
    output.clear();

    if (key.size() != 32 && key.size() != 64) {
        error = "AES-XTS requires a 256-bit or 512-bit combined key";
        return false;
    }

    if (input.size() < 16) {
        error = "AES-XTS data unit must contain at least 16 bytes";
        return false;
    }

    AesEcb dataCipher;
    AesEcb tweakCipher;

    const size_t half = key.size() / 2;

    if (!dataCipher.Initialize(key.data(), half, error))
        return false;

    if (!tweakCipher.Initialize(key.data() + half, half, error))
        return false;

    uint8_t tweak[16]{};

    if (!tweakCipher.Encrypt(dataUnit.data(), tweak, error))
        return false;

    output.resize(input.size());

    const size_t fullBlocks = input.size() / 16;
    const size_t remainder = input.size() % 16;
    const bool stealing = remainder != 0;

    const size_t ordinaryBlocks =
        stealing ? fullBlocks - 1 : fullBlocks;

    for (size_t block = 0; block < ordinaryBlocks; ++block) {
        uint8_t transformed[16]{};
        uint8_t result[16]{};

        const uint8_t* source = input.data() + block * 16;
        uint8_t* destination = output.data() + block * 16;

        XorBlock(source, tweak, transformed);

        const bool ok = decrypt
            ? dataCipher.Decrypt(transformed, result, error)
            : dataCipher.Encrypt(transformed, result, error);

        if (!ok) {
            output.clear();
            return false;
        }

        XorBlock(result, tweak, destination);
        MultiplyTweak(tweak);
    }

    if (!stealing) {
        return true;
    }

    // XTS ciphertext stealing for the final partial block.
    const size_t lastFullOffset = ordinaryBlocks * 16;
    const size_t partialOffset = fullBlocks * 16;

    uint8_t nextTweak[16];
    std::copy(tweak, tweak + 16, nextTweak);
    MultiplyTweak(nextTweak);

    uint8_t transformed[16]{};
    uint8_t intermediate[16]{};
    uint8_t reconstructed[16]{};
    uint8_t result[16]{};

    if (decrypt) {
        // Decrypt the final complete ciphertext block using T_(m+1).
        XorBlock(
            input.data() + lastFullOffset,
            nextTweak,
            transformed
        );

        if (!dataCipher.Decrypt(transformed, intermediate, error)) {
            output.clear();
            return false;
        }

        XorBlock(intermediate, nextTweak, reconstructed);

        // Recover the stolen bytes from the partial ciphertext.
        std::copy(
            input.data() + partialOffset,
            input.data() + partialOffset + remainder,
            reconstructed
        );

        // Decrypt the reconstructed block using T_m.
        XorBlock(reconstructed, tweak, transformed);

        if (!dataCipher.Decrypt(transformed, result, error)) {
            output.clear();
            return false;
        }

        XorBlock(result, tweak, output.data() + lastFullOffset);

        // The partial plaintext is the first r bytes of the intermediate block.
        std::copy(
            intermediate,
            intermediate + remainder,
            output.data() + partialOffset
        );
    } else {
        // Encrypt the final complete plaintext block using T_m.
        XorBlock(
            input.data() + lastFullOffset,
            tweak,
            transformed
        );

        if (!dataCipher.Encrypt(transformed, intermediate, error)) {
            output.clear();
            return false;
        }

        XorBlock(intermediate, tweak, reconstructed);

        // Construct the padded block from the partial plaintext.
        std::copy(
            input.data() + partialOffset,
            input.data() + partialOffset + remainder,
            reconstructed
        );

        XorBlock(reconstructed, nextTweak, transformed);

        if (!dataCipher.Encrypt(transformed, result, error)) {
            output.clear();
            return false;
        }

        XorBlock(result, nextTweak, output.data() + lastFullOffset);

        std::copy(
            intermediate,
            intermediate + remainder,
            output.data() + partialOffset
        );
    }

    return true;
}

} // namespace

bool XvdCrypto::DecryptAesXts(
    const std::vector<uint8_t>& key,
    const Tweak& tweak,
    const std::vector<uint8_t>& ciphertext,
    std::vector<uint8_t>& plaintext,
    std::string& error
) {
    return CryptXts(
        true, key, tweak, ciphertext, plaintext, error
    );
}

bool XvdCrypto::EncryptAesXts(
    const std::vector<uint8_t>& key,
    const Tweak& tweak,
    const std::vector<uint8_t>& plaintext,
    std::vector<uint8_t>& ciphertext,
    std::string& error
) {
    return CryptXts(
        false, key, tweak, plaintext, ciphertext, error
    );
}

} // namespace xse
