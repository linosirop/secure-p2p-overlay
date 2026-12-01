#include "identity.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <array>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace overlay {
namespace {

using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using PkeyPtr = std::shared_ptr<EVP_PKEY>;

PkeyPtr share(EVP_PKEY* key) {
    if (key == nullptr) {
        throw std::runtime_error("OpenSSL returned an empty identity key");
    }
    return PkeyPtr(key, EVP_PKEY_free);
}

PublicKey encode_public_key(EVP_PKEY* key) {
    const int size = i2d_PUBKEY(key, nullptr);
    if (size <= 0) {
        throw std::runtime_error("could not encode identity public key");
    }
    PublicKey result(static_cast<std::size_t>(size));
    auto* cursor = result.data();
    if (i2d_PUBKEY(key, &cursor) != size) {
        throw std::runtime_error("could not encode identity public key");
    }
    return result;
}

PkeyPtr decode_public_key(std::span<const std::uint8_t> encoded) {
    if (encoded.empty()) {
        throw std::invalid_argument("identity public key is empty");
    }
    const auto* cursor = encoded.data();
    EVP_PKEY* decoded = d2i_PUBKEY(nullptr, &cursor, static_cast<long>(encoded.size()));
    if (decoded == nullptr || cursor != encoded.data() + encoded.size()) {
        EVP_PKEY_free(decoded);
        throw std::invalid_argument("identity public key is not valid DER");
    }
    auto key = share(decoded);
    if (EVP_PKEY_base_id(key.get()) != EVP_PKEY_ED25519) {
        throw std::invalid_argument("identity public key must use Ed25519");
    }
    return key;
}

NodeId sha256(std::span<const std::uint8_t> data) {
    NodeId result{};
    unsigned int length = 0;
    if (EVP_Digest(data.data(), data.size(), result.data(), &length, EVP_sha256(), nullptr) != 1 ||
        length != result.size()) {
        throw std::runtime_error("could not calculate NodeID");
    }
    return result;
}

PkeyPtr create_ed25519_key() {
    PkeyCtxPtr context(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1) {
        throw std::runtime_error("could not initialize Ed25519 key generation");
    }
    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen(context.get(), &raw_key) != 1) {
        throw std::runtime_error("could not generate Ed25519 identity key");
    }
    return share(raw_key);
}

PkeyPtr create_x25519_key() {
    PkeyCtxPtr context(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1) {
        throw std::runtime_error("could not initialize X25519 key generation");
    }
    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen(context.get(), &raw_key) != 1) {
        throw std::runtime_error("could not generate X25519 encryption key");
    }
    return share(raw_key);
}

PublicKey encode_x25519_public_key(EVP_PKEY* key) {
    PublicKey result(32);
    std::size_t size = result.size();
    if (EVP_PKEY_get_raw_public_key(key, result.data(), &size) != 1 || size != result.size()) {
        throw std::runtime_error("could not encode X25519 public key");
    }
    return result;
}

void write_private_key(const std::filesystem::path& path, EVP_PKEY* key) {
    BioPtr file(BIO_new_file(path.string().c_str(), "wb"), BIO_free);
    if (!file || PEM_write_bio_PrivateKey(file.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw std::runtime_error("could not write identity private key");
    }
#ifndef _WIN32
    if (::chmod(path.c_str(), S_IRUSR | S_IWUSR) != 0) {
        throw std::runtime_error("could not restrict identity private key permissions");
    }
#endif
}

PkeyPtr read_private_key(const std::filesystem::path& path, int expected_type) {
    BioPtr file(BIO_new_file(path.string().c_str(), "rb"), BIO_free);
    if (!file) {
        throw std::runtime_error("could not open identity private key");
    }
    auto key = share(PEM_read_bio_PrivateKey(file.get(), nullptr, nullptr, nullptr));
    if (EVP_PKEY_base_id(key.get()) != expected_type) {
        throw std::runtime_error("stored identity key has an unexpected algorithm");
    }
    return key;
}

} // namespace

Identity::Identity(std::shared_ptr<EVP_PKEY> key, std::shared_ptr<EVP_PKEY> box_key,
                   PublicKey public_key, PublicKey box_public_key, NodeId node_id)
    : key_(std::move(key)), box_key_(std::move(box_key)), public_key_(std::move(public_key)),
      box_public_key_(std::move(box_public_key)), node_id_(node_id) {}

Identity Identity::load_or_create(const std::filesystem::path& state_dir) {
    std::error_code error;
    std::filesystem::create_directories(state_dir, error);
    if (error) {
        throw std::runtime_error("could not create NODE_STATE_DIR: " + error.message());
    }
#ifndef _WIN32
    std::filesystem::permissions(state_dir, std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::replace, error);
    if (error) {
        throw std::runtime_error("could not restrict NODE_STATE_DIR permissions: " + error.message());
    }
#endif

    const auto key_path = state_dir / "identity-ed25519.pem";
    const auto box_key_path = state_dir / "identity-x25519.pem";
    PkeyPtr key;
    if (std::filesystem::exists(key_path)) {
        key = read_private_key(key_path, EVP_PKEY_ED25519);
    } else {
        key = create_ed25519_key();
        write_private_key(key_path, key.get());
    }

    PkeyPtr box_key;
    if (std::filesystem::exists(box_key_path)) {
        box_key = read_private_key(box_key_path, EVP_PKEY_X25519);
    } else {
        box_key = create_x25519_key();
        write_private_key(box_key_path, box_key.get());
    }

    auto public_key = encode_public_key(key.get());
    auto box_public_key = encode_x25519_public_key(box_key.get());
    const auto id = id_from_public_key(public_key);
    return Identity(std::move(key), std::move(box_key), std::move(public_key),
                    std::move(box_public_key), id);
}

NodeId Identity::id_from_public_key(std::span<const std::uint8_t> encoded_public_key) {
    const auto key = decode_public_key(encoded_public_key);
    const auto canonical = encode_public_key(key.get());
    if (!std::equal(canonical.begin(), canonical.end(), encoded_public_key.begin(),
                    encoded_public_key.end())) {
        throw std::invalid_argument("identity public key is not canonically encoded");
    }
    return sha256(canonical);
}

Signature Identity::sign(std::span<const std::uint8_t> message) const {
    MdCtxPtr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key_.get()) != 1) {
        throw std::runtime_error("could not initialize identity signature");
    }
    std::size_t size = 0;
    if (EVP_DigestSign(context.get(), nullptr, &size, message.data(), message.size()) != 1 ||
        size == 0) {
        throw std::runtime_error("could not size identity signature");
    }
    Signature signature(size);
    if (EVP_DigestSign(context.get(), signature.data(), &size, message.data(), message.size()) != 1) {
        throw std::runtime_error("could not sign identity message");
    }
    signature.resize(size);
    return signature;
}

bool Identity::verify_signature(std::span<const std::uint8_t> encoded_public_key,
                                std::span<const std::uint8_t> message,
                                std::span<const std::uint8_t> signature) {
    try {
        const auto key = decode_public_key(encoded_public_key);
        MdCtxPtr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!context || EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
            return false;
        }
        return EVP_DigestVerify(context.get(), signature.data(), signature.size(),
                                message.data(), message.size()) == 1;
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace overlay
