#pragma once

#include "distance.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <vector>

typedef struct evp_pkey_st EVP_PKEY;

namespace overlay {

using PublicKey = std::vector<std::uint8_t>;
using Signature = std::vector<std::uint8_t>;

class Identity {
public:
    static Identity load_or_create(const std::filesystem::path& state_dir);
    static NodeId id_from_public_key(std::span<const std::uint8_t> encoded_public_key);
    static bool verify_signature(std::span<const std::uint8_t> encoded_public_key,
                                 std::span<const std::uint8_t> message,
                                 std::span<const std::uint8_t> signature);

    const NodeId& node_id() const noexcept { return node_id_; }
    const PublicKey& public_key() const noexcept { return public_key_; }
    Signature sign(std::span<const std::uint8_t> message) const;

private:
    Identity(std::shared_ptr<EVP_PKEY> key, PublicKey public_key, NodeId node_id);

    std::shared_ptr<EVP_PKEY> key_;
    PublicKey public_key_;
    NodeId node_id_{};
};

} // namespace overlay
