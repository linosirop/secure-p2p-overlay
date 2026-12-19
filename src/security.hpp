#pragma once

#include "identity.hpp"
#include "transport.hpp"

#include <array>
#include <openssl/crypto.h>
#include <cstdint>
#include <memory>
#include <span>

typedef struct evp_pkey_st EVP_PKEY;

namespace overlay {

struct SessionKeys {
    ~SessionKeys() {
        OPENSSL_cleanse(send_key.data(), send_key.size());
        OPENSSL_cleanse(receive_key.data(), receive_key.size());
    }
    NodeId session_id{};
    std::array<std::uint8_t, 32> send_key{};
    std::array<std::uint8_t, 32> receive_key{};
    std::uint64_t send_sequence = 0;
    std::uint64_t receive_sequence = 0;
    NodeId peer_id{};
    PublicKey peer_public_key;
};

struct ClientHandshake {
    Bytes hello_payload;
    std::shared_ptr<EVP_PKEY> ephemeral_private;
    Bytes signed_transcript;
};

struct ServerHandshake {
    Bytes response_payload;
    SessionKeys session;
};

ClientHandshake create_client_hello(const Identity& identity);
ServerHandshake accept_client_hello(const Identity& identity, const Bytes& payload);
SessionKeys finish_client_handshake(const Identity& identity, const ClientHandshake& state,
                                    const Bytes& response_payload,
                                    std::optional<NodeId> expected_peer = std::nullopt);

SessionKeys client_handshake(tcp::socket& socket, const Identity& identity,
                             std::uint8_t version, std::uint32_t limit, Timeout timeout,
                             std::optional<NodeId> expected_peer = std::nullopt);
SessionKeys server_handshake(tcp::socket& socket, const Identity& identity,
                             std::uint8_t version, std::uint32_t limit, Timeout timeout);

Frame protect_frame(Frame frame, SessionKeys& session);
Frame unprotect_frame(Frame frame, SessionKeys& session);

Bytes tunnel_key_binding_message(std::span<const std::uint8_t> box_public_key);
Bytes seal_tunnel_payload(std::span<const std::uint8_t> recipient_public_key,
                          std::span<const std::uint8_t> context,
                          std::span<const std::uint8_t> plaintext);
Bytes open_tunnel_payload(EVP_PKEY* recipient_private_key,
                          std::span<const std::uint8_t> recipient_public_key,
                          std::span<const std::uint8_t> context,
                          std::span<const std::uint8_t> sealed_payload);

} // namespace overlay
