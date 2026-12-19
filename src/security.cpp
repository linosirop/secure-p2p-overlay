#include "security.hpp"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>

namespace overlay {
namespace {

using Json = nlohmann::json;
using PKeyPtr = std::shared_ptr<EVP_PKEY>;

PKeyPtr generate_x25519() {
    EVP_PKEY_CTX* raw_context = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!raw_context) throw std::runtime_error("X25519 context allocation failed");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(raw_context, EVP_PKEY_CTX_free);
    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen_init(context.get()) <= 0 || EVP_PKEY_keygen(context.get(), &raw_key) <= 0) {
        throw std::runtime_error("X25519 key generation failed");
    }
    return PKeyPtr(raw_key, EVP_PKEY_free);
}

Bytes raw_public_key(EVP_PKEY* key) {
    Bytes bytes(32);
    std::size_t length = bytes.size();
    if (EVP_PKEY_get_raw_public_key(key, bytes.data(), &length) <= 0 || length != bytes.size()) {
        throw std::runtime_error("X25519 public key export failed");
    }
    return bytes;
}

std::array<std::uint8_t, 32> random_nonce() {
    std::array<std::uint8_t, 32> nonce{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
        throw std::runtime_error("secure random generation failed");
    }
    return nonce;
}

void append(Bytes& target, std::span<const std::uint8_t> bytes) {
    target.insert(target.end(), bytes.begin(), bytes.end());
}

void append(Bytes& target, std::string_view text) {
    target.insert(target.end(), text.begin(), text.end());
}

std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> bytes) {
    std::array<std::uint8_t, 32> digest{};
    unsigned int length = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), digest.data(), &length, EVP_sha256(), nullptr) != 1 ||
        length != digest.size()) throw std::runtime_error("transcript hash failed");
    return digest;
}

std::array<std::uint8_t, 32> x25519(EVP_PKEY* own_private,
                                    std::span<const std::uint8_t> peer_public) {
    if (peer_public.size() != 32) throw ProtocolError("invalid X25519 public key size");
    EVP_PKEY* raw_peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                                      peer_public.data(), peer_public.size());
    if (!raw_peer) throw ProtocolError("invalid X25519 public key");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> peer(raw_peer, EVP_PKEY_free);
    EVP_PKEY_CTX* raw_context = EVP_PKEY_CTX_new(own_private, nullptr);
    if (!raw_context) throw std::runtime_error("X25519 derive context allocation failed");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(raw_context, EVP_PKEY_CTX_free);
    std::array<std::uint8_t, 32> shared{};
    std::size_t length = shared.size();
    if (EVP_PKEY_derive_init(context.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(context.get(), peer.get()) <= 0 ||
        EVP_PKEY_derive(context.get(), shared.data(), &length) <= 0 || length != shared.size()) {
        throw ProtocolError("X25519 shared-secret derivation failed");
    }
    return shared;
}

std::array<std::uint8_t, 64> derive_keys(std::span<const std::uint8_t> shared,
                                        std::span<const std::uint8_t> transcript) {
    const auto salt = sha256(transcript);
    EVP_PKEY_CTX* raw_context = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!raw_context) throw std::runtime_error("HKDF context allocation failed");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(raw_context, EVP_PKEY_CTX_free);
    constexpr std::string_view label = "secure-p2p-overlay/aead/v1";
    std::array<std::uint8_t, 64> output{};
    std::size_t length = output.size();
    if (EVP_PKEY_derive_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(context.get(), EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(context.get(), salt.data(), salt.size()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(context.get(), shared.data(), shared.size()) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(context.get(),
            reinterpret_cast<const unsigned char*>(label.data()), label.size()) <= 0 ||
        EVP_PKEY_derive(context.get(), output.data(), &length) <= 0 || length != output.size()) {
        throw std::runtime_error("HKDF key derivation failed");
    }
    return output;
}

SessionKeys key_directions(const std::array<std::uint8_t, 64>& material, bool initiator) {
    SessionKeys result;
    const auto* sending = material.data() + (initiator ? 0 : 32);
    const auto* receiving = material.data() + (initiator ? 32 : 0);
    std::copy_n(sending, result.send_key.size(), result.send_key.begin());
    std::copy_n(receiving, result.receive_key.size(), result.receive_key.begin());
    return result;
}

Bytes hello_signed_bytes(const NodeId& id, const PublicKey& public_key,
                         std::span<const std::uint8_t> ephemeral,
                         std::span<const std::uint8_t> nonce) {
    Bytes data;
    append(data, "secure-p2p-overlay/client-hello/v1\0");
    append(data, id);
    append(data, public_key);
    append(data, ephemeral);
    append(data, nonce);
    return data;
}

Bytes server_signed_bytes(const Bytes& client_signed, std::span<const std::uint8_t> client_signature,
                          const NodeId& id, const PublicKey& public_key,
                          std::span<const std::uint8_t> ephemeral,
                          std::span<const std::uint8_t> nonce) {
    Bytes data;
    append(data, "secure-p2p-overlay/server-hello/v1\0");
    append(data, client_signed);
    append(data, client_signature);
    append(data, id);
    append(data, public_key);
    append(data, ephemeral);
    append(data, nonce);
    // Session ID commits to both nonces, both public key pairs and the client signature.
    const auto sid = sha256(data);
    append(data, sid);
    return data;
}

Json parse_json(const Bytes& bytes) {
    try { return Json::parse(bytes.begin(), bytes.end()); }
    catch (const std::exception&) { throw ProtocolError("invalid handshake JSON"); }
}

template<std::size_t Size>
std::array<std::uint8_t, Size> get_array(const Json& value, std::string_view name) {
    if (!value.contains(name) || !value[name].is_array() || value[name].size() != Size) {
        throw ProtocolError("invalid handshake field size");
    }
    try { return value[name].get<std::array<std::uint8_t, Size>>(); }
    catch (const std::exception&) { throw ProtocolError("invalid handshake field value"); }
}

PublicKey get_bytes(const Json& value, std::string_view name) {
    if (!value.contains(name) || !value[name].is_array() || value[name].size() > 4096) {
        throw ProtocolError("invalid handshake key field");
    }
    try { return value[name].get<PublicKey>(); }
    catch (const std::exception&) { throw ProtocolError("invalid handshake key field"); }
}

Bytes encode_json(const Json& value) {
    const auto text = value.dump();
    if (text.size() > 4096) throw ProtocolError("handshake message too large");
    return Bytes(text.begin(), text.end());
}

Bytes transcript_bytes(const Bytes& client_signed, const Signature& client_signature,
                       const Bytes& server_signed, const Signature& server_signature) {
    Bytes result;
    append(result, client_signed);
    append(result, client_signature);
    append(result, server_signed);
    append(result, server_signature);
    return result;
}

std::array<std::uint8_t, 12> nonce_for(std::uint64_t sequence) {
    std::array<std::uint8_t, 12> nonce{};
    for (int i = 0; i < 8; ++i) nonce[4 + i] = static_cast<std::uint8_t>(sequence >> (56 - 8 * i));
    return nonce;
}

std::array<std::uint8_t, 28> aad_for(const Frame& frame, std::uint64_t sequence) {
    std::array<std::uint8_t, 28> aad{};
    aad[0] = 1;
    aad[1] = static_cast<std::uint8_t>(frame.kind);
    aad[2] = static_cast<std::uint8_t>(frame.flags >> 8);
    aad[3] = static_cast<std::uint8_t>(frame.flags);
    std::copy(frame.id.begin(), frame.id.end(), aad.begin() + 4);
    for (int i = 0; i < 8; ++i) aad[20 + i] = static_cast<std::uint8_t>(sequence >> (56 - 8 * i));
    return aad;
}

} // namespace

ClientHandshake create_client_hello(const Identity& identity) {
    auto ephemeral = generate_x25519();
    const auto ephemeral_public = raw_public_key(ephemeral.get());
    const auto nonce = random_nonce();
    const auto signed_bytes = hello_signed_bytes(identity.node_id(), identity.public_key(),
                                                  ephemeral_public, nonce);
    const auto signature = identity.sign(signed_bytes);
    const auto payload = encode_json(Json{{"id", node_id_hex(identity.node_id())},
        {"identity_public_key", identity.public_key()}, {"ephemeral", ephemeral_public},
        {"nonce", nonce}, {"signature", signature}});
    return {payload, std::move(ephemeral), signed_bytes};
}

ServerHandshake accept_client_hello(const Identity& identity, const Bytes& payload) {
    const auto hello = parse_json(payload);
    if (!hello.is_object() || hello.size() != 5 || !hello.contains("id") ||
        !hello["id"].is_string() || !hello.contains("identity_public_key") ||
        !hello["signature"].is_array()) throw ProtocolError("invalid client handshake");
    const auto client_id = node_id_from_hex(hello["id"].get<std::string>());
    const auto client_public = get_bytes(hello, "identity_public_key");
    const auto client_ephemeral = get_array<32>(hello, "ephemeral");
    const auto client_nonce = get_array<32>(hello, "nonce");
    const auto client_signature = hello["signature"].get<Signature>();
    if (Identity::id_from_public_key(client_public) != client_id) {
        throw ProtocolError("client NodeID does not match identity key");
    }
    const auto client_signed = hello_signed_bytes(client_id, client_public, client_ephemeral, client_nonce);
    if (!Identity::verify_signature(client_public, client_signed, client_signature)) {
        throw ProtocolError("client handshake signature failed");
    }

    auto ephemeral = generate_x25519();
    const auto server_ephemeral = raw_public_key(ephemeral.get());
    const auto server_nonce = random_nonce();
    const auto server_signed = server_signed_bytes(client_signed, client_signature,
        identity.node_id(), identity.public_key(), server_ephemeral, server_nonce);
    const auto server_signature = identity.sign(server_signed);
    const auto response = encode_json(Json{{"id", node_id_hex(identity.node_id())},
        {"identity_public_key", identity.public_key()}, {"ephemeral", server_ephemeral},
        {"nonce", server_nonce}, {"signature", server_signature}});
    const auto shared = x25519(ephemeral.get(), client_ephemeral);
    const auto transcript = transcript_bytes(client_signed, client_signature, server_signed, server_signature);
    auto session = key_directions(derive_keys(shared, transcript), false);
    std::copy_n(server_signed.end()-32, 32, session.session_id.begin());
    session.peer_id = client_id;
    session.peer_public_key = client_public;
    return {response, std::move(session)};
}

SessionKeys finish_client_handshake(const Identity& identity, const ClientHandshake& state,
                                    const Bytes& response_payload,
                                    std::optional<NodeId> expected_peer) {
    const auto response = parse_json(response_payload);
    if (!response.is_object() || response.size() != 5 || !response.contains("id") ||
        !response["id"].is_string() || !response.contains("identity_public_key") ||
        !response["signature"].is_array()) throw ProtocolError("invalid server handshake");
    const auto server_id = node_id_from_hex(response["id"].get<std::string>());
    if (expected_peer && server_id != *expected_peer) {
        throw ProtocolError("server identity does not match expected peer");
    }
    const auto server_public = get_bytes(response, "identity_public_key");
    const auto server_ephemeral = get_array<32>(response, "ephemeral");
    const auto server_nonce = get_array<32>(response, "nonce");
    const auto server_signature = response["signature"].get<Signature>();
    if (Identity::id_from_public_key(server_public) != server_id) {
        throw ProtocolError("server NodeID does not match identity key");
    }
    const auto hello = parse_json(state.hello_payload);
    if (hello["id"].get<std::string>() != node_id_hex(identity.node_id())) {
        throw ProtocolError("client handshake state belongs to another identity");
    }
    const auto client_signature = hello["signature"].get<Signature>();
    const auto server_signed = server_signed_bytes(state.signed_transcript, client_signature,
        server_id, server_public, server_ephemeral, server_nonce);
    if (!Identity::verify_signature(server_public, server_signed, server_signature)) {
        throw ProtocolError("server handshake signature failed");
    }
    const auto client_ephemeral = raw_public_key(state.ephemeral_private.get());
    const auto shared = x25519(state.ephemeral_private.get(), server_ephemeral);
    const auto transcript = transcript_bytes(state.signed_transcript, client_signature,
                                             server_signed, server_signature);
    auto session = key_directions(derive_keys(shared, transcript), true);
    std::copy_n(server_signed.end()-32, 32, session.session_id.begin());
    session.peer_id = server_id;
    session.peer_public_key = server_public;
    return session;
}

SessionKeys client_handshake(tcp::socket& socket, const Identity& identity,
                             std::uint8_t version, std::uint32_t limit, Timeout timeout,
                             std::optional<NodeId> expected_peer) {
    auto state = create_client_hello(identity);
    RequestId id{};
    if (RAND_bytes(id.data(), static_cast<int>(id.size())) != 1) {
        throw std::runtime_error("secure random request ID generation failed");
    }
    send(socket, Frame{Kind::handshake_init, id, state.hello_payload}, version, limit, timeout);
    const auto response = receive(socket, version, limit, timeout);
    if (!response || response->kind != Kind::handshake_response ||
        response->flags != response_flag || response->id != id) {
        throw ProtocolError("invalid handshake response frame");
    }
    return finish_client_handshake(identity, state, response->payload, expected_peer);
}

SessionKeys server_handshake(tcp::socket& socket, const Identity& identity,
                             std::uint8_t version, std::uint32_t limit, Timeout timeout) {
    const auto request = receive(socket, version, limit, timeout);
    if (!request || request->kind != Kind::handshake_init || request->flags != 0) {
        throw ProtocolError("expected signed handshake init");
    }
    auto result = accept_client_hello(identity, request->payload);
    send(socket, Frame{Kind::handshake_response, request->id, std::move(result.response_payload),
                       response_flag}, version, limit, timeout);
    return result.session;
}

Frame protect_frame(Frame frame, SessionKeys& session) {
    if (session.send_sequence == std::numeric_limits<std::uint64_t>::max()) {
        throw ProtocolError("secure session sequence exhausted");
    }
    const auto sequence = session.send_sequence;
    const auto nonce = nonce_for(sequence);
    const auto aad = aad_for(frame, sequence);
    EVP_CIPHER_CTX* raw_context = EVP_CIPHER_CTX_new();
    if (!raw_context) throw std::runtime_error("AEAD context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(raw_context, EVP_CIPHER_CTX_free);
    Bytes cipher(frame.payload.size() + 16);
    int length = 0;
    int total = 0;
    if (EVP_EncryptInit_ex(context.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN, nonce.size(), nullptr) != 1 ||
        EVP_EncryptInit_ex(context.get(), nullptr, nullptr, session.send_key.data(), nonce.data()) != 1 ||
        EVP_EncryptUpdate(context.get(), nullptr, &length, aad.data(), static_cast<int>(aad.size())) != 1) {
        throw std::runtime_error("AEAD encryption failed");
    }
    if (!frame.payload.empty() && EVP_EncryptUpdate(context.get(), cipher.data(), &length,
            frame.payload.data(), static_cast<int>(frame.payload.size())) != 1) {
        throw std::runtime_error("AEAD encryption failed");
    }
    total = length;
    if (EVP_EncryptFinal_ex(context.get(), cipher.data() + total, &length) != 1) {
        throw std::runtime_error("AEAD finalization failed");
    }
    total += length;
    cipher.resize(static_cast<std::size_t>(total) + 16);
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, 16, cipher.data() + total) != 1) {
        throw std::runtime_error("AEAD tag retrieval failed");
    }
    Bytes protected_payload;
    protected_payload.reserve(8 + cipher.size());
    for (int i = 0; i < 8; ++i) protected_payload.push_back(static_cast<std::uint8_t>(sequence >> (56 - 8 * i)));
    append(protected_payload, cipher);
    frame.payload = std::move(protected_payload);
    ++session.send_sequence;
    return frame;
}

Frame unprotect_frame(Frame frame, SessionKeys& session) {
    if (frame.payload.size() < 24) throw ProtocolError("secure frame is too short");
    std::uint64_t sequence = 0;
    for (std::size_t i = 0; i < 8; ++i) sequence = (sequence << 8) | frame.payload[i];
    if (sequence != session.receive_sequence || sequence == std::numeric_limits<std::uint64_t>::max()) {
        throw ProtocolError("replayed or out-of-order secure frame");
    }
    const auto nonce = nonce_for(sequence);
    const auto aad = aad_for(frame, sequence);
    const auto cipher_size = frame.payload.size() - 8 - 16;
    EVP_CIPHER_CTX* raw_context = EVP_CIPHER_CTX_new();
    if (!raw_context) throw std::runtime_error("AEAD context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(raw_context, EVP_CIPHER_CTX_free);
    Bytes plain(cipher_size + 16);
    int length = 0;
    int total = 0;
    if (EVP_DecryptInit_ex(context.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN, nonce.size(), nullptr) != 1 ||
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr, session.receive_key.data(), nonce.data()) != 1 ||
        EVP_DecryptUpdate(context.get(), nullptr, &length, aad.data(), static_cast<int>(aad.size())) != 1) {
        throw ProtocolError("secure frame decryption failed");
    }
    if (cipher_size != 0 && EVP_DecryptUpdate(context.get(), plain.data(), &length,
            frame.payload.data() + 8, static_cast<int>(cipher_size)) != 1) {
        throw ProtocolError("secure frame decryption failed");
    }
    total = length;
    auto* tag = frame.payload.data() + frame.payload.size() - 16;
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1 ||
        EVP_DecryptFinal_ex(context.get(), plain.data() + total, &length) != 1) {
        throw ProtocolError("secure frame authentication failed");
    }
    total += length;
    plain.resize(static_cast<std::size_t>(total));
    frame.payload = std::move(plain);
    ++session.receive_sequence;
    return frame;
}

Bytes tunnel_key_binding_message(std::span<const std::uint8_t> box_public_key) {
    if (box_public_key.size() != 32) throw ProtocolError("invalid tunnel encryption public key");
    Bytes message;
    append(message, "secure-p2p-overlay/tunnel-key/v1\0");
    append(message, box_public_key);
    return message;
}

namespace {
Bytes tunnel_e2e_context(std::span<const std::uint8_t> ephemeral_public,
                         std::span<const std::uint8_t> recipient_public,
                         std::span<const std::uint8_t> application_context) {
    Bytes transcript;
    append(transcript, "secure-p2p-overlay/tunnel-payload/v1\0");
    append(transcript, ephemeral_public);
    append(transcript, recipient_public);
    append(transcript, application_context);
    return transcript;
}

Bytes chacha_encrypt(std::span<const std::uint8_t> key,
                     std::span<const std::uint8_t> nonce,
                     std::span<const std::uint8_t> aad,
                     std::span<const std::uint8_t> plaintext) {
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    if (!raw) throw std::runtime_error("tunnel encryption context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(raw, EVP_CIPHER_CTX_free);
    Bytes result(plaintext.size() + 16);
    int length = 0;
    int total = 0;
    if (EVP_EncryptInit_ex(context.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(context.get(), nullptr, nullptr, key.data(), nonce.data()) != 1 ||
        EVP_EncryptUpdate(context.get(), nullptr, &length, aad.data(), static_cast<int>(aad.size())) != 1 ||
        (!plaintext.empty() && EVP_EncryptUpdate(context.get(), result.data(), &length,
             plaintext.data(), static_cast<int>(plaintext.size())) != 1)) {
        throw std::runtime_error("tunnel payload encryption failed");
    }
    total = length;
    if (EVP_EncryptFinal_ex(context.get(), result.data() + total, &length) != 1) {
        throw std::runtime_error("tunnel payload encryption finalization failed");
    }
    total += length;
    result.resize(static_cast<std::size_t>(total) + 16);
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, 16, result.data() + total) != 1) {
        throw std::runtime_error("tunnel payload authentication tag failed");
    }
    return result;
}

Bytes chacha_decrypt(std::span<const std::uint8_t> key,
                     std::span<const std::uint8_t> nonce,
                     std::span<const std::uint8_t> aad,
                     std::span<const std::uint8_t> ciphertext) {
    if (ciphertext.size() < 16) throw ProtocolError("tunnel ciphertext is too short");
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    if (!raw) throw std::runtime_error("tunnel decryption context allocation failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(raw, EVP_CIPHER_CTX_free);
    const auto body_size = ciphertext.size() - 16;
    Bytes result(body_size + 16);
    int length = 0;
    int total = 0;
    if (EVP_DecryptInit_ex(context.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr, key.data(), nonce.data()) != 1 ||
        EVP_DecryptUpdate(context.get(), nullptr, &length, aad.data(), static_cast<int>(aad.size())) != 1 ||
        (body_size && EVP_DecryptUpdate(context.get(), result.data(), &length,
             ciphertext.data(), static_cast<int>(body_size)) != 1)) {
        throw ProtocolError("tunnel payload decryption failed");
    }
    total = length;
    auto* tag = const_cast<std::uint8_t*>(ciphertext.data() + body_size);
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1 ||
        EVP_DecryptFinal_ex(context.get(), result.data() + total, &length) != 1) {
        throw ProtocolError("tunnel payload authentication failed");
    }
    total += length;
    result.resize(static_cast<std::size_t>(total));
    return result;
}
} // namespace

Bytes seal_tunnel_payload(std::span<const std::uint8_t> recipient_public_key,
                          std::span<const std::uint8_t> context,
                          std::span<const std::uint8_t> plaintext) {
    if (recipient_public_key.size() != 32) throw ProtocolError("invalid destination encryption key");
    auto ephemeral = generate_x25519();
    const auto ephemeral_public = raw_public_key(ephemeral.get());
    const auto shared = x25519(ephemeral.get(), recipient_public_key);
    const auto transcript = tunnel_e2e_context(ephemeral_public, recipient_public_key, context);
    const auto material = derive_keys(shared, transcript);
    std::array<std::uint8_t, 12> nonce{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
        throw std::runtime_error("tunnel nonce generation failed");
    }
    const auto ciphertext = chacha_encrypt(std::span(material).first<32>(), nonce, transcript, plaintext);
    Bytes result;
    result.reserve(ephemeral_public.size() + nonce.size() + ciphertext.size());
    append(result, ephemeral_public);
    append(result, nonce);
    append(result, ciphertext);
    return result;
}

Bytes open_tunnel_payload(EVP_PKEY* recipient_private_key,
                          std::span<const std::uint8_t> recipient_public_key,
                          std::span<const std::uint8_t> context,
                          std::span<const std::uint8_t> sealed_payload) {
    constexpr std::size_t header_size = 44;
    if (!recipient_private_key || recipient_public_key.size() != 32 || sealed_payload.size() < header_size + 16) {
        throw ProtocolError("invalid sealed tunnel payload");
    }
    const auto ephemeral_public = sealed_payload.first(32);
    const auto nonce = sealed_payload.subspan(32, 12);
    const auto shared = x25519(recipient_private_key, ephemeral_public);
    const auto transcript = tunnel_e2e_context(ephemeral_public, recipient_public_key, context);
    const auto material = derive_keys(shared, transcript);
    return chacha_decrypt(std::span(material).first<32>(), nonce, transcript, sealed_payload.subspan(header_size));
}

} // namespace overlay
