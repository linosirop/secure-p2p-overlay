#include "security.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <iostream>
#include <random>
#include <stdexcept>

using namespace overlay;

namespace {
void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template<class Action>
void expect_rejected(Action action, const char* message) {
    try { action(); }
    catch (const std::exception&) { return; }
    throw std::runtime_error(message);
}
}

int main() {
    const auto suffix = std::to_string(std::random_device{}());
    const auto client_dir = std::filesystem::temp_directory_path() / ("overlay-ake-client-" + suffix);
    const auto server_dir = std::filesystem::temp_directory_path() / ("overlay-ake-server-" + suffix);
    try {
        const auto client_identity = Identity::load_or_create(client_dir);
        const auto server_identity = Identity::load_or_create(server_dir);
        const auto tunnel_context = Bytes(32, 7);
        const std::string app_text = "only destination can read this";
        const auto app_plaintext = std::span(reinterpret_cast<const std::uint8_t*>(app_text.data()),
                                              app_text.size());
        const auto sealed_app = seal_tunnel_payload(server_identity.box_public_key(),
            tunnel_context, app_plaintext);
        check(sealed_app.size() > app_plaintext.size() &&
              !std::equal(app_plaintext.begin(), app_plaintext.end(), sealed_app.begin() + 44),
              "application data was not encrypted for the destination");
        check(open_tunnel_payload(server_identity.box_private_key(), server_identity.box_public_key(),
              tunnel_context, sealed_app) == Bytes(app_plaintext.begin(), app_plaintext.end()),
              "end-to-end application encryption round-trip failed");
        auto modified_app = sealed_app;
        modified_app.back() ^= 1;
        expect_rejected([&] { (void)open_tunnel_payload(server_identity.box_private_key(),
            server_identity.box_public_key(), tunnel_context, modified_app); },
            "modified end-to-end ciphertext passed authentication");
        auto wrong_context = tunnel_context;
        wrong_context.front() ^= 1;
        expect_rejected([&] { (void)open_tunnel_payload(server_identity.box_private_key(),
            server_identity.box_public_key(), wrong_context, sealed_app); },
            "end-to-end ciphertext was not bound to its tunnel/message id");
        const auto binding = tunnel_key_binding_message(server_identity.box_public_key());
        const auto binding_signature = server_identity.sign(binding);
        check(Identity::verify_signature(server_identity.public_key(), binding, binding_signature),
              "destination encryption key binding signature failed");
        auto client_state = create_client_hello(client_identity);
        auto server_state = accept_client_hello(server_identity, client_state.hello_payload);
        auto client_keys = finish_client_handshake(client_identity, client_state,
            server_state.response_payload, server_identity.node_id());
        auto server_keys = server_state.session;
        check(client_keys.send_key == server_keys.receive_key,
              "initiator send key differs from responder receive key");
        check(client_keys.receive_key == server_keys.send_key,
              "responder send key differs from initiator receive key");

        for (auto field : {"identity_public_key", "ephemeral", "nonce"}) {
            auto hello = nlohmann::json::parse(client_state.hello_payload);
            hello[field][0] = hello[field][0].get<unsigned>() ^ 1U;
            const auto wire = hello.dump();
            expect_rejected([&] { (void)accept_client_hello(server_identity, Bytes(wire.begin(),wire.end())); },
                            "modified handshake field accepted");
        }
        check(client_keys.session_id == server_keys.session_id && client_keys.session_id != NodeId{},
              "session identifiers disagree");
        auto forged = nlohmann::json::parse(client_state.hello_payload);
        forged["id"] = node_id_hex(server_identity.node_id());
        auto encoded = forged.dump();
        expect_rejected([&] { (void)accept_client_hello(server_identity,Bytes(encoded.begin(),encoded.end())); },
                        "claimed ID accepted with different public key");

        Frame request{Kind::app_message, {1, 2, 3}, {'s', 'e', 'c', 'r', 'e', 't'}};
        const auto protected_request = protect_frame(request, client_keys);
        auto opened_request = unprotect_frame(protected_request, server_keys);
        check(opened_request == request, "AEAD round-trip changed the frame");

        Frame response{Kind::app_ack, request.id, {'o', 'k'}, response_flag};
        const auto protected_response = protect_frame(response, server_keys);
        check(unprotect_frame(protected_response, client_keys) == response,
              "reverse-direction AEAD round-trip failed");
        expect_rejected([&] { (void)unprotect_frame(protected_request, server_keys); },
                        "replayed sequence number was accepted");

        auto client_state2 = create_client_hello(client_identity);
        auto server_state2 = accept_client_hello(server_identity, client_state2.hello_payload);
        auto sender2 = finish_client_handshake(client_identity, client_state2,
            server_state2.response_payload, server_identity.node_id());
        auto receiver2 = server_state2.session;
        auto tampered = protect_frame(request, sender2);
        tampered.payload.back() ^= 1;
        expect_rejected([&] { (void)unprotect_frame(tampered, receiver2); },
                        "modified ciphertext passed authentication");

        auto client_state4 = create_client_hello(client_identity);
        auto server_state4 = accept_client_hello(server_identity, client_state4.hello_payload);
        (void)finish_client_handshake(client_identity, client_state4,
            server_state4.response_payload, server_identity.node_id());
        expect_rejected([&] { (void)unprotect_frame(protected_request, server_state4.session); },
                        "frame from a completed session was replayed into a new session");

        auto server_state3 = accept_client_hello(server_identity, client_state2.hello_payload);
        expect_rejected([&] {
            (void)finish_client_handshake(client_identity, client_state2,
                server_state3.response_payload, client_identity.node_id());
        }, "handshake ignored the expected peer identity");

        std::filesystem::remove_all(client_dir);
        std::filesystem::remove_all(server_dir);
        std::cout << "Signed X25519/HKDF/ChaCha20-Poly1305 handshake tests passed\n";
    } catch (const std::exception& error) {
        std::error_code ignored;
        std::filesystem::remove_all(client_dir, ignored);
        std::filesystem::remove_all(server_dir, ignored);
        std::cerr << error.what() << '\n';
        return 1;
    }
}
