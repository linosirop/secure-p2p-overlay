#include "tunnel.hpp"
#include "identity.hpp"
#include "security.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>

namespace {
using namespace overlay;

NodeId id(std::uint8_t value) {
    NodeId result{};
    result.back() = value;
    return result;
}

Contact contact(std::uint8_t value) {
    Contact result;
    result.id = id(value);
    return result;
}

TunnelRoute route(std::uint8_t tunnel_id, std::vector<Contact> relays = {contact(2), contact(3), contact(4)}) {
    TunnelRoute result;
    result.id.back() = tunnel_id;
    result.initiator = contact(1);
    result.relays = std::move(relays);
    result.destination = contact(5);
    result.max_hops = 5;
    result.expires_at = 600;
    return result;
}

template<class F> void rejected(F&& action) {
    try { action(); } catch (const std::exception&) { return; }
    throw std::runtime_error("invalid tunnel transition or route was accepted");
}
}

int main() {
    try {
        const auto temporary = std::filesystem::temp_directory_path() /
            ("overlay-tunnel-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(temporary);
        std::vector<Identity> identities;
        for (int i = 0; i < 5; ++i) identities.push_back(Identity::load_or_create(temporary / std::to_string(i)));
        const auto make_contact = [&](std::size_t index) {
            return Contact{identities[index].node_id(), identities[index].public_key(), "127.0.0.1",
                           static_cast<std::uint16_t>(19000 + index)};
        };
        TunnelRoute wire_route;
        wire_route.id.back() = 9;
        wire_route.initiator = make_contact(0);
        wire_route.relays = {make_contact(1), make_contact(2), make_contact(3)};
        wire_route.destination = make_contact(4);
        wire_route.destination_box_public_key = identities[4].box_public_key();
        wire_route.destination_box_signature = identities[4].sign(
            tunnel_key_binding_message(wire_route.destination_box_public_key));
        wire_route.max_hops = 5;
        wire_route.expires_at = 600;
        const auto decoded = decode_tunnel_build(encode_tunnel_build({wire_route, 1}));
        if (decoded.position != 1 || decoded.route.id != wire_route.id ||
            decoded.route.relays != wire_route.relays || decoded.route.destination != wire_route.destination) {
            throw std::runtime_error("tunnel build codec did not round-trip");
        }
        if (decoded.route.destination_box_public_key != wire_route.destination_box_public_key ||
            decoded.route.destination_box_signature != wire_route.destination_box_signature) {
            throw std::runtime_error("destination encryption key binding did not round-trip");
        }
        TunnelData message;
        message.tunnel_id = wire_route.id;
        message.message_id.back() = 11;
        message.payload = Bytes{'h', 'e', 'l', 'l', 'o'};
        const auto decoded_message = decode_tunnel_data(encode_tunnel_data(message));
        if (decoded_message.tunnel_id != message.tunnel_id ||
            decoded_message.message_id != message.message_id || decoded_message.payload != message.payload) {
            throw std::runtime_error("tunnel data codec did not round-trip");
        }
        const auto ack = decode_tunnel_ack(encode_tunnel_ack(message.tunnel_id, message.message_id));
        if (ack.first != message.tunnel_id || ack.second != message.message_id) {
            throw std::runtime_error("tunnel acknowledgement codec did not round-trip");
        }
        const auto close_payload = encode_tunnel_close(message.tunnel_id);
        if (decode_tunnel_close(close_payload) != message.tunnel_id) {
            throw std::runtime_error("tunnel close codec did not round-trip");
        }
        rejected([&] { encode_tunnel_close(TunnelId{}); });
        rejected([&] { decode_tunnel_close(Bytes{1, 2, 3}); });
        auto truncated = encode_tunnel_data(message);
        truncated.pop_back();
        rejected([&] { decode_tunnel_data(truncated); });
        std::filesystem::remove_all(temporary);

        auto first = route(1);
        validate_tunnel_route(first, 100, 2);
        auto loop = route(2, {contact(2), contact(2), contact(3)});
        rejected([&] { validate_tunnel_route(loop, 100, 2); });
        auto expired = route(3);
        expired.expires_at = 100;
        rejected([&] { validate_tunnel_route(expired, 100, 2); });

        TunnelLifecycle lifecycle(first);
        lifecycle.relay_acknowledged();
        if (lifecycle.state() != TunnelState::building) throw std::runtime_error("activated too early");
        lifecycle.relay_acknowledged();
        if (lifecycle.state() != TunnelState::building) throw std::runtime_error("activated too early");
        lifecycle.relay_acknowledged();
        if (lifecycle.state() != TunnelState::active) throw std::runtime_error("did not activate");
        lifecycle.relay_failed();
        if (lifecycle.state() != TunnelState::degraded) throw std::runtime_error("did not degrade");
        lifecycle.rebuild_started(route(5, {contact(6), contact(7), contact(8)}));
        lifecycle.relay_acknowledged();
        lifecycle.relay_acknowledged();
        lifecycle.relay_acknowledged();
        if (lifecycle.state() != TunnelState::active) throw std::runtime_error("rebuild did not activate");
        lifecycle.close_started();
        lifecycle.close_finished();
        if (lifecycle.state() != TunnelState::dead) throw std::runtime_error("did not close");
        std::cout << "tunnel route and lifecycle tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
