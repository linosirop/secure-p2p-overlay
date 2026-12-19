#include "tunnel.hpp"

#include "identity.hpp"
#include "security.hpp"
#include <nlohmann/json.hpp>

#include <algorithm>
#include <set>
#include <stdexcept>

namespace overlay {
namespace {
using Json = nlohmann::json;

Json contact_json(const Contact& contact) {
    if (contact.host.empty() || contact.host.size() > 255 || contact.port == 0 ||
        Identity::id_from_public_key(contact.public_key) != contact.id) {
        throw ProtocolError("invalid tunnel contact");
    }
    return Json{{"id", node_id_hex(contact.id)}, {"key", contact.public_key},
                {"host", contact.host}, {"port", contact.port}};
}

Contact contact_from_json(const Json& value) {
    if (!value.is_object() || value.size() != 4 || !value.contains("id") ||
        !value.contains("key") || !value.contains("host") || !value.contains("port") ||
        !value["id"].is_string() || !value["key"].is_array() ||
        !value["host"].is_string() || !value["port"].is_number_unsigned()) {
        throw ProtocolError("invalid tunnel contact encoding");
    }
    try {
        Contact contact;
        contact.id = node_id_from_hex(value["id"].get<std::string>());
        contact.public_key = value["key"].get<PublicKey>();
        contact.host = value["host"].get<std::string>();
        const auto port = value["port"].get<std::uint32_t>();
        if (contact.host.empty() || contact.host.size() > 255 || port == 0 || port > 65535 ||
            Identity::id_from_public_key(contact.public_key) != contact.id) {
            throw ProtocolError("tunnel contact identity or endpoint is invalid");
        }
        contact.port = static_cast<std::uint16_t>(port);
        return contact;
    } catch (const ProtocolError&) {
        throw;
    } catch (const std::exception&) {
        throw ProtocolError("invalid tunnel contact encoding");
    }
}
}

Bytes encode_tunnel_build(const TunnelBuildRequest& request) {
    const auto& route = request.route;
    if (request.position > route.relays.size()) throw ProtocolError("invalid tunnel route position");
    Json relays = Json::array();
    for (const auto& relay : route.relays) relays.push_back(contact_json(relay));
    const auto value = Json{{"tunnel_id", route.id}, {"initiator", contact_json(route.initiator)},
        {"relays", std::move(relays)}, {"destination", contact_json(route.destination)},
        {"destination_box_key", route.destination_box_public_key},
        {"destination_box_signature", route.destination_box_signature},
        {"max_hops", route.max_hops}, {"expires_at", route.expires_at},
        {"position", request.position}};
    const auto text = value.dump();
    if (text.size() > max_frame_payload) throw ProtocolError("tunnel build payload too large");
    return Bytes(text.begin(), text.end());
}

TunnelBuildRequest decode_tunnel_build(const Bytes& payload) {
    Json value;
    try { value = Json::parse(payload.begin(), payload.end()); }
    catch (const std::exception&) { throw ProtocolError("invalid tunnel build JSON"); }
    if (!value.is_object() || value.size() != 9 || !value.contains("tunnel_id") ||
        !value.contains("initiator") || !value.contains("relays") ||
        !value.contains("destination") || !value.contains("max_hops") ||
        !value.contains("destination_box_key") || !value.contains("destination_box_signature") ||
        !value.contains("expires_at") || !value.contains("position") ||
        !value["tunnel_id"].is_array() || value["tunnel_id"].size() != 16 ||
        !value["relays"].is_array() || value["relays"].size() > 16 ||
        !value["destination_box_key"].is_array() || !value["destination_box_signature"].is_array() ||
        !value["max_hops"].is_number_unsigned() || !value["expires_at"].is_number_unsigned() ||
        !value["position"].is_number_unsigned()) throw ProtocolError("invalid tunnel build fields");
    try {
        TunnelBuildRequest request;
        request.route.id = value["tunnel_id"].get<TunnelId>();
        request.route.initiator = contact_from_json(value["initiator"]);
        for (const auto& relay : value["relays"]) request.route.relays.push_back(contact_from_json(relay));
        request.route.destination = contact_from_json(value["destination"]);
        request.route.destination_box_public_key = value["destination_box_key"].get<PublicKey>();
        request.route.destination_box_signature = value["destination_box_signature"].get<Signature>();
        if (request.route.destination_box_public_key.size() != 32 ||
            !Identity::verify_signature(request.route.destination.public_key,
                tunnel_key_binding_message(request.route.destination_box_public_key),
                request.route.destination_box_signature)) {
            throw ProtocolError("destination encryption key is not signed by its identity");
        }
        const auto hops = value["max_hops"].get<std::uint32_t>();
        const auto position = value["position"].get<std::uint32_t>();
        if (hops > 255 || position > 16) throw ProtocolError("tunnel build integer out of range");
        request.route.max_hops = static_cast<std::uint8_t>(hops);
        request.route.expires_at = value["expires_at"].get<std::uint64_t>();
        request.position = position;
        return request;
    } catch (const ProtocolError&) {
        throw;
    } catch (const std::exception&) {
        throw ProtocolError("invalid tunnel build value");
    }
}

Bytes encode_tunnel_data(const TunnelData& data) {
    constexpr std::size_t prefix_size = 36;
    if (data.tunnel_id == TunnelId{} || data.message_id == RequestId{} ||
        data.payload.size() > max_frame_payload - prefix_size - 4) {
        throw ProtocolError("invalid or oversized tunnel data");
    }
    Bytes result;
    result.reserve(prefix_size + 4 + data.payload.size());
    result.insert(result.end(), data.tunnel_id.begin(), data.tunnel_id.end());
    result.insert(result.end(), data.message_id.begin(), data.message_id.end());
    const auto size = static_cast<std::uint32_t>(data.payload.size());
    result.push_back(static_cast<std::uint8_t>(size >> 24));
    result.push_back(static_cast<std::uint8_t>(size >> 16));
    result.push_back(static_cast<std::uint8_t>(size >> 8));
    result.push_back(static_cast<std::uint8_t>(size));
    result.insert(result.end(), data.payload.begin(), data.payload.end());
    return result;
}

TunnelData decode_tunnel_data(const Bytes& payload) {
    constexpr std::size_t prefix_size = 36;
    if (payload.size() < prefix_size) throw ProtocolError("truncated tunnel data");
    TunnelData data;
    std::copy_n(payload.begin(), data.tunnel_id.size(), data.tunnel_id.begin());
    std::copy_n(payload.begin() + 16, data.message_id.size(), data.message_id.begin());
    const auto size = (static_cast<std::uint32_t>(payload[32]) << 24) |
                      (static_cast<std::uint32_t>(payload[33]) << 16) |
                      (static_cast<std::uint32_t>(payload[34]) << 8) | payload[35];
    if (data.tunnel_id == TunnelId{} || data.message_id == RequestId{} ||
        size != payload.size() - prefix_size) throw ProtocolError("invalid tunnel data length");
    data.payload.assign(payload.begin() + static_cast<std::ptrdiff_t>(prefix_size), payload.end());
    return data;
}

Bytes encode_tunnel_ack(const TunnelId& tunnel_id, const RequestId& message_id) {
    if (tunnel_id == TunnelId{} || message_id == RequestId{}) throw ProtocolError("invalid tunnel acknowledgement");
    Bytes payload(tunnel_id.begin(), tunnel_id.end());
    payload.insert(payload.end(), message_id.begin(), message_id.end());
    return payload;
}

std::pair<TunnelId, RequestId> decode_tunnel_ack(const Bytes& payload) {
    constexpr std::size_t expected_size = 32;
    if (payload.size() != expected_size) throw ProtocolError("invalid tunnel acknowledgement length");
    TunnelId tunnel_id{};
    RequestId message_id{};
    std::copy_n(payload.begin(), tunnel_id.size(), tunnel_id.begin());
    std::copy_n(payload.begin() + 16, message_id.size(), message_id.begin());
    if (tunnel_id == TunnelId{} || message_id == RequestId{}) throw ProtocolError("empty tunnel acknowledgement");
    return {tunnel_id, message_id};
}

Bytes encode_tunnel_close(const TunnelId& tunnel_id) {
    if (tunnel_id == TunnelId{}) throw ProtocolError("invalid TUNNEL_CLOSE tunnel id");
    return Bytes(tunnel_id.begin(), tunnel_id.end());
}

TunnelId decode_tunnel_close(const Bytes& payload) {
    if (payload.size() != TunnelId{}.size()) throw ProtocolError("invalid TUNNEL_CLOSE payload");
    TunnelId tunnel_id{};
    std::copy(payload.begin(), payload.end(), tunnel_id.begin());
    if (tunnel_id == TunnelId{}) throw ProtocolError("empty TUNNEL_CLOSE tunnel id");
    return tunnel_id;
}

void validate_tunnel_route(const TunnelRoute& route, std::uint64_t now,
                           std::size_t minimum_relays, std::size_t maximum_relays) {
    if (route.id == TunnelId{}) throw std::invalid_argument("tunnel_id must be non-zero");
    if (route.initiator.id == route.destination.id) throw std::invalid_argument("tunnel endpoints must differ");
    if (route.relays.size() < minimum_relays || route.relays.size() > maximum_relays) {
        throw std::invalid_argument("relay count is outside configured bounds");
    }
    if (route.max_hops < route.relays.size() || route.max_hops > maximum_relays) {
        throw std::invalid_argument("max_hops does not cover the route or exceeds its limit");
    }
    if (route.expires_at <= now || route.expires_at - now > 3600) {
        throw std::invalid_argument("tunnel TTL must be positive and no longer than one hour");
    }
    if (route.destination_box_public_key.empty() != route.destination_box_signature.empty()) {
        throw std::invalid_argument("destination encryption key binding is incomplete");
    }
    if (!route.destination_box_public_key.empty() &&
        (route.destination_box_public_key.size() != 32 ||
         !Identity::verify_signature(route.destination.public_key,
             tunnel_key_binding_message(route.destination_box_public_key),
             route.destination_box_signature))) {
        throw std::invalid_argument("destination encryption key binding is invalid");
    }
    std::set<NodeId> visited{route.initiator.id};
    for (const auto& relay : route.relays) {
        if (!visited.insert(relay.id).second) throw std::invalid_argument("tunnel route contains a loop");
    }
    if (!visited.insert(route.destination.id).second) throw std::invalid_argument("tunnel destination repeats a route node");
}

TunnelLifecycle::TunnelLifecycle(TunnelRoute route, std::uint64_t now) : route_(std::move(route)) {
    validate_tunnel_route(route_, now, 3);
}

void TunnelLifecycle::relay_acknowledged() {
    if (state_ != TunnelState::building || acknowledgements_ >= route_.relays.size()) {
        throw std::logic_error("unexpected tunnel build acknowledgement");
    }
    if (++acknowledgements_ == route_.relays.size()) state_ = TunnelState::active;
}

void TunnelLifecycle::chain_acknowledged() {
    if (state_ != TunnelState::building) throw std::logic_error("unexpected chain acknowledgement");
    acknowledgements_ = route_.relays.size();
    state_ = TunnelState::active;
}

void TunnelLifecycle::build_failed() {
    if (state_ != TunnelState::building) throw std::logic_error("build failure in invalid state");
    state_ = TunnelState::dead;
}

void TunnelLifecycle::relay_failed() {
    if (state_ != TunnelState::active) throw std::logic_error("relay failure in invalid state");
    state_ = TunnelState::degraded;
}

void TunnelLifecycle::rebuild_started(TunnelRoute replacement, std::uint64_t now) {
    if (state_ != TunnelState::degraded) throw std::logic_error("rebuild in invalid state");
    validate_tunnel_route(replacement, now, 3);
    if (replacement.id == route_.id) throw std::invalid_argument("replacement tunnel needs a new id");
    route_ = std::move(replacement);
    acknowledgements_ = 0;
    state_ = TunnelState::building;
}

void TunnelLifecycle::close_started() {
    if (state_ != TunnelState::active && state_ != TunnelState::degraded) {
        throw std::logic_error("close in invalid state");
    }
    state_ = TunnelState::closing;
}

void TunnelLifecycle::close_finished() {
    if (state_ != TunnelState::closing) throw std::logic_error("close completion in invalid state");
    state_ = TunnelState::dead;
}

} // namespace overlay
