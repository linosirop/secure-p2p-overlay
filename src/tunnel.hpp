#pragma once

#include "routing.hpp"
#include "protocol.hpp"

#include <array>
#include <cstdint>
#include <utility>
#include <vector>

namespace overlay {

using TunnelId = std::array<std::uint8_t, 16>;

struct TunnelRoute {
    TunnelId id{};
    Contact initiator;
    std::vector<Contact> relays;
    Contact destination;
    PublicKey destination_box_public_key;
    Signature destination_box_signature;
    std::uint8_t max_hops = 0;
    std::uint64_t expires_at = 0;
};

struct TunnelBuildRequest {
    TunnelRoute route;
    std::size_t position = 0;
};

struct TunnelData {
    TunnelId tunnel_id{};
    RequestId message_id{};
    Bytes payload;
};

enum class TunnelState { building, active, degraded, closing, dead };

void validate_tunnel_route(const TunnelRoute& route, std::uint64_t now,
                           std::size_t minimum_relays = 3,
                           std::size_t maximum_relays = 16);
Bytes encode_tunnel_build(const TunnelBuildRequest& request);
TunnelBuildRequest decode_tunnel_build(const Bytes& payload);
Bytes encode_tunnel_data(const TunnelData& data);
TunnelData decode_tunnel_data(const Bytes& payload);
Bytes encode_tunnel_ack(const TunnelId& tunnel_id, const RequestId& message_id);
std::pair<TunnelId, RequestId> decode_tunnel_ack(const Bytes& payload);
Bytes encode_tunnel_close(const TunnelId& tunnel_id);
TunnelId decode_tunnel_close(const Bytes& payload);

class TunnelLifecycle {
public:
    explicit TunnelLifecycle(TunnelRoute route, std::uint64_t now = 0);
    const TunnelRoute& route() const noexcept { return route_; }
    TunnelState state() const noexcept { return state_; }
    std::size_t acknowledgements() const noexcept { return acknowledgements_; }

    void relay_acknowledged();
    void chain_acknowledged();
    void build_failed();
    void relay_failed();
    void rebuild_started(TunnelRoute replacement, std::uint64_t now = 0);
    void close_started();
    void close_finished();

private:
    TunnelRoute route_;
    TunnelState state_ = TunnelState::building;
    std::size_t acknowledgements_ = 0;
};

} // namespace overlay
