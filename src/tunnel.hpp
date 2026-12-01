#pragma once

#include "routing.hpp"
#include "protocol.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace overlay {

using TunnelId = std::array<std::uint8_t, 16>;

struct TunnelRoute {
    TunnelId id{};
    Contact initiator;
    std::vector<Contact> relays;
    Contact destination;
    std::uint8_t max_hops = 0;
    std::uint64_t expires_at = 0;
};

struct TunnelBuildRequest {
    TunnelRoute route;
    std::size_t position = 0;
};

enum class TunnelState { building, active, degraded, closing, dead };

void validate_tunnel_route(const TunnelRoute& route, std::uint64_t now,
                           std::size_t minimum_relays = 2,
                           std::size_t maximum_relays = 16);
Bytes encode_tunnel_build(const TunnelBuildRequest& request);
TunnelBuildRequest decode_tunnel_build(const Bytes& payload);

class TunnelLifecycle {
public:
    explicit TunnelLifecycle(TunnelRoute route);
    const TunnelRoute& route() const noexcept { return route_; }
    TunnelState state() const noexcept { return state_; }
    std::size_t acknowledgements() const noexcept { return acknowledgements_; }

    void relay_acknowledged();
    void build_failed();
    void relay_failed();
    void rebuild_started(TunnelRoute replacement);
    void close_started();
    void close_finished();

private:
    TunnelRoute route_;
    TunnelState state_ = TunnelState::building;
    std::size_t acknowledgements_ = 0;
};

} // namespace overlay
