#include "tunnel.hpp"

#include <algorithm>
#include <set>
#include <stdexcept>

namespace overlay {

void validate_tunnel_route(const TunnelRoute& route, std::uint64_t now,
                           std::size_t minimum_relays, std::size_t maximum_relays) {
    if (route.id == TunnelId{}) throw std::invalid_argument("tunnel_id must be non-zero");
    if (route.initiator == route.destination) throw std::invalid_argument("tunnel endpoints must differ");
    if (route.relays.size() < minimum_relays || route.relays.size() > maximum_relays) {
        throw std::invalid_argument("relay count is outside configured bounds");
    }
    if (route.max_hops < route.relays.size() || route.max_hops > maximum_relays) {
        throw std::invalid_argument("max_hops does not cover the route or exceeds its limit");
    }
    if (route.expires_at <= now || route.expires_at - now > 3600) {
        throw std::invalid_argument("tunnel TTL must be positive and no longer than one hour");
    }
    std::set<NodeId> visited{route.initiator};
    for (const auto& relay : route.relays) {
        if (!visited.insert(relay).second) throw std::invalid_argument("tunnel route contains a loop");
    }
    if (!visited.insert(route.destination).second) throw std::invalid_argument("tunnel destination repeats a route node");
}

TunnelLifecycle::TunnelLifecycle(TunnelRoute route) : route_(std::move(route)) {
    validate_tunnel_route(route_, 0, 1);
}

void TunnelLifecycle::relay_acknowledged() {
    if (state_ != TunnelState::building || acknowledgements_ >= route_.relays.size()) {
        throw std::logic_error("unexpected tunnel build acknowledgement");
    }
    if (++acknowledgements_ == route_.relays.size()) state_ = TunnelState::active;
}

void TunnelLifecycle::build_failed() {
    if (state_ != TunnelState::building) throw std::logic_error("build failure in invalid state");
    state_ = TunnelState::dead;
}

void TunnelLifecycle::relay_failed() {
    if (state_ != TunnelState::active) throw std::logic_error("relay failure in invalid state");
    state_ = TunnelState::degraded;
}

void TunnelLifecycle::rebuild_started(TunnelRoute replacement) {
    if (state_ != TunnelState::degraded) throw std::logic_error("rebuild in invalid state");
    validate_tunnel_route(replacement, 0, 1);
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
