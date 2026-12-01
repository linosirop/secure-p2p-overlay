#include "tunnel.hpp"

#include <iostream>
#include <stdexcept>

namespace {
using namespace overlay;

NodeId id(std::uint8_t value) {
    NodeId result{};
    result.back() = value;
    return result;
}

TunnelRoute route(std::uint8_t tunnel_id, std::vector<NodeId> relays = {id(2), id(3)}) {
    TunnelRoute result;
    result.id.back() = tunnel_id;
    result.initiator = id(1);
    result.relays = std::move(relays);
    result.destination = id(4);
    result.max_hops = 4;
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
        auto first = route(1);
        validate_tunnel_route(first, 100, 2);
        auto loop = route(2, {id(2), id(2)});
        rejected([&] { validate_tunnel_route(loop, 100, 2); });
        auto expired = route(3);
        expired.expires_at = 100;
        rejected([&] { validate_tunnel_route(expired, 100, 2); });

        TunnelLifecycle lifecycle(first);
        lifecycle.relay_acknowledged();
        if (lifecycle.state() != TunnelState::building) throw std::runtime_error("activated too early");
        lifecycle.relay_acknowledged();
        if (lifecycle.state() != TunnelState::active) throw std::runtime_error("did not activate");
        lifecycle.relay_failed();
        if (lifecycle.state() != TunnelState::degraded) throw std::runtime_error("did not degrade");
        lifecycle.rebuild_started(route(5, {id(5), id(6)}));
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
