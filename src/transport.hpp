#pragma once

#include "protocol.hpp"

#include <utility>
#include <boost/asio.hpp>
#include <chrono>

namespace overlay {

using boost::asio::ip::tcp;
using Timeout = std::chrono::milliseconds;

void connect(tcp::socket& socket, const tcp::endpoint& peer, Timeout timeout);
std::optional<Frame> receive(tcp::socket& socket, std::uint8_t version,
                             std::uint32_t limit, Timeout timeout);
void send(tcp::socket& socket, const Frame& frame, std::uint8_t version,
          std::uint32_t limit, Timeout timeout);

} // namespace overlay
