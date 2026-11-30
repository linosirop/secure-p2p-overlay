#include "transport.hpp"

#include <cerrno>
#include <climits>
#include <poll.h>
#include <system_error>

namespace overlay {
namespace {

using Clock = std::chrono::steady_clock;

void wait_ready(tcp::socket& socket, short events, Clock::time_point deadline) {
    pollfd descriptor{socket.native_handle(), events, 0};
    for (;;) {
        const auto remaining = std::chrono::ceil<Timeout>(deadline - Clock::now()).count();
        if (remaining <= 0) {
            throw ProtocolError("frame timed out");
        }
        const int result = ::poll(&descriptor, 1, static_cast<int>(std::min<long long>(remaining, INT_MAX)));
        if (result > 0) {
            return;
        }
        if (result < 0 && errno != EINTR) {
            throw std::system_error(errno, std::generic_category(), "poll");
        }
    }
}

bool would_block(const boost::system::error_code& error) {
    return error == boost::asio::error::would_block || error == boost::asio::error::try_again;
}

} // namespace

void connect(tcp::socket& socket, const tcp::endpoint& peer, Timeout timeout) {
    auto& context = static_cast<boost::asio::io_context&>(socket.get_executor().context());
    boost::asio::steady_timer timer(context, timeout);
    boost::system::error_code outcome;
    bool expired = false;
    timer.async_wait([&](const boost::system::error_code& error) {
        if (!error) {
            expired = true;
            boost::system::error_code ignored;
            socket.close(ignored);
        }
    });
    socket.async_connect(peer, [&](const boost::system::error_code& error) {
        outcome = error;
        timer.cancel();
    });
    context.run();
    context.restart();
    if (expired) {
        throw ProtocolError("connect timed out");
    }
    if (outcome) {
        throw boost::system::system_error(outcome);
    }
    socket.non_blocking(true);
}

std::optional<Frame> receive(tcp::socket& socket, std::uint8_t version,
                             std::uint32_t limit, Timeout timeout) {
    const auto deadline = Clock::now() + timeout;
    return read_frame([&](std::span<std::uint8_t> buffer) -> std::size_t {
        for (;;) {
            wait_ready(socket, POLLIN, deadline);
            boost::system::error_code error;
            const auto count = socket.read_some(boost::asio::buffer(buffer.data(), buffer.size()), error);
            if (error == boost::asio::error::eof) {
                return 0;
            }
            if (!error) {
                return count;
            }
            if (!would_block(error)) {
                throw boost::system::system_error(error);
            }
        }
    }, version, limit);
}

void send(tcp::socket& socket, const Frame& frame, std::uint8_t version,
          std::uint32_t limit, Timeout timeout) {
    const auto data = encode(frame, version, limit);
    const auto deadline = Clock::now() + timeout;
    std::size_t offset = 0;
    while (offset < data.size()) {
        wait_ready(socket, POLLOUT, deadline);
        boost::system::error_code error;
        offset += socket.write_some(boost::asio::buffer(data.data() + offset, data.size() - offset), error);
        if (error && !would_block(error)) {
            throw boost::system::system_error(error);
        }
    }
}

} // namespace overlay
