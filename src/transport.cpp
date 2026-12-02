#include "transport.hpp"

#include <cerrno>
#include <chrono>
#include <system_error>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/select.h>
#endif

namespace overlay {
namespace {

using Clock = std::chrono::steady_clock;

void wait_ready(tcp::socket& socket, bool for_read, Clock::time_point deadline) {
    const auto descriptor = socket.native_handle();
    for (;;) {
        const auto remaining = std::chrono::ceil<Timeout>(deadline - Clock::now()).count();
        if (remaining <= 0) {
            throw ProtocolError("frame timed out");
        }
        fd_set read_set;
        fd_set write_set;
        FD_ZERO(&read_set);
        FD_ZERO(&write_set);
        if (for_read) {
            FD_SET(descriptor, &read_set);
        } else {
            FD_SET(descriptor, &write_set);
        }
        const auto microseconds = std::chrono::duration_cast<std::chrono::microseconds>(
            Timeout(remaining));
        timeval wait{};
        wait.tv_sec = static_cast<long>(microseconds.count() / 1'000'000);
        wait.tv_usec = static_cast<long>(microseconds.count() % 1'000'000);
#ifdef _WIN32
        const int result = ::select(0, for_read ? &read_set : nullptr,
                                    for_read ? nullptr : &write_set, nullptr, &wait);
#else
        const int result = ::select(descriptor + 1, for_read ? &read_set : nullptr,
                                    for_read ? nullptr : &write_set, nullptr, &wait);
#endif
        if (result > 0) {
            return;
        }
        if (result == 0) {
            continue;
        }
#ifdef _WIN32
        const int error = ::WSAGetLastError();
        if (error != WSAEINTR) {
            throw boost::system::system_error(error, boost::system::system_category(), "select");
        }
#else
        if (errno != EINTR) throw std::system_error(errno, std::generic_category(), "select");
#endif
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
            wait_ready(socket, true, deadline);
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
        wait_ready(socket, false, deadline);
        boost::system::error_code error;
        offset += socket.write_some(boost::asio::buffer(data.data() + offset, data.size() - offset), error);
        if (error && !would_block(error)) {
            throw boost::system::system_error(error);
        }
    }
}

} // namespace overlay
