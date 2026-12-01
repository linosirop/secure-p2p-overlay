#include "transport.hpp"
#include "identity.hpp"
#include "security.hpp"

#include <algorithm>
#include <iostream>
#include <filesystem>
#include <random>
#include <thread>

using namespace overlay;

namespace {
constexpr std::uint8_t version = 1;
constexpr auto limit = max_frame_payload;
constexpr Timeout timeout{2000};

void check(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<class Action>
void expect_error(Action action, std::string_view message) {
    try {
        action();
    } catch (const ProtocolError& error) {
        check(std::string_view(error.what()).find(message) != std::string_view::npos,
              error.what());
        std::cout << "Rejected as expected: " << error.what() << '\n';
        return;
    }
    throw std::runtime_error(std::string("expected error: ") + std::string(message));
}

void protocol_tests() {
    const Frame sample{Kind::ping, {1, 2}, {'a', 'b', 'c'}, 0x0102};
    const Bytes expected{1, 1, 1, 2, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                         0, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c'};
    check(encode(sample, version, limit) == expected, "wrong wire layout");

    std::vector<Frame> frames;
    Bytes stream;
    for (std::uint8_t i = 0; i < 100; ++i) {
        frames.push_back({Kind::ping, {i}, encode_text("TCP тест " + std::to_string(i))});
        const auto wire = encode(frames.back(), version, limit);
        stream.insert(stream.end(), wire.begin(), wire.end());
    }
    std::mt19937 random(42);
    std::uniform_int_distribution<std::size_t> chunk(1, 61);
    std::size_t offset = 0;
    std::size_t boundary = 0;
    const ReadSome read = [&](std::span<std::uint8_t> buffer) {
        if (offset == boundary) {
            boundary = std::min(stream.size(), offset + chunk(random));
        }
        const auto count = std::min(boundary - offset, buffer.size());
        std::copy_n(stream.begin() + offset, count, buffer.begin());
        offset += count;
        return count;
    };
    for (const auto& frame : frames) {
        check(read_frame(read, version, limit) == frame, "frame differed after stream split");
    }
    check(!read_frame(read, version, limit), "expected clean EOF");

    auto large = expected;
    large[21] = 1;
    large[23] = 1;
    unsigned reads = 0;
    expect_error([&] {
        read_frame([&](std::span<std::uint8_t> buffer) {
            check(++reads == 1 && buffer.size() == header_size, "invalid payload read attempted");
            std::copy_n(large.begin(), header_size, buffer.begin());
            return header_size;
        }, version, limit);
    }, "exceeds limit");

    auto reply = Frame{Kind::pong, {255}, frames[0].payload, response_flag};
    expect_error([&] { verify_reply(frames[0], reply); }, "request_id mismatch");
    reply.id = frames[0].id;
    verify_reply(frames[0], reply);
    check(decode_text(encode_text("тест \"\\\n")) == "тест \"\\\n", "wrong JSON round trip");
    const std::string duplicate = R"({"text":"a","text":"b"})";
    expect_error([&] { decode_text(Bytes(duplicate.begin(), duplicate.end())); }, "invalid JSON");
}

void tcp_tests(unsigned short port) {
    boost::asio::io_context context;
    const tcp::endpoint endpoint(boost::asio::ip::make_address("127.0.0.1"), port);
    const auto open = [&] {
        tcp::socket socket(context);
        socket.connect(endpoint);
        return socket;
    };
    const auto expect_closed = [](tcp::socket socket) {
        boost::asio::steady_timer timer(socket.get_executor(), Timeout{3500});
        std::array<char, 1> buffer{};
        boost::system::error_code result;
        timer.async_wait([&](const boost::system::error_code& error) {
            if (!error) {
                socket.close();
            }
        });
        socket.async_read_some(boost::asio::buffer(buffer),
            [&](const boost::system::error_code& error, std::size_t) {
                result = error;
                timer.cancel();
            });
        auto& context = static_cast<boost::asio::io_context&>(socket.get_executor().context());
        context.run();
        context.restart();
        check(result == boost::asio::error::eof || result == boost::asio::error::connection_reset,
              "server did not close invalid connection");
    };

    const Frame request{Kind::ping, {42}, encode_text("alive")};
    const auto valid = encode(request, version, limit);
    auto wrong_version = valid;
    wrong_version[0] = 2;
    auto unknown_type = valid;
    unknown_type[1] = 255;
    const auto bad_json = encode(Frame{Kind::ping, {}, {'{'}}, version, limit);
    const std::vector<Bytes> invalid{
        wrong_version, unknown_type, bad_json,
        Bytes(valid.begin(), valid.begin() + 5), Bytes(valid.begin(), valid.end() - 1)
    };
    for (const auto& data : invalid) {
        auto socket = open();
        boost::asio::write(socket, boost::asio::buffer(data));
        socket.shutdown(tcp::socket::shutdown_send);
        expect_closed(std::move(socket));
    }

    std::vector<tcp::socket> held;
    for (int i = 0; i < 8; ++i) {
        held.push_back(open());
        boost::asio::write(held.back(), boost::asio::buffer(valid.data(), 1));
    }
    expect_closed(open());
    expect_closed(std::move(held.front()));
    held.clear();

    // Даём потоку обработчика выйти после закрытия его сокета.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    tcp::socket healthy(context);
    connect(healthy, endpoint, timeout);
    const auto identity_dir = std::filesystem::temp_directory_path() / "overlay-secure-client-test";
    std::filesystem::remove_all(identity_dir);
    const auto identity = Identity::load_or_create(identity_dir);
    auto session = client_handshake(healthy, identity, version, limit, timeout);
    send(healthy, protect_frame(request, session), version, limit, timeout);
    auto reply = receive(healthy, version, limit, timeout);
    if (reply) *reply = unprotect_frame(std::move(*reply), session);
    verify_reply(request, reply);
    std::filesystem::remove_all(identity_dir);
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2) {
            tcp_tests(static_cast<unsigned short>(std::stoi(argv[1])));
        } else {
            protocol_tests();
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
