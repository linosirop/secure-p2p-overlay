#include "transport.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <fstream>
#include <future>
#include <iostream>
#include <syncstream>

#include <boost/uuid/random_generator.hpp>
#include <boost/uuid/uuid_io.hpp>
#include <nlohmann/json.hpp>

namespace {

using namespace overlay;

struct Config {
    boost::asio::ip::address host;
    unsigned short port;
    std::uint8_t version;
    std::uint32_t limit;
    Timeout timeout;
    std::size_t capacity;
};

unsigned short port_from(std::string_view input) {
    unsigned short port = 0;
    const auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), port);
    if (error != std::errc{} || end != input.data() + input.size() || port == 0) {
        throw std::runtime_error("invalid peer port");
    }
    return port;
}

int bounded_int(const nlohmann::json& value, int maximum) {
    if (!value.is_number_integer() || value < 1 || value > maximum) {
        throw std::runtime_error("configuration integer out of range");
    }
    return value.get<int>();
}

Config load_config(const char* path) {
    std::ifstream file(path);
    if (!file) {
        throw std::runtime_error(std::string("cannot open config: ") + path);
    }
    const auto json = nlohmann::json::parse(file);
    const auto seconds = json.at("timeout_seconds").get<double>();
    if (!std::isfinite(seconds) || seconds < 0.001 || seconds > 600) {
        throw std::runtime_error("timeout_seconds must be between 0.001 and 600");
    }
    return {boost::asio::ip::make_address(json.at("host").get<std::string>()),
            static_cast<unsigned short>(bounded_int(json.at("port"), 65535)),
            static_cast<std::uint8_t>(bounded_int(json.at("version"), 255)),
            static_cast<std::uint32_t>(bounded_int(json.at("max_frame_payload"), max_frame_payload)),
            std::chrono::ceil<Timeout>(std::chrono::duration<double>(seconds)),
            static_cast<std::size_t>(bounded_int(json.at("max_connections"), 1024))};
}

std::string id_string(const RequestId& id) {
    boost::uuids::uuid uuid{};
    std::copy(id.begin(), id.end(), uuid.begin());
    return boost::uuids::to_string(uuid);
}

void log_frame(const char* action, const Frame& frame) {
    std::osyncstream(std::cout) << action << (frame.kind == Kind::ping ? " PING" : " PONG")
                               << " id=" << id_string(frame.id) << '\n' << std::flush;
}

void serve_client(tcp::socket socket, const Config& config) {
    try {
        socket.non_blocking(true);
        while (auto frame = receive(socket, config.version, config.limit, config.timeout)) {
            if (frame->kind != Kind::ping || frame->flags != 0) {
                throw ProtocolError("expected PING");
            }
            decode_text(frame->payload);
            log_frame("received", *frame);
            frame->kind = Kind::pong;
            frame->flags = response_flag;
            send(socket, *frame, config.version, config.limit, config.timeout);
            log_frame("sent", *frame);
        }
    } catch (const std::exception& error) {
        std::osyncstream(std::cerr) << "connection closed: " << error.what() << '\n';
    }
}

void serve(const Config& config) {
    boost::asio::io_context context;
    tcp::acceptor listener(context);
    listener.open(config.host.is_v4() ? tcp::v4() : tcp::v6());
    listener.set_option(tcp::acceptor::reuse_address(true));
    listener.bind({config.host, config.port});
    listener.listen();
    std::vector<std::future<void>> workers;
    workers.reserve(config.capacity);
    std::cout << "listening on " << listener.local_endpoint() << std::endl;
    for (;;) {
        auto socket = listener.accept();
        std::erase_if(workers, [](auto& worker) {
            return worker.wait_for(Timeout::zero()) == std::future_status::ready;
        });
        if (workers.size() == config.capacity) {
            std::osyncstream(std::cerr) << "connection limit reached\n";
            continue;
        }
        workers.push_back(std::async(std::launch::async, serve_client, std::move(socket),
                                     std::cref(config)));
    }
}

void ping(const Config& config, unsigned short peer_port, const std::string& text) {
    const auto uuid = boost::uuids::random_generator{}();
    Frame request{Kind::ping, {}, encode_text(text)};
    std::copy(uuid.begin(), uuid.end(), request.id.begin());
    boost::asio::io_context context;
    tcp::socket socket(context);
    connect(socket, {config.host, peer_port}, config.timeout);
    send(socket, request, config.version, config.limit, config.timeout);
    log_frame("sent", request);
    const auto reply = receive(socket, config.version, config.limit, config.timeout);
    verify_reply(request, reply);
    log_frame("received", *reply);
    std::cout << "text=" << nlohmann::json(decode_text(reply->payload)).dump() << '\n';
}

} // namespace

int main(int argc, char** argv) {
    try {
        const std::string_view command = argc >= 3 ? argv[2] : "";
        if (command == "serve" && argc == 3) {
            serve(load_config(argv[1]));
        } else if (command == "ping" && argc == 5) {
            ping(load_config(argv[1]), port_from(argv[3]), argv[4]);
        } else {
            std::cerr << "Usage: overlay_node CONFIG serve | overlay_node CONFIG ping PORT TEXT\n";
            return 2;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
