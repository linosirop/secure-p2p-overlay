#include "transport.hpp"
#include "dht_rpc.hpp"
#include "security.hpp"
#include "tunnel.hpp"
#include "file_transfer.hpp"
#include <random>

#include <algorithm>
#ifndef _WIN32
#include <poll.h>
#endif
#include <charconv>
#include <cmath>
#include <chrono>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <syncstream>

#include <boost/uuid/random_generator.hpp>
#include <boost/uuid/string_generator.hpp>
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
    std::filesystem::path state_dir;
    std::size_t bucket_size;
    std::size_t alpha;
    std::size_t replication_factor;
    int record_ttl;
    std::size_t pool_size, hops;
    int heartbeat_ms, tunnel_ttl;
    int file_timeout, file_limit, refresh, republish, threshold;
    std::string strategy;
    unsigned seed;
};

struct NodeState {
    explicit NodeState(const Config& config)
        : identity(Identity::load_or_create(config.state_dir)),
          routing(identity.node_id(), config.bucket_size),
          inbox(config.file_timeout),
          self{identity.node_id(), identity.public_key(), config.host.to_string(), config.port},
          message_history_path(std::filesystem::path(config.state_dir) / "message-history.jsonl"),
          routing_snapshot_path(std::filesystem::path(config.state_dir) / "routing-state.json") {
        std::filesystem::create_directories(config.state_dir);
        std::ifstream history(message_history_path);
        std::string line;
        const auto now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        while (std::getline(history, line)) {
            try {
                const auto entry = nlohmann::json::parse(line);
                const auto received = entry.at("received_unix_seconds").get<std::uint64_t>();
                if (received + 3600 <= now) continue;
                const auto initiator = node_id_from_hex(entry.at("initiator_node_id").get<std::string>());
                const auto uuid = boost::uuids::string_generator{}(
                    entry.at("message_id").get<std::string>());
                RequestId message_id{};
                std::copy(uuid.begin(), uuid.end(), message_id.begin());
                delivered_messages.emplace(std::pair{initiator, message_id}, received + 3600);
            } catch (const std::exception&) {
                // Ignore malformed or incomplete trailing history records.
            }
        }
    }

    Identity identity;
    RoutingTable routing;
    files::Receiver inbox;
    Contact self;
    std::mutex routing_mutex;
    std::mutex snapshot_mutex;
    RecordStore records;
    std::mutex tunnels_mutex;
    std::map<TunnelId, TunnelRoute> tunnels;
    std::mutex delivered_mutex;
    std::map<std::pair<NodeId, RequestId>, std::uint64_t> delivered_messages;
    std::filesystem::path message_history_path;
    std::filesystem::path routing_snapshot_path;
};

std::uint64_t current_seconds() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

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
            static_cast<std::size_t>(bounded_int(json.at("max_connections"), 1024)),
            json.at("state_dir").get<std::string>(),
            static_cast<std::size_t>(bounded_int(json.at("k_bucket_size"), 4)),
            static_cast<std::size_t>(bounded_int(json.at("alpha"), 16)),
            static_cast<std::size_t>(bounded_int(json.at("replication_factor"), 3)),
            json.contains("record_ttl_seconds") ? bounded_int(json.at("record_ttl_seconds"), 300) : 180,
            static_cast<std::size_t>(bounded_int(json.value("pool_size", 3), 16)),
            static_cast<std::size_t>(bounded_int(json.value("relay_count", 3), 16)),
            bounded_int(json.value("heartbeat_ms", 500), 60000),
            bounded_int(json.value("tunnel_ttl", 600), 3600),
            bounded_int(json.value("file_timeout_seconds", 60), 3600),
            bounded_int(json.value("max_file_bytes", 8388608), 33554432),
            bounded_int(json.value("refresh_seconds", 60), 3600),
            bounded_int(json.value("republish_seconds", 60), 150),
            bounded_int(json.value("failure_threshold", 1), 10),
            json.value("strategy", "rating"), json.value("seed", 42u)};
}

std::string id_string(const RequestId& id) {
    boost::uuids::uuid uuid{};
    std::copy(id.begin(), id.end(), uuid.begin());
    return boost::uuids::to_string(uuid);
}

void log_frame(const char* action, const Frame& frame) {
    const auto kind = frame.kind == Kind::ping ? "PING" : frame.kind == Kind::pong ? "PONG" :
                      frame.kind == Kind::find_node_request ? "FIND_NODE_REQUEST" :
                      frame.kind == Kind::find_node_response ? "FIND_NODE_RESPONSE" :
                      frame.kind == Kind::store_request ? "STORE_REQUEST" :
                      frame.kind == Kind::store_response ? "STORE_RESPONSE" :
                      frame.kind == Kind::find_value_request ? "FIND_VALUE_REQUEST" :
                      frame.kind == Kind::find_value_response ? "FIND_VALUE_RESPONSE" :
                      frame.kind == Kind::tunnel_build ? "TUNNEL_BUILD" :
                      frame.kind == Kind::tunnel_build_ok ? "TUNNEL_BUILD_OK" :
                      frame.kind == Kind::tunnel_build_fail ? "TUNNEL_BUILD_FAIL" :
                      frame.kind == Kind::tunnel_close ? "TUNNEL_CLOSE" :
                      frame.kind == Kind::tunnel_close_ok ? "TUNNEL_CLOSE_OK" :
                      frame.kind == Kind::tunnel_data ? "TUNNEL_DATA" :
                      frame.kind == Kind::tunnel_ack ? "TUNNEL_ACK" : "UNKNOWN";
    std::osyncstream(std::cout) << action << ' ' << kind
                               << " id=" << id_string(frame.id) << '\n' << std::flush;
}

bool probe_contact(const Config& config, const Contact& contact) {
    try {
        boost::asio::io_context context;
        tcp::socket socket(context);
        connect(socket, {boost::asio::ip::make_address(contact.host), contact.port}, config.timeout);
        const auto identity = Identity::load_or_create(config.state_dir);
        auto session = client_handshake(socket, identity, config.version, config.limit,
                                        config.timeout, contact.id);
        const auto uuid = boost::uuids::random_generator{}();
        RequestId id{};
        std::copy(uuid.begin(), uuid.end(), id.begin());
        Frame request{Kind::ping, id, encode_text("routing-probe")};
        send(socket, protect_frame(request, session), config.version, config.limit, config.timeout);
        auto response = receive(socket, config.version, config.limit, config.timeout);
        if (response) *response = unprotect_frame(std::move(*response), session);
        verify_reply(request, response);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

void write_routing_snapshot(const std::shared_ptr<NodeState>& state) {
    std::lock_guard snapshot_lock(state->snapshot_mutex);
    nlohmann::json snapshot{{"node_id", node_id_hex(state->self.id)},
                            {"bucket_count", RoutingTable::bucket_count},
                            {"total_contacts", 0},
                            {"buckets", nlohmann::json::array()}};
    {
        std::lock_guard lock(state->routing_mutex);
        snapshot["total_contacts"] = state->routing.size();
        const auto buckets = state->routing.bucket_snapshot();
        for (std::size_t index = 0; index < buckets.size(); ++index) {
            nlohmann::json entries = nlohmann::json::array();
            for (const auto& contact : buckets[index]) {
                entries.push_back({{"id", node_id_hex(contact.id)}, {"key", contact.public_key},
                                   {"host", contact.host}, {"port", contact.port}});
            }
            snapshot["buckets"].push_back({{"index", index}, {"contacts", std::move(entries)}});
        }
    }
    const auto temporary = state->routing_snapshot_path.string() + ".tmp";
    {
        std::ofstream output(temporary, std::ios::trunc);
        if (!output) return;
        output << snapshot.dump(2) << '\n';
        output.flush();
        if (!output) return;
    }
    std::error_code error;
    std::filesystem::rename(temporary, state->routing_snapshot_path, error);
    if (error) {
        std::filesystem::remove(state->routing_snapshot_path, error);
        std::filesystem::rename(temporary, state->routing_snapshot_path, error);
    }
}

void remember_contact(const Config& config, const std::shared_ptr<NodeState>& state,
                      const Contact& contact, bool persist = true) {
    InsertResult result;
    {
        std::lock_guard lock(state->routing_mutex);
        result = state->routing.insert(contact, [&](const Contact& oldest) {
            return probe_contact(config, oldest);
        });
    }
    if (persist) write_routing_snapshot(state);
    if (result.status == InsertStatus::replaced_unresponsive) {
        std::osyncstream(std::cout) << "routing replaced unresponsive contact="
                                    << node_id_hex(result.probed->id) << " with="
                                    << node_id_hex(contact.id) << '\n' << std::flush;
    }
}

Frame tunnel_rpc(const Config& config, const Contact& peer, Frame request,
                 std::optional<NodeId> expected_peer = std::nullopt) {
    struct Link {
        boost::asio::io_context context;
        tcp::socket socket{context};
        SessionKeys session;
        std::chrono::steady_clock::time_point last{};
    };
    static thread_local std::unique_ptr<Link> cached;
    const bool data = request.kind == Kind::tunnel_data && expected_peer.has_value();
    auto link = data ? std::move(cached) : nullptr;
    if (!link || link->session.peer_id != peer.id ||
        std::chrono::steady_clock::now()-link->last >= config.timeout * 3 / 4) {
        link = std::make_unique<Link>();
        connect(link->socket, {boost::asio::ip::make_address(peer.host), peer.port}, config.timeout);
        link->session = client_handshake(link->socket, Identity::load_or_create(config.state_dir),
                                         config.version, config.limit, config.timeout, expected_peer);
        if (data) std::osyncstream(std::cout) << "DATA_SESSION peer=" << node_id_hex(peer.id) << std::endl;
    }
    send(link->socket, protect_frame(request, link->session), config.version, config.limit, config.timeout);
    auto response = receive(link->socket, config.version, config.limit, config.timeout);
    if (response) *response = unprotect_frame(std::move(*response), link->session);
    if (data && response && response->kind == Kind::tunnel_ack) {
        link->last = std::chrono::steady_clock::now();
        cached = std::move(link);
    }
    if (!response || response->flags != response_flag || response->id != request.id ||
        (response->kind != Kind::tunnel_build_ok && response->kind != Kind::tunnel_build_fail &&
         response->kind != Kind::tunnel_close_ok &&
         response->kind != Kind::tunnel_ack &&
         !(request.kind == Kind::ping && response->kind == Kind::pong))) {
        throw ProtocolError("invalid tunnel response");
    }
    return std::move(*response);
}

void serve_client(tcp::socket socket, const Config& config,
                  const std::shared_ptr<NodeState>& state) {
    try {
        socket.non_blocking(true);
        auto session = server_handshake(socket, state->identity, config.version,
                                        config.limit, config.timeout);
        const auto send_protected = [&](Frame response) {
            auto protected_response = protect_frame(std::move(response), session);
            send(socket, protected_response, config.version, config.limit, config.timeout);
            log_frame("sent", protected_response);
        };
        while (auto frame = receive(socket, config.version, config.limit, config.timeout)) {
            *frame = unprotect_frame(std::move(*frame), session);
            log_frame("received", *frame);
            if (frame->flags != 0) throw ProtocolError("request flags must be zero");
            if (frame->kind == Kind::ping) {
                const auto text = decode_text(frame->payload);
                if (text == "public-binding-v1") {
                    const auto box = state->identity.box_public_key();
                    const auto signature = state->identity.sign(tunnel_key_binding_message(box));
                    frame->payload = encode_text(nlohmann::json{{"box", box}, {"signature", signature}}.dump());
                } else if (text.starts_with("learn-v1 ")) {
                    if (session.peer_id != state->self.id) throw ProtocolError("local control only");
                    const auto body = text.substr(9);
                    for (auto& c : decode_find_node_response(Bytes(body.begin(), body.end()))) {
                        remember_contact(config, state, c, false);
                    }
                    write_routing_snapshot(state);
                }
                frame->kind = Kind::pong;
                frame->flags = response_flag;
                send_protected(std::move(*frame));
            } else if (frame->kind == Kind::find_node_request) {
                const auto request = decode_find_node_request(frame->payload);
                if (!request.requester) throw ProtocolError("FIND_NODE requester is required");
                if (request.requester->id != session.peer_id ||
                    request.requester->public_key != session.peer_public_key) {
                    throw ProtocolError("FIND_NODE contact does not match authenticated peer");
                }
                boost::system::error_code endpoint_error;
                const auto remote = socket.remote_endpoint(endpoint_error);
                if (endpoint_error || request.requester->host != remote.address().to_string()) {
                    throw ProtocolError("FIND_NODE requester address mismatch");
                }
                std::vector<Contact> closest;
                {
                    remember_contact(config, state, *request.requester);
                    std::lock_guard lock(state->routing_mutex);
                    closest = state->routing.closest(request.target, config.bucket_size);
                }
                std::erase_if(closest, [&](const Contact& contact) {
                    return contact.id == request.requester->id;
                });
                if (closest.size() == config.bucket_size) closest.pop_back();
                closest.push_back(state->self);
                std::sort(closest.begin(), closest.end(), [&](const Contact& left, const Contact& right) {
                    return closer_to(request.target, left.id, right.id);
                });
                frame->kind = Kind::find_node_response;
                frame->flags = response_flag;
                frame->payload = encode_find_node_response(closest);
                send_protected(std::move(*frame));
            } else if (frame->kind == Kind::store_request) {
                const auto record = decode_store_request(frame->payload);
                const auto result = state->records.store(record, current_seconds());
                frame->kind = Kind::store_response;
                frame->flags = response_flag;
                frame->payload = encode_store_response(result);
                send_protected(std::move(*frame));
            } else if (frame->kind == Kind::find_value_request) {
                const auto request = decode_find_value_request(frame->payload);
                if (request.requester.id != session.peer_id ||
                    request.requester.public_key != session.peer_public_key) {
                    throw ProtocolError("FIND_VALUE contact does not match authenticated peer");
                }
                boost::system::error_code endpoint_error;
                const auto remote = socket.remote_endpoint(endpoint_error);
                if (endpoint_error || request.requester.host != remote.address().to_string()) {
                    throw ProtocolError("FIND_VALUE requester address mismatch");
                }
                remember_contact(config, state, request.requester);
                FindValueResponse response;
                response.record = state->records.find(request.key, current_seconds());
                if (!response.record) {
                    {
                        std::lock_guard lock(state->routing_mutex);
                        response.contacts = state->routing.closest(request.key, config.bucket_size);
                    }
                    std::erase_if(response.contacts, [&](const Contact& contact) {
                        return contact.id == request.requester.id;
                    });
                    if (response.contacts.size() == config.bucket_size) response.contacts.pop_back();
                    response.contacts.push_back(state->self);
                    std::sort(response.contacts.begin(), response.contacts.end(),
                        [&](const Contact& left, const Contact& right) {
                            return closer_to(request.key, left.id, right.id);
                        });
                }
                frame->kind = Kind::find_value_response;
                frame->flags = response_flag;
                frame->payload = encode_find_value_response(response);
                send_protected(std::move(*frame));
            } else if (frame->kind == Kind::tunnel_build) {
                const auto request = decode_tunnel_build(frame->payload);
                validate_tunnel_route(request.route, current_seconds(), 3);
                if (request.position > request.route.relays.size()) {
                    throw ProtocolError("TUNNEL_BUILD route position is out of range");
                }
                const Contact& current = request.position < request.route.relays.size()
                    ? request.route.relays[request.position] : request.route.destination;
                if (current.id != state->self.id) {
                    throw ProtocolError("TUNNEL_BUILD sent to the wrong relay");
                }
                const auto& expected_previous = request.position == 0
                    ? request.route.initiator : request.route.relays[request.position - 1];
                if (session.peer_id != expected_previous.id ||
                    session.peer_public_key != expected_previous.public_key) {
                    throw ProtocolError("TUNNEL_BUILD previous hop identity mismatch");
                }
                boost::system::error_code endpoint_error;
                const auto remote = socket.remote_endpoint(endpoint_error);
                if (endpoint_error || expected_previous.host != remote.address().to_string()) {
                    throw ProtocolError("TUNNEL_BUILD previous hop address mismatch");
                }
                Frame result{Kind::tunnel_build_ok, frame->id,
                             Bytes(request.route.id.begin(), request.route.id.end()), response_flag};
                if (request.position < request.route.relays.size()) {
                    const Contact& next = request.position + 1 < request.route.relays.size()
                        ? request.route.relays[request.position + 1] : request.route.destination;
                    Frame forwarded{Kind::tunnel_build, frame->id,
                                    encode_tunnel_build({request.route, request.position + 1})};
                    result = tunnel_rpc(config, next, std::move(forwarded), next.id);
                }
                if (result.kind != Kind::tunnel_build_ok || result.payload.size() != request.route.id.size() ||
                    !std::equal(result.payload.begin(), result.payload.end(), request.route.id.begin())) {
                    frame->kind = Kind::tunnel_build_fail;
                    frame->flags = response_flag;
                    frame->payload = Bytes{'b','u','i','l','d',' ','r','e','j','e','c','t','e','d'};
                    send_protected(std::move(*frame));
                    continue;
                }
                {
                    std::lock_guard lock(state->tunnels_mutex);
                    state->tunnels[request.route.id] = request.route;
                }
                frame->kind = Kind::tunnel_build_ok;
                frame->flags = response_flag;
                frame->payload = Bytes(request.route.id.begin(), request.route.id.end());
                send_protected(std::move(*frame));
            } else if (frame->kind == Kind::tunnel_close) {
                const auto tunnel_id = decode_tunnel_close(frame->payload);
                TunnelRoute route;
                {
                    std::lock_guard lock(state->tunnels_mutex);
                    const auto found = state->tunnels.find(tunnel_id);
                    if (found == state->tunnels.end()) throw ProtocolError("unknown tunnel_id");
                    route = found->second;
                }
                const auto relay = std::find_if(route.relays.begin(), route.relays.end(),
                    [&](const Contact& contact) { return contact.id == state->self.id; });
                const bool at_destination = route.destination.id == state->self.id;
                if (relay == route.relays.end() && !at_destination) {
                    throw ProtocolError("node is not part of this tunnel");
                }
                const std::size_t position = at_destination ? route.relays.size()
                    : static_cast<std::size_t>(std::distance(route.relays.begin(), relay));
                const Contact& previous = position == 0 ? route.initiator : route.relays[position - 1];
                if (session.peer_id != previous.id || session.peer_public_key != previous.public_key) {
                    throw ProtocolError("TUNNEL_CLOSE previous hop identity mismatch");
                }
                boost::system::error_code endpoint_error;
                const auto remote = socket.remote_endpoint(endpoint_error);
                if (endpoint_error || previous.host != remote.address().to_string()) {
                    throw ProtocolError("TUNNEL_CLOSE previous hop address mismatch");
                }
                if (!at_destination) {
                    const Contact& next = position + 1 < route.relays.size()
                        ? route.relays[position + 1] : route.destination;
                    Frame forwarded{Kind::tunnel_close, frame->id, encode_tunnel_close(tunnel_id)};
                    const auto result = tunnel_rpc(config, next, std::move(forwarded), next.id);
                    if (result.kind != Kind::tunnel_close_ok ||
                        decode_tunnel_close(result.payload) != tunnel_id) {
                        throw ProtocolError("next hop did not confirm TUNNEL_CLOSE");
                    }
                }
                {
                    std::lock_guard lock(state->tunnels_mutex);
                    state->tunnels.erase(tunnel_id);
                }
                frame->kind = Kind::tunnel_close_ok;
                frame->flags = response_flag;
                frame->payload = encode_tunnel_close(tunnel_id);
                send_protected(std::move(*frame));
            } else if (frame->kind == Kind::tunnel_data) {
                const auto message = decode_tunnel_data(frame->payload);
                TunnelRoute route;
                {
                    std::lock_guard lock(state->tunnels_mutex);
                    const auto found = state->tunnels.find(message.tunnel_id);
                    if (found == state->tunnels.end()) throw ProtocolError("unknown tunnel_id");
                    route = found->second;
                }
                validate_tunnel_route(route, current_seconds(), 3);
                const auto relay = std::find_if(route.relays.begin(), route.relays.end(),
                    [&](const Contact& contact) { return contact.id == state->self.id; });
                const bool at_destination = route.destination.id == state->self.id;
                if (relay == route.relays.end() && !at_destination) {
                    throw ProtocolError("node is not part of this tunnel");
                }
                const std::size_t position = at_destination ? route.relays.size()
                    : static_cast<std::size_t>(std::distance(route.relays.begin(), relay));
                const Contact& previous = position == 0 ? route.initiator : route.relays[position - 1];
                if (session.peer_id != previous.id || session.peer_public_key != previous.public_key) {
                    throw ProtocolError("TUNNEL_DATA previous hop identity mismatch");
                }
                boost::system::error_code endpoint_error;
                const auto remote = socket.remote_endpoint(endpoint_error);
                if (endpoint_error || previous.host != remote.address().to_string()) {
                    throw ProtocolError("TUNNEL_DATA previous hop address mismatch");
                }
                Frame result{Kind::tunnel_ack, frame->id,
                             encode_tunnel_ack(message.tunnel_id, message.message_id), response_flag};
                if (at_destination) {
                    if (route.destination_box_public_key != state->identity.box_public_key()) {
                        throw ProtocolError("tunnel destination encryption key mismatch");
                    }
                    Bytes application_context(message.tunnel_id.begin(), message.tunnel_id.end());
                    application_context.insert(application_context.end(), message.message_id.begin(),
                                               message.message_id.end());
                    const auto plaintext = open_tunnel_payload(state->identity.box_private_key(),
                        route.destination_box_public_key, application_context, message.payload);
                    const std::string body(plaintext.begin(), plaintext.end());
                    const bool file = body.starts_with(files::magic);
                    bool first_delivery = false;
                    {
                        std::lock_guard lock(state->delivered_mutex);
                        const auto now = current_seconds();
                        std::erase_if(state->delivered_messages,
                            [&](const auto& entry) { return entry.second <= now; });
                        const auto delivery_id = std::pair{route.initiator.id, message.message_id};
                        const auto known_delivery = state->delivered_messages.find(delivery_id);
                        if (known_delivery != state->delivered_messages.end()) {
                            first_delivery = false;
                        } else {
                            if (state->delivered_messages.size() >= 10'000) {
                                throw ProtocolError("destination delivery cache is full");
                            }
                            if (file) state->inbox.accept(body, node_id_hex(route.initiator.id),
                                                          config.state_dir, config.file_limit);
                            std::ofstream history(state->message_history_path, std::ios::app);
                            if (!history) throw ProtocolError("could not open message history");
                            history << nlohmann::json{{"message_id", id_string(message.message_id)},
                                {"initiator_node_id", node_id_hex(route.initiator.id)},
                                {"received_unix_seconds", now},
                                {"text", file ? "[file block]" : body}}.dump() << '\n';
                            history.flush();
                            if (!history) throw ProtocolError("could not persist message history");
                            first_delivery = state->delivered_messages.emplace(delivery_id, now + 3600).second;
                        }
                    }
                    if (first_delivery) {
                        boost::uuids::uuid message_uuid{};
                        std::copy(message.message_id.begin(), message.message_id.end(), message_uuid.begin());
                        std::osyncstream(std::cout) << "application_message id="
                            << boost::uuids::to_string(message_uuid) << " bytes="
                            << plaintext.size() << " text="
                            << nlohmann::json(file ? "[file block]" : body).dump()
                            << '\n' << std::flush;
                    }
                } else {
                    const Contact& next = position + 1 < route.relays.size()
                        ? route.relays[position + 1] : route.destination;
                    Frame forwarded{Kind::tunnel_data, frame->id, frame->payload};
                    result = tunnel_rpc(config, next, std::move(forwarded), next.id);
                    const auto [ack_tunnel, ack_message] = decode_tunnel_ack(result.payload);
                    if (result.kind != Kind::tunnel_ack || ack_tunnel != message.tunnel_id ||
                        ack_message != message.message_id) {
                        throw ProtocolError("next hop returned a mismatched TUNNEL_ACK");
                    }
                }
                frame->kind = Kind::tunnel_ack;
                frame->flags = response_flag;
                frame->payload = std::move(result.payload);
                send_protected(std::move(*frame));
            } else {
                throw ProtocolError("unsupported request type");
            }
        }
    } catch (const std::exception& error) {
        std::osyncstream(std::cerr) << "connection closed: " << error.what() << '\n';
    }
}

void serve(const Config& config) {
    const auto state = std::make_shared<NodeState>(config);
    write_routing_snapshot(state);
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
                                     std::cref(config), state));
    }
}

std::vector<Contact> find_node_rpc(const Config& config, const Contact& requester,
                                   const boost::asio::ip::tcp::endpoint& endpoint,
                                   const NodeId& target,
                                   std::optional<NodeId> expected_peer = std::nullopt) {
    const auto uuid = boost::uuids::random_generator{}();
    RequestId id{};
    std::copy(uuid.begin(), uuid.end(), id.begin());
    Frame request{Kind::find_node_request, id,
                  encode_find_node_request({target, requester})};
    boost::asio::io_context context;
    tcp::socket socket(context);
    connect(socket, endpoint, config.timeout);
    const auto identity = Identity::load_or_create(config.state_dir);
    auto session = client_handshake(socket, identity, config.version, config.limit,
                                    config.timeout, expected_peer);
    send(socket, protect_frame(request, session),
         config.version, config.limit, config.timeout);
    auto response = receive(socket, config.version, config.limit, config.timeout);
    if (response) *response = unprotect_frame(std::move(*response), session);
    if (!response || response->kind != Kind::find_node_response ||
        response->flags != response_flag || response->id != request.id) {
        throw ProtocolError("invalid FIND_NODE response");
    }
    log_frame("received", *response);
    auto contacts = decode_find_node_response(response->payload);
    const auto peer = std::find_if(contacts.begin(), contacts.end(), [&](const Contact& c) {
        return c.id == session.peer_id && c.public_key == session.peer_public_key;
    });
    if (peer == contacts.end()) throw ProtocolError("missing authenticated responder");
    std::iter_swap(contacts.begin(), peer);
    return contacts;
}

RecordStore::StoreStatus store_rpc(const Config& config,
                                   const boost::asio::ip::tcp::endpoint& endpoint,
                                   const NodeRecord& record, const NodeId& expected_peer) {
    const auto uuid = boost::uuids::random_generator{}();
    RequestId id{};
    std::copy(uuid.begin(), uuid.end(), id.begin());
    Frame request{Kind::store_request, id, encode_store_request(record)};
    boost::asio::io_context context;
    tcp::socket socket(context);
    connect(socket, endpoint, config.timeout);
    const auto identity = Identity::load_or_create(config.state_dir);
    auto session = client_handshake(socket, identity, config.version, config.limit,
                                    config.timeout, expected_peer);
    send(socket, protect_frame(std::move(request), session),
         config.version, config.limit, config.timeout);
    auto response = receive(socket, config.version, config.limit, config.timeout);
    if (response) *response = unprotect_frame(std::move(*response), session);
    if (!response || response->kind != Kind::store_response ||
        response->flags != response_flag || response->id != request.id) {
        throw ProtocolError("invalid STORE response");
    }
    log_frame("received", *response);
    return decode_store_response(response->payload);
}

FindValueResponse find_value_rpc(const Config& config, const Contact& requester,
                                 const boost::asio::ip::tcp::endpoint& endpoint,
                                 const NodeId& key, std::optional<NodeId> expected_peer = std::nullopt) {
    const auto uuid = boost::uuids::random_generator{}();
    RequestId id{};
    std::copy(uuid.begin(), uuid.end(), id.begin());
    Frame request{Kind::find_value_request, id, encode_find_value_request({key, requester})};
    boost::asio::io_context context;
    tcp::socket socket(context);
    connect(socket, endpoint, config.timeout);
    const auto identity = Identity::load_or_create(config.state_dir);
    auto session = client_handshake(socket, identity, config.version, config.limit,
                                    config.timeout, expected_peer);
    send(socket, protect_frame(std::move(request), session),
         config.version, config.limit, config.timeout);
    auto response = receive(socket, config.version, config.limit, config.timeout);
    if (response) *response = unprotect_frame(std::move(*response), session);
    if (!response || response->kind != Kind::find_value_response ||
        response->flags != response_flag || response->id != request.id) {
        throw ProtocolError("invalid FIND_VALUE response");
    }
    log_frame("received", *response);
    auto result = decode_find_value_response(response->payload);
    if (result.record && !verify_node_record(*result.record, current_seconds())) {
        throw ProtocolError("FIND_VALUE returned an invalid or expired record");
    }
    if (result.record && result.record->key() != key) {
        throw ProtocolError("FIND_VALUE returned a record for another key");
    }
    return result;
}

std::vector<Contact> local_contacts(const Config& config) {
    std::ifstream input(config.state_dir / "routing-state.json");
    if (!input) return {};
    const auto snapshot = nlohmann::json::parse(input);
    std::vector<Contact> result;
    for (const auto& bucket : snapshot.at("buckets")) {
        for (const auto& entry : bucket.at("contacts")) {
            result.push_back({node_id_from_hex(entry.at("id").get<std::string>()),
                entry.at("key").get<PublicKey>(), entry.at("host").get<std::string>(),
                entry.at("port").get<unsigned short>()});
        }
    }
    return result;
}

void learn_locally(const Config& config, const Contact& self, const std::vector<Contact>& learned) {
    if (learned.empty()) return;
    const auto bytes = encode_find_node_response(learned);
    Frame req{Kind::ping, {}, encode_text("learn-v1 " + std::string(bytes.begin(), bytes.end()))};
    tunnel_rpc(config, self, std::move(req), self.id);
}

struct Search {
    std::vector<Contact> nearest;
    std::size_t rpc = 0;
    std::size_t rounds = 0;
};

Search search_nodes(const Config& config, const Contact& self, unsigned short bootstrap,
                    const NodeId& target, bool discover = false) {
    Search result;
    std::map<NodeId, Contact> frontier;
    std::set<NodeId> queried{self.id};
    auto add = [&](const Contact& peer) {
        if (!queried.contains(peer.id)) frontier.emplace(peer.id, peer);
    };
    auto accept = [&](const std::vector<Contact>& reply) {
        const auto& peer = reply.front();
        queried.insert(peer.id);
        if (peer.id != self.id) result.nearest.push_back(peer);
        std::osyncstream trace(std::cout);
        trace << "peer=" << node_id_hex(peer.id) << " round=" << result.rounds << " returned=";
        for (const auto& item : reply) {
            add(item);
            trace << node_id_hex(item.id) << ',';
        }
        trace << '\n';
    };
    if (bootstrap) {
        ++result.rpc;
        accept(find_node_rpc(config, self, {config.host, bootstrap}, target));
    } else {
        for (const auto& c : local_contacts(config)) add(c);
    }
    const auto closer = [&](const Contact& a, const Contact& b) {
        return closer_to(target, a.id, b.id);
    };
    while (!frontier.empty() && result.rounds < 64) {
        if (!discover && target != self.id && queried.contains(target) &&
            std::any_of(result.nearest.begin(), result.nearest.end(),
                        [&](const auto& c) { return c.id == target; })) break;
        ++result.rounds;
        std::vector<Contact> batch;
        for (const auto& [id, c] : frontier) batch.push_back(c);
        std::sort(batch.begin(), batch.end(), closer);
        if (batch.size() > config.alpha) batch.resize(config.alpha);
        std::vector<std::future<std::vector<Contact>>> pending;
        for (const auto& c : batch) {
            queried.insert(c.id);
            frontier.erase(c.id);
            ++result.rpc;
            pending.push_back(std::async(std::launch::async, [&, c] {
                return find_node_rpc(config, self, {boost::asio::ip::make_address(c.host), c.port},
                                     target, c.id);
            }));
        }
        for (std::size_t i = 0; i < batch.size(); ++i) {
            try {
                accept(pending[i].get());
            } catch (const std::exception& e) {
                std::cerr << "FIND_NODE peer failed: " << node_id_hex(batch[i].id) << ' ' << e.what() << '\n';
            }
        }
    }
    std::sort(result.nearest.begin(), result.nearest.end(), closer);
    if (discover) return result;
    if (result.nearest.size() > config.bucket_size) result.nearest.resize(config.bucket_size);
    learn_locally(config, self, result.nearest);
    return result;
}

void publish_record(const Config& config, unsigned short bootstrap_port,
                    std::optional<std::string> alias) {
    const auto identity = Identity::load_or_create(config.state_dir);
    const Contact self{identity.node_id(), identity.public_key(), config.host.to_string(), config.port};
    const auto record = make_node_record(identity, {{self.host, self.port}}, current_seconds(),
                                         std::chrono::seconds{config.record_ttl}, std::move(alias));
    const auto contacts = search_nodes(config, self, bootstrap_port, record.key()).nearest;
    const auto count = std::min(config.replication_factor, contacts.size());
    std::size_t acknowledgements = 0;
    for (std::size_t index = 0; index < count; ++index) {
        const auto& contact = contacts[index];
        try {
            const auto status = store_rpc(config,
                {boost::asio::ip::make_address(contact.host), contact.port}, record, contact.id);
            if (status == RecordStore::StoreStatus::stored ||
                status == RecordStore::StoreStatus::refreshed) ++acknowledgements;
            const auto status_text = status == RecordStore::StoreStatus::stored ? "stored" :
                                     status == RecordStore::StoreStatus::refreshed ? "refreshed" :
                                     status == RecordStore::StoreStatus::stale_version ? "stale_version" :
                                     "invalid";
            std::cout << "replica=" << node_id_hex(contact.id)
                      << " status=" << status_text << '\n';
        } catch (const std::exception& error) {
            std::osyncstream(std::cerr) << "STORE peer failed: " << error.what() << '\n';
        }
    }
    const auto required = std::min<std::size_t>(2, config.replication_factor);
    std::cout << "record_key=" << node_id_hex(record.key()) << " replicas=" << acknowledgements
              << '/' << count << '\n';
    if (acknowledgements < required) {
        throw ProtocolError("STORE did not reach the required replica acknowledgements");
    }
}

void lookup_value(const Config& config, unsigned short bootstrap_port, const NodeId& key) {
    const auto identity = Identity::load_or_create(config.state_dir);
    const Contact self{identity.node_id(), identity.public_key(), config.host.to_string(), config.port};
    std::map<NodeId, Contact> candidates;
    std::set<NodeId> queried;
    std::size_t rpc_count = 0;
    std::size_t iterations = 0;
    const auto ask = [&](const boost::asio::ip::tcp::endpoint& endpoint,
                         std::optional<NodeId> expected_peer = std::nullopt)
        -> std::optional<NodeRecord> {
        auto response = find_value_rpc(config, self, endpoint, key, expected_peer);
        ++rpc_count;
        for (const auto& contact : response.contacts) {
            if (contact.port == bootstrap_port && contact.host == config.host.to_string()) queried.insert(contact.id);
            candidates.emplace(contact.id,contact);
        }
        return response.record;
    };
    std::optional<NodeRecord> best;
    if (!bootstrap_port) {
        for (const auto& c : local_contacts(config)) candidates.emplace(c.id,c);
    } else {
        best = ask({config.host, bootstrap_port});
        for (const auto& c : local_contacts(config)) candidates.emplace(c.id,c);
    }
    for (std::size_t round = 0; round < 64; ++round) {
        std::vector<Contact> batch;
        for (const auto& [id, contact] : candidates)
            if (!queried.contains(id) && id != self.id) batch.push_back(contact);
        std::sort(batch.begin(), batch.end(), [&](const Contact& x,const Contact& y) {
            return closer_to(key,x.id,y.id);
        });
        if (batch.size() > config.alpha) batch.resize(config.alpha);
        if (batch.empty()) break;
        ++iterations;
        std::vector<std::pair<Contact, std::future<FindValueResponse>>> pending;
        for (const auto& contact : batch) {
            queried.insert(contact.id);
            ++rpc_count;
            pending.emplace_back(contact, std::async(std::launch::async,
                [&, contact] {
                    return find_value_rpc(config, self,
                        {boost::asio::ip::make_address(contact.host), contact.port}, key, contact.id);
                }));
        }
        for (auto& [contact, response_future] : pending) {
            try {
                auto response = response_future.get();
                for (const auto& discovered : response.contacts) candidates.emplace(discovered.id,discovered);
                if (auto& record = response.record; record &&
                    (!best || (record->node_id == best->node_id && record->sequence_number > best->sequence_number)))
                    best = *record;
            } catch (const std::exception& error) {
                candidates.erase(contact.id);
                std::osyncstream(std::cerr) << "FIND_VALUE peer failed: " << error.what() << '\n';
            }
        }
    }
    if (best) {
        std::cout << "record_key=" << node_id_hex(best->key()) << " owner="
                  << node_id_hex(best->node_id) << " sequence=" << best->sequence_number << '\n';
        return;
    }
    std::cout << "record_key=" << node_id_hex(key) << " found=false rpc_count=" << rpc_count
              << " iterations=" << iterations << '\n';
}

void lookup_node(const Config& config, unsigned short bootstrap_port, const NodeId& target) {
    const auto identity = Identity::load_or_create(config.state_dir);
    const Contact self{identity.node_id(), identity.public_key(), config.host.to_string(), config.port};
    const auto search = search_nodes(config, self, bootstrap_port, target);
    const auto& nearest = search.nearest;
    const auto rpc_count = search.rpc;
    const auto iterations = search.rounds;
    const bool found_target = std::any_of(nearest.begin(), nearest.end(),
        [&](const Contact& contact) { return contact.id == target; });
    std::cout << "lookup target=" << node_id_hex(target) << " rpc_count=" << rpc_count
              << " iterations=" << iterations << " contacts=" << nearest.size()
              << " found=" << (found_target ? "true" : "false") << '\n';
    for (const auto& contact : nearest) {
        std::cout << "contact=" << node_id_hex(contact.id) << " endpoint="
                  << contact.host << ':' << contact.port << '\n';
    }
}
void ping(const Config& config, unsigned short peer_port, const std::string& text) {
    const auto uuid = boost::uuids::random_generator{}();
    Frame request{Kind::ping, {}, encode_text(text)};
    std::copy(uuid.begin(), uuid.end(), request.id.begin());
    boost::asio::io_context context;
    tcp::socket socket(context);
    connect(socket, {config.host, peer_port}, config.timeout);
    const auto identity = Identity::load_or_create(config.state_dir);
    auto session = client_handshake(socket, identity, config.version, config.limit, config.timeout);
    send(socket, protect_frame(request, session),
         config.version, config.limit, config.timeout);
    log_frame("sent", request);
    auto reply = receive(socket, config.version, config.limit, config.timeout);
    if (reply) *reply = unprotect_frame(std::move(*reply), session);
    verify_reply(request, reply);
    log_frame("received", *reply);
    std::cout << "text=" << nlohmann::json(decode_text(reply->payload)).dump() << '\n';
}

Contact contact_from_config(const Config& local, const char* path) {
    const auto remote = load_config(path);
    boost::asio::io_context context;
    tcp::socket socket(context);
    connect(socket, {remote.host, remote.port}, local.timeout);
    const auto identity = Identity::load_or_create(local.state_dir);
    const auto session = client_handshake(socket, identity, local.version, local.limit, local.timeout);
    return {session.peer_id, session.peer_public_key, remote.host.to_string(), remote.port};
}

void bind_destination(const Config& config, TunnelRoute& route) {
    Frame request{Kind::ping, {}, encode_text("public-binding-v1")};
    const auto reply = tunnel_rpc(config, route.destination, std::move(request), route.destination.id);
    const auto binding = nlohmann::json::parse(decode_text(reply.payload));
    binding.at("box").get_to(route.destination_box_public_key);
    binding.at("signature").get_to(route.destination_box_signature);
    if (route.destination_box_public_key.empty()) throw ProtocolError("missing destination binding");
    validate_tunnel_route(route, current_seconds(), 3);
}

using RouteJson = nlohmann::json;

std::vector<std::string> relay_paths(const RouteJson& json, std::string_view key,
                                    bool required) {
    if (!json.contains(key)) {
        if (required) throw std::runtime_error("route file is missing " + std::string(key));
        return {};
    }
    if (!json[key].is_array() || json[key].size() < 3) {
        throw std::runtime_error(std::string(key) + " must contain at least three config paths");
    }
    std::vector<std::string> result;
    for (const auto& value : json[key]) {
        if (!value.is_string() || value.get_ref<const std::string&>().empty()) {
            throw std::runtime_error(std::string(key) + " entries must be config paths");
        }
        result.push_back(value.get<std::string>());
    }
    return result;
}

std::uint32_t route_ttl(const RouteJson& json) {
    if (!json.is_object() || !json.contains("destination") ||
        !json["destination"].is_string() || !json.contains("ttl_seconds") ||
        !json["ttl_seconds"].is_number_unsigned()) {
        throw std::runtime_error("route file needs destination and ttl_seconds");
    }
    const auto ttl = json["ttl_seconds"].get<std::uint32_t>();
    if (ttl == 0 || ttl > 3600) throw std::runtime_error("TTL must be up to one hour");
    return ttl;
}

TunnelRoute make_tunnel_route(const Config& config, const RouteJson& json,
                              const std::vector<std::string>& relay_config_paths) {
    if (relay_config_paths.size() < 3 || relay_config_paths.size() > 16) {
        throw std::runtime_error("a tunnel route requires 3 to 16 relays");
    }
    const auto identity = Identity::load_or_create(config.state_dir);
    TunnelRoute route;
    const auto uuid = boost::uuids::random_generator{}();
    std::copy(uuid.begin(), uuid.end(), route.id.begin());
    route.initiator = {identity.node_id(), identity.public_key(), config.host.to_string(), config.port};
    for (const auto& relay : relay_config_paths) route.relays.push_back(contact_from_config(config, relay.c_str()));
    const auto destination_path = json["destination"].get<std::string>();
    route.destination = contact_from_config(config, destination_path.c_str());
    route.max_hops = static_cast<std::uint8_t>(route.relays.size());
    route.expires_at = current_seconds() + route_ttl(json);
    bind_destination(config, route);
    return route;
}

void open_tunnel(const Config& config, const TunnelRoute& route) {
    Frame request{Kind::tunnel_build, {}, encode_tunnel_build({route, 0})};
    std::copy(route.id.begin(), route.id.end(), request.id.begin());
    const auto result = tunnel_rpc(config, route.relays.front(), std::move(request), route.relays.front().id);
    if (result.kind != Kind::tunnel_build_ok || result.payload.size() != route.id.size() ||
        !std::equal(result.payload.begin(), result.payload.end(), route.id.begin())) {
        throw ProtocolError("tunnel build was rejected");
    }
}

std::string tunnel_id_string(const TunnelId& id) {
    boost::uuids::uuid tunnel_uuid{};
    std::copy(id.begin(), id.end(), tunnel_uuid.begin());
    return boost::uuids::to_string(tunnel_uuid);
}

void save_route(const Config& config, const TunnelRoute& route) {
    std::ofstream out(config.state_dir / (tunnel_id_string(route.id) + ".route"), std::ios::binary);
    const auto data = encode_tunnel_build({route, 0});
    out.write(reinterpret_cast<const char*>(data.data()), data.size());
    if (!out.flush()) throw ProtocolError("cannot persist public route");
}

void build_tunnel(const Config& config, const char* route_path) {
    std::ifstream input(route_path);
    if (!input) throw std::runtime_error(std::string("cannot open tunnel route: ") + route_path);
    const auto json = RouteJson::parse(input);
    const auto ttl = route_ttl(json);
    const auto primary = relay_paths(json, "relays", true);
    if (json.size() != 3 && !(json.size() == 4 && json.contains("fallback_relays"))) {
        throw std::runtime_error("route file has unexpected fields");
    }
    if (ttl == 0) throw std::runtime_error("invalid route TTL");
    const auto route = make_tunnel_route(config, json,
        primary);
    open_tunnel(config, route);
    save_route(config, route);
    std::cout << "tunnel_id=" << tunnel_id_string(route.id) << " state=active relays="
              << route.relays.size() << "\n";
}

std::size_t deliver(const Config& config, const TunnelRoute& selected,
                    const RequestId& message_id, const std::string& message_text) {
        TunnelData message;
        message.tunnel_id = selected.id;
        message.message_id = message_id;
        Bytes application_context(message.tunnel_id.begin(), message.tunnel_id.end());
        application_context.insert(application_context.end(), message.message_id.begin(), message.message_id.end());
        message.payload = seal_tunnel_payload(selected.destination_box_public_key, application_context,
            std::span(reinterpret_cast<const std::uint8_t*>(message_text.data()), message_text.size()));
        Frame request{Kind::tunnel_data, message.message_id, encode_tunnel_data(message)};
        const auto result = tunnel_rpc(config, selected.relays.front(), std::move(request),
                                       selected.relays.front().id);
        if (result.kind != Kind::tunnel_ack) throw ProtocolError("destination did not acknowledge the message");
        const auto [ack_tunnel, ack_message] = decode_tunnel_ack(result.payload);
        if (ack_tunnel != message.tunnel_id || ack_message != message.message_id) {
            throw ProtocolError("destination acknowledgement does not match the message");
        }
        return message.payload.size();
}

#ifndef _WIN32
void run_pool(const Config& config, const NodeId& target) {
    using Clock = std::chrono::steady_clock;
    const auto identity = Identity::load_or_create(config.state_dir);
    const Contact self{identity.node_id(), identity.public_key(), config.host.to_string(), config.port};
    if (target == self.id || config.hops < 3) throw ProtocolError("invalid pool parameters");
    const auto lookup = search_nodes(config, self, 0, target);
    if (lookup.nearest.empty() || lookup.nearest.front().id != target)
        throw ProtocolError("destination not discovered");
    const Contact destination = lookup.nearest.front();
    std::vector<TunnelLifecycle> pool;
    std::size_t selected = 0;
    auto show = [&](std::size_t slot, const char* event) {
        const auto& route = pool.at(slot).route();
        std::cout << event << " slot=" << slot << " id=" << tunnel_id_string(route.id) << " relays=";
        for (const auto& peer : route.relays) std::cout << node_id_hex(peer.id) << ',';
        std::cout << std::endl;
    };
    struct Profile {
        unsigned good=0, bad=0, consecutive=0;
        double success=0, delay=0;
        double score() const { return success/(1.0+delay)/(1+consecutive); }
    };
    std::map<NodeId, Profile> profiles;
    std::mt19937 rng(config.seed);
    auto observe = [&](const Contact& c) {
        const auto start = Clock::now();
        const bool ok = probe_contact(config,c);
        const double ms = std::chrono::duration<double,std::milli>(Clock::now()-start).count();
        auto& p = profiles[c.id];
        const double weight = p.good+p.bad == 0 ? 1.0 : .25;
        p.success += weight*(double(ok)-p.success);
        p.delay += weight*(ms-p.delay);
        if (ok) { ++p.good; p.consecutive=0; }
        else { ++p.bad; ++p.consecutive; }
        const auto addr = boost::asio::ip::make_address(c.host);
        const auto prefix = addr.is_v4() ?
            boost::asio::ip::network_v4(addr.to_v4(),24).canonical().to_string() :
            boost::asio::ip::network_v6(addr.to_v6(),64).canonical().to_string();
        std::ofstream(config.state_dir/"profiles.jsonl",std::ios::app) <<
            RouteJson{{"peer",node_id_hex(c.id)},{"ok",p.good},{"fail",p.bad},{"ema_success",p.success},
                      {"ema_ms",p.delay},{"last",current_seconds()},{"streak",p.consecutive},
                      {"subnet",prefix},{"score",p.score()},{"strategy",config.strategy}}.dump() << '\n';
        return ok || p.consecutive < static_cast<unsigned>(config.threshold);
    };
    auto refill = [&] {
        // A single XOR neighbourhood can be much smaller than the pool.
        // Query different prefixes using only our own k-buckets as seeds.
        std::vector<Contact> candidates;
        std::set<NodeId> seen{self.id, target};
        for (unsigned prefix = 0; prefix < 16 && candidates.size() < config.pool_size * config.hops; ++prefix) {
            NodeId key = self.id;
            key[0] ^= static_cast<std::uint8_t>((prefix * 0x90u) & 0xffu);
            for (const auto& peer : search_nodes(config, self, 0, key, true).nearest)
                if (seen.insert(peer.id).second) candidates.push_back(peer);
        }
        std::erase_if(candidates,[&](const auto& c) { return !observe(c); });
        if (config.strategy == "random") std::shuffle(candidates.begin(),candidates.end(),rng);
        else if (config.strategy == "rating")
            std::stable_sort(candidates.begin(),candidates.end(),[&](const auto& a, const auto& b) {
                return profiles.at(a.id).score() > profiles.at(b.id).score();
            });
        else throw ProtocolError("strategy must be rating or random");
        std::set<NodeId> used{target, self.id};
        for (const auto& life : pool)
            if (life.state() == TunnelState::active)
                for (const auto& c : life.route().relays) used.insert(c.id);
        for (std::size_t i = 0; i < config.pool_size; ++i) {
            if (i < pool.size() && pool[i].state() == TunnelState::active) continue;
            TunnelRoute route;
            route.initiator = self;
            route.destination = destination;
            const auto uuid = boost::uuids::random_generator{}();
            std::copy(uuid.begin(), uuid.end(), route.id.begin());
            for (const auto& peer : candidates) {
                if (used.insert(peer.id).second) route.relays.push_back(peer);
                if (route.relays.size() == config.hops) break;
            }
            if (route.relays.size() < config.hops) throw ProtocolError("insufficient live DHT contacts");
            route.max_hops = static_cast<std::uint8_t>(config.hops);
            route.expires_at = current_seconds() + config.tunnel_ttl;
            bind_destination(config, route);
            if (i == pool.size()) pool.emplace_back(route, current_seconds());
            else if (pool[i].state() == TunnelState::degraded)
                pool[i].rebuild_started(route, current_seconds());
            else pool[i] = TunnelLifecycle(route, current_seconds());
            show(i, "BUILDING");
            try {
                open_tunnel(config, route);
                // BUILD_OK travels back only after every downstream hop has accepted the route.
                pool[i].chain_acknowledged();
                show(i, "ACTIVE");
            } catch (...) {
                pool[i].build_failed();
                show(i, "DEAD");
                throw;
            }
        }
        show(selected, "READY");
    };
    refill();
    auto tick = Clock::now();
    for (;;) {
        if (Clock::now() >= tick) {
            bool repair = false;
            const auto started = Clock::now();
            for (std::size_t i = 0; i < pool.size(); ++i) {
                auto& life = pool[i];
                if (life.state() != TunnelState::active) { repair = true; continue; }
                if (life.route().expires_at <= current_seconds() ||
                    !std::all_of(life.route().relays.begin(), life.route().relays.end(),
                        [&](const auto& peer){ return observe(peer); })) {
                    life.relay_failed();
                    show(i, "DEGRADED");
                    repair = true;
                }
            }
            if (repair) {
                if (pool[selected].state() != TunnelState::active) {
                    for (std::size_t i = 0; i < pool.size(); ++i)
                        if (pool[i].state() == TunnelState::active) {
                            selected = i;
                            show(i, "SWITCHED");
                            break;
                        }
                }
                try {
                    refill();
                    std::cout << "repair_cycle_ms=" <<
                        std::chrono::duration<double, std::milli>(Clock::now()-started).count() << std::endl;
                } catch (const std::exception& e) {
                    std::cerr << "repair pending: " << e.what() << std::endl;
                }
            }
            tick = Clock::now() + std::chrono::milliseconds(config.heartbeat_ms);
        }
        pollfd input{0, POLLIN, 0};
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(tick - Clock::now());
        if (wait.count() <= 0 || !::poll(&input, 1, static_cast<int>(wait.count()))) continue;
        std::string line;
        if (!std::getline(std::cin, line) || line == "quit") break;
        if (line.starts_with("file ") && pool[selected].state() == TunnelState::active) {
            const auto transfer = boost::uuids::to_string(boost::uuids::random_generator{}());
            try {
                files::transmit(line.substr(5), transfer, config.file_limit, [&](const auto& block) {
                    const auto uid = boost::uuids::random_generator{}();
                    RequestId block_id{};
                    std::copy(uid.begin(), uid.end(), block_id.begin());
                    deliver(config, pool[selected].route(), block_id, block);
                    std::cout << "block_ack id=" << id_string(block_id) << std::endl;
                });
                std::cout << "file_ack id=" << transfer << std::endl;
            } catch (const std::exception& e) { std::cerr << "file_error " << e.what() << std::endl; }
            continue;
        }
        if (!line.starts_with("send ") || pool[selected].state() != TunnelState::active) {
            std::cerr << "expected send TEXT on active tunnel" << std::endl;
            continue;
        }
        RequestId id{};
        const auto uuid = boost::uuids::random_generator{}();
        std::copy(uuid.begin(), uuid.end(), id.begin());
        std::ofstream sent(config.state_dir / "sent.jsonl", std::ios::app);
        try {
            deliver(config, pool[selected].route(), id, line.substr(5));
            sent << RouteJson{{"id",id_string(id)},{"target",node_id_hex(target)},{"ack",true},
                              {"time",current_seconds()}}.dump() << std::endl;
            std::cout << "app_ack message_id=" << id_string(id) << " tunnel_id="
                      << tunnel_id_string(pool[selected].route().id) << std::endl;
        } catch (const std::exception& e) {
            sent << RouteJson{{"id",id_string(id)},{"ack",false},{"time",current_seconds()}}.dump() << std::endl;
            pool[selected].relay_failed();
            show(selected, "DEGRADED");
            std::cerr << "unconfirmed message " << id_string(id) << ": " << e.what() << std::endl;
            tick = Clock::now();
        }
    }
    for (std::size_t i = 0; i < pool.size(); ++i) {
        auto& life = pool[i];
        if (life.state() != TunnelState::active) continue;
        life.close_started();
        show(i, "CLOSING");
        const auto& r = life.route();
        const auto& first = r.relays.front();
        Frame close{Kind::tunnel_close, {}, encode_tunnel_close(r.id)};
        const auto reply = tunnel_rpc(config, first, close, first.id);
        if (reply.kind != Kind::tunnel_close_ok || decode_tunnel_close(reply.payload) != r.id)
            throw ProtocolError("close not acknowledged");
        life.close_finished();
        show(i, "DEAD");
    }
}
#endif

void send_tunnel_message(const Config& config, const char* route_path,
                         const char* tunnel_id_text, const char* text, const char* retry_id) {
    std::ifstream input(route_path);
    if (!input) throw std::runtime_error(std::string("cannot open tunnel route: ") + route_path);
    const auto json = nlohmann::json::parse(input);
    (void)route_ttl(json);
    const auto primary_paths = relay_paths(json, "relays", true);
    const auto fallback_paths = relay_paths(json, "fallback_relays", false);
    if (json.size() != (fallback_paths.empty() ? 3u : 4u)) {
        throw std::runtime_error("route file has unexpected fields");
    }
    const auto key = boost::uuids::string_generator{}(tunnel_id_text);
    std::ifstream saved(config.state_dir / (boost::uuids::to_string(key) + ".route"), std::ios::binary);
    if (!saved) throw ProtocolError("unknown local tunnel");
    const auto route = decode_tunnel_build(Bytes(std::istreambuf_iterator<char>(saved), {})).route;
    validate_tunnel_route(route, current_seconds(), 3);
    if (!std::equal(key.begin(), key.end(), route.id.begin())) throw ProtocolError("route ID mismatch");
    const std::string message_text(text);
    const auto uuid = retry_id ? boost::uuids::string_generator{}(retry_id)
                               : boost::uuids::random_generator{}();
    RequestId message_id{};
    std::copy(uuid.begin(), uuid.end(), message_id.begin());
    std::size_t ciphertext_bytes = 0;
    try {
        ciphertext_bytes = deliver(config, route, message_id, message_text);
        std::cout << "app_ack message_id=" << id_string(message_id)
                  << " delivered=true bytes=" << message_text.size()
                  << " ciphertext_bytes=" << ciphertext_bytes << '\n';
        return;
    } catch (const std::exception& primary_error) {
        if (fallback_paths.size() < 3) throw;
        std::cerr << "tunnel degraded; trying configured fallback route: "
                  << primary_error.what() << '\n';
    }

    auto replacement = make_tunnel_route(config, json,
        fallback_paths);
    open_tunnel(config, replacement);
    save_route(config, replacement);
    RouteJson recovered = {{"relays", fallback_paths},
                           {"fallback_relays", primary_paths},
                           {"destination", json["destination"]}, {"ttl_seconds", json["ttl_seconds"]}};
    auto recovered_path = std::filesystem::path(route_path);
    recovered_path.replace_filename(recovered_path.stem().string() + ".recovered.json");
    std::ofstream recovered_output(recovered_path);
    if (!recovered_output) throw std::runtime_error("could not write recovered route file");
    recovered_output << recovered.dump(2) << '\n';
    recovered_output.flush();
    if (!recovered_output) throw std::runtime_error("could not persist recovered route file");
    recovered_output.close();
    ciphertext_bytes = deliver(config, replacement, message_id, message_text);
    std::cout << "app_ack message_id=" << id_string(message_id)
              << " delivered=true bytes=" << message_text.size()
              << " ciphertext_bytes=" << ciphertext_bytes << " recovered=true old_tunnel="
              << tunnel_id_text << " tunnel_id=" << tunnel_id_string(replacement.id)
              << " route=" << recovered_path.string() << '\n';
}

void close_tunnel(const Config& config, const char* first_relay_config,
                  const char* tunnel_id_text) {
    TunnelId tunnel_id{};
    try {
        const auto uuid = boost::uuids::string_generator{}(tunnel_id_text);
        std::copy(uuid.begin(), uuid.end(), tunnel_id.begin());
    } catch (const std::exception&) {
        throw std::runtime_error("invalid tunnel UUID");
    }
    const auto first_relay = contact_from_config(config, first_relay_config);
    Frame request{Kind::tunnel_close, {}, encode_tunnel_close(tunnel_id)};
    const auto uuid = boost::uuids::random_generator{}();
    std::copy(uuid.begin(), uuid.end(), request.id.begin());
    const auto result = tunnel_rpc(config, first_relay, std::move(request), first_relay.id);
    if (result.kind != Kind::tunnel_close_ok || decode_tunnel_close(result.payload) != tunnel_id) {
        throw ProtocolError("tunnel close was rejected");
    }
    std::cout << "tunnel_id=" << tunnel_id_text << " state=closed\n";
}

void show_message_history(const Config& config) {
    const auto path = std::filesystem::path(config.state_dir) / "message-history.jsonl";
    std::ifstream history(path);
    if (!history) {
        if (!std::filesystem::exists(path)) {
            std::cout << "message_history entries=0\n";
            return;
        }
        throw std::runtime_error("could not read message history");
    }
    std::size_t entries = 0;
    std::string line;
    while (std::getline(history, line)) {
        if (line.empty()) continue;
        std::cout << line << '\n';
        ++entries;
    }
    if (!history.eof()) throw std::runtime_error("error while reading message history");
    std::cerr << "message_history entries=" << entries << " path=" << path.string() << '\n';
}

} // namespace

int main(int argc, char** argv) {
    try {
        const std::string_view command = argc >= 3 ? argv[2] : "";
        if (command == "serve" && argc == 3) {
            serve(load_config(argv[1]));
#ifndef _WIN32
        } else if (command == "pool" && argc == 4) {
            run_pool(load_config(argv[1]), node_id_from_hex(argv[3]));
#endif
        } else if (command == "id" && argc == 3) {
            const auto config = load_config(argv[1]);
            const auto identity = Identity::load_or_create(config.state_dir);
            std::cout << node_id_hex(identity.node_id()) << '\n';
        } else if (command == "ping" && argc == 5) {
            ping(load_config(argv[1]), port_from(argv[3]), argv[4]);
        } else if (command == "find-node" && argc == 5) {
            lookup_node(load_config(argv[1]), (std::string_view(argv[3]) == "auto" ? 0 : port_from(argv[3])), node_id_from_hex(argv[4]));
        } else if (command == "maintain" && (argc == 3 || argc == 4)) {
            const auto cfg = load_config(argv[1]);
            const auto identity = Identity::load_or_create(cfg.state_dir);
            std::optional<std::string> alias;
            if (argc == 4) alias = argv[3];
            using Clock = std::chrono::steady_clock;
            auto refresh = Clock::now(), publish = refresh;
            std::mt19937 rng(std::random_device{}());
            for (;;) {
                if (Clock::now() >= refresh) {
                    refresh = Clock::now()+std::chrono::seconds(cfg.refresh);
                    auto key = identity.node_id();
                    for (auto& v : key) v = static_cast<std::uint8_t>(rng());
                    try { lookup_node(cfg,0,key); std::cout << "refresh complete" << std::endl; }
                    catch (const std::exception& e) { std::cerr << "refresh: " << e.what() << std::endl; }
                }
                if (Clock::now() >= publish) {
                    publish = Clock::now()+std::chrono::seconds(std::min(cfg.republish,cfg.record_ttl/2));
                    try { publish_record(cfg,0,alias); std::cout << "republish complete" << std::endl; }
                    catch (const std::exception& e) { std::cerr << "republish: " << e.what() << std::endl; }
                }
                std::this_thread::sleep_until(std::min(refresh,publish));
            }
        } else if (command == "publish" && (argc == 4 || argc == 5)) {
            std::optional<std::string> alias;
            if (argc == 5) alias = argv[4];
            publish_record(load_config(argv[1]), std::string_view(argv[3]) == "auto" ? 0 : port_from(argv[3]), std::move(alias));
        } else if (command == "find-value" && argc == 5) {
            lookup_value(load_config(argv[1]), (std::string_view(argv[3]) == "auto" ? 0 : port_from(argv[3])), node_id_from_hex(argv[4]));
        } else if (command == "build-tunnel" && argc == 4) {
            build_tunnel(load_config(argv[1]), argv[3]);
        } else if (command == "tunnel-send" && (argc == 6 || argc == 7)) {
            send_tunnel_message(load_config(argv[1]), argv[3], argv[4], argv[5], argc == 7 ? argv[6] : nullptr);
        } else if (command == "tunnel-close" && argc == 5) {
            close_tunnel(load_config(argv[1]), argv[3], argv[4]);
        } else if (command == "message-history" && argc == 3) {
            show_message_history(load_config(argv[1]));
        } else {
            std::cerr << "Usage: overlay_node CONFIG serve | overlay_node CONFIG id | "
                         "overlay_node CONFIG ping PORT TEXT | "
                         "overlay_node CONFIG find-node PORT TARGET_NODE_ID_HEX | "
                         "overlay_node CONFIG publish PORT [ALIAS] | "
                         "overlay_node CONFIG find-value PORT RECORD_KEY_HEX | "
                         "overlay_node CONFIG build-tunnel ROUTE_JSON | "
                         "overlay_node CONFIG tunnel-send ROUTE_JSON TUNNEL_UUID MESSAGE | "
                         "overlay_node CONFIG tunnel-close FIRST_RELAY_CONFIG TUNNEL_UUID | "
                         "overlay_node CONFIG message-history\n";
            return 2;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
