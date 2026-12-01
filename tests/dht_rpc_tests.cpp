#include "dht_rpc.hpp"

#include <filesystem>
#include <iostream>
#include <random>
#include <stdexcept>

using namespace overlay;

namespace {
void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
}

int main() {
    const auto state = std::filesystem::temp_directory_path() /
        ("overlay-dht-rpc-" + std::to_string(std::random_device{}()));
    try {
        const auto identity = Identity::load_or_create(state);
        FindNodeRequest request{};
        request.target[0] = 0x7f;
        check(decode_find_node_request(encode_find_node_request(request)).target == request.target,
              "FIND_NODE target did not round-trip");

        Contact peer{identity.node_id(), identity.public_key(), "127.0.0.1", 19001};
        FindNodeRequest request_with_identity{request.target, peer};
        const auto decoded_request = decode_find_node_request(encode_find_node_request(request_with_identity));
        check(decoded_request.requester && *decoded_request.requester == peer,
              "FIND_NODE requester identity did not round-trip");
        const auto encoded = encode_find_node_response({peer});
        const auto decoded = decode_find_node_response(encoded);
        check(decoded.size() == 1 && decoded.front() == peer,
              "valid FIND_NODE contact did not round-trip");

        auto forged = peer;
        forged.id[0] ^= 0xff;
        bool rejected = false;
        try { (void)encode_find_node_response({forged}); }
        catch (const ProtocolError&) { rejected = true; }
        check(rejected, "contact with forged NodeID was accepted");

        rejected = false;
        try { (void)decode_find_node_response(encode_find_node_response({peer}), 0); }
        catch (const ProtocolError&) { rejected = true; }
        check(rejected, "response above caller contact limit was accepted");

        std::filesystem::remove_all(state);
        std::cout << "DHT RPC codec tests passed\n";
    } catch (const std::exception& error) {
        std::error_code ignored;
        std::filesystem::remove_all(state, ignored);
        std::cerr << error.what() << '\n';
        return 1;
    }
}
