#include "identity.hpp"

#include <filesystem>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>

using namespace overlay;

namespace {
void check(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}
}

int main() {
    const auto suffix = std::to_string(std::random_device{}());
    const auto state_dir = std::filesystem::temp_directory_path() /
                           ("overlay-identity-test-" + suffix);
    try {
        std::filesystem::remove_all(state_dir);
        const auto first = Identity::load_or_create(state_dir);
        const std::string message = "identity persistence and signature test";
        const auto bytes = std::span(reinterpret_cast<const std::uint8_t*>(message.data()),
                                     message.size());
        const auto signature = first.sign(bytes);

        check(Identity::id_from_public_key(first.public_key()) == first.node_id(),
              "NodeID is not derived from the public key");
        check(Identity::verify_signature(first.public_key(), bytes, signature),
              "valid identity signature was rejected");
        check(!Identity::verify_signature(first.public_key(),
                                          std::span<const std::uint8_t>{}, signature),
              "signature verified for different message");

        const auto restarted = Identity::load_or_create(state_dir);
        check(restarted.node_id() == first.node_id(), "NodeID changed after restart");
        check(restarted.public_key() == first.public_key(), "public key changed after restart");
        check(restarted.box_public_key() == first.box_public_key(),
              "tunnel encryption public key changed after restart");

        const auto key_path = state_dir / "identity-ed25519.pem";
        check(std::filesystem::exists(key_path), "private identity key was not persisted");
        std::filesystem::remove_all(state_dir);
        std::cout << "Identity persistence tests passed\n";
    } catch (const std::exception& error) {
        std::error_code ignored;
        std::filesystem::remove_all(state_dir, ignored);
        std::cerr << error.what() << '\n';
        return 1;
    }
}
