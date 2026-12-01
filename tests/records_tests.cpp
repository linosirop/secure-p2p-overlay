#include "records.hpp"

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
        ("overlay-record-test-" + std::to_string(std::random_device{}()));
    try {
        const auto identity = Identity::load_or_create(state);
        const auto now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        const auto address = RecordAddress{"127.0.0.1", 19001};
        const auto version1 = make_node_record(identity, {address}, 1, std::chrono::seconds{180});
        check(verify_node_record(version1, now), "valid signed record was rejected");
        check(decode_node_record(encode_node_record(version1)) == version1,
              "signed record did not round-trip");

        auto modified = version1;
        modified.addresses.front().port++;
        check(!verify_node_record(modified, now), "modified record passed signature validation");
        check(!verify_node_record(version1, version1.expires_at), "expired record was accepted");

        bool rejected = false;
        try { (void)make_node_record(identity, {address}, 2, std::chrono::seconds{30}); }
        catch (const ProtocolError&) { rejected = true; }
        check(rejected, "record below minimum TTL was created");

        const auto alias_record = make_node_record(identity, {address}, 1,
            std::chrono::seconds{180}, "nastya-node");
        check(alias_record.key() != version1.key(), "alias and NodeID record keys collide");
        check(verify_node_record(alias_record, now), "valid alias record was rejected");

        RecordStore store;
        check(store.store(version1, now) == RecordStore::StoreStatus::stored,
              "first record was not stored");
        check(store.find(version1.key(), now) == version1, "stored record was not found");
        const auto version2 = make_node_record(identity, {address}, 2, std::chrono::seconds{180});
        check(store.store(version2, now) == RecordStore::StoreStatus::stored,
              "newer record did not replace old version");
        check(store.store(version1, now) == RecordStore::StoreStatus::stale_version,
              "old record version was accepted");
        check(store.find(version2.key(), version2.expires_at).has_value() == false,
              "expired record remained available");
        check(store.size(version2.expires_at) == 0, "expired record was not pruned");

        std::filesystem::remove_all(state);
        std::cout << "Signed NodeRecord tests passed\n";
    } catch (const std::exception& error) {
        std::error_code ignored;
        std::filesystem::remove_all(state, ignored);
        std::cerr << error.what() << '\n';
        return 1;
    }
}
