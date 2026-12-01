#pragma once

#include "identity.hpp"
#include "protocol.hpp"

#include <chrono>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace overlay {

struct RecordAddress {
    std::string ip;
    std::uint16_t port = 0;
    bool operator==(const RecordAddress&) const = default;
};

struct NodeRecord {
    NodeId node_id{};
    PublicKey identity_public_key;
    std::vector<RecordAddress> addresses;
    std::uint64_t sequence_number = 0;
    std::uint64_t issued_at = 0;
    std::uint64_t expires_at = 0;
    std::optional<std::string> alias;
    Signature signature;

    NodeId key() const;
    Bytes signed_bytes() const;
    bool operator==(const NodeRecord&) const = default;
};

NodeRecord make_node_record(const Identity& identity, std::vector<RecordAddress> addresses,
                            std::uint64_t sequence_number, std::chrono::seconds ttl,
                            std::optional<std::string> alias = std::nullopt);
bool verify_node_record(const NodeRecord& record, std::uint64_t now_seconds);
Bytes encode_node_record(const NodeRecord& record);
NodeRecord decode_node_record(const Bytes& payload);

class RecordStore {
public:
    enum class StoreStatus { stored, refreshed, stale_version, invalid_record };

    StoreStatus store(const NodeRecord& record, std::uint64_t now_seconds);
    std::optional<NodeRecord> find(const NodeId& key, std::uint64_t now_seconds);
    std::size_t size(std::uint64_t now_seconds);

private:
    std::mutex mutex_;
    std::map<NodeId, NodeRecord> records_;
};

} // namespace overlay
