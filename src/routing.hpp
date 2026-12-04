#pragma once

#include "distance.hpp"
#include "identity.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace overlay {

struct Contact {
    NodeId id{};
    PublicKey public_key;
    std::string host;
    std::uint16_t port = 0;

    bool operator==(const Contact&) const = default;
};

enum class InsertStatus {
    ignored_self,
    inserted,
    refreshed,
    rejected_full,
    replaced_unresponsive
};

struct InsertResult {
    InsertStatus status = InsertStatus::rejected_full;
    std::optional<Contact> probed;
};

class RoutingTable {
public:
    using Probe = std::function<bool(const Contact&)>;
    static constexpr std::size_t bucket_count = 256;

    explicit RoutingTable(NodeId local_id, std::size_t bucket_size = 4);

    InsertResult insert(Contact contact, const Probe& probe_oldest = {});
    std::vector<Contact> closest(const NodeId& target, std::size_t count) const;
    std::vector<Contact> contacts() const;
    std::vector<std::vector<Contact>> bucket_snapshot() const;
    bool remove(const NodeId& id);
    std::size_t size() const noexcept { return size_; }
    std::size_t bucket_size(const NodeId& id) const;
    const NodeId& local_id() const noexcept { return local_id_; }

private:
    NodeId local_id_{};
    std::size_t bucket_limit_;
    std::size_t size_ = 0;
    std::array<std::deque<Contact>, bucket_count> buckets_;
};

} // namespace overlay
