#include "routing.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace overlay {

RoutingTable::RoutingTable(NodeId local_id, std::size_t bucket_size)
    : local_id_(local_id), bucket_limit_(bucket_size) {
    if (bucket_limit_ == 0) {
        throw std::invalid_argument("K_BUCKET_SIZE must be positive");
    }
}

InsertResult RoutingTable::insert(Contact contact, const Probe& probe_oldest) {
    const auto index = bucket_index(local_id_, contact.id);
    if (!index) {
        return {InsertStatus::ignored_self, std::nullopt};
    }

    auto& bucket = buckets_[*index];
    const auto existing = std::find_if(bucket.begin(), bucket.end(),
                                       [&](const Contact& entry) { return entry.id == contact.id; });
    if (existing != bucket.end()) {
        bucket.erase(existing);
        bucket.push_back(std::move(contact));
        return {InsertStatus::refreshed, std::nullopt};
    }

    if (bucket.size() < bucket_limit_) {
        bucket.push_back(std::move(contact));
        ++size_;
        return {InsertStatus::inserted, std::nullopt};
    }

    const Contact oldest = bucket.front();
    if (!probe_oldest) {
        return {InsertStatus::rejected_full, oldest};
    }
    if (probe_oldest(oldest)) {
        bucket.pop_front();
        bucket.push_back(oldest);
        return {InsertStatus::rejected_full, oldest};
    }

    bucket.pop_front();
    bucket.push_back(std::move(contact));
    return {InsertStatus::replaced_unresponsive, oldest};
}

std::vector<Contact> RoutingTable::closest(const NodeId& target, std::size_t count) const {
    auto result = contacts();
    std::sort(result.begin(), result.end(),
              [&](const Contact& left, const Contact& right) {
                  return closer_to(target, left.id, right.id);
              });
    if (result.size() > count) {
        result.resize(count);
    }
    return result;
}

std::vector<Contact> RoutingTable::contacts() const {
    std::vector<Contact> result;
    result.reserve(size_);
    for (const auto& bucket : buckets_) {
        result.insert(result.end(), bucket.begin(), bucket.end());
    }
    return result;
}

std::vector<std::vector<Contact>> RoutingTable::bucket_snapshot() const {
    std::vector<std::vector<Contact>> result;
    result.reserve(bucket_count);
    for (const auto& bucket : buckets_) {
        result.emplace_back(bucket.begin(), bucket.end());
    }
    return result;
}

bool RoutingTable::remove(const NodeId& id) {
    const auto index = bucket_index(local_id_, id);
    if (!index) {
        return false;
    }
    auto& bucket = buckets_[*index];
    const auto found = std::find_if(bucket.begin(), bucket.end(),
                                    [&](const Contact& entry) { return entry.id == id; });
    if (found == bucket.end()) {
        return false;
    }
    bucket.erase(found);
    --size_;
    return true;
}

std::size_t RoutingTable::bucket_size(const NodeId& id) const {
    const auto index = bucket_index(local_id_, id);
    return index ? buckets_[*index].size() : 0U;
}

} // namespace overlay
