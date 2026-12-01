#pragma once

#include "routing.hpp"
#include "protocol.hpp"
#include "records.hpp"

#include <cstddef>
#include <optional>
#include <vector>

namespace overlay {

struct FindNodeRequest {
    NodeId target{};
    std::optional<Contact> requester;
};

Bytes encode_find_node_request(const FindNodeRequest& request);
FindNodeRequest decode_find_node_request(const Bytes& payload);
Bytes encode_find_node_response(const std::vector<Contact>& contacts);
std::vector<Contact> decode_find_node_response(const Bytes& payload,
                                               std::size_t maximum_contacts = 4);

Bytes encode_store_request(const NodeRecord& record);
NodeRecord decode_store_request(const Bytes& payload);
Bytes encode_store_response(RecordStore::StoreStatus status);
RecordStore::StoreStatus decode_store_response(const Bytes& payload);

struct FindValueRequest {
    NodeId key{};
    Contact requester;
};

struct FindValueResponse {
    std::optional<NodeRecord> record;
    std::vector<Contact> contacts;
};

Bytes encode_find_value_request(const FindValueRequest& request);
FindValueRequest decode_find_value_request(const Bytes& payload);
Bytes encode_find_value_response(const FindValueResponse& response);
FindValueResponse decode_find_value_response(const Bytes& payload,
                                             std::size_t maximum_contacts = 4);

} // namespace overlay
