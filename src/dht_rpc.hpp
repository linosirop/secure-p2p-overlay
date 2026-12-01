#pragma once

#include "routing.hpp"
#include "protocol.hpp"

#include <cstddef>
#include <vector>

namespace overlay {

struct FindNodeRequest {
    NodeId target{};
};

Bytes encode_find_node_request(const FindNodeRequest& request);
FindNodeRequest decode_find_node_request(const Bytes& payload);
Bytes encode_find_node_response(const std::vector<Contact>& contacts);
std::vector<Contact> decode_find_node_response(const Bytes& payload,
                                               std::size_t maximum_contacts = 4);

} // namespace overlay
