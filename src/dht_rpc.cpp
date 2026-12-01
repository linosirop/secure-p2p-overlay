#include "dht_rpc.hpp"

#include <nlohmann/json.hpp>

#include <stdexcept>

namespace overlay {
namespace {

using Json = nlohmann::json;

Json to_json(const Contact& contact) {
    if (contact.host.empty() || contact.host.size() > 255 || contact.port == 0 ||
        Identity::id_from_public_key(contact.public_key) != contact.id) {
        throw ProtocolError("invalid contact identity or endpoint");
    }
    return Json{{"id", node_id_hex(contact.id)}, {"key", contact.public_key},
                {"host", contact.host}, {"port", contact.port}};
}

Contact contact_from_json(const Json& value) {
    if (!value.is_object() || value.size() != 4 ||
        !value.contains("id") || !value.contains("key") ||
        !value.contains("host") || !value.contains("port") ||
        !value["id"].is_string() || !value["key"].is_array() ||
        !value["host"].is_string() || !value["port"].is_number_unsigned()) {
        throw ProtocolError("invalid contact encoding");
    }
    Contact result;
    try {
        result.id = node_id_from_hex(value["id"].get<std::string>());
        result.public_key = value["key"].get<PublicKey>();
        result.host = value["host"].get<std::string>();
        const auto port = value["port"].get<std::uint32_t>();
        if (port == 0 || port > 65535 || result.host.empty() || result.host.size() > 255 ||
            Identity::id_from_public_key(result.public_key) != result.id) {
            throw ProtocolError("contact identity or endpoint is invalid");
        }
        result.port = static_cast<std::uint16_t>(port);
    } catch (const ProtocolError&) {
        throw;
    } catch (const std::exception&) {
        throw ProtocolError("invalid contact encoding");
    }
    return result;
}

Bytes dump(const Json& value) {
    const auto text = value.dump();
    if (text.size() > max_frame_payload) {
        throw ProtocolError("DHT RPC payload exceeds frame limit");
    }
    return Bytes(text.begin(), text.end());
}

Json parse(const Bytes& payload) {
    try {
        return Json::parse(payload.begin(), payload.end());
    } catch (const std::exception&) {
        throw ProtocolError("invalid DHT RPC JSON");
    }
}

} // namespace

Bytes encode_find_node_request(const FindNodeRequest& request) {
    Json value{{"target", node_id_hex(request.target)}};
    if (request.requester) value["requester"] = to_json(*request.requester);
    return dump(value);
}

FindNodeRequest decode_find_node_request(const Bytes& payload) {
    const auto value = parse(payload);
    if (!value.is_object() || (value.size() != 1 && value.size() != 2) || !value.contains("target") ||
        !value["target"].is_string()) {
        throw ProtocolError("invalid FIND_NODE request");
    }
    try {
        FindNodeRequest request{node_id_from_hex(value["target"].get<std::string>()), std::nullopt};
        if (value.contains("requester")) request.requester = contact_from_json(value["requester"]);
        return request;
    } catch (const std::exception&) {
        throw ProtocolError("invalid FIND_NODE target");
    }
}

Bytes encode_find_node_response(const std::vector<Contact>& contacts) {
    if (contacts.size() > 4) {
        throw ProtocolError("FIND_NODE response exceeds k-bucket result limit");
    }
    Json list = Json::array();
    for (const auto& contact : contacts) list.push_back(to_json(contact));
    return dump(Json{{"contacts", std::move(list)}});
}

std::vector<Contact> decode_find_node_response(const Bytes& payload,
                                               std::size_t maximum_contacts) {
    const auto value = parse(payload);
    if (!value.is_object() || value.size() != 1 || !value.contains("contacts") ||
        !value["contacts"].is_array() || value["contacts"].size() > maximum_contacts ||
        value["contacts"].size() > 4) {
        throw ProtocolError("invalid FIND_NODE response size");
    }
    std::vector<Contact> result;
    result.reserve(value["contacts"].size());
    for (const auto& item : value["contacts"]) result.push_back(contact_from_json(item));
    return result;
}

Bytes encode_store_request(const NodeRecord& record) {
    return encode_node_record(record);
}

NodeRecord decode_store_request(const Bytes& payload) {
    return decode_node_record(payload);
}

Bytes encode_store_response(RecordStore::StoreStatus status) {
    const char* text = "invalid";
    if (status == RecordStore::StoreStatus::stored) text = "stored";
    else if (status == RecordStore::StoreStatus::refreshed) text = "refreshed";
    else if (status == RecordStore::StoreStatus::stale_version) text = "stale_version";
    return dump(Json{{"status", text}});
}

RecordStore::StoreStatus decode_store_response(const Bytes& payload) {
    const auto value = parse(payload);
    if (!value.is_object() || value.size() != 1 || !value.contains("status") ||
        !value["status"].is_string()) throw ProtocolError("invalid STORE response");
    const auto status = value["status"].get<std::string>();
    if (status == "stored") return RecordStore::StoreStatus::stored;
    if (status == "refreshed") return RecordStore::StoreStatus::refreshed;
    if (status == "stale_version") return RecordStore::StoreStatus::stale_version;
    if (status == "invalid") return RecordStore::StoreStatus::invalid_record;
    throw ProtocolError("unknown STORE status");
}

Bytes encode_find_value_request(const FindValueRequest& request) {
    return dump(Json{{"key", node_id_hex(request.key)}, {"requester", to_json(request.requester)}});
}

FindValueRequest decode_find_value_request(const Bytes& payload) {
    const auto value = parse(payload);
    if (!value.is_object() || value.size() != 2 || !value.contains("key") ||
        !value["key"].is_string() || !value.contains("requester")) {
        throw ProtocolError("invalid FIND_VALUE request");
    }
    try {
        return {node_id_from_hex(value["key"].get<std::string>()),
                contact_from_json(value["requester"])};
    } catch (const std::exception&) {
        throw ProtocolError("invalid FIND_VALUE key or requester");
    }
}

Bytes encode_find_value_response(const FindValueResponse& response) {
    if (response.record && !response.contacts.empty()) {
        throw ProtocolError("FIND_VALUE response cannot contain both a record and contacts");
    }
    if (response.record) {
        const auto bytes = encode_node_record(*response.record);
        const std::string text(bytes.begin(), bytes.end());
        return dump(Json{{"record", Json::parse(text)}});
    }
    if (response.contacts.size() > 4) throw ProtocolError("FIND_VALUE response exceeds k limit");
    Json contacts = Json::array();
    for (const auto& contact : response.contacts) contacts.push_back(to_json(contact));
    return dump(Json{{"contacts", std::move(contacts)}});
}

FindValueResponse decode_find_value_response(const Bytes& payload, std::size_t maximum_contacts) {
    const auto value = parse(payload);
    if (!value.is_object() || value.size() != 1) throw ProtocolError("invalid FIND_VALUE response");
    if (value.contains("record")) {
        const auto text = value["record"].dump();
        const Bytes raw(text.begin(), text.end());
        return {decode_node_record(raw), {}};
    }
    if (!value.contains("contacts") || !value["contacts"].is_array() ||
        value["contacts"].size() > maximum_contacts || value["contacts"].size() > 4) {
        throw ProtocolError("invalid FIND_VALUE contacts");
    }
    FindValueResponse response;
    response.contacts.reserve(value["contacts"].size());
    for (const auto& item : value["contacts"]) response.contacts.push_back(contact_from_json(item));
    return response;
}

} // namespace overlay
