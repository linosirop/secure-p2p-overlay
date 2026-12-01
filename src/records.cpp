#include "records.hpp"

#include <boost/asio/ip/address.hpp>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <memory>
#include <stdexcept>

namespace overlay {
namespace {

using Json = nlohmann::json;

std::uint64_t unix_seconds() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

NodeId sha256(std::span<const std::uint8_t> bytes) {
    NodeId result{};
    unsigned int length = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), result.data(), &length, EVP_sha256(), nullptr) != 1 ||
        length != result.size()) {
        throw std::runtime_error("SHA-256 failed");
    }
    return result;
}

Json signed_json(const NodeRecord& record) {
    Json addresses = Json::array();
    for (const auto& address : record.addresses) {
        addresses.push_back(Json{{"ip", address.ip}, {"port", address.port}});
    }
    Json value{{"node_id", node_id_hex(record.node_id)},
               {"identity_public_key", record.identity_public_key},
               {"addresses", std::move(addresses)},
               {"sequence_number", record.sequence_number},
               {"issued_at", record.issued_at}, {"expires_at", record.expires_at}};
    if (record.alias) value["alias"] = *record.alias;
    return value;
}

bool valid_alias(std::string_view alias) {
    return !alias.empty() && alias.size() <= 64 &&
        std::all_of(alias.begin(), alias.end(), [](unsigned char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
        });
}

bool valid_addresses(const std::vector<RecordAddress>& addresses) {
    if (addresses.empty() || addresses.size() > 8) return false;
    for (const auto& endpoint : addresses) {
        if (endpoint.port == 0) return false;
        try {
            if (boost::asio::ip::make_address(endpoint.ip).is_unspecified()) return false;
        } catch (const std::exception&) {
            return false;
        }
    }
    return true;
}

void prune_expired(std::map<NodeId, NodeRecord>& records, std::uint64_t now) {
    std::erase_if(records, [now](const auto& item) { return item.second.expires_at <= now; });
}

} // namespace

NodeId NodeRecord::key() const {
    std::string prefix;
    std::vector<std::uint8_t> material;
    if (alias) {
        if (!valid_alias(*alias)) throw ProtocolError("invalid alias");
        prefix = "alias:" + *alias;
        material.assign(prefix.begin(), prefix.end());
    } else {
        constexpr std::string_view prefix_text = "node:";
        material.insert(material.end(), prefix_text.begin(), prefix_text.end());
        material.insert(material.end(), node_id.begin(), node_id.end());
    }
    return sha256(material);
}

Bytes NodeRecord::signed_bytes() const {
    const auto text = signed_json(*this).dump();
    if (text.size() > max_frame_payload) throw ProtocolError("record exceeds frame limit");
    return Bytes(text.begin(), text.end());
}

NodeRecord make_node_record(const Identity& identity, std::vector<RecordAddress> addresses,
                            std::uint64_t sequence_number, std::chrono::seconds ttl,
                            std::optional<std::string> alias) {
    if (ttl < std::chrono::seconds{120} || ttl > std::chrono::seconds{300} ||
        !valid_addresses(addresses) || (alias && !valid_alias(*alias))) {
        throw ProtocolError("invalid NodeRecord fields or TTL");
    }
    NodeRecord record{identity.node_id(), identity.public_key(), std::move(addresses),
                      sequence_number, unix_seconds(), 0, std::move(alias), {}};
    record.expires_at = record.issued_at + static_cast<std::uint64_t>(ttl.count());
    const auto message = record.signed_bytes();
    record.signature = identity.sign(message);
    return record;
}

bool verify_node_record(const NodeRecord& record, std::uint64_t now_seconds) {
    if (record.identity_public_key.empty() ||
        Identity::id_from_public_key(record.identity_public_key) != record.node_id ||
        !valid_addresses(record.addresses) ||
        (record.alias && !valid_alias(*record.alias)) ||
        record.issued_at > now_seconds + 30 || record.expires_at <= now_seconds ||
        record.expires_at <= record.issued_at ||
        record.expires_at - record.issued_at < 120 ||
        record.expires_at - record.issued_at > 300) {
        return false;
    }
    try {
        const auto message = record.signed_bytes();
        return Identity::verify_signature(record.identity_public_key, message, record.signature);
    } catch (const std::exception&) {
        return false;
    }
}

Bytes encode_node_record(const NodeRecord& record) {
    auto value = signed_json(record);
    value["signature"] = record.signature;
    const auto text = value.dump();
    if (text.size() > max_frame_payload) throw ProtocolError("record exceeds frame limit");
    return Bytes(text.begin(), text.end());
}

NodeRecord decode_node_record(const Bytes& payload) {
    try {
        const auto value = Json::parse(payload.begin(), payload.end());
        if (!value.is_object() || value.size() < 7 || value.size() > 8 ||
            !value.contains("node_id") || !value["node_id"].is_string() ||
            !value.contains("identity_public_key") || !value["identity_public_key"].is_array() ||
            !value.contains("addresses") || !value["addresses"].is_array() ||
            !value.contains("sequence_number") || !value["sequence_number"].is_number_unsigned() ||
            !value.contains("issued_at") || !value["issued_at"].is_number_unsigned() ||
            !value.contains("expires_at") || !value["expires_at"].is_number_unsigned() ||
            !value.contains("signature") || !value["signature"].is_array() ||
            (value.contains("alias") && !value["alias"].is_string())) {
            throw ProtocolError("invalid NodeRecord encoding");
        }
        NodeRecord record;
        record.node_id = node_id_from_hex(value["node_id"].get<std::string>());
        record.identity_public_key = value["identity_public_key"].get<PublicKey>();
        for (const auto& address : value["addresses"]) {
            if (!address.is_object() || address.size() != 2 || !address.contains("ip") ||
                !address["ip"].is_string() || !address.contains("port") ||
                !address["port"].is_number_unsigned()) {
                throw ProtocolError("invalid NodeRecord address");
            }
            const auto port = address["port"].get<std::uint32_t>();
            if (port == 0 || port > 65535) throw ProtocolError("invalid NodeRecord port");
            record.addresses.push_back({address["ip"].get<std::string>(),
                                        static_cast<std::uint16_t>(port)});
        }
        record.sequence_number = value["sequence_number"].get<std::uint64_t>();
        record.issued_at = value["issued_at"].get<std::uint64_t>();
        record.expires_at = value["expires_at"].get<std::uint64_t>();
        if (value.contains("alias")) record.alias = value["alias"].get<std::string>();
        record.signature = value["signature"].get<Signature>();
        return record;
    } catch (const ProtocolError&) {
        throw;
    } catch (const std::exception&) {
        throw ProtocolError("invalid NodeRecord encoding");
    }
}

RecordStore::StoreStatus RecordStore::store(const NodeRecord& record, std::uint64_t now_seconds) {
    if (!verify_node_record(record, now_seconds)) return StoreStatus::invalid_record;
    std::lock_guard lock(mutex_);
    prune_expired(records_, now_seconds);
    const auto key = record.key();
    const auto existing = records_.find(key);
    if (existing != records_.end()) {
        if (record.sequence_number < existing->second.sequence_number) return StoreStatus::stale_version;
        if (record.sequence_number == existing->second.sequence_number) {
            return record == existing->second ? StoreStatus::refreshed : StoreStatus::stale_version;
        }
    }
    records_[key] = record;
    return StoreStatus::stored;
}

std::optional<NodeRecord> RecordStore::find(const NodeId& key, std::uint64_t now_seconds) {
    std::lock_guard lock(mutex_);
    prune_expired(records_, now_seconds);
    const auto found = records_.find(key);
    return found == records_.end() ? std::nullopt : std::optional<NodeRecord>{found->second};
}

std::size_t RecordStore::size(std::uint64_t now_seconds) {
    std::lock_guard lock(mutex_);
    prune_expired(records_, now_seconds);
    return records_.size();
}

} // namespace overlay
