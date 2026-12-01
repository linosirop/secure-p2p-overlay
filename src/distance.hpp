#pragma once

#include <array>
#include <bit>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace overlay {

using NodeId = std::array<std::uint8_t, 32>;

inline NodeId xor_distance(const NodeId& left, const NodeId& right) {
    NodeId result{};
    for (std::size_t i = 0; i < result.size(); ++i) {
        result[i] = static_cast<std::uint8_t>(left[i] ^ right[i]);
    }
    return result;
}

inline std::optional<std::size_t> bucket_index(const NodeId& local, const NodeId& remote) {
    const auto distance = xor_distance(local, remote);
    for (std::size_t i = 0; i < distance.size(); ++i) {
        if (distance[i] != 0) {
            const auto leading_zero_bits =
                std::countl_zero(static_cast<unsigned int>(distance[i])) - 24U;
            const auto bit_from_right = 7U - leading_zero_bits;
            return (distance.size() - 1U - i) * 8U + bit_from_right;
        }
    }
    return std::nullopt;
}

inline bool closer_to(const NodeId& target, const NodeId& left, const NodeId& right) {
    return xor_distance(left, target) < xor_distance(right, target);
}

inline std::string node_id_hex(const NodeId& id) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(id.size() * 2U);
    for (const auto byte : id) {
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

inline NodeId node_id_from_hex(std::string_view text) {
    if (text.size() != 64U) {
        throw std::invalid_argument("NodeID must contain 64 hexadecimal characters");
    }
    const auto nibble = [](char value) -> std::uint8_t {
        if (value >= '0' && value <= '9') {
            return static_cast<std::uint8_t>(value - '0');
        }
        if (value >= 'a' && value <= 'f') {
            return static_cast<std::uint8_t>(value - 'a' + 10);
        }
        if (value >= 'A' && value <= 'F') {
            return static_cast<std::uint8_t>(value - 'A' + 10);
        }
        throw std::invalid_argument("NodeID contains a non-hexadecimal character");
    };

    NodeId result{};
    for (std::size_t i = 0; i < result.size(); ++i) {
        result[i] = static_cast<std::uint8_t>((nibble(text[i * 2U]) << 4U) |
                                               nibble(text[i * 2U + 1U]));
    }
    return result;
}

} // namespace overlay
