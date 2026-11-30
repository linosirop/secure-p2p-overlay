#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace overlay {

constexpr std::size_t header_size = 24;
constexpr std::uint32_t max_frame_payload = 65'536;
constexpr std::uint16_t response_flag = 1;

using Bytes = std::vector<std::uint8_t>;
using RequestId = std::array<std::uint8_t, 16>;
using ReadSome = std::function<std::size_t(std::span<std::uint8_t>)>;

enum class Kind : std::uint8_t { ping = 1, pong = 2 };

class ProtocolError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct Frame {
    Kind kind;
    RequestId id;
    Bytes payload;
    std::uint16_t flags = 0;

    bool operator==(const Frame&) const = default;
};

Bytes encode(const Frame& frame, std::uint8_t version, std::uint32_t limit);
std::optional<Frame> read_frame(const ReadSome& read, std::uint8_t version, std::uint32_t limit);
Bytes encode_text(const std::string& text);
std::string decode_text(const Bytes& payload);
void verify_reply(const Frame& request, const std::optional<Frame>& reply);

} // namespace overlay
