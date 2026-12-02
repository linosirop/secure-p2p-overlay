#include "protocol.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>

namespace overlay {
namespace {

std::size_t read_exact(const ReadSome& read, std::span<std::uint8_t> buffer) {
    std::size_t offset = 0;
    while (offset < buffer.size()) {
        const auto count = read(buffer.subspan(offset));
        if (count == 0) {
            break;
        }
        offset += count;
    }
    return offset;
}

} // namespace

Bytes encode(const Frame& frame, std::uint8_t version, std::uint32_t limit) {
    if (frame.payload.size() > limit || frame.payload.size() > max_frame_payload) {
        throw ProtocolError("payload exceeds limit");
    }
    const auto length = static_cast<std::uint32_t>(frame.payload.size());
    Bytes result(header_size + length);
    result[0] = version;
    result[1] = static_cast<std::uint8_t>(frame.kind);
    result[2] = static_cast<std::uint8_t>(frame.flags >> 8);
    result[3] = static_cast<std::uint8_t>(frame.flags);
    std::copy(frame.id.begin(), frame.id.end(), result.begin() + 4);
    for (int byte = 0; byte < 4; ++byte) {
        result[20 + byte] = static_cast<std::uint8_t>(length >> (24 - 8 * byte));
    }
    std::copy(frame.payload.begin(), frame.payload.end(), result.begin() + header_size);
    return result;
}

std::optional<Frame> read_frame(const ReadSome& read, std::uint8_t version, std::uint32_t limit) {
    std::array<std::uint8_t, header_size> header{};
    const auto count = read_exact(read, header);
    if (count == 0) {
        return std::nullopt;
    }
    if (count != header.size()) {
        throw ProtocolError("incomplete header");
    }
    if (header[0] != version) {
        throw ProtocolError("unknown version");
    }
    const auto kind = static_cast<Kind>(header[1]);
    if (!((kind >= Kind::ping && kind <= Kind::handshake_response) ||
          kind == Kind::tunnel_close_ok || kind == Kind::error)) {
        throw ProtocolError("unknown message type");
    }
    std::uint32_t length = 0;
    for (const auto byte : std::span{header}.subspan<20>()) {
        length = (length << 8) | byte;
    }
    if (length > limit || length > max_frame_payload) {
        throw ProtocolError("payload exceeds limit");
    }
    Frame frame{kind, {}, Bytes(length), static_cast<std::uint16_t>((header[2] << 8) | header[3])};
    std::copy_n(header.begin() + 4, frame.id.size(), frame.id.begin());
    if (read_exact(read, frame.payload) != length) {
        throw ProtocolError("incomplete payload");
    }
    return frame;
}

Bytes encode_text(const std::string& text) {
    const auto json = nlohmann::json{{"text", text}}.dump();
    return Bytes(json.begin(), json.end());
}

std::string decode_text(const Bytes& payload) {
    // На этом этапе схема плоская. Проверяем структуру по SAX, без построения дерева.
    struct TextObject : nlohmann::json_sax<nlohmann::json> {
        enum class State { start, key, value, end, done };
        State state = State::start;
        std::string text;

        bool null() override { return false; }
        bool boolean(bool) override { return false; }
        bool number_integer(number_integer_t) override { return false; }
        bool number_unsigned(number_unsigned_t) override { return false; }
        bool number_float(number_float_t, const string_t&) override { return false; }
        bool binary(binary_t&) override { return false; }
        bool start_array(std::size_t) override { return false; }
        bool end_array() override { return false; }
        bool parse_error(std::size_t, const std::string&, const nlohmann::detail::exception&) override {
            return false;
        }
        bool start_object(std::size_t) override {
            if (state != State::start) {
                return false;
            }
            state = State::key;
            return true;
        }
        bool key(string_t& value) override {
            if (state != State::key || value != "text") {
                return false;
            }
            state = State::value;
            return true;
        }
        bool string(string_t& value) override {
            if (state != State::value) {
                return false;
            }
            text = std::move(value);
            state = State::end;
            return true;
        }
        bool end_object() override {
            if (state != State::end) {
                return false;
            }
            state = State::done;
            return true;
        }
    } parser;

    if (!nlohmann::json::sax_parse(payload, &parser)) {
        throw ProtocolError("invalid JSON payload: expected one string field text");
    }
    return std::move(parser.text);
}

void verify_reply(const Frame& request, const std::optional<Frame>& reply) {
    if (!reply || reply->kind != Kind::pong || reply->flags != response_flag) {
        throw ProtocolError("expected PONG");
    }
    if (reply->id != request.id) {
        throw ProtocolError("response request_id mismatch");
    }
    if (decode_text(reply->payload) != decode_text(request.payload)) {
        throw ProtocolError("response text mismatch");
    }
}

} // namespace overlay
