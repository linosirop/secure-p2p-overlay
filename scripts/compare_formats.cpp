#include <iostream>
#include <nlohmann/json.hpp>

int main() {
    const nlohmann::json payload = {{"text", "Проверка TCP"}};
    const auto json = payload.dump();
    const auto msgpack = nlohmann::json::to_msgpack(payload);
    if (nlohmann::json::parse(json) != payload ||
        nlohmann::json::from_msgpack(msgpack) != payload) {
        return 1;
    }
    std::cout << "JSON: " << json.size() << " bytes\n"
              << "MessagePack: " << msgpack.size() << " bytes\n";
}
