#pragma once
#include "tunnel.hpp"
#include <openssl/evp.h>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <thread>

namespace overlay {
namespace files {
using Json = nlohmann::json;
constexpr std::size_t chunk = 48 * 1024;
constexpr std::string_view magic{"\0FILE1", 6};

inline std::string digest(const Bytes& data) {
    NodeId result{};
    unsigned size = 0;
    if (!EVP_Digest(data.data(), data.size(), result.data(), &size, EVP_sha256(), nullptr)
        || size != result.size()) throw ProtocolError("SHA-256 failed");
    return node_id_hex(result);
}

inline bool safe(const std::string& name) {
    return !name.empty() && name.size() <= 100 && name.front() != '.' &&
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == std::string::npos;
}

template<class Send>
void transmit(const std::filesystem::path& path, const std::string& id, std::size_t limit, Send send) {
    auto name = path.filename().string();
    if (!safe(name) || !std::filesystem::is_regular_file(path))
        throw ProtocolError("expected safe regular file");
    auto size = std::filesystem::file_size(path);
    if (!size || size > limit) throw ProtocolError("file size outside limits");
    std::ifstream in(path, std::ios::binary);
    Bytes data(size);
    if (!in.read(reinterpret_cast<char*>(data.data()), size)) throw ProtocolError("file read failed");
    const auto count = (size + chunk - 1) / chunk;
    Json meta{{"name",name},{"id",id},{"sha256",digest(data)},{"size",size},{"count",count}};
    for (std::size_t i = 0; i < count; ++i) {
        meta["index"] = i;
        auto frame = std::string(magic) + meta.dump() + "\n";
        frame.append(reinterpret_cast<const char*>(data.data()+i*chunk),
                     std::min<std::size_t>(chunk, size-i*chunk));
        send(frame);
    }
}

class Receiver {
    using Clock = std::chrono::steady_clock;
    struct Pending {
        Json meta;
        Bytes data;
        std::size_t next = 0;
        Clock::time_point last = Clock::now();
    };
    std::map<std::string, Pending> pending;
    std::mutex mutex;
    std::jthread timer;
public:
    explicit Receiver(int seconds) : timer([this,seconds](std::stop_token stop) {
        while (!stop.stop_requested()) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            std::lock_guard lock(mutex);
            std::erase_if(pending, [&](const auto& entry) {
                return Clock::now() - entry.second.last >= std::chrono::seconds(seconds);
            });
        }
    }) {}

    void accept(const std::string& input, const std::string& owner,
                const std::filesystem::path& base, std::size_t limit) {
        auto sep = input.find('\n',magic.size());
        if (!input.starts_with(magic) || sep > 1024) throw ProtocolError("bad file header");
        auto meta = Json::parse(input.substr(magic.size(),sep-magic.size()));
        auto name = meta.at("name").get<std::string>();
        auto id = meta.at("id").get<std::string>();
        for (auto k : {"size","index","count"})
            if (!meta.at(k).is_number_unsigned()) throw ProtocolError("bad unsigned field");
        auto size = meta.at("size").get<std::size_t>();
        auto index = meta.at("index").get<std::size_t>();
        auto count = meta.at("count").get<std::size_t>();
        if (!safe(name) || !safe(id) || id.size()!=36 || size == 0 || size > limit ||
            count != (size+chunk-1)/chunk || index >= count ||
            input.size()-sep-1 != std::min(chunk,size-index*chunk))
            throw ProtocolError("invalid file block");
        const auto key = owner + "-" + id;
        meta.erase("index");
        std::lock_guard lock(mutex);
        if (!pending.contains(key)) {
            if (index || pending.size() >= 8) throw ProtocolError("unexpected transfer");
            pending[key].meta = meta;
        }
        auto& item = pending.at(key);
        if (item.meta != meta || item.next != index) throw ProtocolError("duplicate or unordered block");
        item.data.insert(item.data.end(),input.begin()+sep+1,input.end());
        item.last = Clock::now();
        if (++item.next != count) return;
        auto data = std::move(item.data);
        pending.erase(key);
        if (data.size()!=size || digest(data)!=meta.at("sha256").get<std::string>()) throw ProtocolError("file digest mismatch");
        auto dir = base/"received";
        std::filesystem::create_directories(dir);
        if (std::filesystem::is_symlink(dir)) throw ProtocolError("unsafe destination");
        auto dest = dir/(key+"-"+name);
        if (std::filesystem::exists(std::filesystem::symlink_status(dest))) throw ProtocolError("file exists");
        std::ofstream out(dest,std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()), data.size());
        out.close();
        if (out.fail()) {
            std::filesystem::remove(dest);
            throw ProtocolError("write failed");
        }
    }
};
}
}
