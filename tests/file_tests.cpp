#include "file_transfer.hpp"
#include <iostream>
#include <random>

using namespace overlay;
namespace fs = std::filesystem;

template<class F> void reject(F action) {
    try { action(); } catch (const ProtocolError&) { return; }
    throw std::runtime_error("invalid file operation accepted");
}

int main() {
    const auto root=fs::temp_directory_path()/("overlay-file-"+std::to_string(std::random_device{}()));
    if (!fs::create_directory(root)) return 1;
    try {
        const auto src=root/"data.bin";
        std::ofstream(src,std::ios::binary) << std::string(50000,'A');
        std::vector<std::string> frames;
        auto collect=[&](const auto& frame){frames.push_back(frame);};
        const auto id=std::string(36,'a');
        reject([&]{files::transmit(src,id,100,collect);});
        files::transmit(src,id,50000,collect);
        if (frames.size()!=2) throw std::runtime_error("bad chunking");
        files::Receiver receiver(1);
        auto accept=[&](const std::string& data){receiver.accept(data,"owner",root,50000);};
        auto unsafe=frames[0];
        unsafe.replace(unsafe.find("data.bin"),8,"../x.bin");
        reject([&]{accept(unsafe);});
        reject([&]{accept(frames[1]);});
        accept(frames[0]);
        reject([&]{accept(frames[0]);});
        auto damaged=frames[1];
        damaged.back()='B';
        reject([&]{accept(damaged);});
        accept(frames[0]);
        std::this_thread::sleep_for(std::chrono::milliseconds(2300));
        reject([&]{accept(frames[1]);});
        if (fs::exists(root/"received")) throw std::runtime_error("partial file saved");
        accept(frames[0]);
        accept(frames[1]);
        if (fs::file_size(root/"received"/("owner-"+id+"-data.bin"))!=50000)
            throw std::runtime_error("wrong output size");
        std::cout << "file checks passed\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        fs::remove_all(root);
        return 1;
    }
    fs::remove_all(root);
}
