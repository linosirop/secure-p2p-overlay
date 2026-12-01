#include "distance.hpp"

#include <iostream>
#include <stdexcept>

using namespace overlay;

namespace {
void check(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}
}

int main() {
    try {
        NodeId zero{};
        NodeId most_significant{};
        most_significant[0] = 0x80;
        NodeId least_significant{};
        least_significant[31] = 0x01;

        check(bucket_index(zero, zero) == std::nullopt, "self distance has no bucket");
        check(bucket_index(zero, most_significant) == 255, "MSB must map to bucket 255");
        check(bucket_index(zero, least_significant) == 0, "LSB must map to bucket 0");
        check(closer_to(zero, least_significant, most_significant),
              "XOR distances must compare as unsigned big-endian values");

        NodeId sample{};
        sample[0] = 0x01;
        sample[31] = 0xff;
        check(node_id_from_hex(node_id_hex(sample)) == sample, "NodeID hex round trip failed");

        bool rejected = false;
        try {
            (void)node_id_from_hex("xyz");
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        check(rejected, "invalid NodeID hex was accepted");
        std::cout << "XOR distance tests passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
