#include "routing.hpp"

#include <iostream>
#include <stdexcept>

using namespace overlay;

namespace {
void check(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

Contact contact(std::uint8_t first_byte, const char* host) {
    Contact result;
    result.id[0] = first_byte;
    result.public_key = {first_byte};
    result.host = host;
    result.port = 19001;
    return result;
}
}

int main() {
    try {
        NodeId local{};
        RoutingTable table(local, 2);
        const auto first = contact(0x80, "first");
        const auto second = contact(0x81, "second");
        const auto third = contact(0x82, "third");
        const auto fourth = contact(0x83, "fourth");

        check(table.insert(contact(0, "self")).status == InsertStatus::ignored_self,
              "local node was inserted");
        check(table.insert(first).status == InsertStatus::inserted, "first contact not inserted");
        check(table.insert(second).status == InsertStatus::inserted, "second contact not inserted");
        check(table.size() == 2, "wrong initial table size");

        const auto alive = table.insert(third, [](const Contact&) { return true; });
        check(alive.status == InsertStatus::rejected_full, "live LRU contact was evicted");
        check(alive.probed && alive.probed->id == first.id, "oldest contact was not probed");
        check(table.contacts().front().id == second.id, "live LRU contact was not refreshed");

        const auto dead = table.insert(fourth, [](const Contact&) { return false; });
        check(dead.status == InsertStatus::replaced_unresponsive,
              "unresponsive LRU contact was not replaced");
        check(dead.probed && dead.probed->id == second.id, "replacement probed wrong contact");
        check(table.size() == 2, "replacement changed table size");
        const auto snapshot = table.bucket_snapshot();
        check(snapshot.size() == RoutingTable::bucket_count, "bucket snapshot has wrong size");
        check(snapshot[255].size() == 2, "bucket snapshot lost contacts");
        check(table.remove(fourth.id), "replacement contact could not be removed");
        check(!table.remove(fourth.id), "unknown contact was removed twice");

        RoutingTable ordering(local, 4);
        ordering.insert(contact(0x80, "far"));
        ordering.insert(contact(0x81, "near"));
        const auto nearest = ordering.closest(NodeId{}, 2);
        check(nearest.size() == 2, "closest returned wrong number of contacts");
        check(nearest[0].id[0] == 0x80, "closest contacts are not XOR sorted");
        check(ordering.insert(contact(0x81, "updated")).status == InsertStatus::refreshed,
              "duplicate contact was not refreshed");
        check(ordering.size() == 2, "duplicate contact increased table size");
        std::cout << "Routing table tests passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
