cmake_minimum_required(VERSION 3.20)
project(secure_p2p_overlay LANGUAGES CXX)

find_package(Boost 1.74 REQUIRED)
find_package(nlohmann_json 3.11 REQUIRED)
find_package(Threads REQUIRED)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)

add_library(overlay
    src/protocol.cpp
    src/transport.cpp
    src/identity.cpp
    src/routing.cpp
    src/dht_rpc.cpp
    src/records.cpp
    src/security.cpp
    src/tunnel.cpp
)
target_compile_features(overlay PUBLIC cxx_std_20)
target_include_directories(overlay PUBLIC src)
target_link_libraries(overlay PUBLIC
    Boost::boost
    nlohmann_json::nlohmann_json
    Threads::Threads
    OpenSSL::Crypto
)
if(WIN32)
    target_link_libraries(overlay PUBLIC ws2_32)
endif()

add_executable(overlay_node src/node.cpp)
target_link_libraries(overlay_node PRIVATE overlay)

include(CTest)
if(BUILD_TESTING)
    add_executable(protocol_tests tests/protocol_tests.cpp)
    target_link_libraries(protocol_tests PRIVATE overlay)
    add_test(NAME protocol COMMAND protocol_tests)
    add_executable(distance_tests tests/distance_tests.cpp)
    target_link_libraries(distance_tests PRIVATE overlay)
    add_test(NAME xor_distance COMMAND distance_tests)
    add_executable(routing_tests tests/routing_tests.cpp)
    target_link_libraries(routing_tests PRIVATE overlay)
    add_test(NAME routing COMMAND routing_tests)
    add_executable(identity_tests tests/identity_tests.cpp)
    target_link_libraries(identity_tests PRIVATE overlay)
    add_test(NAME identity_restart COMMAND identity_tests)
    add_executable(dht_rpc_tests tests/dht_rpc_tests.cpp)
    target_link_libraries(dht_rpc_tests PRIVATE overlay)
    add_test(NAME dht_rpc_codecs COMMAND dht_rpc_tests)
    add_executable(records_tests tests/records_tests.cpp)
    target_link_libraries(records_tests PRIVATE overlay)
    add_test(NAME signed_records COMMAND records_tests)
    add_executable(security_tests tests/security_tests.cpp)
    target_link_libraries(security_tests PRIVATE overlay)
    add_test(NAME aead_handshake_replay COMMAND security_tests)
    add_executable(file_tests tests/file_tests.cpp)
    target_link_libraries(file_tests PRIVATE overlay)
    add_test(NAME file_integrity_limits_timeout COMMAND file_tests)
    add_executable(tunnel_tests tests/tunnel_tests.cpp)
    target_link_libraries(tunnel_tests PRIVATE overlay)
    add_test(NAME tunnel_route_lifecycle COMMAND tunnel_tests)
    add_test(NAME tcp_demo COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/scripts/demo.sh"
             "$<TARGET_FILE:overlay_node>" "$<TARGET_FILE:protocol_tests>")
    set_tests_properties(tcp_demo PROPERTIES TIMEOUT 15)
    add_test(NAME dht_demo COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/scripts/dht_demo.sh"
             "$<TARGET_FILE:overlay_node>")
    set_tests_properties(dht_demo PROPERTIES TIMEOUT 60)
    add_test(NAME dht_candidate_failure_demo
             COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/scripts/dht_candidate_failure_demo.sh"
             "$<TARGET_FILE:overlay_node>")
    set_tests_properties(dht_candidate_failure_demo PROPERTIES TIMEOUT 60)
    add_test(NAME tunnel_build_demo COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/scripts/tunnel_demo.sh"
             "$<TARGET_FILE:overlay_node>")
    set_tests_properties(tunnel_build_demo PROPERTIES TIMEOUT 45)
endif()

add_executable(compare_formats EXCLUDE_FROM_ALL scripts/compare_formats.cpp)
target_link_libraries(compare_formats PRIVATE nlohmann_json::nlohmann_json)
