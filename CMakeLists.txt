cmake_minimum_required(VERSION 3.20)
project(secure_p2p_overlay LANGUAGES CXX)

find_package(Boost 1.74 REQUIRED)
find_package(nlohmann_json 3.11 REQUIRED)
find_package(Threads REQUIRED)

add_library(overlay src/protocol.cpp src/transport.cpp)
target_compile_features(overlay PUBLIC cxx_std_20)
target_include_directories(overlay PUBLIC src)
target_link_libraries(overlay PUBLIC Boost::boost nlohmann_json::nlohmann_json Threads::Threads)

add_executable(overlay_node src/node.cpp)
target_link_libraries(overlay_node PRIVATE overlay)

include(CTest)
if(BUILD_TESTING)
    add_executable(protocol_tests tests/protocol_tests.cpp)
    target_link_libraries(protocol_tests PRIVATE overlay)
    add_test(NAME protocol COMMAND protocol_tests)
    add_test(NAME tcp_demo COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/scripts/demo.sh"
             "$<TARGET_FILE:overlay_node>" "$<TARGET_FILE:protocol_tests>")
    set_tests_properties(tcp_demo PROPERTIES TIMEOUT 15)
endif()

add_executable(compare_formats EXCLUDE_FROM_ALL scripts/compare_formats.cpp)
target_link_libraries(compare_formats PRIVATE nlohmann_json::nlohmann_json)
