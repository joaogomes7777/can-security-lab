cmake_minimum_required(VERSION 3.16)
project(can_ecu LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)

add_executable(ecu
    src/main.cpp
    src/can_socket.cpp
    src/isotp_socket.cpp
    src/signals.cpp
    src/obd.cpp
    src/uds.cpp
    src/secoc.cpp
    src/door.cpp
)
target_include_directories(ecu PRIVATE include)
target_link_libraries(ecu PRIVATE OpenSSL::Crypto)
target_compile_options(ecu PRIVATE -Wall -Wextra -Wpedantic)
