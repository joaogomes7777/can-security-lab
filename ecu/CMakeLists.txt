cmake_minimum_required(VERSION 3.16)
project(can_ecu LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(ecu
    src/main.cpp
    src/can_socket.cpp
    src/isotp_socket.cpp
    src/signals.cpp
    src/obd.cpp
    src/uds.cpp
)
target_include_directories(ecu PRIVATE include)
target_compile_options(ecu PRIVATE -Wall -Wextra -Wpedantic)
