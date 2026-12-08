cmake_minimum_required(VERSION 3.16)
project(can_ecu LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)

# Fuzzing build: plants memory bugs behind CANLAB_VULNERABLE and turns on
# AddressSanitizer so they crash loudly. OFF by default -> the real ECU is safe.
#   cmake -DVULNERABLE=ON ..
option(VULNERABLE "Build the deliberately-vulnerable ECU with AddressSanitizer" OFF)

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

if(VULNERABLE)
    message(WARNING "Building the DELIBERATELY VULNERABLE ECU (fuzzing target).")
    target_compile_definitions(ecu PRIVATE CANLAB_VULNERABLE)
    target_compile_options(ecu PRIVATE -fsanitize=address -g -O1 -fno-omit-frame-pointer)
    target_link_options(ecu PRIVATE -fsanitize=address)
endif()
