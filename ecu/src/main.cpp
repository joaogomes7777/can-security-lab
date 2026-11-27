#include "can_socket.hpp"

#include <chrono>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <thread>

namespace {

volatile std::sig_atomic_t g_running = 1;
void on_signal(int) { g_running = 0; }

constexpr canid_t kHeartbeatId = 0x100;
constexpr auto kHeartbeatPeriod = std::chrono::milliseconds(100);

}  // namespace

int main(int argc, char* argv[]) {
    const std::string ifname = (argc > 1) ? argv[1] : "vcan0";

    std::signal(SIGINT, on_signal);   // Ctrl+C
    std::signal(SIGTERM, on_signal);  // kill

    try {
        CanSocket bus(ifname);
        std::cout << "ECU running on " << ifname << " (Ctrl+C to stop)\n";

        std::uint8_t counter = 0;
        auto next = std::chrono::steady_clock::now();

        while (g_running) {
            can_frame frame{};  // {} zeroes every byte, including padding
            frame.can_id = kHeartbeatId;
            frame.len = 1;
            frame.data[0] = counter++;  // wraps 255 -> 0
            bus.send(frame);

            next += kHeartbeatPeriod;  // fixed rate, no drift
            std::this_thread::sleep_until(next);
        }
        std::cout << "\nECU stopped.\n";
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
