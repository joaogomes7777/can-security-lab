#include "can_socket.hpp"
#include "signals.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <thread>

namespace {

volatile std::sig_atomic_t g_running = 1;
void on_signal(int) { g_running = 0; }

constexpr auto kTick = std::chrono::milliseconds(100);
constexpr int kDoorEveryTicks = 5;  // 5 x 100 ms = 500 ms

// A simple "drive cycle": speed goes 0 -> 120 -> 0 km/h every 20 s,
// the engine warms up, and the driver door opens when the car is stopped.
void simulate(VehicleState& state, double t_s) {
    constexpr double kPi = 3.14159265358979323846;
    state.speed_kmh = 60.0 - 60.0 * std::cos(2.0 * kPi * t_s / 20.0);
    state.engine_rpm = 800.0 + 25.0 * state.speed_kmh;
    state.coolant_c = std::min(90.0, 20.0 + 0.5 * t_s);
    state.locked = state.speed_kmh > 5.0;
    state.door_open[0] = state.speed_kmh < 1.0;
}

}  // namespace

int main(int argc, char* argv[]) {
    const std::string ifname = (argc > 1) ? argv[1] : "vcan0";

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    try {
        CanSocket bus(ifname);
        std::cout << "ECU running on " << ifname << " (Ctrl+C to stop)\n";

        VehicleState state;
        std::uint8_t counter = 0;
        long tick = 0;
        auto next = std::chrono::steady_clock::now();

        while (g_running) {
            simulate(state, static_cast<double>(tick) * 0.1);

            bus.send(encode_heartbeat(counter++));
            bus.send(encode_vehicle_speed(state));
            bus.send(encode_engine_data(state));
            if (tick % kDoorEveryTicks == 0) {
                bus.send(encode_door_status(state));
            }

            ++tick;
            next += kTick;
            std::this_thread::sleep_until(next);
        }
        std::cout << "\nECU stopped.\n";
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
