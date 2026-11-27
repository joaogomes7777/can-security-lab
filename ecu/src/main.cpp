#include "can_socket.hpp"
#include "obd.hpp"
#include "signals.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <iostream>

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

void send_periodic(CanSocket& bus, const VehicleState& state,
                   std::uint8_t& counter, long tick) {
    bus.send(encode_heartbeat(counter++));
    bus.send(encode_vehicle_speed(state));
    bus.send(encode_engine_data(state));
    if (tick % kDoorEveryTicks == 0) {
        bus.send(encode_door_status(state));
    }
}

}  // namespace

int main(int argc, char* argv[]) {
    const std::string ifname = (argc > 1) ? argv[1] : "vcan0";

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    try {
        CanSocket bus(ifname);

        // Only diagnostic requests reach this socket; everything else is
        // dropped by the kernel. The mask also requires a standard data frame.
        constexpr canid_t kMask = CAN_SFF_MASK | CAN_EFF_FLAG | CAN_RTR_FLAG;
        bus.set_filters({{obd::kFunctionalRequestId, kMask},
                         {obd::kPhysicalRequestId, kMask}});

        std::cout << "ECU running on " << ifname << " (Ctrl+C to stop)\n";

        VehicleState state;
        std::uint8_t counter = 0;
        long tick = 0;
        auto next = std::chrono::steady_clock::now();

        while (g_running) {
            const auto now = std::chrono::steady_clock::now();

            // Time for the periodic frames?
            if (now >= next) {
                simulate(state, static_cast<double>(tick) * 0.1);
                send_periodic(bus, state, counter, tick);
                ++tick;
                next += kTick;
                continue;
            }

            // Otherwise, listen for requests until the next tick is due.
            const auto wait = std::chrono::ceil<std::chrono::milliseconds>(next - now);
            if (const auto request = bus.receive(wait)) {
                if (const auto response = obd::handle_request(*request, state)) {
                    bus.send(*response);
                }
            }
        }
        std::cout << "\nECU stopped.\n";
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
