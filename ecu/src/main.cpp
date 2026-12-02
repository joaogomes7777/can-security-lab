#include "can_socket.hpp"
#include "isotp_socket.hpp"
#include "obd.hpp"
#include "signals.hpp"
#include "uds.hpp"

#include <poll.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>

namespace {

volatile std::sig_atomic_t g_running = 1;
void on_signal(int) { g_running = 0; }

using Clock = std::chrono::steady_clock;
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

std::string to_hex(const std::vector<std::uint8_t>& bytes) {
    std::string out;
    char buf[4];
    for (const auto b : bytes) {
        std::snprintf(buf, sizeof(buf), "%02X ", b);
        out += buf;
    }
    return out;
}

// Diagnostic dispatcher: service 0x01 is OBD-II, everything else is UDS.
std::optional<std::vector<std::uint8_t>> handle_diagnostic(
    const std::vector<std::uint8_t>& request, uds::Server& uds_server,
    const VehicleState& state, Clock::time_point now) {
    if (!request.empty() && request[0] == obd::kServiceCurrentData) {
        return obd::handle_service01(request, state);
    }
    return uds_server.handle(request, now);
}

}  // namespace

int main(int argc, char* argv[]) {
    const std::string ifname = (argc > 1) ? argv[1] : "vcan0";

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    try {
        // Raw socket: only for the periodic frames. An empty filter list
        // tells the kernel to deliver nothing to it.
        CanSocket bus(ifname);
        bus.set_filters({});

        // ISO-TP sockets: the kernel reassembles diagnostic messages for us.
        // Physical (0x7E0) and functional (0x7DF) requests, answers on 0x7E8.
        IsoTpSocket diag_physical(ifname, obd::kPhysicalRequestId, obd::kResponseId);
        IsoTpSocket diag_functional(ifname, obd::kFunctionalRequestId, obd::kResponseId);
        std::array<IsoTpSocket*, 2> diag_sockets{&diag_physical, &diag_functional};

        std::cout << "ECU running on " << ifname << " (Ctrl+C to stop)\n";

        VehicleState state;
        uds::Server uds_server;
        std::uint8_t counter = 0;
        long tick = 0;
        auto next = Clock::now();

        while (g_running) {
            const auto now = Clock::now();

            // Time for the periodic frames?
            if (now >= next) {
                simulate(state, static_cast<double>(tick) * 0.1);
                send_periodic(bus, state, counter, tick);
                if (uds_server.tick(now)) {
                    std::cout << "S3 timeout -> back to default session\n";
                }
                ++tick;
                next += kTick;
                continue;
            }

            // Otherwise, wait for a diagnostic request until the next tick.
            std::array<pollfd, 2> fds{};
            for (std::size_t i = 0; i < fds.size(); ++i) {
                fds[i].fd = diag_sockets[i]->fd();
                fds[i].events = POLLIN;
            }
            const auto wait = std::chrono::ceil<std::chrono::milliseconds>(next - now);
            const int ready = ::poll(fds.data(), fds.size(), static_cast<int>(wait.count()));
            if (ready <= 0) {
                continue;  // timeout, or interrupted by Ctrl+C (EINTR)
            }

            for (std::size_t i = 0; i < fds.size(); ++i) {
                if ((fds[i].revents & POLLIN) == 0) {
                    continue;
                }
                const auto request = diag_sockets[i]->receive();
                if (!request) {
                    continue;
                }
                // Silent keep-alive (3E 80) every 2 s: don't flood the log.
                const bool keep_alive = (*request == std::vector<std::uint8_t>{0x3E, 0x80});
                if (!keep_alive) {
                    std::cout << "diag req : " << to_hex(*request) << '\n';
                }
                const auto response =
                    handle_diagnostic(*request, uds_server, state, Clock::now());
                if (response) {
                    std::cout << "diag resp: " << to_hex(*response) << '\n';
                    diag_sockets[i]->send(*response);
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
