#include "can_socket.hpp"
#include "door.hpp"
#include "isotp_socket.hpp"
#include "obd.hpp"
#include "signals.hpp"
#include "uds.hpp"

#include <poll.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

namespace {

volatile std::sig_atomic_t g_running = 1;
void on_signal(int) { g_running = 0; }

using Clock = std::chrono::steady_clock;
constexpr auto kTick = std::chrono::milliseconds(100);
constexpr int kDoorEveryTicks = 5;  // 5 x 100 ms = 500 ms

// Drive cycle: speed 0 -> 120 -> 0 km/h every 20 s, engine warms up, the
// driver door opens when stopped. Lock state is now driven by door commands,
// not by speed, so we can attack and defend it.
void simulate(VehicleState& state, double t_s) {
    constexpr double kPi = 3.14159265358979323846;
    state.speed_kmh = 60.0 - 60.0 * std::cos(2.0 * kPi * t_s / 20.0);
    state.engine_rpm = 800.0 + 25.0 * state.speed_kmh;
    state.coolant_c = std::min(90.0, 20.0 + 0.5 * t_s);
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

std::optional<std::vector<std::uint8_t>> handle_diagnostic(
    const std::vector<std::uint8_t>& request, uds::Server& uds_server,
    const VehicleState& state, Clock::time_point now) {
    if (!request.empty() && request[0] == obd::kServiceCurrentData) {
        return obd::handle_service01(request, state);
    }
    return uds_server.handle(request, now);
}

void handle_door(const can_frame& frame, door::Controller& ctrl) {
    const canid_t id = frame.can_id & CAN_SFF_MASK;
    door::Result r{false, "ignored"};
    if (id == door::kPlainCmdId) {
        r = ctrl.handle_plain(frame);
    } else if (id == door::kSecureCmdId) {
        r = ctrl.handle_secure(frame);
    } else {
        return;
    }
    std::cout << "door 0x" << std::hex << id << std::dec
              << (frame.data[0] == door::kCmdUnlock ? " UNLOCK" : " LOCK")
              << " -> " << (r.accepted ? "ACCEPTED" : "REJECTED")
              << " (" << r.reason << "); now "
              << (ctrl.locked() ? "LOCKED" : "UNLOCKED") << "\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    const std::string ifname = (argc > 1) ? argv[1] : "vcan0";

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    try {
        CanSocket bus(ifname);
        bus.set_filters({});  // this socket only sends

        // A separate raw socket receives ONLY the door command IDs.
        CanSocket cmd(ifname);
        constexpr canid_t kMask = CAN_SFF_MASK;
        cmd.set_filters({{door::kPlainCmdId, kMask}, {door::kSecureCmdId, kMask}});

        IsoTpSocket diag_physical(ifname, obd::kPhysicalRequestId, obd::kResponseId);
        IsoTpSocket diag_functional(ifname, obd::kFunctionalRequestId, obd::kResponseId);
        std::array<IsoTpSocket*, 2> diag_sockets{&diag_physical, &diag_functional};

        std::cout << "ECU running on " << ifname << " (Ctrl+C to stop)\n";

        VehicleState state;
        uds::Server uds_server;
        door::Controller doors;
        std::uint8_t counter = 0;
        long tick = 0;
        auto next = Clock::now();

        while (g_running) {
            const auto now = Clock::now();

            if (now >= next) {
                simulate(state, static_cast<double>(tick) * 0.1);
                state.locked = doors.locked();  // reflect the door lock state
                send_periodic(bus, state, counter, tick);
                if (uds_server.tick(now)) {
                    std::cout << "S3 timeout -> back to default session\n";
                }
                ++tick;
                next += kTick;
                continue;
            }

            // Wait for a diagnostic request OR a door command until the next tick.
            std::array<pollfd, 3> fds{};
            fds[0].fd = diag_physical.fd();
            fds[1].fd = diag_functional.fd();
            fds[2].fd = cmd.fd();
            for (auto& p : fds) {
                p.events = POLLIN;
            }
            const auto wait = std::chrono::ceil<std::chrono::milliseconds>(next - now);
            const int ready = ::poll(fds.data(), fds.size(), static_cast<int>(wait.count()));
            if (ready <= 0) {
                continue;
            }

            for (std::size_t i = 0; i < 2; ++i) {
                if ((fds[i].revents & POLLIN) == 0) {
                    continue;
                }
                const auto request = diag_sockets[i]->receive();
                if (!request) {
                    continue;
                }
                const bool keep_alive =
                    (*request == std::vector<std::uint8_t>{0x3E, 0x80});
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

            if (fds[2].revents & POLLIN) {
                if (const auto frame = cmd.receive(std::chrono::milliseconds(0))) {
                    handle_door(*frame, doors);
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
