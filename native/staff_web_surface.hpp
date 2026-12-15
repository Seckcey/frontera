#pragma once

#include "staff_web_resources.hpp"

#include <functional>

namespace frontera::staff_web {

enum class Action { startup, message, prepare, begin, pixels, control_socket, media_socket, stop, drained, cleanup };
enum class Cleanup { open, pending, removed, retained };

struct Page {
    std::uint64_t generation;
    bool completed;
};

struct Callbacks {
    // Called on the owning STA. Check this exact generation and the current grants/deadlines.
    // Stop and cleanup use the owner's local cleanup authority after sharing has ceased.
    std::function<bool(Action, Page, std::string_view)> authorize;
    std::function<void(Page, std::string_view)> message;
};

// Owns one clipped child and InPrivate generation. The coordinator must keep the surface through
// close() and poll_cleanup() while pumping its own STA. A retained profile makes cleanup uncertain.
class Surface {
public:
    static std::unique_ptr<Surface> create(HWND panel, std::uint64_t generation, std::string attempt, Callbacks callbacks);
    ~Surface();
    Surface(const Surface&) = delete;
    Surface& operator=(const Surface&) = delete;

    bool start();
    std::optional<Page> current() const;
    const char* failure() const;
    bool post(std::string_view command);
    tunnel_web::PixelPost post_pixels(std::string_view metadata, std::shared_ptr<const std::vector<std::uint8_t>> rgba);
    void revoke();
    void close();
    Cleanup poll_cleanup();

private:
    class State;
    explicit Surface(std::shared_ptr<State> state) : state_(std::move(state)) {}
    const std::shared_ptr<State> state_;
};

} // namespace frontera::staff_web
