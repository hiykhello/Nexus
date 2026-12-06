module platform.process_owner;
import std;

namespace platform {
    auto lookup_socket_owner(SocketTuple const&) -> std::optional<ProcessOwner> { return std::nullopt; }
}
