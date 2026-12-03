module;
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#endif
module net.udp_socket;
import std;
import platform.ip_address;
import platform.socket_options;

namespace net {
    namespace {
        auto last_socket_error_code() noexcept -> int {
#if defined(_WIN32)
            return static_cast<int>(::WSAGetLastError());
#else
            return errno;
#endif
        }
        auto error(int code = last_socket_error_code()) -> std::error_code {
#if defined(_WIN32)
            switch (code) {
            case WSAEWOULDBLOCK: return std::make_error_code(std::errc::operation_would_block);
            case WSAEMSGSIZE: return std::make_error_code(std::errc::message_size);
            case WSAEINTR: return std::make_error_code(std::errc::interrupted);
            default: return {code, std::system_category()};
            }
#else
            return {code, std::generic_category()};
#endif
        }
        auto is_retryable(int code) noexcept -> bool {
#if defined(_WIN32)
            return code == WSAEWOULDBLOCK || code == WSAEINTR;
#else
            return code == EAGAIN || code == EWOULDBLOCK || code == EINTR;
#endif
        }
        auto is_v4_mapped(std::uint8_t const* s6) noexcept -> bool {
            return std::ranges::all_of(std::span(s6, 10), [](auto b) { return b == 0; }) && s6[10] == 0xff && s6[11] == 0xff;
        }
        auto address(UdpEndpoint const& peer) -> sockaddr_in6 {
            sockaddr_in6 addr{}; addr.sin6_family=AF_INET6; addr.sin6_port=platform::host_to_net16(peer.port);
            if (peer.family==4) {
                addr.sin6_addr.s6_addr[10]=255; addr.sin6_addr.s6_addr[11]=255;
                std::copy_n(peer.address.begin(),4,addr.sin6_addr.s6_addr+12);
            } else std::ranges::copy(peer.address,addr.sin6_addr.s6_addr);
            return addr;
        }
        auto peer(sockaddr_in6 const& addr) -> UdpEndpoint {
            UdpEndpoint result{}; result.port=platform::net_to_host16(addr.sin6_port);
            if (is_v4_mapped(addr.sin6_addr.s6_addr)) {
                result.family=4; std::copy_n(addr.sin6_addr.s6_addr+12,4,result.address.begin());
            } else { result.family=6; std::copy_n(addr.sin6_addr.s6_addr,16,result.address.begin()); }
            return result;
        }
    }
    UdpSocket::~UdpSocket() { close(); }
    auto UdpSocket::close() noexcept -> void {
        closed_=true;
        discard();
    }
    auto UdpSocket::discard() noexcept -> void {
        if (fd_>=0) { platform::close_unadopted_socket(fd_); fd_=-1; }
    }
    auto UdpSocket::open(bool ipv6_only,std::string const& network_namespace) -> std::expected<void,std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (fd_>=0) return {};
        auto opened=platform::open_physical_socket(true,true,false,network_namespace);
        if (!opened) return std::unexpected(opened.error());
        auto fd=*opened;
#if defined(_WIN32)
        DWORD only=ipv6_only ? 1u : 0u;
        if (::setsockopt(static_cast<SOCKET>(fd),IPPROTO_IPV6,IPV6_V6ONLY,reinterpret_cast<char const*>(&only),sizeof(only))!=0) {
            auto failure=error(); platform::close_unadopted_socket(fd); return std::unexpected(failure);
        }
#else
        int only=ipv6_only ? 1 : 0;
        if (::setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&only,sizeof(only))<0) {
            auto failure=error(); platform::close_unadopted_socket(fd); return std::unexpected(failure);
        }
#endif
        fd_=fd;
        return {};
    }
    auto UdpSocket::local_endpoint() const -> std::expected<UdpEndpoint,std::error_code> {
        if (closed_ || fd_<0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        sockaddr_in6 local{}; socklen_t length=sizeof(local);
#if defined(_WIN32)
        if (::getsockname(static_cast<SOCKET>(fd_),reinterpret_cast<sockaddr*>(&local),&length)!=0) {
            int const err=last_socket_error_code();
            if (err==WSAEINVAL) return std::unexpected(std::make_error_code(std::errc::not_connected));
            return std::unexpected(error(err));
        }
#else
        if (::getsockname(fd_,reinterpret_cast<sockaddr*>(&local),&length)<0) return std::unexpected(error());
#endif
        if (length!=sizeof(local) || local.sin6_family!=AF_INET6 || local.sin6_scope_id) return std::unexpected(std::make_error_code(std::errc::address_family_not_supported));
        if (!local.sin6_port) return std::unexpected(std::make_error_code(std::errc::not_connected));
        return peer(local);
    }
    auto UdpSocket::bind(UdpEndpoint local) -> std::expected<void,std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if ((local.family!=4 && local.family!=6) || (local.family==4 && std::ranges::any_of(std::span(local.address).subspan(4),[](auto byte) { return byte!=0; })))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto opened=open(); if (!opened) return opened;
        auto current=local_endpoint();
        if (current) return std::unexpected(std::make_error_code(std::errc::address_in_use));
        if (current.error()!=std::errc::not_connected) return std::unexpected(current.error());
        auto selected=address(local);
#if defined(_WIN32)
        if (::bind(static_cast<SOCKET>(fd_),reinterpret_cast<sockaddr*>(&selected),static_cast<int>(sizeof(selected)))!=0) return std::unexpected(error());
#else
        if (::bind(fd_,reinterpret_cast<sockaddr*>(&selected),sizeof(selected))<0) return std::unexpected(error());
#endif
        return {};
    }
    auto UdpSocket::send(UdpEndpoint target,std::span<std::uint8_t const> data) -> std::expected<void,std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if ((target.family!=4 && target.family!=6) || !target.port ||
            (target.family==4 && std::ranges::any_of(std::span(target.address).subspan(4),[](auto b){return b!=0;})))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto opened=open();
        if (!opened) return std::unexpected(opened.error());
        auto destination=address(target);
#if defined(_WIN32)
        static constexpr char kEmpty=0;
        auto n=::sendto(static_cast<SOCKET>(fd_),data.empty() ? &kEmpty : reinterpret_cast<char const*>(data.data()),
            static_cast<int>(data.size()),0,reinterpret_cast<sockaddr*>(&destination),static_cast<int>(sizeof(destination)));
#else
        auto n=::sendto(fd_,data.data(),data.size(),0,reinterpret_cast<sockaddr*>(&destination),sizeof(destination));
#endif
        if (n<0) return std::unexpected(error());
        if (static_cast<std::size_t>(n)!=data.size()) return std::unexpected(std::make_error_code(std::errc::io_error));
        return {};
    }
    auto UdpSocket::receive_impl(std::span<std::uint8_t> buffer,int flags)
        -> std::expected<std::optional<UdpPacket>,std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (fd_<0) return std::optional<UdpPacket>{};
        sockaddr_in6 from{}; socklen_t length=sizeof(from);
#if defined(_WIN32)
        char dummy=0;
        auto n=::recvfrom(static_cast<SOCKET>(fd_),buffer.empty() ? &dummy : reinterpret_cast<char*>(buffer.data()),
            static_cast<int>(buffer.size()),flags,reinterpret_cast<sockaddr*>(&from),&length);
#else
        auto n=::recvfrom(fd_,buffer.data(),buffer.size(),flags,reinterpret_cast<sockaddr*>(&from),&length);
#endif
        if (n<0) {
            int const err=last_socket_error_code();
            if (is_retryable(err)) return std::optional<UdpPacket>{};
#if defined(_WIN32)
            if (err==WSAEMSGSIZE) return std::optional{UdpPacket{UdpEndpoint{},buffer.size()+1,false}};
#endif
            return std::unexpected(error(err));
        }
        bool valid=length==sizeof(from) && from.sin6_family==AF_INET6 && !from.sin6_scope_id && static_cast<std::size_t>(n)<=buffer.size();
        return std::optional{UdpPacket{valid ? peer(from) : UdpEndpoint{},static_cast<std::size_t>(n),valid}};
    }
    auto UdpSocket::peek(std::span<std::uint8_t> buffer) -> std::expected<std::optional<UdpPacket>,std::error_code> {
#if defined(_WIN32)
        return receive_impl(buffer,MSG_PEEK);
#else
        return receive_impl(buffer,MSG_TRUNC|MSG_PEEK);
#endif
    }
    auto UdpSocket::receive(std::span<std::uint8_t> buffer) -> std::expected<std::optional<UdpPacket>,std::error_code> {
#if defined(_WIN32)
        return receive_impl(buffer,0);
#else
        return receive_impl(buffer,MSG_TRUNC);
#endif
    }
    auto UdpSocket::consume() -> std::expected<std::optional<std::size_t>,std::error_code> {
        if (closed_ || fd_<0) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
#if defined(_WIN32)
        std::array<char,65536> discard;
        auto n=::recvfrom(static_cast<SOCKET>(fd_),discard.data(),static_cast<int>(discard.size()),0,nullptr,nullptr);
        if (n<0) {
            int const err=last_socket_error_code();
            if (is_retryable(err)) return std::optional<std::size_t>{};
            if (err==WSAEMSGSIZE) return std::optional<std::size_t>{discard.size()+1};
            return std::unexpected(error(err));
        }
        return std::optional{static_cast<std::size_t>(n)};
#else
        auto n=::recvfrom(fd_,nullptr,0,MSG_TRUNC,nullptr,nullptr);
        if (n<0) {
            int const err=last_socket_error_code();
            if (is_retryable(err)) return std::optional<std::size_t>{};
            return std::unexpected(error(err));
        }
        return std::optional{static_cast<std::size_t>(n)};
#endif
    }
}
