module;
#if !defined(_WIN32)
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#else
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <cstring>
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

export module net.datagram_driver;
import std;
import capy;
import corosio;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;

export namespace net {
    using DatagramClock=std::chrono::steady_clock;
    using DatagramDeadline=std::optional<DatagramClock::time_point>;
    inline constexpr int kWsaMsgSize = 10040;
#if defined(_WIN32)
    static_assert(kWsaMsgSize == WSAEMSGSIZE);
#endif
    // Matches POSIX EMSGSIZE and raw Windows WSAEMSGSIZE (10040) on toolchains
    // where std::system_category() does not map WSA codes to std::errc.
    [[nodiscard]] inline auto is_message_size_error(std::error_code const& error) noexcept -> bool {
        return error && (error == std::errc::message_size ||
            (error.category() == std::system_category() && error.value() == kWsaMsgSize));
    }
    enum class DatagramError { canceled,deadline,receive,send,short_send,invalid_output,expiry_stalled,allocation,callback,already_started };
    struct DatagramFailure { DatagramError code; std::error_code system{}; };
    struct DatagramOutput { corosio::endpoint peer; std::size_t size=0; std::uint64_t token=0; bool mtu_probe=false,mtu_recoverable=false; };
    struct DatagramBatchOutput { corosio::endpoint peer; std::size_t total_size=0; std::uint16_t segment_size=0; std::uint64_t token=0; bool mtu_probe=false,mtu_recoverable=false; };
    namespace datagram_detail {
        struct Slab {
            std::unique_ptr<std::uint8_t[]> data; std::size_t cap=0; bool in_use=false;
            static auto reclaim(void* p) noexcept -> void { if (auto* s=static_cast<Slab*>(p); !s->in_use) { s->data.reset(); s->cap=0; } }
            Slab() noexcept { platform::register_thread_reclaim_hook(&reclaim,this); } ~Slab() { platform::unregister_thread_reclaim_hook(&reclaim,this); } };
        struct SlabLease {
            std::uint8_t* data=nullptr; bool* flag=nullptr;
            SlabLease(std::uint8_t* d=nullptr,bool* f=nullptr) noexcept : data(d),flag(f) {}
            ~SlabLease() { release(); }
            SlabLease(SlabLease const&)=delete; auto operator=(SlabLease const&) -> SlabLease& = delete;
            SlabLease(SlabLease&& o) noexcept : data(std::exchange(o.data,nullptr)),flag(std::exchange(o.flag,nullptr)) {}
            auto release() noexcept -> void { if (flag) { *flag=false; flag=nullptr; } data=nullptr; }
            explicit operator bool() const noexcept { return data!=nullptr; }
        };
        inline auto acquire_slab(Slab& slab,std::size_t required) noexcept -> SlabLease {
            if (slab.in_use) return {};
            if (slab.cap<required) {
                auto* fresh=new (std::nothrow) std::uint8_t[required];
                if (!fresh) return {};
                slab.data.reset(fresh); slab.cap=required;
            }
            slab.in_use=true; return {slab.data.get(),&slab.in_use};
        }
        inline auto recv_batch_slab(std::size_t required) noexcept -> SlabLease { thread_local Slab slab; return acquire_slab(slab,required); }
        inline auto send_batch_slab(std::size_t required) noexcept -> SlabLease { thread_local Slab slab; return acquire_slab(slab,required); }
        inline auto sockaddr_to_endpoint(sockaddr_storage const& s,socklen_t len) noexcept -> std::optional<corosio::endpoint> {
            if (s.ss_family==AF_INET && len>=static_cast<socklen_t>(sizeof(sockaddr_in))) {
                sockaddr_in a{}; std::memcpy(&a,&s,sizeof(a)); corosio::ipv4_address::bytes_type b{}; std::memcpy(b.data(),&a.sin_addr,4);
                return corosio::endpoint(corosio::ipv4_address(b),platform::net_to_host16(a.sin_port));
            }
            if (s.ss_family==AF_INET6 && len>=static_cast<socklen_t>(sizeof(sockaddr_in6))) {
                sockaddr_in6 a{}; std::memcpy(&a,&s,sizeof(a)); corosio::ipv6_address::bytes_type b{}; std::memcpy(b.data(),&a.sin6_addr,16);
                return corosio::endpoint(corosio::ipv6_address(b,static_cast<std::uint32_t>(a.sin6_scope_id)),platform::net_to_host16(a.sin6_port));
            }
            return std::nullopt;
        }
        inline auto endpoint_to_sockaddr(corosio::endpoint const& ep,sockaddr_storage& s) noexcept -> socklen_t {
            s={};
            if (ep.address().is_v6()) {
                sockaddr_in6 a{}; a.sin6_family=AF_INET6; a.sin6_port=platform::host_to_net16(ep.port());
                auto v6=ep.address().to_v6(); auto b=v6.to_bytes(); std::memcpy(&a.sin6_addr,b.data(),16);
                a.sin6_scope_id=static_cast<std::uint32_t>(v6.scope_id()); std::memcpy(&s,&a,sizeof(a));
                return static_cast<socklen_t>(sizeof(a));
            }
            sockaddr_in a{}; a.sin_family=AF_INET; a.sin_port=platform::host_to_net16(ep.port());
            auto b=ep.address().to_v4().to_bytes(); std::memcpy(&a.sin_addr,b.data(),4); std::memcpy(&s,&a,sizeof(a));
            return static_cast<socklen_t>(sizeof(a));
        }
    }
    // One executor, one borrowed concrete UDP socket and one typed protocol.
    // Protocol request_stop gates business only; stop/drain may delete native
    // transport and H3 only after all three persistent tasks have joined.
    template<class Protocol,class Socket=corosio::udp_socket,
        std::size_t ReceiveCapacity=4096,std::size_t SendCapacity=1500>
    class DatagramDriver {
        static_assert(ReceiveCapacity && ReceiveCapacity<=65536 && SendCapacity && SendCapacity<=65535);
    public:
        using Failure=std::variant<DatagramFailure,typename Protocol::Failure>;
    private:
        static constexpr std::size_t kRecvBatch=32,kMaxSyncSendBurst=64,kSendBatchSlabSize=65536;
        static auto is_transient_peer_send_error(std::error_code const& e) noexcept -> bool {
            if (e==std::errc::network_unreachable || e==std::errc::host_unreachable || e==std::errc::operation_not_permitted ||
                e==std::errc::permission_denied || is_message_size_error(e) || e==std::errc::connection_refused ||
                e==std::errc::connection_reset || e==std::errc::no_buffer_space) return true;
#if defined(_WIN32)
            if (e.category()==std::system_category()) { int const v=e.value();
                return v==WSAENETUNREACH || v==WSAEHOSTUNREACH || v==WSAEACCES || v==WSAECONNREFUSED || v==WSAECONNRESET || v==WSAENOBUFS || v==WSAENETDOWN; }
#endif
            return false;
        }
        static auto is_transient_unconnected_recv_error(std::error_code const& e) noexcept -> bool {
            if (!e) return false;
            if (e==std::errc::connection_reset || e==std::errc::network_reset || e==std::errc::connection_refused || is_message_size_error(e)) return true;
#if defined(_WIN32)
            if (e.category()==std::system_category()) { int const v=e.value();
                return v==WSAECONNRESET || v==WSAENETRESET || v==WSAECONNREFUSED || v==ERROR_MORE_DATA; }
#endif
            return false;
        }
        auto unconnected_socket() noexcept -> bool {
            if constexpr (requires(Socket& s) { s.native_handle(); }) {
                auto const raw=socket_.native_handle();
#if defined(_WIN32)
                if (raw==static_cast<decltype(raw)>(-1)) return false;
                auto const sock=static_cast<SOCKET>(raw); if (sock==INVALID_SOCKET) return false;
                sockaddr_storage peer{}; int len=static_cast<int>(sizeof(peer));
                return ::getpeername(sock,reinterpret_cast<sockaddr*>(&peer),&len)==SOCKET_ERROR && ::WSAGetLastError()==WSAENOTCONN;
#else
                int const fd=static_cast<int>(raw); if (fd<0) return false;
                sockaddr_storage peer{}; socklen_t len=sizeof(peer);
                return ::getpeername(fd,reinterpret_cast<sockaddr*>(&peer),&len)!=0 && errno==ENOTCONN;
#endif
            }
            return false;
        }
        Socket& socket_; Protocol& protocol_;
        DatagramDeadline armed_deadline_,deadline_;
        capy::async_event write_work_,expiry_work_,changed_;
        std::optional<Failure> failure_;
        platform::UdpGsoSender gso_sender_;
        bool started_=false,running_=false,stopped_=false,finalized_=false,gro_enabled_=false;
        struct RunGuard {
            // One explicit activation bit shares the aligned owner pointer.
            // A never-started duplicate task must not clean up another run.
            std::uintptr_t state;
            explicit RunGuard(DatagramDriver& value) noexcept:state(reinterpret_cast<std::uintptr_t>(&value)) { static_assert(alignof(DatagramDriver)>=2); }
            RunGuard(RunGuard const&)=delete;
            RunGuard(RunGuard&& other) noexcept:state(std::exchange(other.state,0)) {}
            auto owner() const noexcept -> DatagramDriver* { return reinterpret_cast<DatagramDriver*>(state&~std::uintptr_t{1}); }
            auto activate() noexcept -> void { state|=1; }
            ~RunGuard() {
                // The when_all awaiter releases its children before this
                // parameter guard on normal exit and context abandonment.
                // No I/O array may still be borrowed by native stop/drain.
                if (state&1) {
                    auto* value=owner();
                    value->request_stop(); value->finalize(); value->running_=false; value->changed_.set();
                }
            }
        };
        auto wake_expiry() noexcept -> void {
            if (stopped_) { expiry_work_.set(); return; }
            auto next=protocol_.next_expiry();
            if (deadline_ && (!next || *deadline_<*next)) next=deadline_;
            if (!armed_deadline_ || (next && *next<*armed_deadline_)) expiry_work_.set();
        }
        auto request_stop() noexcept -> void {
            if (std::exchange(stopped_,true)) return;
            static_assert(noexcept(protocol_.request_stop()) && noexcept(socket_.close()));
            protocol_.request_stop(); socket_.close();
            write_work_.set(); expiry_work_.set(); changed_.set();
        }
        auto finalize() noexcept -> void {
            if (std::exchange(finalized_,true)) return;
            static_assert(noexcept(protocol_.stop()) && noexcept(protocol_.drain()));
            protocol_.stop(); protocol_.drain(); changed_.set();
        }
        auto fail(DatagramFailure failure) noexcept -> void { if (!failure_) failure_.emplace(std::in_place_index<0>,failure); request_stop(); }
        auto fail_protocol(typename Protocol::Failure failure) noexcept -> void {
            static_assert(std::is_nothrow_move_constructible_v<typename Protocol::Failure>);
            if (!failure_) failure_.emplace(std::in_place_index<1>,std::move(failure));
            request_stop();
        }
        auto expired(DatagramClock::time_point time) noexcept -> bool { if (deadline_ && time>=*deadline_) { fail({DatagramError::deadline}); return true; } return false; }
        template<class Function> auto invoke(Function&& function) noexcept -> bool {
            try {
                auto result=std::forward<Function>(function)();
                if (!result) { fail_protocol(std::move(result.error())); return false; }
                return !stopped_;
            } catch (std::bad_alloc const&) { fail({DatagramError::allocation}); }
            catch (...) { fail({DatagramError::callback}); }
            return false;
        }
#if defined(__linux__)
        auto drain_gro_batch(int fd) noexcept -> bool {
            auto slab=datagram_detail::recv_batch_slab(platform::kUdpGroBufferSize);
            if (!slab) { fail({DatagramError::allocation}); return false; }
            constexpr std::size_t kMaxGroDrain=64;
            std::size_t delivered=0,syscalls=0; bool have_now=false; DatagramClock::time_point now{};
            while (!stopped_ && delivered<kMaxGroDrain && syscalls<kMaxGroDrain) {
                ++syscalls;
                auto rx=platform::recv_udp_gro(fd,{slab.data,platform::kUdpGroBufferSize});
                if (!rx) {
                    if (unconnected_socket() && is_transient_unconnected_recv_error(rx.error())) continue;
                    fail({DatagramError::receive,rx.error()}); return false;
                }
                if (!rx->has_packet) break;
                if (!have_now) { now=DatagramClock::now(); have_now=true; if (stopped_ || expired(now)) return false; }
                if (rx->truncated) {
                    if (unconnected_socket()) continue;
                    fail({DatagramError::receive,std::make_error_code(std::errc::message_size)}); return false;
                }
                auto peer=datagram_detail::sockaddr_to_endpoint(rx->peer,rx->peer_len);
                if (!peer) continue;
                std::array<platform::UdpGroSegment,64> segs{}; std::size_t offset=0;
                std::span<std::uint8_t> const payload(rx->data,rx->received);
                while (!stopped_) {
                    auto const n=platform::split_udp_gro(payload,rx->segment_size,offset,segs);
                    if (n==0) break;
                    for (std::size_t i=0;i<n && !stopped_;++i) {
                        if (segs[i].size>ReceiveCapacity) {
                            if (unconnected_socket()) continue;
                            fail({DatagramError::receive,std::make_error_code(std::errc::message_size)}); return false;
                        }
                        if (!invoke([&] { return protocol_.receive(*peer,std::span(segs[i].data,segs[i].size),now); })) return false;
                        ++delivered;
                    }
                }
            }
            if (stopped_) return false;
            if (delivered>0) notify();
            return true;
        }
#endif
        auto reader() -> capy::task<capy::results<>> {
#if defined(__linux__)
            if constexpr (requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; s.wait(corosio::wait_type::read); }) {
                if (int const fd=socket_.native_handle();
                    fd>=0 && bool(datagram_detail::recv_batch_slab(platform::kUdpGroBufferSize)) && platform::enable_udp_gro(fd)) {
                    gro_enabled_=true;
                    // Once UDP_GRO is enabled on fd, NEVER call recv_from() or recv_udp_batch() on it.
                    while (!stopped_) {
                        int const cur_fd=socket_.native_handle();
                        if (cur_fd<0) { fail({DatagramError::receive,std::make_error_code(std::errc::bad_file_descriptor)}); break; }
                        if (!drain_gro_batch(cur_fd) || stopped_) break;
                        if (socket_.native_handle()<0) { fail({DatagramError::receive,std::make_error_code(std::errc::bad_file_descriptor)}); break; }
                        auto [werr]=co_await socket_.wait(corosio::wait_type::read);
                        if (stopped_ || expired(DatagramClock::now())) break;
                        if (werr) {
                            if (werr==capy::make_error_condition(capy::cond::canceled) || werr==std::errc::operation_canceled) {
                                fail({DatagramError::canceled,werr}); break;
                            }
                            if (unconnected_socket() && is_transient_unconnected_recv_error(werr)) continue;
                            fail({DatagramError::receive,werr}); break;
                        }
                    }
                    co_return capy::results<>{};
                }
            }
#endif
            std::array<std::uint8_t,ReceiveCapacity> bytes;
            while (!stopped_) {
                corosio::endpoint source;
                auto [error,size]=co_await socket_.recv_from(capy::mutable_buffer(bytes.data(),bytes.size()),source);
                auto now=DatagramClock::now();
                if (stopped_ || expired(now)) break;
                if (error) {
                    if (unconnected_socket() && is_transient_unconnected_recv_error(error)) continue;
                    fail({DatagramError::receive, error}); break;
                }
                if (size>bytes.size()) { if (unconnected_socket()) continue; fail({DatagramError::receive,{}}); break; }
                if (!invoke([&] { return protocol_.receive(source,std::span(bytes).first(size),now); })) break;
#if !defined(_WIN32)
                if constexpr (requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; }) {
                    if (int const fd=socket_.native_handle(); !stopped_ && fd>=0) {
                        if (auto slab=datagram_detail::recv_batch_slab(kRecvBatch*ReceiveCapacity)) {
                            std::array<platform::UdpRecvSlot,kRecvBatch> slots{};
                            for (std::size_t i=0;i<kRecvBatch;++i) { slots[i].data=slab.data+i*ReceiveCapacity; slots[i].capacity=ReceiveCapacity; }
                            for (int round=0;round<2 && !stopped_;++round) {
                                auto got=platform::recv_udp_batch(fd,slots);
                                if (!got) { fail({DatagramError::receive,got.error()}); break; }
                                if (*got==0) break;
                                for (std::size_t i=0;i<*got && !stopped_;++i) {
                                    if (slots[i].truncated || slots[i].received>ReceiveCapacity) {
                                        fail({DatagramError::receive,std::make_error_code(std::errc::message_size)}); break;
                                    }
                                    auto peer=datagram_detail::sockaddr_to_endpoint(slots[i].peer,slots[i].peer_len);
                                    if (!peer) continue;
                                    if (!invoke([&] { return protocol_.receive(*peer,std::span(slots[i].data,slots[i].received),now); })) break;
                                }
                                if (*got<kRecvBatch) break;
                            }
                        }
                    }
                }
#endif
                if (stopped_) break;
                notify();
            }
            co_return capy::results<>{};
        }
        auto writer() -> capy::task<capy::results<>> {
            std::array<std::uint8_t,SendCapacity> bytes;
            auto now=DatagramClock::now();
            bool dirty=false;
            std::size_t sync_burst=0;
            auto flush_signals=[&]() noexcept { wake_expiry(); if (dirty) { changed_.set(); dirty=false; } };
            while (!stopped_) {
                if (sync_burst==0) write_work_.clear();
                if (expired(now)) break;
#if !defined(_WIN32)
                if constexpr (requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; } &&
                              requires(std::span<std::uint8_t> sp) { protocol_.output_batch(sp, now); }) {
                    if (int const fd=socket_.native_handle(); fd>=0 && sync_burst<kMaxSyncSendBurst) {
                        if (auto slab=datagram_detail::send_batch_slab(kSendBatchSlabSize)) {
                            std::optional<DatagramBatchOutput> batch;
                            if (!invoke([&] -> std::expected<void,typename Protocol::Failure> {
                                auto r=protocol_.output_batch(std::span(slab.data,kSendBatchSlabSize),now);
                                if (!r) return std::unexpected(std::move(r.error()));
                                batch=std::move(*r); return {};
                            })) break;
                            if (!batch) {
                                slab.release(); write_work_.clear(); flush_signals(); sync_burst=0;
                                auto [werr]=co_await write_work_.wait();
                                if (werr && !stopped_) fail({DatagramError::canceled,werr});
                                now=DatagramClock::now(); continue;
                            }
                            if (!batch->total_size || !batch->segment_size || batch->total_size>kSendBatchSlabSize || batch->segment_size>SendCapacity) {
                                fail({DatagramError::invalid_output}); break;
                            }
                            sockaddr_storage ss{};
                            auto const slen=datagram_detail::endpoint_to_sockaddr(batch->peer,ss);
                            auto const* saddr=reinterpret_cast<sockaddr const*>(&ss);
                            std::error_code error; std::size_t sent_bytes=0; bool sent_sync=false;
                            if (batch->total_size>batch->segment_size) {
                                auto res=gso_sender_.send_segments(fd,saddr,slen,{slab.data,batch->total_size},batch->segment_size);
                                if (res) { sent_bytes=*res; sent_sync=(sent_bytes==batch->total_size); }
                                else { error=res.error(); sent_sync=true; }
                            } else {
                                platform::UdpSendSlot slot{saddr,slen,slab.data,batch->total_size};
                                auto res=platform::send_udp_batch(fd,std::span(&slot,1));
                                if (res && *res==1) { sent_bytes=batch->total_size; sent_sync=true; }
                                else if (!res) { error=res.error(); sent_sync=true; }
                            }
                            if (!sent_sync && !error) {
                                auto const rem=batch->total_size-sent_bytes;
                                std::unique_ptr<std::uint8_t[]> spill;
                                if (rem<=bytes.size()) std::memcpy(bytes.data(),slab.data+sent_bytes,rem);
                                else {
                                    spill.reset(new (std::nothrow) std::uint8_t[rem]);
                                    if (!spill) { fail({DatagramError::allocation}); break; }
                                    std::memcpy(spill.get(),slab.data+sent_bytes,rem);
                                }
                                slab.release(); flush_signals(); sync_burst=0;
                                auto const* src=spill ? spill.get() : bytes.data();
                                for (std::size_t off=0;off<rem && !stopped_;) {
                                    auto const seg=std::min<std::size_t>(batch->segment_size,rem-off);
                                    std::size_t n=0;
                                    std::tie(error,n)=co_await socket_.send_to(capy::const_buffer(src+off,seg),batch->peer);
                                    if (error || n!=seg) { if (!error) error=std::make_error_code(std::errc::io_error); break; }
                                    off+=n; sent_bytes+=n;
                                }
                                now=DatagramClock::now();
                            } else {
                                slab.release();
                                if (sent_sync && !error) {
                                    ++sync_burst;
                                    if (batch->total_size>batch->segment_size || (sync_burst&7u)==0u) now=DatagramClock::now();
                                } else { sync_burst=0; now=DatagramClock::now(); }
                            }
                            if (stopped_ || expired(now)) break;
                            if constexpr (requires { protocol_.mtu_rejected(batch->token, now); }) {
                                if (is_message_size_error(error) && !batch->mtu_probe && batch->mtu_recoverable && sent_bytes==0) {
                                    if (!invoke([&] { return protocol_.mtu_rejected(batch->token,now); })) break;
                                    dirty=true; flush_signals(); continue;
                                }
                            }
                            bool const drop_peer_error=error && ((batch->mtu_probe && is_message_size_error(error)) || (unconnected_socket() && is_transient_peer_send_error(error)));
                            if (error && !drop_peer_error) { fail({DatagramError::send,error}); break; }
                            if (!invoke([&] { return protocol_.transmitted(batch->token,now); })) break;
                            dirty=true; if (!sent_sync || error) flush_signals();
                            continue;
                        }
                    }
                }
#endif
                std::optional<DatagramOutput> packet;
                if (!invoke([&] -> std::expected<void,typename Protocol::Failure> {
                    auto result=protocol_.output(bytes,now);
                    if (!result) return std::unexpected(std::move(result.error()));
                    packet=std::move(*result); return {};
                })) break;
                if (!packet) {
                    write_work_.clear(); flush_signals(); sync_burst=0;
                    auto [error]=co_await write_work_.wait();
                    if (error && !stopped_) fail({DatagramError::canceled,error});
                    now=DatagramClock::now(); continue;
                }
                if (packet->size>bytes.size()) { fail({DatagramError::invalid_output}); break; }
                std::error_code error; std::size_t size=0; bool sent_sync=false;
#if !defined(_WIN32)
                if constexpr (requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; }) {
                    if (int const fd=socket_.native_handle(); sync_burst<kMaxSyncSendBurst && fd>=0) {
                        sockaddr_storage ss{};
                        auto slen=datagram_detail::endpoint_to_sockaddr(packet->peer,ss);
                        platform::UdpSendSlot slot{reinterpret_cast<sockaddr const*>(&ss),slen,bytes.data(),packet->size};
                        auto res=platform::send_udp_batch(fd,std::span(&slot,1));
                        if (res && *res==1) { size=packet->size; sent_sync=true; ++sync_burst; if ((sync_burst&15u)==0u) now=DatagramClock::now(); }
                        else if (!res) { error=res.error(); sent_sync=true; sync_burst=0; now=DatagramClock::now(); }
                    }
                }
#endif
                if (!sent_sync) {
                    // The sole pending array is immutable through this await.
                    // The independent expiry task continues during socket EAGAIN.
                    flush_signals(); sync_burst=0;
                    std::tie(error,size)=co_await socket_.send_to(capy::const_buffer(bytes.data(),packet->size),packet->peer);
                    now=DatagramClock::now();
                }
                if (stopped_ || expired(now)) break;
                if constexpr (requires { protocol_.mtu_rejected(packet->token,now); }) {
                    if (is_message_size_error(error) && !packet->mtu_probe && packet->mtu_recoverable) {
                        if (!invoke([&] { return protocol_.mtu_rejected(packet->token,now); })) break;
                        dirty=true; if (!sent_sync) flush_signals(); continue;
                    }
                }
                // Drop local PMTU probe rejections and per-peer transient errors on unconnected sockets.
                bool const drop_peer_error=error && ((packet->mtu_probe && is_message_size_error(error)) || (unconnected_socket() && is_transient_peer_send_error(error)));
                if (error && !drop_peer_error) { fail({DatagramError::send,error}); break; }
                if (error) {
                    if (!invoke([&] { return protocol_.transmitted(packet->token,now); })) break;
                    dirty=true; flush_signals(); continue;
                }
                if (size!=packet->size) { fail({DatagramError::short_send}); break; }
                if (!invoke([&] { return protocol_.transmitted(packet->token,now); })) break;
                dirty=true; if (!sent_sync) flush_signals();
            }
            co_return capy::results<>{};
        }
        auto timer() -> capy::task<capy::results<>> {
            while (!stopped_) {
                expiry_work_.clear(); auto time=DatagramClock::now();
                if (expired(time)) break;
                DatagramDeadline next;
                if (!invoke([&] -> std::expected<void,typename Protocol::Failure> { next=protocol_.next_expiry(); return {}; })) break;
                if (next && *next<=time) {
                    if (!invoke([&] { return protocol_.expire(time); })) break;
                    write_work_.set(); changed_.set();
                    if (!invoke([&] -> std::expected<void,typename Protocol::Failure> { next=protocol_.next_expiry(); return {}; })) break;
                    if (next && *next<=time) { fail({DatagramError::expiry_stalled}); break; }
                }
                if (deadline_ && (!next || *deadline_<*next)) next=deadline_;
                if (next) {
                    armed_deadline_=next;
                    struct Clear { DatagramDeadline& armed; ~Clear() { armed.reset(); } } clear{armed_deadline_};
                    auto [error]=co_await corosio::timeout(expiry_work_.wait(),*next);
                    if (error && !stopped_ && !capy::is_timeout(error) && error!=capy::make_error_condition(capy::cond::canceled))
                        fail({DatagramError::canceled,error});
                } else {
                    armed_deadline_.reset();
                    auto [error]=co_await expiry_work_.wait();
                    if (error && !stopped_) fail({DatagramError::canceled,error});
                }
            }
            co_return capy::results<>{};
        }
    public:
        DatagramDriver(Socket& socket,Protocol& protocol,DatagramDeadline deadline={}) noexcept
            :socket_(socket),protocol_(protocol),deadline_(deadline) {}
        ~DatagramDriver() { cancel(); if (running_) std::terminate(); finalize(); }
        DatagramDriver(DatagramDriver const&)=delete; auto operator=(DatagramDriver const&) -> DatagramDriver& = delete;
        DatagramDriver(DatagramDriver&&)=delete; auto operator=(DatagramDriver&&) -> DatagramDriver& = delete;
        auto notify() noexcept -> void { write_work_.set(); wake_expiry(); changed_.set(); }
        auto finish() noexcept -> void { request_stop(); }
        auto cancel() noexcept -> void { if (!stopped_) fail({DatagramError::canceled}); }
        auto running() const noexcept -> bool { return running_ && !stopped_; }
        auto drained() const noexcept -> bool { return started_ && !running_ && finalized_; }
        auto gro_enabled() const noexcept -> bool { return gro_enabled_; }
        auto failure() const noexcept -> std::optional<Failure> const& { return failure_; }
        auto changed() noexcept -> capy::async_event& { return changed_; }
    private:
        // The frame's single owner pointer is the guard parameter, replacing the
        // member coroutine's implicit this parameter; natural context abandonment
        // releases child I/O before the guard finalizes.
        static auto drive(RunGuard guard) -> capy::task<capy::results<>> {
            if (guard.owner()->started_ || guard.owner()->stopped_)
                co_return capy::results<>{std::make_error_code(std::errc::operation_not_permitted)};
            guard.activate(); guard.owner()->started_=guard.owner()->running_=true;
            try {
                auto [error,input,output,expiry]=co_await capy::when_all(guard.owner()->reader(),guard.owner()->writer(),guard.owner()->timer());
                (void)input; (void)output; (void)expiry;
                if (error && !guard.owner()->stopped_) guard.owner()->fail({DatagramError::canceled,error});
            } catch (std::bad_alloc const&) { guard.owner()->fail({DatagramError::allocation}); }
            catch (...) { guard.owner()->fail({DatagramError::callback}); }
            co_return capy::results<>{guard.owner()->failure_ ? std::make_error_code(std::errc::operation_canceled) : std::error_code{}};
        }
    public:
        auto run() -> capy::task<capy::results<>> { return drive(RunGuard{*this}); }
    };
}
