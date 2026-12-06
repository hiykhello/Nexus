module;
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <liburing.h>
#include <sys/socket.h>
#include <time.h>

module platform.uring_buf_ring;
import std;

namespace platform {
    namespace {
        constexpr std::uint64_t kCancelTag = ~std::uint64_t{0};

        auto is_power_of_two(std::uint32_t v) noexcept -> bool {
            return v >= 4 && (v & (v - 1u)) == 0u;
        }

        auto ring_of(std::array<std::byte, 256>& storage) noexcept -> struct io_uring* {
            return std::launder(reinterpret_cast<struct io_uring*>(storage.data()));
        }

        auto ring_of(std::array<std::byte, 256> const& storage) noexcept -> struct io_uring const* {
            return std::launder(reinterpret_cast<struct io_uring const*>(storage.data()));
        }

        auto buf_ring_of(void* ptr) noexcept -> struct io_uring_buf_ring* {
            return static_cast<struct io_uring_buf_ring*>(ptr);
        }
    }

    static_assert(sizeof(struct io_uring) <= 256);
    static_assert(alignof(struct io_uring) <= alignof(std::max_align_t));
    static_assert(std::is_trivially_copyable_v<struct io_uring>);

    auto UringMultishotLoop::reset() noexcept -> void {
        if (buf_ring_ && ring_init_) {
            io_uring_free_buf_ring(ring_of(ring_storage_), buf_ring_of(buf_ring_), entries_, bgid_);
            buf_ring_ = nullptr;
        }
        if (ring_init_) {
            io_uring_queue_exit(ring_of(ring_storage_));
            ring_init_ = false;
        }
        ring_storage_.fill(std::byte{0});
        entries_ = 0;
        buf_size_ = 0;
        bgid_ = 0;
        ring_mask_ = 0;
        slab_.clear();
        leased_.clear();
        stats_ = {};
    }

    UringMultishotLoop::UringMultishotLoop(UringMultishotLoop&& other) noexcept
        : buf_ring_(std::exchange(other.buf_ring_, nullptr)),
          ring_init_(std::exchange(other.ring_init_, false)),
          entries_(std::exchange(other.entries_, 0u)),
          buf_size_(std::exchange(other.buf_size_, 0u)),
          bgid_(std::exchange(other.bgid_, std::uint16_t{0})),
          ring_mask_(std::exchange(other.ring_mask_, 0)),
          slab_(std::move(other.slab_)),
          leased_(std::move(other.leased_)),
          stats_(std::exchange(other.stats_, UringMultishotStats{})) {
        if (ring_init_) {
            (void)std::construct_at(reinterpret_cast<struct io_uring*>(ring_storage_.data()),
                *ring_of(other.ring_storage_));
            other.ring_storage_.fill(std::byte{0});
        }
    }

    auto UringMultishotLoop::operator=(UringMultishotLoop&& other) noexcept -> UringMultishotLoop& {
        if (this == &other) return *this;
        reset();
        buf_ring_ = std::exchange(other.buf_ring_, nullptr);
        ring_init_ = std::exchange(other.ring_init_, false);
        entries_ = std::exchange(other.entries_, 0u);
        buf_size_ = std::exchange(other.buf_size_, 0u);
        bgid_ = std::exchange(other.bgid_, std::uint16_t{0});
        ring_mask_ = std::exchange(other.ring_mask_, 0);
        slab_ = std::move(other.slab_);
        leased_ = std::move(other.leased_);
        stats_ = std::exchange(other.stats_, UringMultishotStats{});
        if (ring_init_) {
            (void)std::construct_at(reinterpret_cast<struct io_uring*>(ring_storage_.data()),
                *ring_of(other.ring_storage_));
            other.ring_storage_.fill(std::byte{0});
        }
        return *this;
    }

    UringMultishotLoop::~UringMultishotLoop() {
        reset();
    }

    auto UringMultishotLoop::create(UringBufRingConfig cfg)
        -> std::expected<UringMultishotLoop, int> {
        if (!is_power_of_two(cfg.ring_entries) || cfg.ring_entries > 4096u ||
            !is_power_of_two(cfg.sq_entries) || cfg.sq_entries > 4096u ||
            cfg.buffer_size < 256u || cfg.buffer_size > 65536u) {
            return std::unexpected(EINVAL);
        }
        auto total_bytes = static_cast<std::size_t>(cfg.ring_entries) * cfg.buffer_size;
        if (total_bytes > kMaxMemoryBudget) return std::unexpected(ENOMEM);

        UringMultishotLoop loop;
        auto* ring = std::construct_at(reinterpret_cast<struct io_uring*>(loop.ring_storage_.data()));
        if (int rc = io_uring_queue_init(cfg.sq_entries, ring, 0); rc < 0) {
            return std::unexpected(-rc);
        }
        loop.ring_init_ = true;
        loop.entries_ = cfg.ring_entries;
        loop.buf_size_ = cfg.buffer_size;
        loop.bgid_ = cfg.buffer_group_id;
        loop.ring_mask_ = io_uring_buf_ring_mask(cfg.ring_entries);

        int err = 0;
        auto* buf_ring = io_uring_setup_buf_ring(ring, cfg.ring_entries, cfg.buffer_group_id, 0, &err);
        if (!buf_ring) {
            return std::unexpected(err < 0 ? -err : (err > 0 ? err : ENOSYS));
        }
        loop.buf_ring_ = buf_ring;

        loop.slab_.resize(total_bytes);
        loop.leased_.assign(cfg.ring_entries, 0u);
        for (std::uint32_t i = 0; i < cfg.ring_entries; ++i) {
            io_uring_buf_ring_add(
                buf_ring,
                loop.slot_ptr(static_cast<std::uint16_t>(i)),
                cfg.buffer_size,
                static_cast<std::uint16_t>(i),
                loop.ring_mask_,
                static_cast<int>(i));
        }
        io_uring_buf_ring_advance(buf_ring, static_cast<int>(cfg.ring_entries));
        return loop;
    }

    auto UringMultishotLoop::arm_recv_multishot(int fd, std::uint64_t tag) noexcept
        -> std::expected<void, int> {
        if (!ring_init_ || !buf_ring_ || fd < 0 || tag == kCancelTag) return std::unexpected(EINVAL);
        auto* ring = ring_of(ring_storage_);
        struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
        if (!sqe) {
            if (int rc = io_uring_submit(ring); rc < 0) return std::unexpected(-rc);
            sqe = io_uring_get_sqe(ring);
            if (!sqe) return std::unexpected(EAGAIN);
        }
        io_uring_prep_recv_multishot(sqe, fd, nullptr, 0, 0);
        sqe->flags |= IOSQE_BUFFER_SELECT;
        sqe->buf_group = bgid_;
        io_uring_sqe_set_data64(sqe, tag);
        ++stats_.rearms;
        return {};
    }

    auto UringMultishotLoop::arm_read_multishot(int fd, std::uint64_t tag) noexcept
        -> std::expected<void, int> {
        if (!ring_init_ || !buf_ring_ || fd < 0 || tag == kCancelTag) return std::unexpected(EINVAL);
        auto* ring = ring_of(ring_storage_);
        struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
        if (!sqe) {
            if (int rc = io_uring_submit(ring); rc < 0) return std::unexpected(-rc);
            sqe = io_uring_get_sqe(ring);
            if (!sqe) return std::unexpected(EAGAIN);
        }
        io_uring_prep_read_multishot(sqe, fd, 0, 0, bgid_);
        sqe->buf_group = bgid_;
        io_uring_sqe_set_data64(sqe, tag);
        ++stats_.rearms;
        return {};
    }

    auto UringMultishotLoop::submit() noexcept -> std::expected<void, int> {
        if (!ring_init_) return std::unexpected(EINVAL);
        if (int rc = io_uring_submit(ring_of(ring_storage_)); rc < 0) return std::unexpected(-rc);
        return {};
    }

    auto UringMultishotLoop::cancel_fd(int fd) noexcept -> std::expected<void, int> {
        if (!ring_init_ || fd < 0) return std::unexpected(EINVAL);
        auto* ring = ring_of(ring_storage_);
        struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
        if (!sqe) {
            if (int rc = io_uring_submit(ring); rc < 0) return std::unexpected(-rc);
            sqe = io_uring_get_sqe(ring);
            if (!sqe) return std::unexpected(EAGAIN);
        }
        io_uring_prep_cancel_fd(sqe, fd, IORING_ASYNC_CANCEL_ALL);
        io_uring_sqe_set_data64(sqe, kCancelTag);
        if (int rc = io_uring_submit(ring); rc < 0) return std::unexpected(-rc);
        return {};
    }

    auto UringMultishotLoop::poll_events(std::span<MultishotEvent> out,
                                         std::uint32_t wait_nr,
                                         std::uint32_t timeout_ms) noexcept
        -> std::expected<std::size_t, int> {
        if (!ring_init_ || !buf_ring_) return std::unexpected(EINVAL);
        if (out.empty()) return std::size_t{0};

        auto* ring = ring_of(ring_storage_);
        struct io_uring_cqe* cqe = nullptr;
        if (wait_nr > 0) {
            struct __kernel_timespec ts{};
            ts.tv_sec = static_cast<long long>(timeout_ms / 1000u);
            ts.tv_nsec = static_cast<long long>(timeout_ms % 1000u) * 1000000LL;
            int rc = io_uring_submit_and_wait_timeout(ring, &cqe, wait_nr, &ts, nullptr);
            if (rc < 0 && rc != -ETIME && rc != -EINTR) return std::unexpected(-rc);
        } else {
            int rc = io_uring_submit(ring);
            if (rc < 0) return std::unexpected(-rc);
        }

        std::size_t count = 0;
        unsigned head = 0;
        unsigned seen = 0;
        io_uring_for_each_cqe(ring, head, cqe) {
            if (count == out.size()) break;
            ++seen;
            auto tag = io_uring_cqe_get_data64(cqe);
            if (tag == kCancelTag) continue;

            MultishotEvent ev{};
            ev.tag = tag;
            ev.result = cqe->res;
            ev.more_coming = (cqe->flags & IORING_CQE_F_MORE) != 0u;
            ev.has_buffer = (cqe->flags & IORING_CQE_F_BUFFER) != 0u;
            if (ev.has_buffer) {
                ev.buffer_id = static_cast<std::uint16_t>(cqe->flags >> IORING_CQE_BUFFER_SHIFT);
                if (ev.buffer_id < entries_ && !leased_[ev.buffer_id]) {
                    leased_[ev.buffer_id] = 1u;
                    ++stats_.buffers_leased;
                }
            }
            ++stats_.cqes_total;
            if (ev.more_coming) ++stats_.multishot_hits;
            if (ev.result == -ENOBUFS) ++stats_.enobufs_count;
            if (ev.result > 0) stats_.bytes_received += static_cast<std::uint64_t>(ev.result);
            ev.needs_rearm = !ev.more_coming && ev.result != 0 && ev.result != -ECANCELED;
            out[count++] = ev;
        }
        if (seen > 0) io_uring_cq_advance(ring, seen);
        return count;
    }

    auto UringMultishotLoop::buffer_view(std::uint16_t bid, std::size_t len) const noexcept
        -> std::span<std::uint8_t const> {
        if (!ring_init_ || bid >= entries_ || !leased_[bid]) return {};
        auto clamped = std::min(len, static_cast<std::size_t>(buf_size_));
        return {slot_ptr(bid), clamped};
    }

    auto UringMultishotLoop::recycle(std::uint16_t bid) noexcept -> bool {
        if (!ring_init_ || !buf_ring_ || bid >= entries_ || !leased_[bid]) return false;
        leased_[bid] = 0u;
        --stats_.buffers_leased;
        auto* buf_ring = buf_ring_of(buf_ring_);
        io_uring_buf_ring_add(
            buf_ring,
            slot_ptr(bid),
            buf_size_,
            bid,
            ring_mask_,
            0);
        io_uring_buf_ring_advance(buf_ring, 1);
        return true;
    }

    auto UringMultishotLoop::ring_fd() const noexcept -> int {
        return ring_init_ ? ring_of(ring_storage_)->ring_fd : -1;
    }
    auto UringMultishotLoop::ring_entries() const noexcept -> std::uint32_t {
        return entries_;
    }
    auto UringMultishotLoop::buffer_size() const noexcept -> std::uint32_t {
        return buf_size_;
    }
    auto UringMultishotLoop::leased_count() const noexcept -> std::uint32_t {
        return stats_.buffers_leased;
    }
    auto UringMultishotLoop::stats() const noexcept -> UringMultishotStats {
        return stats_;
    }
}
