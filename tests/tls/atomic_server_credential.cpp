import std;
import tls.server_credential;

using tls::AtomicServerCredential;
using tls::ServerCredential;
using tls::ServerCredentialError;

namespace {
    auto test_empty_and_basic() -> bool {
        AtomicServerCredential holder;
        if (!holder.empty() || holder.generation() != 0) return false;
        auto empty_clone = holder.clone_current();
        if (empty_clone || empty_clone.error() != ServerCredentialError::invalid_state) return false;

        auto c1 = ServerCredential::generate_ed25519();
        auto c2 = ServerCredential::generate_ed25519();
        if (!c1 || !c2) return false;
        std::vector<std::uint8_t> cert1(c1->certificate().begin(), c1->certificate().end());
        std::vector<std::uint8_t> cert2(c2->certificate().begin(), c2->certificate().end());

        if (holder.update(std::move(*c1)) != 1 || holder.generation() != 1 || holder.empty()) return false;
        auto first = holder.clone_current();
        auto cached = holder.clone_current(); // hits thread_local cache
        if (!first || !cached || !std::ranges::equal(first->certificate(), cert1) ||
            !std::ranges::equal(cached->certificate(), cert1)) return false;

        // Rotate credential: thread_local cache must detect generation change immediately.
        if (holder.update(std::move(*c2)) != 2 || holder.generation() != 2) return false;
        auto rotated = holder.clone_current();
        if (!rotated || !std::ranges::equal(rotated->certificate(), cert2)) return false;
        return true;
    }

    auto test_aba_same_address() -> bool {
        // Destroy AtomicServerCredential and construct a brand-new instance at the EXACT SAME address.
        // Unique instance_id_ must prevent stale thread_local cache hit!
        alignas(AtomicServerCredential) std::byte storage[sizeof(AtomicServerCredential)];

        auto c1 = ServerCredential::generate_ed25519();
        auto c2 = ServerCredential::generate_ed25519();
        if (!c1 || !c2) return false;
        std::vector<std::uint8_t> cert1(c1->certificate().begin(), c1->certificate().end());
        std::vector<std::uint8_t> cert2(c2->certificate().begin(), c2->certificate().end());
        if (cert1 == cert2) return false;

        auto* h1 = new (storage) AtomicServerCredential();
        if (h1->update(std::move(*c1)) != 1) { h1->~AtomicServerCredential(); return false; }
        auto r1 = h1->clone_current(); // populates thread_local cache for (id1, gen=1)
        bool ok1 = r1 && std::ranges::equal(r1->certificate(), cert1);
        h1->~AtomicServerCredential();
        if (!ok1) return false;

        auto* h2 = new (storage) AtomicServerCredential();
        if (h2->update(std::move(*c2)) != 1) { h2->~AtomicServerCredential(); return false; }
        // Same address, same generation == 1, DIFFERENT instance_id_!
        auto r2 = h2->clone_current();
        bool ok2 = r2 && std::ranges::equal(r2->certificate(), cert2);
        h2->~AtomicServerCredential();
        return ok2;
    }

    auto test_concurrent_readers_and_rotations() -> bool {
        constexpr int kReaders = 8;
        constexpr int kRotations = 16;
        AtomicServerCredential holder;

        std::vector<std::vector<std::uint8_t>> published_certs;
        published_certs.reserve(kRotations + 1);
        auto init = ServerCredential::generate_ed25519();
        if (!init) return false;
        published_certs.emplace_back(init->certificate().begin(), init->certificate().end());
        if (holder.update(std::move(*init)) != 1) return false;

        // Pre-generate rotation credentials so writer updates rapidly while readers hammer clone_current().
        std::vector<ServerCredential> next_creds;
        next_creds.reserve(kRotations);
        for (int i = 0; i < kRotations; ++i) {
            auto c = ServerCredential::generate_ed25519();
            if (!c) return false;
            published_certs.emplace_back(c->certificate().begin(), c->certificate().end());
            next_creds.push_back(std::move(*c));
        }

        std::barrier start(kReaders + 1);
        std::atomic<bool> writer_done{false};
        std::atomic<bool> ok{true};
        std::atomic<std::size_t> total_clones{0};

        std::vector<std::thread> readers;
        for (int r = 0; r < kReaders; ++r) {
            readers.emplace_back([&] {
                start.arrive_and_wait();
                std::size_t count = 0;
                while (!writer_done.load(std::memory_order_acquire) || count < 2000) {
                    auto cloned = holder.clone_current();
                    if (!cloned || cloned->certificate().empty() || !cloned->scheme()) {
                        ok.store(false, std::memory_order_relaxed);
                        return;
                    }
                    ++count;
                }
                // After writer finishes, every reader thread MUST immediately see the final cert!
                auto final_clone = holder.clone_current();
                if (!final_clone || !std::ranges::equal(final_clone->certificate(), published_certs.back())) {
                    ok.store(false, std::memory_order_relaxed);
                    return;
                }
                // Verify signing works with the cloned credential.
                std::array<std::uint8_t, 32> digest{};
                if (!final_clone->sign(::crypto::Hash::sha256, digest)) {
                    ok.store(false, std::memory_order_relaxed);
                    return;
                }
                total_clones.fetch_add(count, std::memory_order_relaxed);
            });
        }

        start.arrive_and_wait();
        for (int i = 0; i < kRotations; ++i) {
            holder.update(std::move(next_creds[i]));
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        writer_done.store(true, std::memory_order_release);
        for (auto& th : readers) th.join();
        return ok.load() && total_clones.load() >= static_cast<std::size_t>(kReaders * 2000);
    }
}

auto main() -> int {
    if (!test_empty_and_basic()) return 1;
    if (!test_aba_same_address()) return 2;
    if (!test_concurrent_readers_and_rotations()) return 3;
    std::println("AtomicServerCredential lock-free cache, ABA safety, and concurrent rotation passed");
}
