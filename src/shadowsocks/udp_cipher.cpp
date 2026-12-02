module shadowsocks.udp_cipher;
import std;
import crypto;
import crypto.aead_context;
import shadowsocks.key;
import shadowsocks.identity;

namespace shadowsocks {
    namespace {
        constexpr std::size_t max_packet=65535;
        constexpr std::size_t stack_buf_size=2048;
        auto algorithm(std::size_t size) -> crypto::Aead {
            return size==16 ? crypto::Aead::aes_128_gcm : crypto::Aead::aes_256_gcm;
        }
        auto decrypt_error(crypto::Error error) noexcept -> UdpCipherError {
            return error==crypto::Error::authentication_failed ? UdpCipherError::authentication : UdpCipherError::crypto;
        }
    }
    auto seal_udp(std::span<std::uint8_t const> psk,std::span<std::uint8_t const,16> header,
                  std::span<std::uint8_t const> body,CipherMethod method,
                  std::span<std::array<std::uint8_t,32> const> identities) -> std::expected<std::vector<std::uint8_t>,UdpCipherError> {
        if (psk.size()!=32 && (psk.size()!=16 || method!=CipherMethod::aes)) return std::unexpected(UdpCipherError::invalid_key);
        if (identities.size()>8 || (!identities.empty() && method!=CipherMethod::aes))
            return std::unexpected(UdpCipherError::invalid_key);
        auto overhead=udp_cipher_overhead(method)+16*identities.size();
        if (body.size()>max_packet-overhead) return std::unexpected(UdpCipherError::invalid_length);
        auto const total=overhead+body.size();
        std::array<std::uint8_t,stack_buf_size> stack_out;
        std::unique_ptr<std::uint8_t[]> heap_out;
        std::uint8_t* out=total<=stack_out.size() ? stack_out.data() : (heap_out=std::make_unique_for_overwrite<std::uint8_t[]>(total)).get();
        if (method==CipherMethod::chacha20) {
            std::span<std::uint8_t,24> nonce{out,24};
            if (!crypto::random_bytes(nonce)) return std::unexpected(UdpCipherError::crypto);
            crypto::AeadContext ctx;
            if (!ctx.reset(crypto::Aead::xchacha20_poly1305,psk)) return std::unexpected(UdpCipherError::crypto);
            auto sealed=ctx.seal_scatter_to(std::span<std::uint8_t>(out+24,total-24),nonce,header,body);
            if (!sealed || *sealed!=total-24) return std::unexpected(UdpCipherError::crypto);
            return std::vector<std::uint8_t>(out,out+total);
        }
        auto header_key=identities.empty() ? psk : std::span(identities.front()).first(psk.size());
        auto encrypted=transform_aes_block(header_key,header,true);
        auto key=SessionKey::derive_udp(psk,header.first<8>());
        if (!encrypted || !key) return std::unexpected(UdpCipherError::crypto);
        std::memcpy(out,encrypted->data(),16);
        std::size_t pos=16;
        for (std::size_t i=0;i<identities.size();++i) {
            auto next=i+1==identities.size() ? psk : std::span(identities[i+1]).first(psk.size());
            auto hash=identity_hash(next);
            for (std::size_t j=0;j<hash.size();++j) hash[j]^=header[j];
            auto block=transform_aes_block(std::span(identities[i]).first(psk.size()),hash,true);
            if (!block) return std::unexpected(UdpCipherError::crypto);
            std::memcpy(out+pos,block->data(),16);
            pos+=16;
        }
        crypto::AeadContext ctx;
        if (!ctx.reset(algorithm(psk.size()),key->view())) return std::unexpected(UdpCipherError::crypto);
        auto sealed=ctx.seal_to(std::span<std::uint8_t>(out+pos,body.size()+16),header.subspan<4,12>(),body);
        if (!sealed || *sealed!=body.size()+16) return std::unexpected(UdpCipherError::crypto);
        return std::vector<std::uint8_t>(out,out+total);
    }
    auto open_udp(std::span<std::uint8_t const> psk,std::span<std::uint8_t const> packet,CipherMethod method)
        -> std::expected<UdpPlaintext,UdpCipherError> {
        if (psk.size()!=32 && (psk.size()!=16 || method!=CipherMethod::aes)) return std::unexpected(UdpCipherError::invalid_key);
        if (packet.size()<udp_cipher_overhead(method) || packet.size()>max_packet)
            return std::unexpected(UdpCipherError::invalid_length);
        if (method==CipherMethod::chacha20) {
            auto const plain_len=packet.size()-40;
            std::array<std::uint8_t,stack_buf_size> stack_plain;
            std::unique_ptr<std::uint8_t[]> heap_plain;
            std::uint8_t* plain=plain_len<=stack_plain.size() ? stack_plain.data() : (heap_plain=std::make_unique_for_overwrite<std::uint8_t[]>(plain_len)).get();
            struct PlainGuard { std::uint8_t* ptr; std::size_t len; ~PlainGuard() { if (ptr && len) crypto::cleanse({ptr,len}); } } cleanse{plain,plain_len};
            crypto::AeadContext ctx;
            if (!ctx.reset(crypto::Aead::xchacha20_poly1305,psk)) return std::unexpected(UdpCipherError::crypto);
            auto opened=ctx.open_to(std::span<std::uint8_t>(plain,plain_len),packet.first<24>(),packet.subspan<24>());
            if (!opened || *opened!=plain_len) return std::unexpected(decrypt_error(opened ? crypto::Error::backend_failure : opened.error()));
            UdpPlaintext result;
            std::memcpy(result.separate_header.data(),plain,16);
            result.body.assign(plain+16,plain+plain_len);
            return result;
        }
        auto header=transform_aes_block(psk,packet.first<16>(),false);
        if (!header) return std::unexpected(UdpCipherError::crypto);
        return open_udp_aes_body(psk,*header,packet.subspan(16));
    }
    auto open_udp_aes_body(std::span<std::uint8_t const> psk,
        std::array<std::uint8_t,16> header,std::span<std::uint8_t const> ciphertext)
        -> std::expected<UdpPlaintext,UdpCipherError> {
        if (psk.size()!=16 && psk.size()!=32) return std::unexpected(UdpCipherError::invalid_key);
        if (ciphertext.size()<16 || ciphertext.size()>max_packet-header.size())
            return std::unexpected(UdpCipherError::invalid_length);
        auto view=std::span<std::uint8_t const,16>{header};
        auto key=SessionKey::derive_udp(psk,view.first<8>());
        if (!key) return std::unexpected(UdpCipherError::crypto);
        auto const plain_len=ciphertext.size()-16;
        std::array<std::uint8_t,stack_buf_size> stack_plain;
        std::unique_ptr<std::uint8_t[]> heap_plain;
        std::uint8_t* plain=plain_len<=stack_plain.size() ? stack_plain.data() : (heap_plain=std::make_unique_for_overwrite<std::uint8_t[]>(plain_len)).get();
        struct PlainGuard { std::uint8_t* ptr; std::size_t len; ~PlainGuard() { if (ptr && len) crypto::cleanse({ptr,len}); } } cleanse{plain,plain_len};
        crypto::AeadContext ctx;
        if (!ctx.reset(algorithm(psk.size()),key->view())) return std::unexpected(UdpCipherError::crypto);
        auto opened=ctx.open_to(std::span<std::uint8_t>(plain,plain_len),view.subspan<4,12>(),ciphertext);
        if (!opened || *opened!=plain_len) return std::unexpected(decrypt_error(opened ? crypto::Error::backend_failure : opened.error()));
        return UdpPlaintext{header,std::vector<std::uint8_t>(plain,plain+plain_len)};
    }
}
