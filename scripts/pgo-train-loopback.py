#!/usr/bin/env python3
"""Self-contained cross-platform loopback PGO training workload for Nexus.

Works on Linux, macOS, and Windows. Exercises SOCKS5 (TCP bulk, short-connection
CPS, UDP ASSOCIATE), HTTP (plain HTTP/1.1 forwarding and HTTP CONNECT),
Shadowsocks-2022 (AES-128-GCM native UDP + ChaCha20-Poly1305 UoT v2), and
Hysteria2 (QUIC TCP + UDP) using only the target Nexus binary and stdlib servers.
"""

import argparse, contextlib, ctypes, json, os, secrets, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

if os.name != "nt":
    import pty, select


def exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise RuntimeError(f"unexpected EOF after {len(buf)}/{size} bytes")
        buf.extend(chunk)
    return bytes(buf)


def reserve_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def reserve_dual_port() -> int:
    for _ in range(64):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ts:
            ts.bind(("127.0.0.1", 0))
            port = ts.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as us:
                try:
                    us.bind(("127.0.0.1", port))
                    return port
                except OSError:
                    continue
    raise RuntimeError("failed to reserve a dual TCP/UDP port")


def chmod_0600(path: Path) -> None:
    if os.name != "nt":
        path.chmod(0o600)


def tcp_port_ready(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    except OSError:
        return False


def stop_nexus_proc(proc: subprocess.Popen[bytes]) -> None:
    """Stop Nexus gracefully so atexit flushes LLVM .profraw on all platforms."""
    if proc.poll() is not None:
        return
    if os.name == "nt":
        k32 = ctypes.windll.kernel32
        k32.OpenEventW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
        k32.OpenEventW.restype = ctypes.c_void_p
        k32.SetEvent.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k32.OpenEventW(0x0002, 0, f"Local\\nexus-stop-{proc.pid}")
        if h:
            try:
                k32.SetEvent(h)
            finally:
                k32.CloseHandle(h)
        else:
            proc.terminate()
    else:
        proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


class LoopbackEchoServer:
    """Multithreaded local TCP echo, HTTP/1.1 origin, and UDP echo server."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._tcp, self._http = self._bind_tcp(), self._bind_tcp()
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp.bind(("127.0.0.1", 0))
        self._udp.settimeout(0.2)
        self.tcp_port, self.http_port, self.udp_port = self._tcp.getsockname()[1], self._http.getsockname()[1], self._udp.getsockname()[1]
        self._threads = [
            threading.Thread(target=self._accept_loop, args=(self._tcp, self._handle_echo), daemon=True),
            threading.Thread(target=self._accept_loop, args=(self._http, self._handle_http), daemon=True),
            threading.Thread(target=self._serve_udp, daemon=True),
        ]

    @staticmethod
    def _bind_tcp() -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(128)
        s.settimeout(0.2)
        return s

    def __enter__(self) -> "LoopbackEchoServer":
        for t in self._threads: t.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        for s in (self._tcp, self._http, self._udp):
            with contextlib.suppress(OSError): s.close()
        for t in self._threads: t.join(timeout=3)

    def _accept_loop(self, listener: socket.socket, handler) -> None:
        while not self._stop.is_set():
            try: conn, _ = listener.accept()
            except TimeoutError: continue
            except OSError: break
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    @staticmethod
    def _handle_echo(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10)
            while True:
                try: data = conn.recv(65536)
                except OSError: break
                if not data: break
                conn.sendall(data)

    @staticmethod
    def _handle_http(conn: socket.socket) -> None:
        body = b"nexus-pgo-http-ok\n" * 64
        resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
        with conn:
            conn.settimeout(5)
            head = bytearray()
            while b"\r\n\r\n" not in head and len(head) < 16384:
                if not (chunk := conn.recv(4096)): return
                head.extend(chunk)
            conn.sendall(resp)

    def _serve_udp(self) -> None:
        while not self._stop.is_set():
            try: data, peer = self._udp.recvfrom(65535)
            except TimeoutError: continue
            except OSError: break
            with contextlib.suppress(OSError): self._udp.sendto(data, peer)


@contextlib.contextmanager
def run_nexus(binary: Path, config: Path, profraw_dir: Path, expected_listeners: int = 1, ready_tcp_port: int | None = None):
    env = os.environ.copy()
    env["LLVM_PROFILE_FILE"] = str(profraw_dir / "nexus-%p-%m.profraw")
    out_buf, err_buf, lock, stop_drain, raised = bytearray(), bytearray(), threading.Lock(), threading.Event(), False
    master_fd: int | None = None
    threads: list[threading.Thread] = []

    if os.name == "nt":
        proc = subprocess.Popen([str(binary), "run", "--config", str(config)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        def pump(stream, dst: bytearray) -> None:
            while stream is not None and (chunk := stream.read(4096)):
                with lock:
                    dst.extend(chunk)
        threads = [threading.Thread(target=pump, args=(proc.stdout, out_buf), daemon=True),
                   threading.Thread(target=pump, args=(proc.stderr, err_buf), daemon=True)]
        for t in threads:
            t.start()
    else:
        master_fd, slave_fd = pty.openpty()
        proc = subprocess.Popen([str(binary), "run", "--config", str(config)], stdout=slave_fd, stderr=subprocess.PIPE, env=env, close_fds=True)
        os.close(slave_fd)
        def drain_pty() -> None:
            while not stop_drain.is_set() and master_fd is not None:
                if not select.select([master_fd], [], [], 0.1)[0]:
                    continue
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                with lock:
                    out_buf.extend(chunk)

    try:
        start = time.monotonic()
        deadline = start + 15.0
        while True:
            if proc.poll() is not None:
                for t in threads:
                    t.join(timeout=1)
                err_txt = err_buf.decode(errors="replace") if os.name == "nt" else (proc.stderr.read().decode(errors="replace") if proc.stderr else "")
                raise RuntimeError(f"nexus exited early ({proc.returncode}): {out_buf.decode(errors='replace')} {err_txt}")
            with lock:
                heard = out_buf.count(b"listening") >= expected_listeners
            if heard or (os.name == "nt" and ((ready_tcp_port and tcp_port_ready(ready_tcp_port)) or (ready_tcp_port is None and time.monotonic() - start >= 0.8))):
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"nexus readiness timeout: {out_buf.decode(errors='replace')}")
            if master_fd is not None:
                if select.select([master_fd], [], [], 0.1)[0]:
                    with contextlib.suppress(OSError):
                        with lock:
                            out_buf.extend(os.read(master_fd, 4096))
            else:
                time.sleep(0.05)
        if master_fd is not None:
            t = threading.Thread(target=drain_pty, daemon=True)
            t.start()
            threads.append(t)
        yield proc
    except BaseException:
        raised = True
        raise
    finally:
        stop_nexus_proc(proc)
        stop_drain.set()
        if master_fd is not None:
            with contextlib.suppress(OSError):
                os.close(master_fd)
        for t in threads:
            t.join(timeout=2)
        stderr_out = err_buf.decode(errors="replace") if os.name == "nt" else (proc.stderr.read().decode(errors="replace") if proc.stderr else "")
        for s in (proc.stdout, proc.stderr):
            if s:
                with contextlib.suppress(OSError):
                    s.close()
        if not raised and proc.returncode not in (0, None):
            raise RuntimeError(f"nexus exited with code {proc.returncode}: {stderr_out}")


def socks5_connect(proxy_port: int, target_port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=8)
    sock.settimeout(12)
    sock.sendall(b"\x05\x01\x00")
    if exact(sock, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 greeting rejected")
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port))
    rep = exact(sock, 10)
    if rep[1] != 0:
        raise RuntimeError(f"SOCKS5 connect failed: {rep[1]}")
    return sock


def exercise_socks5_tcp(proxy_port: int, echo_port: int, streams: int, bytes_per_stream: int, short_conns: int) -> None:
    chunk = bytes(range(256)) * 256  # 64 KiB

    def bulk_one() -> None:
        with socks5_connect(proxy_port, echo_port) as s:
            recv_total = 0
            def reader() -> None:
                nonlocal recv_total
                while recv_total < bytes_per_stream:
                    data = s.recv(65536)
                    if not data:
                        raise RuntimeError(f"bulk EOF at {recv_total}/{bytes_per_stream}")
                    recv_total += len(data)
            rt = threading.Thread(target=reader)
            rt.start()
            remaining = bytes_per_stream
            while remaining > 0:
                n = min(remaining, len(chunk))
                s.sendall(chunk[:n])
                remaining -= n
            s.shutdown(socket.SHUT_WR)
            rt.join(timeout=30)
            if rt.is_alive() or recv_total != bytes_per_stream:
                raise RuntimeError(f"bulk echo mismatch: {recv_total}/{bytes_per_stream}")

    def cps_worker(count: int) -> None:
        msg = b"nexus-pgo-cps-ping-0123456789abcdef"
        for _ in range(count):
            with socks5_connect(proxy_port, echo_port) as s:
                s.sendall(msg)
                if exact(s, len(msg)) != msg:
                    raise RuntimeError("short-conn echo mismatch")

    with ThreadPoolExecutor(max_workers=streams) as pool:
        for f in [pool.submit(bulk_one) for _ in range(streams)]:
            f.result()
        for f in [pool.submit(cps_worker, max(1, short_conns // streams)) for _ in range(streams)]:
            f.result()


def exercise_socks5_udp(proxy_port: int, udp_echo_port: int, packets: int) -> None:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=8) as ctrl:
        ctrl.settimeout(8)
        ctrl.sendall(b"\x05\x01\x00")
        if exact(ctrl, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 UDP greeting rejected")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = exact(ctrl, 10)
        if rep[1] != 0:
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {rep[1]}")
        relay_port = struct.unpack("!H", rep[8:10])[0]
        hdr = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp_echo_port)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(5)
            for i in range(packets):
                pkt = hdr + f"udp-pgo-{i:04d}-".encode() + (b"x" * 200)
                udp.sendto(pkt, ("127.0.0.1", relay_port))
                if udp.recvfrom(65535)[0] != pkt:
                    raise RuntimeError("SOCKS5 UDP echo mismatch")


def exercise_http_proxy(proxy_port: int, http_port: int, echo_port: int) -> None:
    def forward_worker(count: int) -> None:
        req = f"GET http://127.0.0.1:{http_port}/pgo HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n".encode()
        for _ in range(count):
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=8) as s:
                s.settimeout(8)
                s.sendall(req)
                out = bytearray()
                while part := s.recv(16384):
                    out.extend(part)
                if not out.startswith(b"HTTP/1.1 200 OK") or b"nexus-pgo-http-ok" not in out:
                    raise RuntimeError("HTTP forward response mismatch")

    def connect_worker(count: int, payload_bytes: int) -> None:
        req = f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode()
        data = b"H" * payload_bytes
        for _ in range(count):
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=8) as s:
                s.settimeout(10)
                s.sendall(req)
                hdr = bytearray()
                while b"\r\n\r\n" not in hdr:
                    hdr.extend(exact(s, 1))
                if not hdr.startswith(b"HTTP/1.1 200"):
                    raise RuntimeError(f"HTTP CONNECT failed: {hdr!r}")
                s.sendall(data)
                if exact(s, len(data)) != data:
                    raise RuntimeError("HTTP CONNECT echo mismatch")

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(forward_worker, 30) for _ in range(4)]
        futs += [pool.submit(connect_worker, 20, 4096) for _ in range(4)]
        futs += [pool.submit(connect_worker, 2, 1024 * 1024) for _ in range(2)]
        for f in futs:
            f.result()


def kdl_str(value: object) -> str:
    esc = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    out = ['"']
    for ch in str(value):
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"lone surrogate U+{code:04X} is not valid in KDL strings")
        if ch in esc:
            out.append(esc[ch])
        elif code <= 0x1F or 0x7F <= code <= 0x9F or code in (0x200E, 0x200F, 0x2028, 0x2029, 0xFEFF) or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            out.append(f"\\u{{{code:04x}}}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def find_openssl() -> str | None:
    if found := shutil.which("openssl"):
        return found
    if os.name == "nt":
        for cand in (r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"):
            if Path(cand).is_file():
                return cand
    return None


def generate_selfsigned_pem(openssl_bin: str, cert_path: Path, key_path: Path) -> None:
    subprocess.run(
        [openssl_bin, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(key_path), "-out", str(cert_path)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    chmod_0600(key_path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Path to Nexus binary (usually PGO Stage 1)")
    parser.add_argument("--profraw-dir", type=Path, required=True, help="Directory for LLVM .profraw output")
    parser.add_argument("--client-only", action="store_true", help="Skip server-inbound SS-2022/Hy2 pairs")
    parser.add_argument("--allow-empty-profraw", action="store_true", help="Allow zero .profraw files")
    args = parser.parse_args()

    binary, profraw_dir = args.binary.resolve(strict=True), args.profraw_dir.resolve()
    profraw_dir.mkdir(parents=True, exist_ok=True)
    cli_env = os.environ.copy()
    cli_env["LLVM_PROFILE_FILE"] = str(profraw_dir / "nexus-%p-%m.profraw")
    ver = json.loads(subprocess.check_output([str(binary), "--version", "--json"], text=True, encoding="utf-8", env=cli_env))
    is_client_only = args.client_only or ("client-only" in ver.get("features", []))

    with tempfile.TemporaryDirectory(prefix="nexus-pgo-train-") as tmp_str, LoopbackEchoServer() as echo:
        root = Path(tmp_str)
        socks_port, http_proxy_port = reserve_port(socket.SOCK_STREAM), reserve_port(socket.SOCK_STREAM)
        socks_cfg, http_cfg = root / "socks5.kdl", root / "http.kdl"
        socks_cfg.write_text(
            f'schema-version 1\nrole "client"\nworkers 2\ninbounds {{\n  socks5 "local" {{ listen host="127.0.0.1" port={socks_port}; authentication "none"; }}\n}}\noutbounds {{ direct "direct"; block "reject"; }}\nrouting {{ final "direct"; }}\n',
            encoding="utf-8",
        )
        http_cfg.write_text(
            f'schema-version 1\nrole "client"\nworkers 2\ninbounds {{\n  http "local" {{ listen host="127.0.0.1" port={http_proxy_port}; authentication "none"; }}\n}}\noutbounds {{ direct "direct"; block "reject"; }}\nrouting {{ final "direct"; }}\n',
            encoding="utf-8",
        )
        subprocess.run([str(binary), "check", "--config", str(socks_cfg)], check=True, env=cli_env, stdout=subprocess.DEVNULL)
        subprocess.run([str(binary), "generate", "uuid"], check=True, env=cli_env, stdout=subprocess.DEVNULL)
        print("  [train] Phase 1/4: SOCKS5 TCP bulk + CPS + UDP...", flush=True)
        with run_nexus(binary, socks_cfg, profraw_dir, ready_tcp_port=socks_port):
            exercise_socks5_tcp(socks_port, echo.tcp_port, streams=4, bytes_per_stream=4 * 1024 * 1024, short_conns=200)
            exercise_socks5_udp(socks_port, echo.udp_port, packets=128)
        print("  [train] Phase 2/4: HTTP forward + CONNECT...", flush=True)
        with run_nexus(binary, http_cfg, profraw_dir, ready_tcp_port=http_proxy_port):
            exercise_http_proxy(http_proxy_port, echo.http_port, echo.tcp_port)

        if not is_client_only:
            for method, key_size, bulk_mb, udp_opt in (
                ("2022-blake3-aes-128-gcm", 16, 4, 'udp-mode "native";'),
                ("2022-blake3-chacha20-poly1305", 32, 2, 'udp-over-tcp "v2";'),
            ):
                ss_key = subprocess.check_output([str(binary), "generate", "ss2022-key", str(key_size)], text=True, encoding="utf-8", env=cli_env).strip()
                key_file = root / f"ss-{key_size}.key"
                key_file.write_text(ss_key + "\n", encoding="utf-8")
                chmod_0600(key_file)
                ss_srv_port, ss_cli_port = reserve_dual_port(), reserve_port(socket.SOCK_STREAM)
                ss_srv_cfg, ss_cli_cfg = root / f"ss-srv-{key_size}.kdl", root / f"ss-cli-{key_size}.kdl"
                ss_srv_cfg.write_text(
                    f'schema-version 1\nrole "server"\nworkers 2\ninbounds {{\n  shadowsocks "ss" {{ listen host="127.0.0.1" port={ss_srv_port}; method {kdl_str(method)}; key-file {kdl_str(key_file)}; }}\n}}\noutbounds {{ direct "direct"; block "reject"; }}\nrouting {{ final "direct"; }}\n',
                    encoding="utf-8",
                )
                ss_cli_cfg.write_text(
                    f'schema-version 1\nrole "client"\nworkers 2\ninbounds {{\n  socks5 "local" {{ listen host="127.0.0.1" port={ss_cli_port}; authentication "none"; }}\n}}\noutbounds {{\n  direct "direct"\n  outbound "ss" type="shadowsocks" {{ server host="127.0.0.1" port={ss_srv_port}; method {kdl_str(method)}; key-file {kdl_str(key_file)}; {udp_opt} }}\n}}\nrouting {{ final "ss"; }}\n',
                    encoding="utf-8",
                )
                print(f"  [train] Phase 3/4: SS-2022 ({method}) TCP bulk + CPS + UDP...", flush=True)
                with run_nexus(binary, ss_srv_cfg, profraw_dir, ready_tcp_port=ss_srv_port), run_nexus(binary, ss_cli_cfg, profraw_dir, ready_tcp_port=ss_cli_port):
                    exercise_socks5_tcp(ss_cli_port, echo.tcp_port, streams=4, bytes_per_stream=bulk_mb * 1024 * 1024, short_conns=120)
                    exercise_socks5_udp(ss_cli_port, echo.udp_port, packets=96)

            if openssl_bin := find_openssl():
                cert_path, key_path, pw_file = root / "hy2.crt", root / "hy2.key", root / "hy2.pw"
                generate_selfsigned_pem(openssl_bin, cert_path, key_path)
                pw_file.write_text(f"{secrets.token_urlsafe(18)}\n", encoding="utf-8")
                chmod_0600(pw_file)
                hy2_srv_port, hy2_cli_port = reserve_port(socket.SOCK_DGRAM), reserve_port(socket.SOCK_STREAM)
                hy2_srv_cfg, hy2_cli_cfg = root / "hy2-srv.kdl", root / "hy2-cli.kdl"
                hy2_srv_cfg.write_text(
                    f'schema-version 1\nrole "server"\nworkers 2\ninbounds {{\n  inbound "edge" type="hysteria2" {{\n    listen host="127.0.0.1" port={hy2_srv_port};\n    authentication {{ user "pgo" password-file={kdl_str(pw_file)}; }}\n    tls {{ certificate-file {kdl_str(cert_path)}; private-key-file {kdl_str(key_path)}; }}\n  }}\n}}\noutbounds {{ outbound "direct" type="direct"; }}\nrouting {{ final "direct"; }}\n',
                    encoding="utf-8",
                )
                hy2_cli_cfg.write_text(
                    f'schema-version 1\nrole "client"\nworkers 2\ninbounds {{\n  inbound "local" type="socks5" {{ listen host="127.0.0.1" port={hy2_cli_port}; authentication "none"; }}\n}}\noutbounds {{\n  outbound "direct" type="direct"\n  outbound "edge" type="hysteria2" {{\n    server host="127.0.0.1" port={hy2_srv_port}; udp-fragment #false;\n    authentication {{ password-file {kdl_str(pw_file)}; }}\n    tls {{ server-name "localhost"; ca-file {kdl_str(cert_path)}; verify #true; }}\n  }}\n}}\nrouting {{ final "edge"; }}\n',
                    encoding="utf-8",
                )
                print("  [train] Phase 4/4: Hysteria2 QUIC TCP bulk + CPS + UDP...", flush=True)
                with run_nexus(binary, hy2_srv_cfg, profraw_dir), run_nexus(binary, hy2_cli_cfg, profraw_dir, ready_tcp_port=hy2_cli_port):
                    exercise_socks5_tcp(hy2_cli_port, echo.tcp_port, streams=4, bytes_per_stream=4 * 1024 * 1024, short_conns=120)
                    exercise_socks5_udp(hy2_cli_port, echo.udp_port, packets=128)
            else:
                print("  [train] Phase 4/4 skipped (openssl not found in PATH)", flush=True)
        else:
            print("  [train] Phases 3-4 skipped (client-only binary has no server inbounds)", flush=True)

    profraws = [p for p in sorted(profraw_dir.glob("*.profraw")) if p.stat().st_size > 0]
    if not profraws and not args.allow_empty_profraw:
        print(f"error: no non-empty .profraw files produced in {profraw_dir}", file=sys.stderr)
        return 1
    print(f"  [train] Complete ({len(profraws)} .profraw file(s))", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
