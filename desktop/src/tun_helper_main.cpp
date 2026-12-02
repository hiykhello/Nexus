// Unified cross-platform entrypoint for the persistent TUN helper binary (`nexus-tun-helper` / `nexus-tun-helper.exe`).
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <winsvc.h>

#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif
#elif defined(__APPLE__)
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

import std;
import desktop.tun_helper_protocol;

#ifdef _WIN32
#include "tun_helper_win_impl.hpp"
#elif defined(__APPLE__)
#include "tun_helper_macos_impl.hpp"
#else
auto main() -> int { return 1; }
#endif
