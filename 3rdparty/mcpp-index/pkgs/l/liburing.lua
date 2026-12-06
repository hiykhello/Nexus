-- Pinned upstream liburing source archive, compiled statically for Linux (glibc & musl).
package = {
  spec = "1",
  name = "liburing",
  description = "Pinned liburing static Linux io_uring library",
  licenses = { "MIT", "LGPL-2.1-only" },
  repo = "https://github.com/axboe/liburing",
  type = "package",
  archs = { "x86_64", "aarch64" },
  xpm = {
    linux = { ["2.15.0"] = {
      url = "https://github.com/axboe/liburing/archive/refs/tags/liburing-2.15.tar.gz",
      sha256 = "8d052f2622dcb3678cbaee5ff582a87572672a6c0a56533cdda5b65cb636120a",
    } },
  },
  mcpp = {
    language = "c++26",
    c_standard = "gnu11",
    import_std = false,
    generated_files = {
      ["mcpp_generated/liburing/io_uring_version.h"] = [==[
/* SPDX-License-Identifier: MIT */
#ifndef LIBURING_VERSION_H
#define LIBURING_VERSION_H

#define IO_URING_VERSION_MAJOR 2
#define IO_URING_VERSION_MINOR 15

#endif
]==],
      ["mcpp_generated/liburing/compat.h"] = [==[
/* SPDX-License-Identifier: MIT */
#ifndef LIBURING_COMPAT_H
#define LIBURING_COMPAT_H

#if defined(__has_include)
#if __has_include("linux/time_types.h")
#include <linux/time_types.h>
#else
#include <stdint.h>
struct __kernel_timespec {
	int64_t		tv_sec;
	long long	tv_nsec;
};
#endif
#define UAPI_LINUX_IO_URING_H_SKIP_LINUX_TIME_TYPES_H 1

#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#else
#include <inttypes.h>
struct open_how {
	uint64_t	flags;
	uint64_t	mode;
	uint64_t	resolve;
};
#endif

#if __has_include(<linux/blkdev.h>)
#include <linux/blkdev.h>
#endif
#else
#include <linux/time_types.h>
#define UAPI_LINUX_IO_URING_H_SKIP_LINUX_TIME_TYPES_H 1
#include <linux/openat2.h>
#endif

#ifndef BLOCK_URING_CMD_DISCARD
#include <linux/ioctl.h>
#define BLOCK_URING_CMD_DISCARD _IO(0x12, 0)
#endif

#endif
]==],
    },
    include_dirs = { "mcpp_generated", "*/src/include", "*/src" },
    private_include_dirs = { "*/src" },
    cflags = {
      "-D_GNU_SOURCE",
      "-D_LARGEFILE_SOURCE",
      "-D_FILE_OFFSET_BITS=64",
      "-DLIBURING_INTERNAL",
      "-Wno-unused-parameter",
    },
    sources = {
      "*/src/setup.c",
      "*/src/queue.c",
      "*/src/register.c",
      "*/src/syscall.c",
      "*/src/version.c",
    },
    targets = { ["liburing"] = { kind = "lib" } },
    deps = {},
  },
}
