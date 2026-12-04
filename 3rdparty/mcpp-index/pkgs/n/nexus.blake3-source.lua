-- Official BLAKE3 C implementation at the pinned upstream revision.
-- Upstream portable C sources plus the aarch64 NEON guard source.
package = {
  spec = "1", namespace = "nexus", name = "blake3-source",
  description = "Pinned portable BLAKE3 C sources", licenses = { "Apache-2.0", "CC0-1.0" },
  repo = "https://github.com/BLAKE3-team/BLAKE3", type = "package",
  archs = { "x86_64", "arm64", "aarch64" },
  xpm = {
    linux = { ["1.8.9"] = {
      url = "https://github.com/BLAKE3-team/BLAKE3/archive/3d2992d47ca48a023da9f20dd458d1dadc3ab895.tar.gz",
      sha256 = "969b47fbfc84810c94626107b503327f2cb7a8c287cc8155947f47185a18a1f6",
    } },
    macosx = { ["1.8.9"] = {
      url = "https://github.com/BLAKE3-team/BLAKE3/archive/3d2992d47ca48a023da9f20dd458d1dadc3ab895.tar.gz",
      sha256 = "969b47fbfc84810c94626107b503327f2cb7a8c287cc8155947f47185a18a1f6",
    } },
    windows = { ["1.8.9"] = {
      url = "https://github.com/BLAKE3-team/BLAKE3/archive/3d2992d47ca48a023da9f20dd458d1dadc3ab895.tar.gz",
      sha256 = "969b47fbfc84810c94626107b503327f2cb7a8c287cc8155947f47185a18a1f6",
    } },
  },
  mcpp = { language = "c++23", import_std = false,
    include_dirs = { "*/c" },
    defines = { "BLAKE3_NO_SSE2", "BLAKE3_NO_SSE41",
                "BLAKE3_NO_AVX2", "BLAKE3_NO_AVX512" },
    generated_files = {
      ["mcpp_generated/blake3_neon_guard.c"] = "#if defined(__aarch64__) || defined(_M_ARM64)\n#include \"blake3_neon.c\"\n#else\ntypedef int blake3_neon_guard_unused;\n#endif\n",
    },
    sources = { "*/c/blake3.c", "*/c/blake3_dispatch.c", "*/c/blake3_portable.c", "mcpp_generated/blake3_neon_guard.c" },
    windows = { cflags = { "-DWIN32_LEAN_AND_MEAN", "-D_CRT_SECURE_NO_WARNINGS" } },
  },
}
