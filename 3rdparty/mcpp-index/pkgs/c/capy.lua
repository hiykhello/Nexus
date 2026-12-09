-- Pinned upstream source; Nexus consumers apply the verified exact patch.
package = {
  spec = "1", name = "capy", licenses = { "BSL-1.0" },
  description = "Pinned upstream Capy coroutine library", repo = "https://github.com/cppalliance/capy", type = "package",
  xpm = {
    linux = { ["0.2.21"] = { url = "https://github.com/cppalliance/capy/archive/05904f6caeab83cf5ed046ff2538e611a1d6c3fc.tar.gz", sha256 = "9b47e89b19509708fbc80cf23707e5390e258c18a4fb2189d17cda536250908e" } },
    macosx = { ref = "linux" },
    windows = { ref = "linux" },
  },
  mcpp = { language = "c++23", import_std = false,
    include_dirs = { "*/include", "*" }, private_include_dirs = { "*" },
    sources = { "*/src/**/*.cpp" }, defines = { "BOOST_CAPY_NO_LIB", "BOOST_CAPY_STATIC_LINK" }, cxxflags = { "-DBOOST_CAPY_SOURCE" },
    linux = { ldflags = { "-lpthread" } },
    targets = { ["capy"] = { kind = "lib" } }, deps = {} },
}
