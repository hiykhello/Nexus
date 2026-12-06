-- Pinned upstream source; Nexus consumers apply the verified exact patch.
package = {
  spec = "1", name = "capy", licenses = { "BSL-1.0" },
  description = "Pinned upstream Capy coroutine library", repo = "https://github.com/cppalliance/capy", type = "package",
  xpm = {
    linux = { ["0.2.12"] = { url = "https://github.com/cppalliance/capy/archive/85293d27d98b5d0506979675077cb2d8caf33298.tar.gz", sha256 = "4021da244a742d32f18bc3f6174c91046294167605d2ee3e46e342e8ba78f7c1" } },
    macosx = { ref = "linux" },
    windows = { ref = "linux" },
  },
  mcpp = { language = "c++23", import_std = false,
    include_dirs = { "*/include", "*" }, private_include_dirs = { "*" },
    sources = { "*/src/**/*.cpp" }, defines = { "BOOST_CAPY_NO_LIB", "BOOST_CAPY_STATIC_LINK" }, cxxflags = { "-DBOOST_CAPY_SOURCE" },
    linux = { ldflags = { "-lpthread" } },
    targets = { ["capy"] = { kind = "lib" } }, deps = {} },
}
