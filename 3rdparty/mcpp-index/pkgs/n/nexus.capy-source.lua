-- Pinned upstream source; Nexus consumers apply the verified exact patch.
package = {
  spec = "1", namespace = "nexus", name = "capy-source", licenses = { "BSL-1.0" },
  description = "Pinned upstream source for Nexus", repo = "https://github.com/cppalliance/capy", type = "package",
  xpm = {
    linux = { ["0.2.10"] = { url = "https://github.com/cppalliance/capy/archive/1953e17fd0f80f56fddc01e6557842ac19dee9e8.tar.gz", sha256 = "0b77023f73f90992e522ed9eb30472fca2ad3d58011b4aadfc0faf09e2449210" } },
    macosx = { ["0.2.10"] = { url = "https://github.com/cppalliance/capy/archive/1953e17fd0f80f56fddc01e6557842ac19dee9e8.tar.gz", sha256 = "0b77023f73f90992e522ed9eb30472fca2ad3d58011b4aadfc0faf09e2449210" } },
    windows = { ["0.2.10"] = { url = "https://github.com/cppalliance/capy/archive/1953e17fd0f80f56fddc01e6557842ac19dee9e8.tar.gz", sha256 = "0b77023f73f90992e522ed9eb30472fca2ad3d58011b4aadfc0faf09e2449210" } },
  },
  mcpp = { language = "c++23", import_std = false,
    include_dirs = { "*/include", "*" }, private_include_dirs = { "*" },
    sources = { "*/src/**/*.cpp" }, defines = { "BOOST_CAPY_NO_LIB", "BOOST_CAPY_STATIC_LINK" }, cxxflags = { "-DBOOST_CAPY_SOURCE" },
    linux = { ldflags = { "-lpthread" } },
    targets = { ["capy"] = { kind = "lib" } }, deps = {} },
}
