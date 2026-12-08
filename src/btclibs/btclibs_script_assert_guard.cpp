// Compiled only into btclibs_script, with that target's flags. The vendored
// interpreter must be built with assertions on (CMakeLists.txt: -UNDEBUG /
// /UNDEBUG after the build type's -DNDEBUG); if a toolchain or generator drops
// or reorders that flag, this file stops the build instead of letting the
// interpreter compile without its asserts.
#include <cassert>

#ifdef NDEBUG
#error "btclibs_script must be compiled without NDEBUG (see src/btclibs/CMakeLists.txt)"
#endif

namespace legacy {
// One symbol, so the object is never empty (some archivers warn on that).
extern const int btclibs_script_assertions_on;
const int btclibs_script_assertions_on = 1;
} // namespace legacy
