# dgb_pow: the DGB proof-of-work hashes of the five active algos
# (dgb_pow.hpp), over DigiByte Core v8.26.2's own sphlib / OdoCrypt /
# Keccak-p[800] copies in digibyte/ (PROVENANCE.md). DGB's own copy: no
# other coin's target is linked. SHA-256 and scrypt resolve at the final
# link from btclibs' crypto (or a test's own crypto/sha256*.cpp +
# crypto/scrypt.cpp TUs).
add_library(dgb_pow STATIC
    dgb_pow.cpp
    digibyte/groestl.cpp
    digibyte/skein.cpp
    digibyte/luffa.cpp
    digibyte/cubehash.cpp
    digibyte/shavite.cpp
    digibyte/simd.cpp
    digibyte/echo.cpp
    digibyte/odocrypt.cpp
    digibyte/KeccakP-800-reference.cpp
)
target_include_directories(dgb_pow
    PUBLIC  ${CMAKE_SOURCE_DIR}/src
    PRIVATE ${CMAKE_SOURCE_DIR}/src/btclibs ${CMAKE_CURRENT_SOURCE_DIR}/digibyte)
