# Vendored DigiByte PoW primitives (dgb_pow)

The files in `digibyte/` are byte-identical copies from DigiByte Core
v8.26.2, commit 8a3fd47b943ff883e51bf988dc9bac92916274dc (DigiByte-Core/digibyte),
path `src/crypto/`. Each keeps its original license header:

- sphlib 3.0 (Projet RNRT SAPHIR, MIT-style): `sph_types.h`, `sph_groestl.h`
  `groestl.cpp`, `sph_skein.h`
  `skein.cpp`, `sph_luffa.h` `luffa.cpp`, `sph_cubehash.h` `cubehash.cpp`,
  `sph_shavite.h` `shavite.cpp`, `sph_simd.h` `simd.cpp`, `sph_echo.h`
  `echo.cpp`, `aes_helper.h`;
- OdoCrypt (The DigiByte developers, MIT/X11): `odocrypt.h`, `odocrypt.cpp`;
- Keccak-p[800] reference (Keccak Team, CC0): `KeccakP-800-SnP.h`,
  `KeccakP-800-reference.cpp`;
- `brg_endian.h` (Brian Gladman, BSD-style), included by the Keccak code.

They are not edited; c2pool's code is `dgb_pow.hpp` / `dgb_pow.cpp`, which
follow DigiByte's `src/crypto/hashgroestl.h`, `hashskein.h`, `hashqubit.h`, `hashodo.h` and
`src/primitives/block.cpp` (GetPoWAlgoHash, OdoKey). The DGB header rules are
pinned to DigiByte Core v9.26.7 (commit d7265fb05e26e1e799876bcd526225e4826c3ba8,
2026-10-05), the current release; its `src/primitives/block.cpp` is the
v8.26.2 one but for the copyright line. `dgb_pow` is DGB's own
copy (not `dash_x11`): each coin keeps its consensus code.

sha256sum of the copies (equal to upstream at the commit above):

```
8e25c61fcc58e2d26c63f48547ac0e77cc8da7ebc563836d6049ebc09e4925cf  KeccakP-800-SnP.h
617f13ac83c31757f30d3ae3df2b5a8f337f2f7166c56f5e68de83624102d922  KeccakP-800-reference.cpp
627a1ee330338ddbf128224a42423bbf7fa31b2cc7fb3e6e96b1765a534e26c7  aes_helper.h
6e90be09aeb0acd5d41df10a48765537a1fe1c9034a03c60206ec05b88bf7af3  brg_endian.h
996701c41ce5296b82b48cef805e1c5d4e13f95895fd1d07904142093fb29803  cubehash.cpp
949d128ae09d90b7f375bc987fbbfb105ef0ab324cbfafc02b32685f075dac56  echo.cpp
df4c938b6ebaa5eb9e05e56a5dc86a9831a6f8e4e8a4df3987cbe2ec3d4888f0  groestl.cpp
9ac546649e5b0a90cbd096a83ef86ac52268fae039ebef311c72fb001db5f350  luffa.cpp
e22a2b24f363685e76e15231f905c0f2380dc7728b8363d1d8d0d6f462be76ca  odocrypt.cpp
60671f6fcafd313b19704fd8f34b3a6c7a329a59aeadd3d2dc8d93035e1a3236  odocrypt.h
57db21a8fc1eab5cef7f9415e2d7d606a3430e3f7bb64f7100b6f0ae9966bd06  shavite.cpp
a35133610723b032c82df7a6a28d90f551dac97f0c9d2e4d46c14305e46146a5  simd.cpp
e2edf679e6fba4e12116db849bc6605337f7a18644e0933066e8807d56639f9b  skein.cpp
f634640c11affbcd4985c68bb9a12d59c4de7a83bf4f572e100e6b76db22cbd3  sph_cubehash.h
ab763bdfa29f727546ed22255aa5a358f135e98387b13af31cf4e4b5e32c8874  sph_echo.h
eeb2ec28438f564e0f09753283b48d2961ddf5bbc9959b5f13bdaae7950a10e7  sph_groestl.h
5011ef953013b0730bf7b120177e1e77aec28ba09ac79d1a48f5c8e7bd1e4d58  sph_luffa.h
e0a37a3a7ae33a422034d60d9d01d1e53f061d6fd5e82a14fe114bf5a6a66f3b  sph_shavite.h
c40583347ad88cf6acc0e26dcaa03aebfbf24ca9ebb466a1fcac469169e21f3f  sph_simd.h
8ca13ddbfe3a15e683c0bef969725690b41f0a55ccdabceb4d19f49d1491e053  sph_skein.h
3b81d52ab7dc3b1a12ba97cb36dc63f996a038219a7cf82582091fac28842274  sph_types.h
```
