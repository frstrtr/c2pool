// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/test/xmr_failing_alloc.hpp
//
// One allocation of a KAT's program fails, by its size: the next request of at
// least the armed number of bytes throws std::bad_alloc, and none after it. The
// whole family of the non-aligned operator new and delete is replaced, so a
// sanitizer runtime never sees a split pair. To be included by the one source
// file of a KAT, once.
// ---------------------------------------------------------------------------
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <new>

namespace failing_alloc {

inline std::atomic<std::size_t> g_from{0};   // 0: none fails

inline void arm(std::size_t bytes) noexcept { g_from.store(bytes); }
// true: the armed request came and failed.
inline bool disarm() noexcept { return g_from.exchange(0) == 0; }

inline void* take(std::size_t n) noexcept {
    std::size_t from = g_from.load(std::memory_order_relaxed);
    if (from != 0 && n >= from && g_from.compare_exchange_strong(from, 0)) return nullptr;
    return std::malloc(n ? n : 1);
}

} // namespace failing_alloc

void* operator new(std::size_t n) {
    if (void* p = failing_alloc::take(n)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t n) {
    if (void* p = failing_alloc::take(n)) return p;
    throw std::bad_alloc();
}
void* operator new(std::size_t n, const std::nothrow_t&) noexcept { return failing_alloc::take(n); }
void* operator new[](std::size_t n, const std::nothrow_t&) noexcept { return failing_alloc::take(n); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }
