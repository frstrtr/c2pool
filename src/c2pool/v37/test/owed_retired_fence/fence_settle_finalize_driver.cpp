// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/test/owed_retired_fence/fence_settle_finalize_driver.cpp
// One owed-ledger header, alone. Compiled twice by the v37 test CMake:
//   with C2POOL_V37_OWED_RETIRED (the definition every v37 product target
//   carries): the header's own #error must fire (the test matches its text);
//   without it (its own v37_owed_retired_fence_ctl_<header>): the same TU must
//   compile, so the failure above is the fence and nothing else.
// ---------------------------------------------------------------------------
#include <c2pool/v37/settle_finalize_driver.hpp>
