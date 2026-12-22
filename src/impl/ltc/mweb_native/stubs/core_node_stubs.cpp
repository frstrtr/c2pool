// SPDX-License-Identifier: AGPL-3.0-or-later
// What Litecoin Core's block and transaction sources (mweb_node.cpp,
// coins.cpp, primitives/block.cpp, consensus/tx_verify.cpp) call outside
// themselves, for mweb_state.cpp and mweb_tx.cpp.

#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <crypto/scrypt.h>
#include <logging.h>
#include <validation.h>

#include <cstdlib>

// Core's log goes nowhere: every refusal reaches the caller as a result.
BCLog::Logger& LogInstance()
{
    static BCLog::Logger logger;
    return logger;
}
void BCLog::Logger::LogPrintStr(const std::string&) {}

// Core asks the version bits of the block index (validation.cpp:3590). Here
// the first MWEB block's height is known: StateParams::pin, which
// mweb_state.cpp keeps as the deployment's start height.
bool IsMWEBEnabled(const CBlockIndex* pindexPrev, const Consensus::Params& params)
{
    const int64_t height = pindexPrev != nullptr ? int64_t{pindexPrev->nHeight} + 1 : 0;
    return height >= params.vDeployments[Consensus::DEPLOYMENT_MWEB].nStartHeight;
}

// CBlockHeader::GetPoWHash. The node checks proof of work before a block
// gets here; nothing in the state asks for it.
void scrypt_1024_1_1_256(const char*, char*) { std::abort(); }

// Consensus::CheckTxInputs alone asks for the network, and mweb_tx.cpp does
// not call it: it needs the coins' heights and the chain.
const CChainParams& Params() { std::abort(); }
