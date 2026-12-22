// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// DNS seed hostnames and hardcoded fallback IPs for Bitcoin Cash P2P networks.
/// Source: ref bitcoin-cash-node/src/chainparams.cpp (vSeeds.emplace_back +
/// nDefaultPort per CChainParams subclass).
///
/// BCH shares BTC default ports on mainnet (8333) and testnet3 (18333) by fork
/// inheritance, but the DNS seed hostnames are entirely BCH-operated and
/// disjoint from Bitcoin Core's. testnet4 (28333) and the ports above are the
/// BCHN-specific values, NOT the BTC testnet4 (48333) set in btc/coin/.
///
/// Trailing-dot convention from btc/coin/chain_seeds.hpp is intentionally NOT
/// applied here: BCHN chainparams stores the hostnames bare, and the BCH DNS
/// seeders are matched against bare names by the reference daemon.

#include <core/dns_seeder.hpp>
#include <core/netaddress.hpp>
#include <boost/asio/ip/address.hpp>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace bch {
namespace coin {

/// DNS seeds for Bitcoin Cash mainnet (port 8333).
/// Source: bitcoin-cash-node/src/chainparams.cpp lines 210-229.
inline std::vector<c2pool::dns::DnsSeed> bch_mainnet_dns_seeds()
{
    return {
        {"seed.flowee.cash",                    8333},
        {"seed-bch.bitcoinforks.org",           8333},
        {"btccash-seeder.bitcoinunlimited.info", 8333},
        {"seed.bchd.cash",                      8333},
        {"seed.bch.loping.net",                 8333},
        {"dnsseed.electroncash.de",             8333},
        {"bchseed.c3-soft.com",                 8333},
        {"bch.bitjson.com",                     8333},
    };
}

/// DNS seeds for Bitcoin Cash testnet3 (port 18333).
/// Source: bitcoin-cash-node/src/chainparams.cpp lines 467-471.
inline std::vector<c2pool::dns::DnsSeed> bch_testnet_dns_seeds()
{
    return {
        {"testnet-seed.bchd.cash",              18333},
        {"seed.tbch.loping.net",                18333},
        {"testnet-seed.bitcoinunlimited.info",  18333},
    };
}

/// DNS seeds for Bitcoin Cash testnet4 (port 28333).
/// Source: bitcoin-cash-node/src/chainparams.cpp lines 682-688.
/// testnet4 is the preferred c2pool-bch M3 integration target — small, fresh.
inline std::vector<c2pool::dns::DnsSeed> bch_testnet4_dns_seeds()
{
    return {
        {"testnet4-seed-bch.toom.im",           28333},
        {"seed.tbch4.loping.net",               28333},
        {"testnet4-seed.flowee.cash",           28333},
        {"testnet4.bitjson.com",                28333},
    };
}

/// Fixed fallback seeds: the IP literals of BCHN's pnSeed6 lists
/// (bitcoin-cash-node src/chainparamsseeds.h at 2f611e53, the v29.2.0 seed
/// update of 2026-09-30). BCHN's 11 mainnet .onion entries are left out: there
/// is no Tor transport here. BCHN's mainnet list holds no IPv6 entry; the test
/// networks' lists do. As in BCHN, the DNS seeds are asked first and these are
/// the fallback (SeedTier::build_ladder; CoinPeerManager loads them after 60 s
/// with few peers).
struct FixedSeed
{
    const char* ip;     // numeric IPv4 or IPv6 literal, no brackets
    uint16_t    port;
};

inline constexpr FixedSeed kBchMainnetFixedSeeds[] = {
    {"3.136.102.242", 11333},
    {"3.211.190.198", 8333},
    {"5.40.34.40", 8333},
    {"5.78.24.87", 8333},
    {"5.161.16.106", 8333},
    {"5.223.16.180", 8333},
    {"8.209.67.170", 8363},
    {"8.214.158.13", 8363},
    {"9.134.73.96", 8335},
    {"20.222.243.155", 8333},
    {"31.172.68.217", 8031},
    {"35.192.126.241", 8333},
    {"35.198.46.157", 8333},
    {"35.208.47.57", 8333},
    {"35.211.32.12", 8333},
    {"37.53.84.91", 28333},
    {"38.242.156.122", 8333},
    {"40.74.66.219", 8333},
    {"45.92.45.17", 8333},
    {"45.131.66.138", 8335},
    {"45.137.192.82", 8333},
    {"46.166.142.52", 8333},
    {"46.166.179.243", 8333},
    {"47.157.78.135", 8333},
    {"47.189.218.206", 8333},
    {"50.125.114.46", 8833},
    {"51.91.196.151", 8333},
    {"51.158.36.157", 8333},
    {"51.159.104.35", 8333},
    {"61.111.3.66", 20180},
    {"61.111.3.75", 20180},
    {"65.19.73.221", 8333},
    {"66.24.77.71", 8444},
    {"68.205.81.152", 28333},
    {"74.194.195.4", 28333},
    {"75.131.23.168", 28333},
    {"76.14.232.89", 8333},
    {"76.104.87.95", 8333},
    {"79.101.1.25", 9333},
    {"80.61.190.103", 8335},
    {"81.172.248.176", 28333},
    {"82.74.236.226", 8335},
    {"82.196.112.119", 8335},
    {"84.119.3.17", 8338},
    {"85.172.205.112", 8333},
    {"85.239.243.232", 8333},
    {"87.63.200.138", 8333},
    {"87.106.242.154", 8333},
    {"87.121.94.209", 18333},
    {"87.197.122.234", 8335},
    {"89.99.87.25", 8335},
    {"89.169.30.178", 8333},
    {"91.92.199.209", 6333},
    {"91.92.199.210", 6333},
    {"91.236.251.138", 8333},
    {"91.244.70.30", 8433},
    {"93.189.27.164", 8333},
    {"95.89.35.143", 8333},
    {"95.217.32.30", 28333},
    {"97.78.222.142", 8333},
    {"98.94.236.125", 8336},
    {"100.11.85.230", 8333},
    {"100.37.21.176", 8442},
    {"103.211.21.208", 8333},
    {"103.219.170.109", 8333},
    {"104.186.237.34", 20018},
    {"107.210.90.217", 8333},
    {"108.61.157.42", 7870},
    {"108.171.203.178", 8333},
    {"108.171.206.114", 8333},
    {"110.33.107.169", 8333},
    {"115.70.95.152", 8433},
    {"129.213.76.88", 8336},
    {"129.213.80.132", 8333},
    {"134.195.198.209", 8335},
    {"136.49.112.63", 8333},
    {"139.94.159.174", 28333},
    {"141.98.219.14", 8333},
    {"141.98.219.144", 8333},
    {"144.6.39.204", 8333},
    {"146.19.24.82", 8334},
    {"157.90.89.105", 9090},
    {"161.35.6.84", 20008},
    {"161.97.94.48", 8333},
    {"162.213.248.118", 8333},
    {"167.99.179.226", 8433},
    {"170.244.221.243", 28333},
    {"172.96.141.84", 8333},
    {"172.222.150.219", 8333},
    {"174.141.196.204", 8333},
    {"174.172.83.229", 8333},
    {"178.61.200.131", 8335},
    {"180.181.215.125", 8333},
    {"181.215.205.57", 8333},
    {"183.89.202.207", 8333},
    {"183.179.15.238", 2101},
    {"185.201.123.189", 8333},
    {"185.213.154.83", 8334},
    {"188.165.77.110", 7333},
    {"188.169.10.45", 8333},
    {"193.138.218.77", 8334},
    {"193.164.205.249", 8333},
    {"194.14.246.11", 8333},
    {"194.14.247.43", 8333},
    {"200.82.183.5", 28333},
    {"202.7.216.111", 8333},
    {"203.132.82.165", 8333},
    {"204.12.218.161", 8333},
    {"212.86.116.107", 8333},
    {"213.21.195.14", 8333},
    {"213.181.112.83", 8333},
    {"222.128.55.86", 2101},
};

inline constexpr FixedSeed kBchTestnet3FixedSeeds[] = {
    {"8.222.159.135", 18333},
    {"18.184.25.72", 18333},
    {"51.222.248.18", 18333},
    {"52.79.207.210", 18333},
    {"66.24.77.71", 18444},
    {"74.63.221.115", 8333},
    {"74.63.221.123", 8333},
    {"85.203.53.89", 18334},
    {"85.203.53.149", 18334},
    {"91.92.199.195", 16333},
    {"91.92.199.196", 16333},
    {"178.63.94.227", 12033},
    {"199.192.27.81", 18333},
    {"204.16.244.131", 18333},
    {"204.16.244.242", 18333},
    {"2001:470:ec1b:dead::11", 18333},
    {"2607:5300:203:9012::", 18333},
    {"2a01:4f8:121:4295::2", 12033},
};

inline constexpr FixedSeed kBchTestnet4FixedSeeds[] = {
    {"51.158.36.157", 28333},
    {"51.222.248.18", 28333},
    {"52.204.237.240", 28333},
    {"65.108.224.106", 8333},
    {"66.175.208.143", 28333},
    {"136.49.112.63", 28333},
    {"172.105.82.175", 28333},
    {"183.89.202.207", 28333},
    {"199.192.18.235", 28333},
    {"2001:bc8:1201:711:2247:47ff:fe7f:8590", 28333},
};

/// The literals as NetService. Built from a parsed address so an IPv6 entry
/// carries NET_IPV6 (a NetService made from the bare string would default to
/// NET_IPV4 and serialise wrongly).
template <std::size_t N>
inline std::vector<NetService> bch_fixed_seed_services(const FixedSeed (&seeds)[N])
{
    std::vector<NetService> out;
    out.reserve(N);
    for (const auto& s : seeds)
        out.emplace_back(boost::asio::ip::make_address(s.ip), s.port);
    return out;
}

/// Fixed fallback seeds for Bitcoin Cash mainnet.
inline std::vector<NetService> bch_mainnet_fixed_seeds()
{
    return bch_fixed_seed_services(kBchMainnetFixedSeeds);
}

/// Fixed fallback seeds for Bitcoin Cash testnet3.
inline std::vector<NetService> bch_testnet_fixed_seeds()
{
    return bch_fixed_seed_services(kBchTestnet3FixedSeeds);
}

/// Fixed fallback seeds for Bitcoin Cash testnet4.
inline std::vector<NetService> bch_testnet4_fixed_seeds()
{
    return bch_fixed_seed_services(kBchTestnet4FixedSeeds);
}

/// The network whose seed lists a node uses.
enum class BchSeedNet { Mainnet, Testnet3, Testnet4, Regtest };

/// The seed network from the node's flags. main_bch sets the testnet flag for
/// testnet4 and regtest too, so regtest and testnet4 are tested first.
constexpr BchSeedNet bch_seed_net(bool regtest, bool testnet4, bool testnet)
{
    return regtest  ? BchSeedNet::Regtest
         : testnet4 ? BchSeedNet::Testnet4
         : testnet  ? BchSeedNet::Testnet3
         :            BchSeedNet::Mainnet;
}

/// DNS seeds of the network. Regtest has none (BCHN clears them).
inline std::vector<c2pool::dns::DnsSeed> bch_dns_seeds(BchSeedNet net)
{
    switch (net) {
    case BchSeedNet::Mainnet:  return bch_mainnet_dns_seeds();
    case BchSeedNet::Testnet3: return bch_testnet_dns_seeds();
    case BchSeedNet::Testnet4: return bch_testnet4_dns_seeds();
    case BchSeedNet::Regtest:  return {};
    }
    return {};
}

/// Fixed fallback seeds of the network. Regtest has none (BCHN clears them).
inline std::vector<NetService> bch_fixed_seeds(BchSeedNet net)
{
    switch (net) {
    case BchSeedNet::Mainnet:  return bch_mainnet_fixed_seeds();
    case BchSeedNet::Testnet3: return bch_testnet_fixed_seeds();
    case BchSeedNet::Testnet4: return bch_testnet4_fixed_seeds();
    case BchSeedNet::Regtest:  return {};
    }
    return {};
}

} // namespace coin
} // namespace bch