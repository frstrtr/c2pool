#pragma once

#include <map>
#include <mutex>
#include <fstream>

#include <core/log.hpp>
#include <core/filesystem.hpp>
#include <core/netaddress.hpp>

#include <nlohmann/json.hpp>

namespace core
{

struct AddrValue
{
    uint64_t m_service{0};
    uint64_t m_first_seen{0};
    uint64_t m_last_seen{0};

    AddrValue() {}
    AddrValue(uint64_t service, uint64_t first_seen, uint64_t last_seen) : m_service(service), m_first_seen(first_seen), m_last_seen(last_seen) { }

    NLOHMANN_DEFINE_TYPE_INTRUSIVE(AddrValue, m_service, m_first_seen, m_last_seen);
};

struct AddrStorePair
{
    NetService addr;
    AddrValue value;

    AddrStorePair() {}
    AddrStorePair(NetService& _addr, AddrValue& _value) : addr(_addr), value(_value) { }
    AddrStorePair(std::pair<const NetService, core::AddrValue> _pair) : addr(_pair.first), value(_pair.second) { }

    friend bool operator==(const AddrStorePair& l, const AddrStorePair& r)
    { return (l.addr == r.addr) && (std::tie(l.value.m_first_seen, l.value.m_last_seen, l.value.m_service) == std::tie(r.value.m_first_seen, r.value.m_last_seen, r.value.m_service)); }

    friend bool operator!=(const AddrStorePair& l, const AddrStorePair& r)
    { return !(l == r); }

    friend bool operator<(const AddrStorePair& l, const AddrStorePair& r)
    { return (l.addr < r.addr) && (std::tie(l.value.m_first_seen, l.value.m_last_seen, l.value.m_service) < std::tie(r.value.m_first_seen, r.value.m_last_seen, r.value.m_service)); }

};

// Thread-safe within one instance: every member that reads or writes the book
// takes m_mutex, and save() writes addrs.json (through its .tmp sibling) under
// it, so concurrent add/update/remove/touch/save calls on one AddrStore are
// serialised and its saves never rename each other's partly written temp file.
// Two instances on the same file share that file and its .tmp name; they are
// not serialised against each other.
class AddrStore
{
    static constexpr const char* default_filename = "addrs.json";

    mutable std::mutex m_mutex;
    std::map<NetService, AddrValue> m_data;
    std::filesystem::path m_path;

private:
    nlohmann::json to_json() const { return m_data; }
    void from_json(std::string j_str);

public:
    AddrStore(const std::string& coin_name) : m_path(core::filesystem::config_path() / coin_name / default_filename)
    {
        open_or_create();
    }

    // An explicit file (the v37 XMR relay keeps one per pool id + network in
    // its data dir). Same on-disk format and semantics as the coin_name form.
    struct at_file_t {};
    AddrStore(at_file_t, std::filesystem::path file) : m_path(std::move(file))
    {
        open_or_create();
    }

    const std::filesystem::path& path() const { return m_path; }

    // Replace the whole set and save once (a caller that keeps its own book).
    void replace_all(const std::vector<AddrStorePair>& v);

private:
    void open_or_create()
    {
        // check for exist path + make default
        if (std::filesystem::exists(m_path))
        {
            std::fstream file(m_path);
            std::string j_str((std::istreambuf_iterator<char>(file)),
                 std::istreambuf_iterator<char>());
            from_json(j_str);
            file.close();
        }
        else
        {
            std::error_code ec;
            std::filesystem::create_directories(m_path.parent_path(), ec);
        
            std::ofstream file(m_path);
            file << nlohmann::json{}.dump();
            file.close();

            LOG_WARNING << "Config (" << m_path << "): not found, created default.";
        }
    }

public:

    void save() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        save_locked();
    }
    bool check(const NetService& addr) const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        return m_data.contains(addr);
    }
    AddrValue get(const NetService& addr) const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        auto it = m_data.find(addr);
        return it != m_data.end() ? it->second : AddrValue{};
    }

    void add(const NetService& addr, AddrValue value);
    void remove(const NetService& addr);
    void update(const NetService& addr, AddrValue new_value);
    // One locked step for an address seen at `timestamp` with `services`: a
    // known address keeps its first_seen, takes `services` and the later
    // last_seen; an unknown one is added (first_seen = last_seen = timestamp)
    // only while the book holds fewer than `cap` entries. Returns true when the
    // book changed (and was saved).
    bool touch(const NetService& addr, uint64_t services, uint64_t timestamp, size_t cap);
    // for bootstrap
    void load(const std::vector<NetService>& addrs);

    std::vector<AddrStorePair> get_all() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        std::vector<AddrStorePair> all;
        for (auto kv : m_data)
        {
            all.emplace_back(kv);
        }
        return all;
    }

    size_t len() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        return m_data.size();
    }

private:
    // Writes addrs.json; the caller holds m_mutex.
    void save_locked() const;
};

} // namespace core
