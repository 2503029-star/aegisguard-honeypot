#include "dsa/SessionCache.hpp"

#include <algorithm>
#include <utility>

namespace honeytrap::dsa {

SessionCache::SessionCache(std::size_t initialBuckets)
    : buckets_(std::max<std::size_t>(initialBuckets, 8)),
      decoyBuckets_(std::max<std::size_t>(initialBuckets, 8)) {}

std::uint64_t SessionCache::fnv1aHash(const std::string& key) {
    constexpr std::uint64_t kOffsetBasis = 14695981039346656037ULL;
    constexpr std::uint64_t kPrime = 1099511628211ULL;
    std::uint64_t hash = kOffsetBasis;
    for (unsigned char ch : key) {
        hash ^= static_cast<std::uint64_t>(ch);
        hash *= kPrime;
    }
    return hash;
}

double SessionCache::loadFactor() const {
    if (buckets_.empty()) return 0.0;
    return static_cast<double>(count_) / static_cast<double>(buckets_.size());
}

void SessionCache::rehashSessions(std::size_t newBucketCount) {
    std::vector<std::vector<SessionEntry>> newBuckets(newBucketCount);
    for (auto& chain : buckets_) {
        for (auto& entry : chain) {
            std::size_t idx = static_cast<std::size_t>(fnv1aHash(entry.key) % newBucketCount);
            if (!newBuckets[idx].empty()) {
                ++collisions_;
            }
            newBuckets[idx].push_back(std::move(entry));
        }
    }
    buckets_ = std::move(newBuckets);
    ++rehashes_;
}

void SessionCache::rehashDecoyCache(std::size_t newBucketCount) {
    std::vector<std::vector<DecoyEntry>> newBuckets(newBucketCount);
    for (auto& chain : decoyBuckets_) {
        for (auto& entry : chain) {
            std::size_t idx = static_cast<std::size_t>(fnv1aHash(entry.path) % newBucketCount);
            newBuckets[idx].push_back(std::move(entry));
        }
    }
    decoyBuckets_ = std::move(newBuckets);
}

SessionRecord& SessionCache::getOrCreate(const std::string& sessionId,
                                         const std::string& clientIp,
                                         long long nowMs) {
    if (static_cast<double>(count_ + 1) / static_cast<double>(buckets_.size()) > kMaxLoadFactor) {
        rehashSessions(buckets_.size() * 2);
    }

    std::size_t idx = static_cast<std::size_t>(fnv1aHash(sessionId) % buckets_.size());
    for (auto& entry : buckets_[idx]) {
        if (entry.key == sessionId) {
            return entry.value;
        }
    }

    if (!buckets_[idx].empty()) {
        ++collisions_;
    }

    SessionRecord rec;
    rec.sessionId = sessionId;
    rec.clientIp = clientIp;
    rec.windowStartMs = nowMs;
    rec.lastRequestMs = nowMs;

    buckets_[idx].push_back(SessionEntry{sessionId, std::move(rec)});
    ++count_;
    return buckets_[idx].back().value;
}

SessionRecord* SessionCache::find(const std::string& sessionId) {
    std::size_t idx = static_cast<std::size_t>(fnv1aHash(sessionId) % buckets_.size());
    for (auto& entry : buckets_[idx]) {
        if (entry.key == sessionId) {
            return &entry.value;
        }
    }
    return nullptr;
}

const SessionRecord* SessionCache::find(const std::string& sessionId) const {
    std::size_t idx = static_cast<std::size_t>(fnv1aHash(sessionId) % buckets_.size());
    for (const auto& entry : buckets_[idx]) {
        if (entry.key == sessionId) {
            return &entry.value;
        }
    }
    return nullptr;
}

bool SessionCache::contains(const std::string& sessionId) const {
    return find(sessionId) != nullptr;
}

bool SessionCache::remove(const std::string& sessionId) {
    std::size_t idx = static_cast<std::size_t>(fnv1aHash(sessionId) % buckets_.size());
    auto& chain = buckets_[idx];
    for (auto it = chain.begin(); it != chain.end(); ++it) {
        if (it->key == sessionId) {
            chain.erase(it);
            --count_;
            return true;
        }
    }
    return false;
}

std::vector<SessionRecord> SessionCache::allSessions() const {
    std::vector<SessionRecord> out;
    out.reserve(count_);
    for (const auto& chain : buckets_) {
        for (const auto& entry : chain) {
            out.push_back(entry.value);
        }
    }
    std::sort(out.begin(), out.end(), [](const SessionRecord& a, const SessionRecord& b) {
        return a.lastRequestMs > b.lastRequestMs;
    });
    return out;
}

bool SessionCache::getCachedDecoy(const std::string& path, std::string& outPayload) {
    std::size_t idx = static_cast<std::size_t>(fnv1aHash(path) % decoyBuckets_.size());
    for (const auto& entry : decoyBuckets_[idx]) {
        if (entry.path == path) {
            outPayload = entry.payload;
            ++decoyHits_;
            return true;
        }
    }
    ++decoyMisses_;
    return false;
}

void SessionCache::putCachedDecoy(const std::string& path, const std::string& payload) {
    if (static_cast<double>(decoyCount_ + 1) / static_cast<double>(decoyBuckets_.size()) > kMaxLoadFactor) {
        rehashDecoyCache(decoyBuckets_.size() * 2);
    }
    std::size_t idx = static_cast<std::size_t>(fnv1aHash(path) % decoyBuckets_.size());
    for (auto& entry : decoyBuckets_[idx]) {
        if (entry.path == path) {
            entry.payload = payload;
            return;
        }
    }
    decoyBuckets_[idx].push_back(DecoyEntry{path, payload});
    ++decoyCount_;
}

void SessionCache::clear() {
    buckets_.assign(16, {});
    decoyBuckets_.assign(16, {});
    count_ = 0;
    collisions_ = 0;
    rehashes_ = 0;
    decoyCount_ = 0;
    decoyHits_ = 0;
    decoyMisses_ = 0;
}

} // namespace honeytrap::dsa
