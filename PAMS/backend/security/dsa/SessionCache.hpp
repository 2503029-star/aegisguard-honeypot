#pragma once

#include "dsa/SessionFSM.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace honeytrap::dsa {

struct SessionRecord {
    std::string sessionId;
    std::string clientIp;
    int requestCount = 0;
    int windowRequestCount = 0;
    long long windowStartMs = 0;
    long long lastRequestMs = 0;
    int strikeScore = 0;
    int trapLoopCount = 0;
    long long totalTarpitDelayMs = 0;
    SessionState state = SessionState::NORMAL;
    std::string currentMazeNode = "/";
    std::vector<std::string> visitedPaths;
};

// Custom Separate-Chaining Hash Map for O(1) average session/IP lookups
// plus a secondary Hash Map cache for O(1) repeated decoy responses.
class SessionCache {
public:
    explicit SessionCache(std::size_t initialBuckets = 16);

    SessionRecord& getOrCreate(const std::string& sessionId,
                               const std::string& clientIp,
                               long long nowMs);

    SessionRecord* find(const std::string& sessionId);
    const SessionRecord* find(const std::string& sessionId) const;
    bool contains(const std::string& sessionId) const;
    bool remove(const std::string& sessionId);

    std::vector<SessionRecord> allSessions() const;

    // Decoy response cache (path -> simulated decoy body)
    bool getCachedDecoy(const std::string& path, std::string& outPayload);
    void putCachedDecoy(const std::string& path, const std::string& payload);

    std::size_t size() const { return count_; }
    std::size_t bucketCount() const { return buckets_.size(); }
    double loadFactor() const;
    std::size_t collisionCount() const { return collisions_; }
    std::size_t rehashCount() const { return rehashes_; }
    std::size_t decoyCacheSize() const { return decoyCount_; }
    std::size_t decoyCacheHits() const { return decoyHits_; }
    std::size_t decoyCacheMisses() const { return decoyMisses_; }

    void clear();

private:
    struct SessionEntry {
        std::string key;
        SessionRecord value;
    };

    struct DecoyEntry {
        std::string path;
        std::string payload;
    };

    std::vector<std::vector<SessionEntry>> buckets_;
    std::size_t count_ = 0;
    std::size_t collisions_ = 0;
    std::size_t rehashes_ = 0;

    std::vector<std::vector<DecoyEntry>> decoyBuckets_;
    std::size_t decoyCount_ = 0;
    std::size_t decoyHits_ = 0;
    std::size_t decoyMisses_ = 0;

    static constexpr double kMaxLoadFactor = 0.75;

    static std::uint64_t fnv1aHash(const std::string& key);
    void rehashSessions(std::size_t newBucketCount);
    void rehashDecoyCache(std::size_t newBucketCount);
};

} // namespace honeytrap::dsa
