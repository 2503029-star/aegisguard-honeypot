#pragma once

#include "dsa/AlertHeap.hpp"
#include "dsa/DecoyMaze.hpp"
#include "dsa/PathTrie.hpp"
#include "dsa/SessionCache.hpp"
#include "dsa/SessionFSM.hpp"
#include "server/HardenedGuard.hpp"

#include <mutex>
#include <string>
#include <vector>

namespace honeytrap::server {

struct ServiceConfig {
    bool applySleepDelays = false;
    bool enableDiskLogging = true;
    int baseTarpitDelayMs = 120;
    int maxTarpitDelayMs = 1800;
    std::string logFilePath = "data/forensics_log.jsonl";
    std::string reportFilePath = "data/last_session_report.txt";
    GuardConfig guardConfig;
};

struct TelemetryEvent {
    long long timestampMs = 0;
    std::string sessionId;
    std::string clientIp;
    std::string method;
    std::string path;
    std::string stateBefore;
    std::string stateAfter;
    std::string action;
    int statusCode = 200;
    int strikeScore = 0;
    int tarpitDelayMs = 0;
    bool decoyCacheHit = false;
    std::string matchedTriePattern;
    std::string note;
    std::string responseBody;
};

class HoneyTrapService {
public:
    explicit HoneyTrapService(ServiceConfig config = ServiceConfig{});

    TelemetryEvent processRequest(const SimulatedRequest& req);
    TelemetryEvent recordAuthFailure(const std::string& clientIp,
                                     const std::string& attemptedUser);
    void reset();

    void setApplySleepDelays(bool enabled);
    bool applySleepDelays() const;

    // Inspection helpers (thread-safe snapshots)
    std::vector<TelemetryEvent> recentTelemetry(std::size_t limit = 50) const;
    std::vector<dsa::SessionRecord> sessionsSnapshot() const;
    std::vector<dsa::SecurityAlert> alertsSnapshot(std::size_t limit = 50) const;
    std::vector<dsa::MazeNode> mazeSnapshot() const;
    std::vector<dsa::TriePatternInfo> triePatternsSnapshot() const;
    std::vector<dsa::TransitionRecord> fsmHistorySnapshot() const;

    std::string buildStateJson() const;
    std::string buildDsaJson() const;
    std::string buildForensicsReport() const;
    bool exportForensicsReport() const;

    static std::string telemetryToJson(const TelemetryEvent& ev);
    static std::string jsonEscape(const std::string& input);

    // Direct read-only stats for CLI/tests
    std::size_t totalRequestsProcessed() const;
    std::size_t blockedRequestsCount() const;
    std::size_t trappedRequestsCount() const;
    std::size_t sessionCount() const;
    std::size_t alertCount() const;
    double sessionCacheLoadFactor() const;
    std::size_t sessionCacheCollisions() const;
    std::size_t decoyCacheHits() const;
    std::size_t decoyCacheMisses() const;
    std::size_t mazeNodeCount() const;
    std::size_t mazeExpandedCount() const;
    std::size_t mazeCycleEdgeCount() const;

private:
    ServiceConfig config_;
    HardenedGuard guard_;
    dsa::SessionCache sessionCache_;
    dsa::DecoyMaze decoyMaze_;
    dsa::PathTrie pathTrie_;
    dsa::AlertHeap alertHeap_;
    dsa::SessionFSM fsm_;
    std::vector<TelemetryEvent> telemetryLog_;

    std::size_t totalRequests_ = 0;
    std::size_t blockedRequests_ = 0;
    std::size_t trappedRequests_ = 0;

    mutable std::mutex mutex_;

    void seedDefaultTriePatterns();
    int computeAdaptiveTarpitDelay(int trapLoopCount) const;
    void appendJsonlLog(const TelemetryEvent& ev) const;
    static long long currentEpochMs();
};

} // namespace honeytrap::server
