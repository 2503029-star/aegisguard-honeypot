#pragma once

#include "dsa/SessionCache.hpp"

#include <cstddef>
#include <string>

namespace honeytrap::server {

struct SimulatedRequest {
    std::string clientIp = "127.0.0.1";
    std::string sessionId = "sess-default";
    std::string method = "GET";
    std::string path = "/api/public/status";
    std::string authToken;
    std::string body;
    long long timestampMs = 0; // 0 = service assigns current clock ms
};

struct ValidationVerdict {
    bool valid = true;
    int httpStatus = 200;
    int strikeDelta = 0;
    std::string ruleTriggered;
    std::string safeErrorMessage;
    bool isRateLimitBreach = false;
};

struct RealRouteResponse {
    bool routeMatched = false;
    int httpStatus = 404;
    bool authFailed = false;
    std::string body;
};

struct GuardConfig {
    std::size_t maxPathLength = 256;
    std::size_t maxBodyLength = 4096;
    long long rateWindowMs = 10000;
    int maxRequestsPerWindow = 5;
    std::string validDemoToken = "demo-valid-token-2026";
};

class HardenedGuard {
public:
    explicit HardenedGuard(GuardConfig config = GuardConfig{});

    ValidationVerdict validateInput(const SimulatedRequest& req) const;
    ValidationVerdict checkRateLimit(dsa::SessionRecord& session, long long nowMs) const;
    RealRouteResponse serveRealRoute(const SimulatedRequest& req) const;

    const GuardConfig& config() const { return config_; }

private:
    GuardConfig config_;

    static std::string toLowerAscii(const std::string& input);
    static bool containsTraversalOrBadChars(const std::string& input);
    static bool containsSimulatedInjectionMarker(const std::string& input);
};

} // namespace honeytrap::server
