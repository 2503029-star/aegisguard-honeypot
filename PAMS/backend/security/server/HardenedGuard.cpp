#include "server/HardenedGuard.hpp"

#include <algorithm>
#include <cctype>

namespace honeytrap::server {

HardenedGuard::HardenedGuard(GuardConfig config) : config_(std::move(config)) {}

std::string HardenedGuard::toLowerAscii(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char ch : input) {
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    return out;
}

bool HardenedGuard::containsTraversalOrBadChars(const std::string& input) {
    for (unsigned char ch : input) {
        if (ch < 0x20 || ch == 0x7f) {
            return true;
        }
    }
    std::string low = toLowerAscii(input);
    return low.find("..") != std::string::npos ||
           low.find("%2e%2e") != std::string::npos ||
           low.find("%00") != std::string::npos ||
           low.find('\\') != std::string::npos ||
           low.find("/etc/passwd") != std::string::npos;
}

bool HardenedGuard::containsSimulatedInjectionMarker(const std::string& input) {
    std::string low = toLowerAscii(input);
    return low.find("' or 1=1") != std::string::npos ||
           low.find("\" or 1=1") != std::string::npos ||
           low.find("union select") != std::string::npos ||
           low.find("<script") != std::string::npos ||
           low.find("xp_cmdshell") != std::string::npos;
}

ValidationVerdict HardenedGuard::validateInput(const SimulatedRequest& req) const {
    ValidationVerdict verdict;

    if (req.path.empty() || req.path[0] != '/') {
        verdict.valid = false;
        verdict.httpStatus = 400;
        verdict.strikeDelta = 2;
        verdict.ruleTriggered = "MALFORMED_PATH_FORMAT";
        verdict.safeErrorMessage = "{\"error\":\"Bad request: invalid path format\"}";
        return verdict;
    }

    if (req.path.size() > config_.maxPathLength) {
        verdict.valid = false;
        verdict.httpStatus = 414;
        verdict.strikeDelta = 2;
        verdict.ruleTriggered = "PATH_LENGTH_EXCEEDED";
        verdict.safeErrorMessage = "{\"error\":\"URI exceeds maximum allowed length\"}";
        return verdict;
    }

    if (req.body.size() > config_.maxBodyLength) {
        verdict.valid = false;
        verdict.httpStatus = 413;
        verdict.strikeDelta = 2;
        verdict.ruleTriggered = "PAYLOAD_TOO_LARGE";
        verdict.safeErrorMessage = "{\"error\":\"Payload size limit exceeded\"}";
        return verdict;
    }

    if (req.method != "GET" && req.method != "POST") {
        verdict.valid = false;
        verdict.httpStatus = 405;
        verdict.strikeDelta = 2;
        verdict.ruleTriggered = "DISALLOWED_HTTP_METHOD";
        verdict.safeErrorMessage = "{\"error\":\"Method not allowed on hardened endpoint\"}";
        return verdict;
    }

    if (containsTraversalOrBadChars(req.path) || containsTraversalOrBadChars(req.body)) {
        verdict.valid = false;
        verdict.httpStatus = 400;
        verdict.strikeDelta = 3;
        verdict.ruleTriggered = "PATH_TRAVERSAL_OR_CONTROL_CHAR";
        verdict.safeErrorMessage = "{\"error\":\"Request blocked by input sanitization policy\"}";
        return verdict;
    }

    if (containsSimulatedInjectionMarker(req.path) || containsSimulatedInjectionMarker(req.body)) {
        verdict.valid = false;
        verdict.httpStatus = 403;
        verdict.strikeDelta = 3;
        verdict.ruleTriggered = "INJECTION_SIGNATURE_BLOCKED";
        verdict.safeErrorMessage = "{\"error\":\"Request rejected by frontline input filter\"}";
        return verdict;
    }

    return verdict;
}

ValidationVerdict HardenedGuard::checkRateLimit(dsa::SessionRecord& session, long long nowMs) const {
    ValidationVerdict verdict;
    if (session.windowStartMs <= 0 || (nowMs - session.windowStartMs) > config_.rateWindowMs) {
        session.windowStartMs = nowMs;
        session.windowRequestCount = 1;
    } else {
        session.windowRequestCount += 1;
    }

    if (session.windowRequestCount > config_.maxRequestsPerWindow) {
        verdict.valid = false;
        verdict.httpStatus = 429;
        verdict.strikeDelta = 3;
        verdict.isRateLimitBreach = true;
        verdict.ruleTriggered = "RATE_LIMIT_EXCEEDED";
        verdict.safeErrorMessage = "{\"error\":\"Too many requests; rate limit enforced\"}";
    }
    return verdict;
}

RealRouteResponse HardenedGuard::serveRealRoute(const SimulatedRequest& req) const {
    std::string cleanPath = req.path;
    std::size_t qPos = cleanPath.find('?');
    if (qPos != std::string::npos) {
        cleanPath = cleanPath.substr(0, qPos);
    }

    // Recognize real AegisGuard PAMS routes so legitimate traffic is logged as ALLOW_REAL
    if (cleanPath == "/" || cleanPath == "/index.html" || cleanPath == "/health" ||
        cleanPath == "/api/login" || cleanPath == "/api/register" ||
        cleanPath == "/api/change_password" || cleanPath == "/api/unlock_request" ||
        cleanPath == "/api/upload" || cleanPath == "/api/files" ||
        cleanPath == "/api/directory" || cleanPath == "/api/file/content" ||
        cleanPath == "/api/delete" || cleanPath == "/api/stats" ||
        cleanPath.rfind("/api/admin/", 0) == 0 ||
        cleanPath.rfind("/api/security/", 0) == 0) {
        return RealRouteResponse{
            true, 200, false,
            "{\"service\":\"AegisGuard-PAMS\",\"status\":\"allowed\"}"
        };
    }

    return RealRouteResponse{
        false, 404, false,
        "{\"error\":\"Resource not found\"}"
    };
}

} // namespace honeytrap::server
