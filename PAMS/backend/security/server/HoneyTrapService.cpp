#include "server/HoneyTrapService.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

namespace honeytrap::server {

HoneyTrapService::HoneyTrapService(ServiceConfig config)
    : config_(std::move(config)),
      guard_(config_.guardConfig) {
    seedDefaultTriePatterns();
}

long long HoneyTrapService::currentEpochMs() {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

void HoneyTrapService::seedDefaultTriePatterns() {
    pathTrie_.clear();
    // Safe real PAMS routes
    pathTrie_.insert("/", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/index.html", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/health", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/login", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/register", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/change_password", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/unlock_request", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/upload", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/files", dsa::PatternCategory::SAFE_ROUTE, 0, true);
    pathTrie_.insert("/api/directory", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/file/content", dsa::PatternCategory::SAFE_ROUTE, 0, true);
    pathTrie_.insert("/api/delete", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/stats", dsa::PatternCategory::SAFE_ROUTE, 0, false);
    pathTrie_.insert("/api/admin", dsa::PatternCategory::SAFE_ROUTE, 0, true);
    pathTrie_.insert("/api/security", dsa::PatternCategory::SAFE_ROUTE, 0, true);

    // Malformed / traversal probe signatures
    pathTrie_.insert("/..", dsa::PatternCategory::MALFORMED_BLOCK, 3, true);
    pathTrie_.insert("/etc/passwd", dsa::PatternCategory::MALFORMED_BLOCK, 4, true);
    pathTrie_.insert("/proc/self", dsa::PatternCategory::MALFORMED_BLOCK, 4, true);

    // Suspicious recon probes
    pathTrie_.insert("/phpmyadmin", dsa::PatternCategory::SUSPICIOUS_PROBE, 3, true);
    pathTrie_.insert("/cgi-bin", dsa::PatternCategory::SUSPICIOUS_PROBE, 3, true);
    pathTrie_.insert("/server-status", dsa::PatternCategory::SUSPICIOUS_PROBE, 2, true);

    // Direct HoneyTrap decoy triggers
    pathTrie_.insert("/.env", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
    pathTrie_.insert("/.git", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
    pathTrie_.insert("/admin", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
    pathTrie_.insert("/backup", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
    pathTrie_.insert("/backup.sql", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
    pathTrie_.insert("/config.php", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
    pathTrie_.insert("/wp-login.php", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
    pathTrie_.insert("/wp-admin", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
    pathTrie_.insert("/api/debug", dsa::PatternCategory::DECOY_TRIGGER, 5, true);
}

void HoneyTrapService::reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    sessionCache_.clear();
    decoyMaze_.reset();
    pathTrie_.resetCounters();
    alertHeap_.clear();
    fsm_.clearHistory();
    telemetryLog_.clear();
    totalRequests_ = 0;
    blockedRequests_ = 0;
    trappedRequests_ = 0;

    if (config_.enableDiskLogging && !config_.logFilePath.empty()) {
        std::error_code ec;
        std::filesystem::path p(config_.logFilePath);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path(), ec);
        }
        std::ofstream ofs(config_.logFilePath, std::ios::trunc);
    }
}

void HoneyTrapService::setApplySleepDelays(bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    config_.applySleepDelays = enabled;
}

bool HoneyTrapService::applySleepDelays() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return config_.applySleepDelays;
}

int HoneyTrapService::computeAdaptiveTarpitDelay(int trapLoopCount) const {
    int shift = std::min(std::max(trapLoopCount, 0), 4);
    int delay = config_.baseTarpitDelayMs * (1 << shift);
    return std::min(delay, config_.maxTarpitDelayMs);
}

TelemetryEvent HoneyTrapService::processRequest(const SimulatedRequest& req) {
    int sleepMsAfterUnlock = 0;
    TelemetryEvent ev;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        long long nowMs = (req.timestampMs > 0) ? req.timestampMs : currentEpochMs();
        ++totalRequests_;

        std::string sessId = req.sessionId.empty() ? ("ip-" + req.clientIp) : req.sessionId;
        dsa::SessionRecord& session = sessionCache_.getOrCreate(sessId, req.clientIp, nowMs);
        session.requestCount += 1;
        session.lastRequestMs = nowMs;
        session.visitedPaths.push_back(req.path);

        dsa::TrieMatch trieMatch = pathTrie_.match(req.path);
        dsa::SessionState prevState = session.state;

        ev.timestampMs = nowMs;
        ev.sessionId = sessId;
        ev.clientIp = req.clientIp;
        ev.method = req.method;
        ev.path = req.path;
        ev.stateBefore = dsa::SessionFSM::stateToString(prevState);
        ev.matchedTriePattern = trieMatch.matched ? trieMatch.matchedPattern : "";

        auto engageDecoyMaze = [&](dsa::TriggerEvent trigEvent, const std::string& reasonPrefix) {
            ++trappedRequests_;
            session.trapLoopCount += 1;
            int delayMs = computeAdaptiveTarpitDelay(session.trapLoopCount - 1);
            session.totalTarpitDelayMs += delayMs;

            dsa::MazeStepResult mazeStep = decoyMaze_.traverse(req.path, session.trapLoopCount);
            session.currentMazeNode = mazeStep.resolvedPath;

            dsa::TransitionResult trans = fsm_.evaluate(
                session.state, session.strikeScore, session.trapLoopCount, trigEvent);
            if (trans.changed) {
                fsm_.recordTransition(dsa::TransitionRecord{
                    nowMs, sessId, trans.prevState, trans.nextState, trigEvent, trans.reason
                });
                session.state = trans.nextState;
            }

            std::string cachedBody;
            bool cacheHit = sessionCache_.getCachedDecoy(mazeStep.resolvedPath, cachedBody);
            if (!cacheHit) {
                cachedBody = mazeStep.simulatedContent;
                sessionCache_.putCachedDecoy(mazeStep.resolvedPath, cachedBody);
            }

            bool inTarpit = (session.state == dsa::SessionState::TARPIT_LOOP);
            dsa::AlertSeverity sev = inTarpit
                ? dsa::AlertSeverity::CRITICAL_TARPIT
                : dsa::AlertSeverity::HIGH_TRAPPED;

            ev.stateAfter = dsa::SessionFSM::stateToString(session.state);
            ev.action = inTarpit ? "TARPIT_CYCLE" : "ROUTE_DECOY_MAZE";
            ev.statusCode = 200;
            ev.strikeScore = session.strikeScore;
            ev.tarpitDelayMs = delayMs;
            ev.decoyCacheHit = cacheHit;
            ev.responseBody = cachedBody;
            ev.note = reasonPrefix + " | maze=" + mazeStep.resolvedPath +
                      " -> next=" + mazeStep.nextSuggestedPath +
                      (mazeStep.newlyExpanded ? " [LAZY_EXPANDED]" : "") +
                      (mazeStep.isCyclicLoop ? " [CYCLE_ACTIVE]" : "");

            alertHeap_.push(sev, nowMs, sessId, req.clientIp, mazeStep.resolvedPath, ev.note);
            sleepMsAfterUnlock = config_.applySleepDelays ? delayMs : 0;
        };

        // 1. If already contained inside Decoy / Tarpit, keep them trapped inside the maze!
        if (prevState == dsa::SessionState::TRAPPED_DECOY ||
            prevState == dsa::SessionState::TARPIT_LOOP) {
            engageDecoyMaze(dsa::TriggerEvent::MAZE_REVISIT_OR_CYCLE,
                            "[SIMULATED SAFE DECOY] Sticky HoneyTrap maze containment");
        } else {
            // 2. Hardened frontline checks: rate limit + input validation + trie probe analysis
            ValidationVerdict rateVerdict = guard_.checkRateLimit(session, nowMs);
            ValidationVerdict inputVerdict = guard_.validateInput(req);

            if (trieMatch.matched && trieMatch.category == dsa::PatternCategory::DECOY_TRIGGER) {
                session.strikeScore += trieMatch.riskWeight;
                engageDecoyMaze(dsa::TriggerEvent::DECOY_PATH_HIT,
                                "[SIMULATED SAFE DECOY] PathTrie decoy hit (" + trieMatch.matchedPattern + ")");
            } else if (!rateVerdict.valid) {
                session.strikeScore += rateVerdict.strikeDelta;
                dsa::TransitionResult trans = fsm_.evaluate(
                    session.state, session.strikeScore, session.trapLoopCount,
                    dsa::TriggerEvent::RATE_LIMIT_BREACH);
                if (trans.changed) {
                    fsm_.recordTransition(dsa::TransitionRecord{
                        nowMs, sessId, trans.prevState, trans.nextState,
                        dsa::TriggerEvent::RATE_LIMIT_BREACH, trans.reason
                    });
                    session.state = trans.nextState;
                }
                if (session.state == dsa::SessionState::TRAPPED_DECOY ||
                    session.state == dsa::SessionState::TARPIT_LOOP) {
                    engageDecoyMaze(dsa::TriggerEvent::RATE_LIMIT_BREACH,
                                    "[SIMULATED SAFE DECOY] Rate-burst diverted into HoneyTrap");
                } else {
                    ++blockedRequests_;
                    ev.stateAfter = dsa::SessionFSM::stateToString(session.state);
                    ev.action = "RATE_LIMIT_STRIKE";
                    ev.statusCode = rateVerdict.httpStatus;
                    ev.strikeScore = session.strikeScore;
                    ev.responseBody = rateVerdict.safeErrorMessage;
                    ev.note = "HardenedGuard rate-limit enforced (" + rateVerdict.ruleTriggered + ")";
                    alertHeap_.push(dsa::AlertSeverity::MEDIUM_SUSPICIOUS,
                                    nowMs, sessId, req.clientIp, req.path, ev.note);
                }
            } else if (!inputVerdict.valid ||
                       (trieMatch.matched &&
                        (trieMatch.category == dsa::PatternCategory::MALFORMED_BLOCK ||
                         trieMatch.category == dsa::PatternCategory::SUSPICIOUS_PROBE))) {
                int delta = !inputVerdict.valid ? inputVerdict.strikeDelta : trieMatch.riskWeight;
                std::string rule = !inputVerdict.valid ? inputVerdict.ruleTriggered
                                                       : ("TRIE_" + dsa::PathTrie::categoryToString(trieMatch.category));
                int status = !inputVerdict.valid ? inputVerdict.httpStatus : 403;
                std::string body = !inputVerdict.valid
                    ? inputVerdict.safeErrorMessage
                    : "{\"error\":\"Probe blocked by frontline path policy\"}";

                session.strikeScore += delta;
                dsa::TransitionResult trans = fsm_.evaluate(
                    session.state, session.strikeScore, session.trapLoopCount,
                    dsa::TriggerEvent::VALIDATION_FAILURE);
                if (trans.changed) {
                    fsm_.recordTransition(dsa::TransitionRecord{
                        nowMs, sessId, trans.prevState, trans.nextState,
                        dsa::TriggerEvent::VALIDATION_FAILURE, trans.reason
                    });
                    session.state = trans.nextState;
                }

                if (session.state == dsa::SessionState::TRAPPED_DECOY) {
                    engageDecoyMaze(dsa::TriggerEvent::VALIDATION_FAILURE,
                                    "[SIMULATED SAFE DECOY] Repeated probe failures escalated to HoneyTrap");
                } else {
                    ++blockedRequests_;
                    ev.stateAfter = dsa::SessionFSM::stateToString(session.state);
                    ev.action = "BLOCK_HARDENED";
                    ev.statusCode = status;
                    ev.strikeScore = session.strikeScore;
                    ev.responseBody = body;
                    ev.note = "HardenedGuard blocked request (" + rule + ")";
                    alertHeap_.push(dsa::AlertSeverity::LOW_BLOCKED,
                                    nowMs, sessId, req.clientIp, req.path, ev.note);
                }
            } else {
                // 3. Clean request -> route to real/mocked protected endpoints
                RealRouteResponse realResp = guard_.serveRealRoute(req);
                if (realResp.authFailed) {
                    ++blockedRequests_;
                    session.strikeScore += 2;
                    dsa::TransitionResult trans = fsm_.evaluate(
                        session.state, session.strikeScore, session.trapLoopCount,
                        dsa::TriggerEvent::VALIDATION_FAILURE);
                    if (trans.changed) {
                        fsm_.recordTransition(dsa::TransitionRecord{
                            nowMs, sessId, trans.prevState, trans.nextState,
                            dsa::TriggerEvent::VALIDATION_FAILURE, trans.reason
                        });
                        session.state = trans.nextState;
                    }
                    if (session.state == dsa::SessionState::TRAPPED_DECOY) {
                        engageDecoyMaze(dsa::TriggerEvent::VALIDATION_FAILURE,
                                        "[SIMULATED SAFE DECOY] Repeated invalid auth diverted to HoneyTrap");
                    } else {
                        ev.stateAfter = dsa::SessionFSM::stateToString(session.state);
                        ev.action = "BLOCK_HARDENED";
                        ev.statusCode = realResp.httpStatus;
                        ev.strikeScore = session.strikeScore;
                        ev.responseBody = realResp.body;
                        ev.note = "HardenedGuard rejected unauthorized token";
                        alertHeap_.push(dsa::AlertSeverity::MEDIUM_SUSPICIOUS,
                                        nowMs, sessId, req.clientIp, req.path, ev.note);
                    }
                } else if (!realResp.routeMatched) {
                    ++blockedRequests_;
                    ev.stateAfter = dsa::SessionFSM::stateToString(session.state);
                    ev.action = "NOT_FOUND_SAFE";
                    ev.statusCode = 404;
                    ev.strikeScore = session.strikeScore;
                    ev.responseBody = realResp.body;
                    ev.note = "Unknown route returned safe 404 without stack trace";
                    alertHeap_.push(dsa::AlertSeverity::INFO_NORMAL,
                                    nowMs, sessId, req.clientIp, req.path, ev.note);
                } else {
                    ev.stateAfter = dsa::SessionFSM::stateToString(session.state);
                    ev.action = "ALLOW_REAL";
                    ev.statusCode = realResp.httpStatus;
                    ev.strikeScore = session.strikeScore;
                    ev.responseBody = realResp.body;
                    ev.note = "Hardened baseline allowed verified request";
                    alertHeap_.push(dsa::AlertSeverity::INFO_NORMAL,
                                    nowMs, sessId, req.clientIp, req.path, ev.note);
                }
            }
        }

        telemetryLog_.push_back(ev);
        appendJsonlLog(ev);
    }

    if (sleepMsAfterUnlock > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(sleepMsAfterUnlock));
    }
    return ev;
}

TelemetryEvent HoneyTrapService::recordAuthFailure(const std::string& clientIp,
                                                   const std::string& attemptedUser) {
    TelemetryEvent ev;
    int sleepMsAfterUnlock = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        long long nowMs = currentEpochMs();
        std::string sessId = "ip-" + clientIp;
        dsa::SessionRecord& session = sessionCache_.getOrCreate(sessId, clientIp, nowMs);
        session.lastRequestMs = nowMs;
        session.strikeScore += 2;

        dsa::SessionState prev = session.state;
        ev.timestampMs = nowMs;
        ev.sessionId = sessId;
        ev.clientIp = clientIp;
        ev.method = "POST";
        ev.path = "/api/login";
        ev.stateBefore = dsa::SessionFSM::stateToString(prev);

        dsa::TransitionResult trans = fsm_.evaluate(
            session.state, session.strikeScore, session.trapLoopCount,
            dsa::TriggerEvent::VALIDATION_FAILURE);
        if (trans.changed) {
            fsm_.recordTransition(dsa::TransitionRecord{
                nowMs, sessId, trans.prevState, trans.nextState,
                dsa::TriggerEvent::VALIDATION_FAILURE,
                "Failed PAMS login attempt for user '" + attemptedUser + "'"
            });
            session.state = trans.nextState;
        }

        if (session.state == dsa::SessionState::TRAPPED_DECOY ||
            session.state == dsa::SessionState::TARPIT_LOOP) {
            ++trappedRequests_;
            session.trapLoopCount += 1;
            int delayMs = computeAdaptiveTarpitDelay(session.trapLoopCount - 1);
            session.totalTarpitDelayMs += delayMs;
            dsa::MazeStepResult mazeStep = decoyMaze_.traverse("/admin/auth/retry", session.trapLoopCount);
            session.currentMazeNode = mazeStep.resolvedPath;

            std::string cachedBody;
            bool cacheHit = sessionCache_.getCachedDecoy(mazeStep.resolvedPath, cachedBody);
            if (!cacheHit) {
                cachedBody = mazeStep.simulatedContent;
                sessionCache_.putCachedDecoy(mazeStep.resolvedPath, cachedBody);
            }

            ev.stateAfter = dsa::SessionFSM::stateToString(session.state);
            ev.action = (session.state == dsa::SessionState::TARPIT_LOOP) ? "TARPIT_CYCLE" : "ROUTE_DECOY_MAZE";
            ev.statusCode = 200;
            ev.strikeScore = session.strikeScore;
            ev.tarpitDelayMs = delayMs;
            ev.decoyCacheHit = cacheHit;
            ev.responseBody = cachedBody;
            ev.note = "Brute-force login on '" + attemptedUser + "' diverted to HoneyTrap maze";
            alertHeap_.push(
                session.state == dsa::SessionState::TARPIT_LOOP
                    ? dsa::AlertSeverity::CRITICAL_TARPIT
                    : dsa::AlertSeverity::HIGH_TRAPPED,
                nowMs, sessId, clientIp, "/api/login", ev.note);
            sleepMsAfterUnlock = config_.applySleepDelays ? delayMs : 0;
        } else {
            ++blockedRequests_;
            ev.stateAfter = dsa::SessionFSM::stateToString(session.state);
            ev.action = "BLOCK_HARDENED";
            ev.statusCode = 401;
            ev.strikeScore = session.strikeScore;
            ev.responseBody = "{\"status\":\"failed\"}";
            ev.note = "Failed PAMS login attempt for user '" + attemptedUser + "'";
            alertHeap_.push(dsa::AlertSeverity::MEDIUM_SUSPICIOUS,
                            nowMs, sessId, clientIp, "/api/login", ev.note);
        }

        telemetryLog_.push_back(ev);
        appendJsonlLog(ev);
    }

    if (sleepMsAfterUnlock > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(sleepMsAfterUnlock));
    }
    return ev;
}

void HoneyTrapService::appendJsonlLog(const TelemetryEvent& ev) const {
    if (!config_.enableDiskLogging || config_.logFilePath.empty()) return;
    std::error_code ec;
    std::filesystem::path p(config_.logFilePath);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    std::ofstream ofs(config_.logFilePath, std::ios::app);
    if (ofs.is_open()) {
        ofs << telemetryToJson(ev) << "\n";
    }
}

std::string HoneyTrapService::jsonEscape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char ch : input) {
        switch (ch) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20) {
                    out += " ";
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return out;
}

std::string HoneyTrapService::telemetryToJson(const TelemetryEvent& ev) {
    std::ostringstream oss;
    oss << "{"
        << "\"timestampMs\":" << ev.timestampMs << ","
        << "\"sessionId\":\"" << jsonEscape(ev.sessionId) << "\","
        << "\"clientIp\":\"" << jsonEscape(ev.clientIp) << "\","
        << "\"method\":\"" << jsonEscape(ev.method) << "\","
        << "\"path\":\"" << jsonEscape(ev.path) << "\","
        << "\"stateBefore\":\"" << jsonEscape(ev.stateBefore) << "\","
        << "\"stateAfter\":\"" << jsonEscape(ev.stateAfter) << "\","
        << "\"action\":\"" << jsonEscape(ev.action) << "\","
        << "\"statusCode\":" << ev.statusCode << ","
        << "\"strikeScore\":" << ev.strikeScore << ","
        << "\"tarpitDelayMs\":" << ev.tarpitDelayMs << ","
        << "\"decoyCacheHit\":" << (ev.decoyCacheHit ? "true" : "false") << ","
        << "\"matchedTriePattern\":\"" << jsonEscape(ev.matchedTriePattern) << "\","
        << "\"note\":\"" << jsonEscape(ev.note) << "\","
        << "\"responseBody\":\"" << jsonEscape(ev.responseBody) << "\""
        << "}";
    return oss.str();
}

std::vector<TelemetryEvent> HoneyTrapService::recentTelemetry(std::size_t limit) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (telemetryLog_.size() <= limit) return telemetryLog_;
    return std::vector<TelemetryEvent>(
        telemetryLog_.end() - static_cast<std::ptrdiff_t>(limit), telemetryLog_.end());
}

std::vector<dsa::SessionRecord> HoneyTrapService::sessionsSnapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessionCache_.allSessions();
}

std::vector<dsa::SecurityAlert> HoneyTrapService::alertsSnapshot(std::size_t limit) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return alertHeap_.snapshotSorted(limit);
}

std::vector<dsa::MazeNode> HoneyTrapService::mazeSnapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return decoyMaze_.allNodes();
}

std::vector<dsa::TriePatternInfo> HoneyTrapService::triePatternsSnapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return pathTrie_.listPatterns();
}

std::vector<dsa::TransitionRecord> HoneyTrapService::fsmHistorySnapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return fsm_.history();
}

std::string HoneyTrapService::buildStateJson() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::ostringstream oss;
    oss << "{"
        << "\"summary\":{"
        << "\"totalRequests\":" << totalRequests_ << ","
        << "\"blockedRequests\":" << blockedRequests_ << ","
        << "\"trappedRequests\":" << trappedRequests_ << ","
        << "\"activeSessions\":" << sessionCache_.size() << ","
        << "\"totalAlerts\":" << alertHeap_.size() << ","
        << "\"applySleepDelays\":" << (config_.applySleepDelays ? "true" : "false")
        << "},"
        << "\"sessions\":[";

    auto sessions = sessionCache_.allSessions();
    for (std::size_t i = 0; i < sessions.size(); ++i) {
        const auto& s = sessions[i];
        if (i > 0) oss << ",";
        oss << "{"
            << "\"sessionId\":\"" << jsonEscape(s.sessionId) << "\","
            << "\"clientIp\":\"" << jsonEscape(s.clientIp) << "\","
            << "\"requestCount\":" << s.requestCount << ","
            << "\"strikeScore\":" << s.strikeScore << ","
            << "\"trapLoopCount\":" << s.trapLoopCount << ","
            << "\"totalTarpitDelayMs\":" << s.totalTarpitDelayMs << ","
            << "\"state\":\"" << dsa::SessionFSM::stateToString(s.state) << "\","
            << "\"currentMazeNode\":\"" << jsonEscape(s.currentMazeNode) << "\""
            << "}";
    }

    oss << "],\"telemetry\":[";
    std::size_t start = telemetryLog_.size() > 60 ? telemetryLog_.size() - 60 : 0;
    for (std::size_t i = start; i < telemetryLog_.size(); ++i) {
        if (i > start) oss << ",";
        oss << telemetryToJson(telemetryLog_[i]);
    }
    oss << "]}";
    return oss.str();
}

std::string HoneyTrapService::buildDsaJson() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::ostringstream oss;
    oss << "{"
        << "\"sessionCache\":{"
        << "\"size\":" << sessionCache_.size() << ","
        << "\"bucketCount\":" << sessionCache_.bucketCount() << ","
        << "\"loadFactor\":" << sessionCache_.loadFactor() << ","
        << "\"collisions\":" << sessionCache_.collisionCount() << ","
        << "\"rehashes\":" << sessionCache_.rehashCount() << ","
        << "\"decoyCacheSize\":" << sessionCache_.decoyCacheSize() << ","
        << "\"decoyHits\":" << sessionCache_.decoyCacheHits() << ","
        << "\"decoyMisses\":" << sessionCache_.decoyCacheMisses()
        << "},"
        << "\"decoyMaze\":{"
        << "\"nodeCount\":" << decoyMaze_.nodeCount() << ","
        << "\"expandedNodes\":" << decoyMaze_.expandedNodeCount() << ","
        << "\"edgeCount\":" << decoyMaze_.edgeCount() << ","
        << "\"cycleEdges\":" << decoyMaze_.cycleEdgeCount() << ","
        << "\"nodes\":[";

    auto nodes = decoyMaze_.allNodes();
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        const auto& n = nodes[i];
        if (i > 0) oss << ",";
        oss << "{"
            << "\"path\":\"" << jsonEscape(n.path) << "\","
            << "\"label\":\"" << jsonEscape(n.label) << "\","
            << "\"type\":\"" << dsa::DecoyMaze::nodeTypeToString(n.type) << "\","
            << "\"depth\":" << n.depth << ","
            << "\"expanded\":" << (n.expanded ? "true" : "false") << ","
            << "\"visitCount\":" << n.visitCount << ","
            << "\"edges\":[";
        for (std::size_t j = 0; j < n.graphEdges.size(); ++j) {
            if (j > 0) oss << ",";
            oss << "{\"target\":\"" << jsonEscape(n.graphEdges[j].targetPath)
                << "\",\"edgeType\":\"" << jsonEscape(n.graphEdges[j].edgeType) << "\"}";
        }
        oss << "]}";
    }

    oss << "]},"
        << "\"pathTrie\":{"
        << "\"nodeCount\":" << pathTrie_.nodeCount() << ","
        << "\"patternCount\":" << pathTrie_.patternCount() << ","
        << "\"patterns\":[";
    auto pats = pathTrie_.listPatterns();
    for (std::size_t i = 0; i < pats.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"pattern\":\"" << jsonEscape(pats[i].pattern) << "\","
            << "\"category\":\"" << dsa::PathTrie::categoryToString(pats[i].category) << "\","
            << "\"riskWeight\":" << pats[i].riskWeight << ","
            << "\"matchCount\":" << pats[i].matchCount << "}";
    }

    oss << "]},"
        << "\"alertHeap\":{"
        << "\"size\":" << alertHeap_.size() << ","
        << "\"topAlerts\":[";
    auto alerts = alertHeap_.snapshotSorted(25);
    for (std::size_t i = 0; i < alerts.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"seqId\":" << alerts[i].seqId << ","
            << "\"severity\":\"" << dsa::AlertHeap::severityToString(alerts[i].severity) << "\","
            << "\"severityRank\":" << alerts[i].severityRank << ","
            << "\"sessionId\":\"" << jsonEscape(alerts[i].sessionId) << "\","
            << "\"path\":\"" << jsonEscape(alerts[i].path) << "\","
            << "\"message\":\"" << jsonEscape(alerts[i].message) << "\"}";
    }

    oss << "]},"
        << "\"fsmTransitions\":[";
    const auto& hist = fsm_.history();
    for (std::size_t i = 0; i < hist.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"sessionId\":\"" << jsonEscape(hist[i].sessionId) << "\","
            << "\"from\":\"" << dsa::SessionFSM::stateToString(hist[i].fromState) << "\","
            << "\"to\":\"" << dsa::SessionFSM::stateToString(hist[i].toState) << "\","
            << "\"event\":\"" << dsa::SessionFSM::eventToString(hist[i].event) << "\","
            << "\"reason\":\"" << jsonEscape(hist[i].reason) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

std::string HoneyTrapService::buildForensicsReport() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::ostringstream oss;
    oss << "============================================================\n"
        << "        AegisGuard Security Monitor & Honeypot Report       \n"
        << "============================================================\n"
        << "Total Requests Processed : " << totalRequests_ << "\n"
        << "Hardened Frontline Blocks: " << blockedRequests_ << "\n"
        << "HoneyTrap Maze Captures  : " << trappedRequests_ << "\n"
        << "Active Tracked Sessions  : " << sessionCache_.size() << "\n"
        << "Hash Table Load Factor   : " << sessionCache_.loadFactor()
        << " (buckets=" << sessionCache_.bucketCount()
        << ", collisions=" << sessionCache_.collisionCount() << ")\n"
        << "Decoy Response Cache     : hits=" << sessionCache_.decoyCacheHits()
        << ", misses=" << sessionCache_.decoyCacheMisses() << "\n"
        << "DecoyMaze Graph          : nodes=" << decoyMaze_.nodeCount()
        << ", expanded=" << decoyMaze_.expandedNodeCount()
        << ", cycleEdges=" << decoyMaze_.cycleEdgeCount() << "\n\n";

    oss << "--- Tracked Sessions (SessionCache) ---\n";
    for (const auto& s : sessionCache_.allSessions()) {
        oss << " * " << s.sessionId << " [" << s.clientIp << "]"
            << " state=" << dsa::SessionFSM::stateToString(s.state)
            << " reqs=" << s.requestCount
            << " strikes=" << s.strikeScore
            << " trapLoops=" << s.trapLoopCount
            << " tarpitMs=" << s.totalTarpitDelayMs
            << " node=" << s.currentMazeNode << "\n";
    }

    oss << "\n--- FSM State Transitions ---\n";
    for (const auto& t : fsm_.history()) {
        oss << " * [" << t.sessionId << "] "
            << dsa::SessionFSM::stateToString(t.fromState) << " -> "
            << dsa::SessionFSM::stateToString(t.toState)
            << " (" << dsa::SessionFSM::eventToString(t.event) << "): "
            << t.reason << "\n";
    }

    oss << "\n--- Priority Alert Triage Queue (AlertHeap Top 15) ---\n";
    for (const auto& a : alertHeap_.snapshotSorted(15)) {
        oss << " * [" << dsa::AlertHeap::severityToString(a.severity) << "] "
            << a.sessionId << " " << a.path << " -> " << a.message << "\n";
    }
    return oss.str();
}

bool HoneyTrapService::exportForensicsReport() const {
    std::string report = buildForensicsReport();
    if (config_.reportFilePath.empty()) return false;
    std::error_code ec;
    std::filesystem::path p(config_.reportFilePath);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    std::ofstream ofs(config_.reportFilePath, std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs << report;
    return true;
}

std::size_t HoneyTrapService::totalRequestsProcessed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return totalRequests_;
}
std::size_t HoneyTrapService::blockedRequestsCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return blockedRequests_;
}
std::size_t HoneyTrapService::trappedRequestsCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return trappedRequests_;
}
std::size_t HoneyTrapService::sessionCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessionCache_.size();
}
std::size_t HoneyTrapService::alertCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return alertHeap_.size();
}
double HoneyTrapService::sessionCacheLoadFactor() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessionCache_.loadFactor();
}
std::size_t HoneyTrapService::sessionCacheCollisions() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessionCache_.collisionCount();
}
std::size_t HoneyTrapService::decoyCacheHits() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessionCache_.decoyCacheHits();
}
std::size_t HoneyTrapService::decoyCacheMisses() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessionCache_.decoyCacheMisses();
}
std::size_t HoneyTrapService::mazeNodeCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return decoyMaze_.nodeCount();
}
std::size_t HoneyTrapService::mazeExpandedCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return decoyMaze_.expandedNodeCount();
}
std::size_t HoneyTrapService::mazeCycleEdgeCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return decoyMaze_.cycleEdgeCount();
}

} // namespace honeytrap::server
