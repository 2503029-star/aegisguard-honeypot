#pragma once

#include <string>
#include <vector>

namespace honeytrap::dsa {

enum class SessionState {
    NORMAL,
    SUSPICIOUS,
    TRAPPED_DECOY,
    TARPIT_LOOP
};

enum class TriggerEvent {
    CLEAN_REQUEST,
    VALIDATION_FAILURE,
    RATE_LIMIT_BREACH,
    DECOY_PATH_HIT,
    MAZE_REVISIT_OR_CYCLE
};

struct TransitionResult {
    SessionState prevState;
    SessionState nextState;
    bool changed;
    std::string reason;
};

struct TransitionRecord {
    long long timestampMs;
    std::string sessionId;
    SessionState fromState;
    SessionState toState;
    TriggerEvent event;
    std::string reason;
};

class SessionFSM {
public:
    SessionFSM() = default;

    // Evaluates deterministic state transition based on current state, strike score, and trigger event.
    TransitionResult evaluate(SessionState current,
                              int strikeScore,
                              int trapLoopCount,
                              TriggerEvent event) const;

    void recordTransition(const TransitionRecord& record);
    const std::vector<TransitionRecord>& history() const { return history_; }
    void clearHistory() { history_.clear(); }

    static std::string stateToString(SessionState state);
    static std::string eventToString(TriggerEvent event);

private:
    std::vector<TransitionRecord> history_;
};

} // namespace honeytrap::dsa
