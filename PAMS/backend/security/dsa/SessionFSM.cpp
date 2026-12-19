#include "dsa/SessionFSM.hpp"

namespace honeytrap::dsa {

TransitionResult SessionFSM::evaluate(SessionState current,
                                      int strikeScore,
                                      int trapLoopCount,
                                      TriggerEvent event) const {
    TransitionResult result{current, current, false, "State unchanged"};

    switch (current) {
        case SessionState::NORMAL: {
            if (event == TriggerEvent::DECOY_PATH_HIT) {
                result.nextState = SessionState::TRAPPED_DECOY;
                result.changed = true;
                result.reason = "Direct decoy path trigger intercepted; routed to HoneyTrap maze";
            } else if (event == TriggerEvent::VALIDATION_FAILURE ||
                       event == TriggerEvent::RATE_LIMIT_BREACH) {
                if (strikeScore >= 5) {
                    result.nextState = SessionState::TRAPPED_DECOY;
                    result.changed = true;
                    result.reason = "Strike threshold reached immediately; escalated to TRAPPED_DECOY";
                } else {
                    result.nextState = SessionState::SUSPICIOUS;
                    result.changed = true;
                    result.reason = "Baseline anomaly detected; elevated to SUSPICIOUS";
                }
            } else if (event == TriggerEvent::MAZE_REVISIT_OR_CYCLE) {
                result.nextState = SessionState::TRAPPED_DECOY;
                result.changed = true;
                result.reason = "Maze entry detected from normal session";
            } else {
                result.reason = "Clean request within normal baseline";
            }
            break;
        }

        case SessionState::SUSPICIOUS: {
            if (event == TriggerEvent::DECOY_PATH_HIT) {
                result.nextState = SessionState::TRAPPED_DECOY;
                result.changed = true;
                result.reason = "Suspicious session touched decoy path; trapped in HoneyTrap";
            } else if ((event == TriggerEvent::VALIDATION_FAILURE ||
                        event == TriggerEvent::RATE_LIMIT_BREACH) &&
                       strikeScore >= 5) {
                result.nextState = SessionState::TRAPPED_DECOY;
                result.changed = true;
                result.reason = "Cumulative strike score >= 5; diverted to TRAPPED_DECOY";
            } else if (event == TriggerEvent::MAZE_REVISIT_OR_CYCLE) {
                result.nextState = SessionState::TRAPPED_DECOY;
                result.changed = true;
                result.reason = "Suspicious session entered decoy maze";
            } else {
                result.reason = "Monitoring active in SUSPICIOUS state";
            }
            break;
        }

        case SessionState::TRAPPED_DECOY: {
            if (event == TriggerEvent::MAZE_REVISIT_OR_CYCLE ||
                event == TriggerEvent::RATE_LIMIT_BREACH ||
                trapLoopCount >= 2) {
                result.nextState = SessionState::TARPIT_LOOP;
                result.changed = true;
                result.reason = "Repeated decoy traversal/cycle triggered adaptive TARPIT_LOOP";
            } else {
                result.reason = "Contained inside TRAPPED_DECOY maze";
            }
            break;
        }

        case SessionState::TARPIT_LOOP: {
            result.reason = "Sticky containment: session locked in TARPIT_LOOP";
            break;
        }
    }

    return result;
}

void SessionFSM::recordTransition(const TransitionRecord& record) {
    history_.push_back(record);
}

std::string SessionFSM::stateToString(SessionState state) {
    switch (state) {
        case SessionState::NORMAL:        return "NORMAL";
        case SessionState::SUSPICIOUS:    return "SUSPICIOUS";
        case SessionState::TRAPPED_DECOY: return "TRAPPED_DECOY";
        case SessionState::TARPIT_LOOP:   return "TARPIT_LOOP";
    }
    return "UNKNOWN";
}

std::string SessionFSM::eventToString(TriggerEvent event) {
    switch (event) {
        case TriggerEvent::CLEAN_REQUEST:         return "CLEAN_REQUEST";
        case TriggerEvent::VALIDATION_FAILURE:    return "VALIDATION_FAILURE";
        case TriggerEvent::RATE_LIMIT_BREACH:     return "RATE_LIMIT_BREACH";
        case TriggerEvent::DECOY_PATH_HIT:        return "DECOY_PATH_HIT";
        case TriggerEvent::MAZE_REVISIT_OR_CYCLE: return "MAZE_REVISIT_OR_CYCLE";
    }
    return "UNKNOWN";
}

} // namespace honeytrap::dsa
