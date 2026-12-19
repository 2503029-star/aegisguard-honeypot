#include "dsa/AlertHeap.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace honeytrap::dsa {

bool AlertHeap::higherPriority(const SecurityAlert& a, const SecurityAlert& b) {
    if (a.severityRank != b.severityRank) {
        return a.severityRank < b.severityRank;
    }
    if (a.timestampMs != b.timestampMs) {
        return a.timestampMs < b.timestampMs;
    }
    return a.seqId < b.seqId;
}

void AlertHeap::siftUp(std::size_t idx) {
    while (idx > 0) {
        std::size_t parent = (idx - 1) / 2;
        if (higherPriority(heap_[idx], heap_[parent])) {
            std::swap(heap_[idx], heap_[parent]);
            idx = parent;
        } else {
            break;
        }
    }
}

void AlertHeap::siftDown(std::size_t idx) {
    std::size_t n = heap_.size();
    while (true) {
        std::size_t left = 2 * idx + 1;
        std::size_t right = 2 * idx + 2;
        std::size_t smallest = idx;

        if (left < n && higherPriority(heap_[left], heap_[smallest])) {
            smallest = left;
        }
        if (right < n && higherPriority(heap_[right], heap_[smallest])) {
            smallest = right;
        }
        if (smallest != idx) {
            std::swap(heap_[idx], heap_[smallest]);
            idx = smallest;
        } else {
            break;
        }
    }
}

void AlertHeap::push(AlertSeverity severity,
                     long long timestampMs,
                     const std::string& sessionId,
                     const std::string& clientIp,
                     const std::string& path,
                     const std::string& message) {
    SecurityAlert alert;
    alert.seqId = nextSeqId_++;
    alert.severity = severity;
    alert.severityRank = static_cast<int>(severity);
    alert.timestampMs = timestampMs;
    alert.sessionId = sessionId;
    alert.clientIp = clientIp;
    alert.path = path;
    alert.message = message;

    heap_.push_back(std::move(alert));
    siftUp(heap_.size() - 1);
}

SecurityAlert AlertHeap::pop() {
    if (heap_.empty()) {
        throw std::out_of_range("AlertHeap::pop() called on empty heap");
    }
    SecurityAlert top = heap_.front();
    if (heap_.size() > 1) {
        heap_.front() = std::move(heap_.back());
        heap_.pop_back();
        siftDown(0);
    } else {
        heap_.pop_back();
    }
    return top;
}

const SecurityAlert& AlertHeap::peek() const {
    if (heap_.empty()) {
        throw std::out_of_range("AlertHeap::peek() called on empty heap");
    }
    return heap_.front();
}

void AlertHeap::clear() {
    heap_.clear();
    nextSeqId_ = 1;
}

std::vector<SecurityAlert> AlertHeap::snapshotSorted(std::size_t limit) const {
    AlertHeap copy = *this;
    std::vector<SecurityAlert> sorted;
    sorted.reserve(std::min(limit, copy.size()));
    while (!copy.empty() && sorted.size() < limit) {
        sorted.push_back(copy.pop());
    }
    return sorted;
}

std::string AlertHeap::severityToString(AlertSeverity sev) {
    switch (sev) {
        case AlertSeverity::CRITICAL_TARPIT:   return "CRITICAL_TARPIT";
        case AlertSeverity::HIGH_TRAPPED:      return "HIGH_TRAPPED";
        case AlertSeverity::MEDIUM_SUSPICIOUS: return "MEDIUM_SUSPICIOUS";
        case AlertSeverity::LOW_BLOCKED:       return "LOW_BLOCKED";
        case AlertSeverity::INFO_NORMAL:       return "INFO_NORMAL";
    }
    return "INFO_NORMAL";
}

} // namespace honeytrap::dsa
