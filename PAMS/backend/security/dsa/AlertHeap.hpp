#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace honeytrap::dsa {

enum class AlertSeverity {
    CRITICAL_TARPIT = 1,
    HIGH_TRAPPED = 2,
    MEDIUM_SUSPICIOUS = 3,
    LOW_BLOCKED = 4,
    INFO_NORMAL = 5
};

struct SecurityAlert {
    std::uint64_t seqId = 0;
    int severityRank = 5;
    AlertSeverity severity = AlertSeverity::INFO_NORMAL;
    long long timestampMs = 0;
    std::string sessionId;
    std::string clientIp;
    std::string path;
    std::string message;
};

// Binary Min-Heap ordered by (severityRank, timestampMs, seqId).
// Lower severityRank = higher urgency (1 = CRITICAL_TARPIT sits at heap root).
class AlertHeap {
public:
    AlertHeap() = default;

    void push(AlertSeverity severity,
              long long timestampMs,
              const std::string& sessionId,
              const std::string& clientIp,
              const std::string& path,
              const std::string& message);

    SecurityAlert pop();
    const SecurityAlert& peek() const;

    bool empty() const { return heap_.empty(); }
    std::size_t size() const { return heap_.size(); }
    void clear();

    // Returns up to `limit` alerts sorted by min-heap order without mutating the heap.
    std::vector<SecurityAlert> snapshotSorted(std::size_t limit = 50) const;

    // Exposes underlying heap array for DSA state inspection.
    const std::vector<SecurityAlert>& rawHeapArray() const { return heap_; }

    static std::string severityToString(AlertSeverity sev);

private:
    std::vector<SecurityAlert> heap_;
    std::uint64_t nextSeqId_ = 1;

    static bool higherPriority(const SecurityAlert& a, const SecurityAlert& b);
    void siftUp(std::size_t idx);
    void siftDown(std::size_t idx);
};

} // namespace honeytrap::dsa
