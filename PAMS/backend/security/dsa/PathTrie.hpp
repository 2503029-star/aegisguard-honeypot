#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

namespace honeytrap::dsa {

enum class PatternCategory {
    SAFE_ROUTE,
    MALFORMED_BLOCK,
    SUSPICIOUS_PROBE,
    DECOY_TRIGGER
};

struct TrieMatch {
    bool matched = false;
    bool exact = false;
    std::string matchedPattern;
    PatternCategory category = PatternCategory::SAFE_ROUTE;
    int riskWeight = 0;
};

struct TriePatternInfo {
    std::string pattern;
    PatternCategory category;
    int riskWeight;
    std::size_t matchCount;
};

class PathTrie {
public:
    PathTrie();
    ~PathTrie() = default;

    // Inserts a normalized route/pattern in O(L) time where L = pattern.size().
    void insert(const std::string& pattern,
                PatternCategory category,
                int riskWeight,
                bool prefixMatch = true);

    // Matches an incoming request path against registered patterns in O(L) time.
    TrieMatch match(const std::string& path);

    std::vector<TriePatternInfo> listPatterns() const;
    std::size_t nodeCount() const { return nodeCount_; }
    std::size_t patternCount() const { return patternCount_; }
    void resetCounters();
    void clear();

    static std::string categoryToString(PatternCategory cat);

private:
    struct Node {
        static constexpr int kAlphabetSize = 128;
        std::vector<std::unique_ptr<Node>> children;
        bool isTerminal = false;
        bool prefixMatch = true;
        PatternCategory category = PatternCategory::SAFE_ROUTE;
        int riskWeight = 0;
        std::string fullPattern;
        std::size_t matchCount = 0;

        Node() : children(kAlphabetSize) {}
    };

    std::unique_ptr<Node> root_;
    std::size_t nodeCount_ = 1;
    std::size_t patternCount_ = 0;

    static std::string normalizeForTrie(const std::string& input);
    void collectPatterns(const Node* node, std::vector<TriePatternInfo>& out) const;
    void resetNodeCounters(Node* node);
};

} // namespace honeytrap::dsa
