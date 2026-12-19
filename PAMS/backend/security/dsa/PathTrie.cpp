#include "dsa/PathTrie.hpp"

#include <algorithm>
#include <cctype>

namespace honeytrap::dsa {

PathTrie::PathTrie() : root_(std::make_unique<Node>()) {}

std::string PathTrie::normalizeForTrie(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char ch : input) {
        if (ch == '?' || ch == '#') {
            break;
        }
        unsigned char lower = static_cast<unsigned char>(std::tolower(ch));
        if (lower < Node::kAlphabetSize) {
            out.push_back(static_cast<char>(lower));
        }
    }
    if (out.empty()) {
        return "/";
    }
    return out;
}

void PathTrie::insert(const std::string& pattern,
                      PatternCategory category,
                      int riskWeight,
                      bool prefixMatch) {
    std::string norm = normalizeForTrie(pattern);
    Node* curr = root_.get();
    for (unsigned char ch : norm) {
        int idx = static_cast<int>(ch);
        if (!curr->children[idx]) {
            curr->children[idx] = std::make_unique<Node>();
            ++nodeCount_;
        }
        curr = curr->children[idx].get();
    }
    if (!curr->isTerminal) {
        ++patternCount_;
    }
    curr->isTerminal = true;
    curr->prefixMatch = prefixMatch;
    curr->category = category;
    curr->riskWeight = riskWeight;
    curr->fullPattern = norm;
}

TrieMatch PathTrie::match(const std::string& path) {
    std::string norm = normalizeForTrie(path);
    Node* curr = root_.get();
    Node* bestMatchNode = nullptr;
    bool bestIsExact = false;

    for (std::size_t i = 0; i < norm.size(); ++i) {
        unsigned char ch = static_cast<unsigned char>(norm[i]);
        int idx = static_cast<int>(ch);
        if (idx >= Node::kAlphabetSize || !curr->children[idx]) {
            break;
        }
        curr = curr->children[idx].get();
        bool atEnd = (i + 1 == norm.size());
        if (curr->isTerminal) {
            if (atEnd) {
                bestMatchNode = curr;
                bestIsExact = true;
            } else if (curr->prefixMatch) {
                // Ensure segment boundary or explicit trailing slash/dot prefix
                char nextChar = norm[i + 1];
                char lastPatChar = curr->fullPattern.empty() ? '\0' : curr->fullPattern.back();
                if (nextChar == '/' || nextChar == '.' || lastPatChar == '/') {
                    bestMatchNode = curr;
                    bestIsExact = false;
                }
            }
        }
    }

    TrieMatch res;
    if (bestMatchNode) {
        bestMatchNode->matchCount++;
        res.matched = true;
        res.exact = bestIsExact;
        res.matchedPattern = bestMatchNode->fullPattern;
        res.category = bestMatchNode->category;
        res.riskWeight = bestMatchNode->riskWeight;
    }
    return res;
}

void PathTrie::collectPatterns(const Node* node, std::vector<TriePatternInfo>& out) const {
    if (!node) return;
    if (node->isTerminal) {
        out.push_back(TriePatternInfo{
            node->fullPattern,
            node->category,
            node->riskWeight,
            node->matchCount
        });
    }
    for (const auto& child : node->children) {
        if (child) {
            collectPatterns(child.get(), out);
        }
    }
}

std::vector<TriePatternInfo> PathTrie::listPatterns() const {
    std::vector<TriePatternInfo> out;
    collectPatterns(root_.get(), out);
    std::sort(out.begin(), out.end(), [](const TriePatternInfo& a, const TriePatternInfo& b) {
        return a.pattern < b.pattern;
    });
    return out;
}

void PathTrie::resetNodeCounters(Node* node) {
    if (!node) return;
    node->matchCount = 0;
    for (auto& child : node->children) {
        if (child) {
            resetNodeCounters(child.get());
        }
    }
}

void PathTrie::resetCounters() {
    resetNodeCounters(root_.get());
}

void PathTrie::clear() {
    root_ = std::make_unique<Node>();
    nodeCount_ = 1;
    patternCount_ = 0;
}

std::string PathTrie::categoryToString(PatternCategory cat) {
    switch (cat) {
        case PatternCategory::SAFE_ROUTE:       return "SAFE_ROUTE";
        case PatternCategory::MALFORMED_BLOCK:  return "MALFORMED_BLOCK";
        case PatternCategory::SUSPICIOUS_PROBE: return "SUSPICIOUS_PROBE";
        case PatternCategory::DECOY_TRIGGER:    return "DECOY_TRIGGER";
    }
    return "UNKNOWN";
}

} // namespace honeytrap::dsa
