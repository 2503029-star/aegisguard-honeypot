#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>
#include <vector>

namespace honeytrap::dsa {

enum class MazeNodeType {
    ROOT,
    DIRECTORY,
    FILE,
    ENDPOINT,
    TARPIT_SINK
};

struct MazeEdge {
    std::string targetPath;
    std::string edgeType; // "TREE_CHILD", "DECOY_REDIRECT", "TARPIT_CYCLE"
};

struct MazeNode {
    std::string path;
    std::string label;
    MazeNodeType type = MazeNodeType::DIRECTORY;
    int depth = 0;
    bool expanded = false;
    int visitCount = 0;
    std::string parentPath;
    std::string simulatedContent;
    std::vector<std::string> treeChildren;
    std::vector<MazeEdge> graphEdges;
};

struct MazeStepResult {
    std::string resolvedPath;
    std::string nextSuggestedPath;
    std::string simulatedContent;
    MazeNodeType nodeType = MazeNodeType::DIRECTORY;
    int depth = 0;
    int nodeVisitCount = 0;
    bool isCyclicLoop = false;
    bool newlyExpanded = false;
    std::vector<std::string> availableLinks;
};

// Combines a Lazy N-Ary Tree (expands virtual decoy subtrees only on demand)
// with a Directed Graph (supports cyclic tarpit loops and deceptive redirects).
class DecoyMaze {
public:
    explicit DecoyMaze(int maxDepth = 5);

    // Traverses or lazily expands the requested decoy path and returns simulated artifact + next tarpit step.
    MazeStepResult traverse(const std::string& requestedPath, int sessionTrapLoopCount);

    // Lazily generates N-ary child nodes and cyclic graph back-edges for a node.
    bool lazyExpand(const std::string& nodePath);

    const MazeNode* getNode(const std::string& path) const;
    std::vector<MazeNode> allNodes() const;

    std::size_t nodeCount() const { return nodes_.size(); }
    std::size_t expandedNodeCount() const;
    std::size_t edgeCount() const;
    std::size_t cycleEdgeCount() const;

    void reset();

    static std::string nodeTypeToString(MazeNodeType type);

private:
    int maxDepth_ = 5;
    std::unordered_map<std::string, MazeNode> nodes_;
    std::vector<std::string> insertionOrder_;

    void seedInitialMaze();
    void addNode(const MazeNode& node);
    void addEdge(const std::string& fromPath, const std::string& toPath, const std::string& edgeType);
    std::string normalizePath(const std::string& rawPath) const;
    std::string resolveToMazeNode(const std::string& cleanPath);
};

} // namespace honeytrap::dsa
