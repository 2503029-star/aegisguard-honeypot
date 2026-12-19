#include "dsa/DecoyMaze.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace honeytrap::dsa {

DecoyMaze::DecoyMaze(int maxDepth) : maxDepth_(maxDepth) {
    seedInitialMaze();
}

void DecoyMaze::reset() {
    nodes_.clear();
    insertionOrder_.clear();
    seedInitialMaze();
}

std::string DecoyMaze::normalizePath(const std::string& rawPath) const {
    std::string clean;
    clean.reserve(rawPath.size());
    for (unsigned char ch : rawPath) {
        if (ch == '?' || ch == '#') break;
        clean.push_back(static_cast<char>(std::tolower(ch)));
    }
    if (clean.empty() || clean[0] != '/') {
        clean.insert(clean.begin(), '/');
    }
    while (clean.size() > 1 && clean.back() == '/') {
        clean.pop_back();
    }
    return clean;
}

void DecoyMaze::addNode(const MazeNode& node) {
    if (nodes_.find(node.path) == nodes_.end()) {
        insertionOrder_.push_back(node.path);
    }
    nodes_[node.path] = node;
}

void DecoyMaze::addEdge(const std::string& fromPath,
                        const std::string& toPath,
                        const std::string& edgeType) {
    auto it = nodes_.find(fromPath);
    if (it == nodes_.end()) return;
    for (const auto& existing : it->second.graphEdges) {
        if (existing.targetPath == toPath && existing.edgeType == edgeType) {
            return;
        }
    }
    it->second.graphEdges.push_back(MazeEdge{toPath, edgeType});
    if (edgeType == "TREE_CHILD") {
        auto& kids = it->second.treeChildren;
        if (std::find(kids.begin(), kids.end(), toPath) == kids.end()) {
            kids.push_back(toPath);
        }
    }
}

void DecoyMaze::seedInitialMaze() {
    MazeNode root;
    root.path = "/";
    root.label = "HoneyTrap Decoy Root";
    root.type = MazeNodeType::ROOT;
    root.depth = 0;
    root.expanded = true;
    root.simulatedContent = "[SIMULATED SAFE DECOY] HoneyTrap Virtual Filesystem Root";
    addNode(root);

    addNode(MazeNode{
        "/.env", "Fake Environment Config", MazeNodeType::FILE, 1, true, 0, "/",
        "# [SIMULATED SAFE DECOY - NO REAL SECRETS]\n"
        "APP_ENV=staging_decoy\n"
        "DB_HOST=127.0.0.10\n"
        "DB_USER=decoy_readonly\n"
        "DB_PASS=FAKE_DECOY_PASS_DO_NOT_USE\n"
        "ADMIN_PANEL=/admin\n",
        {}, {}
    });
    addEdge("/", "/.env", "TREE_CHILD");
    addEdge("/.env", "/admin", "DECOY_REDIRECT");

    addNode(MazeNode{
        "/admin", "Decoy Admin Portal", MazeNodeType::DIRECTORY, 1, false, 0, "/",
        "<html><body><h3>[SIMULATED SAFE DECOY] Admin Portal</h3>"
        "<p>Session verification required. Links: /admin/config.json, /admin/auth/retry</p></body></html>",
        {}, {}
    });
    addEdge("/", "/admin", "TREE_CHILD");

    addNode(MazeNode{
        "/backup", "Decoy Backup Vault", MazeNodeType::DIRECTORY, 1, false, 0, "/",
        "[SIMULATED SAFE DECOY] Index of /backup: db_dump_decoy.sql, keys_sample.txt, archive_2025/",
        {}, {}
    });
    addEdge("/", "/backup", "TREE_CHILD");

    addNode(MazeNode{
        "/wp-login.php", "Decoy CMS Login", MazeNodeType::ENDPOINT, 1, false, 0, "/",
        "[SIMULATED SAFE DECOY] Fake CMS Login Form - credentials logged for telemetry",
        {}, {}
    });
    addEdge("/", "/wp-login.php", "TREE_CHILD");

    addNode(MazeNode{
        "/api/debug", "Decoy Debug Console", MazeNodeType::ENDPOINT, 1, false, 0, "/",
        "{\"decoy\":true,\"notice\":\"[SIMULATED SAFE DECOY] Debug console requires /api/debug/env\"}",
        {}, {}
    });
    addEdge("/", "/api/debug", "TREE_CHILD");
}

bool DecoyMaze::lazyExpand(const std::string& nodePath) {
    std::string clean = normalizePath(nodePath);
    auto it = nodes_.find(clean);
    if (it == nodes_.end()) {
        return false;
    }
    if (it->second.expanded || it->second.depth >= maxDepth_) {
        return false;
    }

    int nextDepth = it->second.depth + 1;
    it->second.expanded = true;

    if (clean == "/admin") {
        addNode(MazeNode{
            "/admin/config.json", "Decoy Admin Config", MazeNodeType::FILE, nextDepth, true, 0, "/admin",
            "{\"notice\":\"[SIMULATED SAFE DECOY]\",\"authEndpoint\":\"/admin/auth/retry\",\"legacyVault\":\"/backup\"}",
            {}, {}
        });
        addNode(MazeNode{
            "/admin/auth/retry", "Decoy Auth Retry Sink", MazeNodeType::TARPIT_SINK, nextDepth, false, 0, "/admin",
            "{\"status\":\"pending_mfa\",\"notice\":\"[SIMULATED SAFE DECOY] Token refreshing, retry /admin/session/refresh\"}",
            {}, {}
        });
        addNode(MazeNode{
            "/admin/users.csv", "Decoy Users CSV", MazeNodeType::FILE, nextDepth, true, 0, "/admin",
            "# [SIMULATED SAFE DECOY]\nid,username,role\n1,decoy_admin,auditor\n2,honeypot_svc,trap\n",
            {}, {}
        });
        addEdge("/admin", "/admin/config.json", "TREE_CHILD");
        addEdge("/admin", "/admin/auth/retry", "TREE_CHILD");
        addEdge("/admin", "/admin/users.csv", "TREE_CHILD");
        addEdge("/admin/config.json", "/admin/auth/retry", "DECOY_REDIRECT");
        return true;
    }

    if (clean == "/admin/auth/retry") {
        addNode(MazeNode{
            "/admin/session/refresh", "Decoy Session Refresh Loop", MazeNodeType::TARPIT_SINK, nextDepth, false, 0, "/admin/auth/retry",
            "{\"status\":\"revalidating\",\"notice\":\"[SIMULATED SAFE DECOY] Re-authenticate at /admin/auth/retry\"}",
            {}, {}
        });
        addNode(MazeNode{
            "/admin/token/verify", "Decoy Token Verify", MazeNodeType::TARPIT_SINK, nextDepth, true, 0, "/admin/auth/retry",
            "{\"status\":\"challenge_issued\",\"notice\":\"[SIMULATED SAFE DECOY] Forward to /admin/session/refresh\"}",
            {}, {}
        });
        addEdge("/admin/auth/retry", "/admin/session/refresh", "TREE_CHILD");
        addEdge("/admin/auth/retry", "/admin/token/verify", "TREE_CHILD");
        // Cyclic tarpit loop edges!
        addEdge("/admin/session/refresh", "/admin/auth/retry", "TARPIT_CYCLE");
        addEdge("/admin/token/verify", "/admin/session/refresh", "TARPIT_CYCLE");
        return true;
    }

    if (clean == "/admin/session/refresh") {
        addNode(MazeNode{
            "/admin/session/audit", "Decoy Deep Session Audit", MazeNodeType::TARPIT_SINK, nextDepth, true, 0, "/admin/session/refresh",
            "{\"status\":\"auditing\",\"notice\":\"[SIMULATED SAFE DECOY] Return to /admin/auth/retry\"}",
            {}, {}
        });
        addEdge("/admin/session/refresh", "/admin/session/audit", "TREE_CHILD");
        addEdge("/admin/session/audit", "/admin/auth/retry", "TARPIT_CYCLE");
        return true;
    }

    if (clean == "/backup") {
        addNode(MazeNode{
            "/backup/db_dump_decoy.sql", "Decoy SQL Dump", MazeNodeType::FILE, nextDepth, true, 0, "/backup",
            "-- [SIMULATED SAFE DECOY SQL DUMP]\nCREATE TABLE decoy_accounts (id INT, note VARCHAR(64));\nINSERT INTO decoy_accounts VALUES (1, 'FAKE_RECORD_HONEYTRAP');\n",
            {}, {}
        });
        addNode(MazeNode{
            "/backup/keys_sample.txt", "Decoy Key Material", MazeNodeType::FILE, nextDepth, true, 0, "/backup",
            "[SIMULATED SAFE DECOY] FAKE-SSH-KEY-NOT-REAL-000000\n",
            {}, {}
        });
        addNode(MazeNode{
            "/backup/archive_2025", "Decoy Nested Archive", MazeNodeType::DIRECTORY, nextDepth, false, 0, "/backup",
            "[SIMULATED SAFE DECOY] Archive manifest loading... check /backup/archive_2025/part1",
            {}, {}
        });
        addEdge("/backup", "/backup/db_dump_decoy.sql", "TREE_CHILD");
        addEdge("/backup", "/backup/keys_sample.txt", "TREE_CHILD");
        addEdge("/backup", "/backup/archive_2025", "TREE_CHILD");
        addEdge("/backup/archive_2025", "/backup", "TARPIT_CYCLE");
        return true;
    }

    if (clean == "/api/debug") {
        addNode(MazeNode{
            "/api/debug/env", "Decoy Debug Env", MazeNodeType::ENDPOINT, nextDepth, true, 0, "/api/debug",
            "{\"decoy\":true,\"notice\":\"[SIMULATED SAFE DECOY]\",\"trace\":\"/api/debug/trace\"}",
            {}, {}
        });
        addNode(MazeNode{
            "/api/debug/trace", "Decoy Debug Trace Sink", MazeNodeType::TARPIT_SINK, nextDepth, true, 0, "/api/debug",
            "{\"decoy\":true,\"notice\":\"[SIMULATED SAFE DECOY] Reload /api/debug/env\"}",
            {}, {}
        });
        addEdge("/api/debug", "/api/debug/env", "TREE_CHILD");
        addEdge("/api/debug", "/api/debug/trace", "TREE_CHILD");
        addEdge("/api/debug/trace", "/api/debug/env", "TARPIT_CYCLE");
        addEdge("/api/debug/env", "/api/debug/trace", "TARPIT_CYCLE");
        return true;
    }

    if (clean == "/wp-login.php") {
        addNode(MazeNode{
            "/wp-admin", "Decoy WP Admin Sink", MazeNodeType::TARPIT_SINK, nextDepth, true, 0, "/wp-login.php",
            "[SIMULATED SAFE DECOY] WP-Admin session expired. Retry /wp-login.php",
            {}, {}
        });
        addEdge("/wp-login.php", "/wp-admin", "TREE_CHILD");
        addEdge("/wp-admin", "/wp-login.php", "TARPIT_CYCLE");
        return true;
    }

    // Generic lazy expansion for any custom/dynamically-generated decoy directory
    std::string childA = clean + "/stage_next";
    std::string childB = clean + "/verify_loop";
    addNode(MazeNode{
        childA, "Dynamic Decoy Node", MazeNodeType::ENDPOINT, nextDepth, false, 0, clean,
        "[SIMULATED SAFE DECOY] Dynamic trap layer at depth " + std::to_string(nextDepth),
        {}, {}
    });
    addNode(MazeNode{
        childB, "Dynamic Tarpit Sink", MazeNodeType::TARPIT_SINK, nextDepth, true, 0, clean,
        "[SIMULATED SAFE DECOY] Tarpit verification loop",
        {}, {}
    });
    addEdge(clean, childA, "TREE_CHILD");
    addEdge(clean, childB, "TREE_CHILD");
    addEdge(childB, clean, "TARPIT_CYCLE");
    return true;
}

std::string DecoyMaze::resolveToMazeNode(const std::string& cleanPath) {
    if (nodes_.find(cleanPath) != nodes_.end()) {
        return cleanPath;
    }

    // Check if parent exists in the maze and expand it lazily
    std::size_t slash = cleanPath.rfind('/');
    if (slash != std::string::npos && slash > 0) {
        std::string parent = cleanPath.substr(0, slash);
        if (nodes_.find(parent) != nodes_.end()) {
            lazyExpand(parent);
            if (nodes_.find(cleanPath) != nodes_.end()) {
                return cleanPath;
            }
        }
    }

    // Otherwise dynamically anchor under a virtual decoy node and link back into /admin/auth/retry
    if (cleanPath.rfind("/admin", 0) == 0) {
        lazyExpand("/admin");
        if (nodes_.find(cleanPath) != nodes_.end()) {
            return cleanPath;
        }
    } else if (cleanPath.rfind("/backup", 0) == 0) {
        lazyExpand("/backup");
        if (nodes_.find(cleanPath) != nodes_.end()) {
            return cleanPath;
        }
    } else if (cleanPath.rfind("/api/debug", 0) == 0) {
        lazyExpand("/api/debug");
        if (nodes_.find(cleanPath) != nodes_.end()) {
            return cleanPath;
        }
    }

    MazeNode dynamicNode;
    dynamicNode.path = cleanPath;
    dynamicNode.label = "Virtual Decoy Endpoint";
    dynamicNode.type = MazeNodeType::TARPIT_SINK;
    dynamicNode.depth = 1;
    dynamicNode.expanded = false;
    dynamicNode.parentPath = "/";
    dynamicNode.simulatedContent =
        "{\"decoy\":true,\"path\":\"" + cleanPath +
        "\",\"notice\":\"[SIMULATED SAFE DECOY] Dynamically generated HoneyTrap endpoint\"}";
    addNode(dynamicNode);
    addEdge("/", cleanPath, "DECOY_REDIRECT");
    addEdge(cleanPath, "/admin/auth/retry", "TARPIT_CYCLE");
    lazyExpand("/admin");
    return cleanPath;
}

MazeStepResult DecoyMaze::traverse(const std::string& requestedPath, int sessionTrapLoopCount) {
    std::string clean = normalizePath(requestedPath);
    std::string resolved = resolveToMazeNode(clean);

    bool expandedNow = lazyExpand(resolved);

    MazeNode& node = nodes_.at(resolved);
    node.visitCount++;

    bool hasCycleEdge = false;
    std::string nextSuggestion = "/admin/auth/retry";
    std::vector<std::string> links;
    for (const auto& edge : node.graphEdges) {
        links.push_back(edge.targetPath);
        if (edge.edgeType == "TARPIT_CYCLE") {
            hasCycleEdge = true;
        }
    }
    if (!links.empty()) {
        nextSuggestion = links[static_cast<std::size_t>(sessionTrapLoopCount) % links.size()];
    }

    bool cyclicLoop = (node.visitCount > 1) || hasCycleEdge || (node.type == MazeNodeType::TARPIT_SINK);

    MazeStepResult step;
    step.resolvedPath = node.path;
    step.nextSuggestedPath = nextSuggestion;
    step.simulatedContent = node.simulatedContent;
    step.nodeType = node.type;
    step.depth = node.depth;
    step.nodeVisitCount = node.visitCount;
    step.isCyclicLoop = cyclicLoop;
    step.newlyExpanded = expandedNow;
    step.availableLinks = std::move(links);
    return step;
}

const MazeNode* DecoyMaze::getNode(const std::string& path) const {
    std::string clean = normalizePath(path);
    auto it = nodes_.find(clean);
    if (it == nodes_.end()) return nullptr;
    return &it->second;
}

std::vector<MazeNode> DecoyMaze::allNodes() const {
    std::vector<MazeNode> out;
    out.reserve(insertionOrder_.size());
    for (const auto& key : insertionOrder_) {
        auto it = nodes_.find(key);
        if (it != nodes_.end()) {
            out.push_back(it->second);
        }
    }
    return out;
}

std::size_t DecoyMaze::expandedNodeCount() const {
    std::size_t count = 0;
    for (const auto& kv : nodes_) {
        if (kv.second.expanded) ++count;
    }
    return count;
}

std::size_t DecoyMaze::edgeCount() const {
    std::size_t count = 0;
    for (const auto& kv : nodes_) {
        count += kv.second.graphEdges.size();
    }
    return count;
}

std::size_t DecoyMaze::cycleEdgeCount() const {
    std::size_t count = 0;
    for (const auto& kv : nodes_) {
        for (const auto& edge : kv.second.graphEdges) {
            if (edge.edgeType == "TARPIT_CYCLE") ++count;
        }
    }
    return count;
}

std::string DecoyMaze::nodeTypeToString(MazeNodeType type) {
    switch (type) {
        case MazeNodeType::ROOT:        return "ROOT";
        case MazeNodeType::DIRECTORY:   return "DIRECTORY";
        case MazeNodeType::FILE:        return "FILE";
        case MazeNodeType::ENDPOINT:    return "ENDPOINT";
        case MazeNodeType::TARPIT_SINK: return "TARPIT_SINK";
    }
    return "UNKNOWN";
}

} // namespace honeytrap::dsa
