#define CPPHTTPLIB_FORM_URL_ENCODED_PAYLOAD_MAX_LENGTH (1024 * 1024 * 100)
#include "httplib.h"
#include "oop/aegisguard_oop.h"
#include "security/server/HoneyTrapService.hpp"
#include <iostream>
#include <memory>
#include <map>
#include <mutex>
#include <random>
#include <sstream>
#include <iomanip>
#include <cstdlib>

using namespace httplib;

sqlite3* global_db = nullptr;
SystemLogger* global_logger = nullptr;
AuthenticationManager* authManager = nullptr;
FileManager* fileManager = nullptr;
honeytrap::server::HoneyTrapService* honeyTrap = nullptr;

std::map<std::string, User*> sessions;
std::mutex sessionMutex;

std::string getRealClientIp(const Request& req) {
    std::string xff = req.get_header_value("X-Forwarded-For");
    if (!xff.empty()) {
        size_t comma = xff.find(',');
        std::string first = (comma == std::string::npos) ? xff : xff.substr(0, comma);
        size_t start = first.find_first_not_of(" \t");
        if (start != std::string::npos) {
            return first.substr(start);
        }
    }
    return req.remote_addr.empty() ? "unknown" : req.remote_addr;
}

bool isStaticAssetPath(const std::string& path) {
    return path == "/style.css" ||
           path == "/script.js" ||
           path == "/favicon.ico" ||
           path == "/mockBackend.js";
}

bool isAdminSessionCookie(const Request& req) {
    std::lock_guard<std::mutex> lock(sessionMutex);
    std::string cookie = req.get_header_value("Cookie");
    size_t pos = 0;
    while ((pos = cookie.find("session=", pos)) != std::string::npos) {
        std::string token = cookie.substr(pos + 8);
        size_t semi = token.find(';');
        if (semi != std::string::npos) token = token.substr(0, semi);
        auto it = sessions.find(token);
        if (it != sessions.end() && it->second && it->second->getRole() == "Admin") {
            return true;
        }
        pos += 8;
    }
    return false;
}

void checkExpiredAccess() {
    if (!global_db || !global_logger) return;

    const char* select_sql = "SELECT username FROM users WHERE access_expires IS NOT NULL AND access_expires <= datetime('now', 'localtime');";
    sqlite3_stmt* stmt = nullptr;
    std::vector<std::string> expiredUsers;

    if (sqlite3_prepare_v2(global_db, select_sql, -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* uText = sqlite3_column_text(stmt, 0);
            if (uText) {
                expiredUsers.push_back(reinterpret_cast<const char*>(uText));
            }
        }
        sqlite3_finalize(stmt);
    }

    for (const auto& username : expiredUsers) {
        // Lock user and clear access_expires
        const char* lock_sql = "UPDATE users SET locked=1, access_expires=NULL WHERE username=?;";
        sqlite3_stmt* lock_stmt = nullptr;
        if (sqlite3_prepare_v2(global_db, lock_sql, -1, &lock_stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(lock_stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(lock_stmt);
            sqlite3_finalize(lock_stmt);
        }

        // Log lock event
        global_logger->log("Access expired. Account locked automatically.", username);

        // Clear sessions
        for (auto it = sessions.begin(); it != sessions.end(); ) {
            if (it->second && it->second->getUsername() == username) {
                delete it->second;
                it = sessions.erase(it);
            } else {
                ++it;
            }
        }
    }
}

std::string generateSessionToken() {
    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    static std::uniform_int_distribution<uint64_t> dist;
    std::ostringstream oss;
    oss << "AG_" << std::hex << std::setfill('0')
        << std::setw(16) << dist(gen)
        << std::setw(16) << dist(gen);
    return oss.str();
}

User* getSessionUser(const Request& req) {
    checkExpiredAccess();
    std::lock_guard<std::mutex> lock(sessionMutex);
    std::string cookie = req.get_header_value("Cookie");
    size_t pos = 0;
    while ((pos = cookie.find("session=", pos)) != std::string::npos) {
        std::string token = cookie.substr(pos + 8);
        size_t semi = token.find(';');
        if (semi != std::string::npos) {
            token = token.substr(0, semi);
        }
        auto it = sessions.find(token);
        if (it != sessions.end()) {
            return it->second;
        }
        pos += 8;
    }
    return nullptr;
}

int main() {
    int rc = sqlite3_open("aegisguard.db", &global_db);
    if (rc != SQLITE_OK) return 1;
    initDatabase(global_db);

    global_logger = new SystemLogger("system_log.txt");
    global_logger->setDatabase(global_db);
    authManager = new AuthenticationManager(global_db, global_logger);
    fileManager = new FileManager(global_logger, global_db);

    global_logger->log("AegisGuard Server Started");

    // Auto-seed sample confidential vault files if DB is brand new (e.g. fresh cloud deploy)
    {
        int fileCount = 0;
        sqlite3_stmt* cntStmt = nullptr;
        if (sqlite3_prepare_v2(global_db, "SELECT COUNT(*) FROM files;", -1, &cntStmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(cntStmt) == SQLITE_ROW) {
                fileCount = sqlite3_column_int(cntStmt, 0);
            }
            sqlite3_finalize(cntStmt);
        }
        if (fileCount == 0) {
            Admin seedAdmin("admin", "seed");
            try {
                fileManager->uploadFile("FILE_SEED_1", "Company_Security_Policy_2026.txt",
                    "AEGISGUARD ENTERPRISE SECURITY POLICY (DEMO DATA)\nClassification: INTERNAL\n1. All privileged logins require strong credentials.\n2. Unauthorized reconnaissance triggers active HoneyTrap containment.\n3. All audit logs are reviewed weekly by SOC.",
                    &seedAdmin, "Role:All");
                fileManager->uploadFile("FILE_SEED_2", "Q4_Financial_Audit_Report.pdf",
                    "%PDF-1.4 (DEMO PLACEHOLDER DOCUMENT)\nTitle: Q4 Financial Audit Report - FY2026\nClassification: CONFIDENTIAL\nTotal Revenue (Sample): PKR 42,500,000\nStatus: Approved by Audit Committee (DUMMY DATA FOR PROJECT DEMO)",
                    &seedAdmin, "Role:User");
                fileManager->uploadFile("FILE_SEED_3", "Employee_NDA_Template.doc",
                    "MUTUAL NON-DISCLOSURE AGREEMENT (DEMO DOC)\nParties: AegisGuard Technologies & Authorized Personnel\n1. Recipient agrees to protect all confidential vault assets.\n2. Breach of access controls results in immediate account lockout.",
                    &seedAdmin, "Role:All");
                fileManager->uploadFile("FILE_SEED_4", "Payroll_Summary_2026.csv",
                    "emp_id,name,department,salary_pkr,clearance\n101,Ali Raza,Security Ops,185000,ADMIN\n102,Sara Khan,Backend Eng,160000,USER\n103,Bilal Ahmed,QA Audit,120000,USER\n# DUMMY SAMPLE DATA ONLY",
                    &seedAdmin, "Role:User");
                fileManager->uploadFile("FILE_SEED_5", "Server_Backup_Checklist.json",
                    "{\"environment\":\"production-demo\",\"backup_schedule\":\"daily_0200\",\"encryption\":\"XOR-Vault\",\"honeypot_enabled\":true,\"note\":\"SAFE DEMO FILE\"}",
                    &seedAdmin, "Role:All");
            } catch (...) {}
        }
    }

    // Initialize HoneyTrapDSA WAF & Decoy Tarpit Engine
    honeytrap::server::ServiceConfig htConfig;
    htConfig.applySleepDelays = true;          // Real non-blocking delays (httplib is multi-threaded!)
    htConfig.enableDiskLogging = true;
    htConfig.baseTarpitDelayMs = 150;
    htConfig.maxTarpitDelayMs = 2000;
    htConfig.logFilePath = "security_forensics.jsonl";
    htConfig.reportFilePath = "security_report.txt";
    htConfig.guardConfig.maxRequestsPerWindow = 40;
    htConfig.guardConfig.rateWindowMs = 10000;
    htConfig.guardConfig.maxBodyLength = 10 * 1024 * 1024; // Allow PAMS file uploads
    honeyTrap = new honeytrap::server::HoneyTrapService(htConfig);

    Server svr;
    svr.set_mount_point("/", "../frontend");

    // Real pre-routing WAF + HoneyTrap interceptor for every incoming HTTP request
    svr.set_pre_routing_handler([](const Request& req, Response& res) -> Server::HandlerResponse {
        std::string path = req.path;

        // Always allow static UI assets and logged-in Admin security monitoring APIs
        if (isStaticAssetPath(path)) {
            return Server::HandlerResponse::Unhandled;
        }
        if (path.rfind("/api/security/", 0) == 0 && isAdminSessionCookie(req)) {
            return Server::HandlerResponse::Unhandled;
        }
        // Let authenticated Admins operate PAMS normally without accidentally triggering tarpit
        if ((path == "/" || path == "/index.html" || path.rfind("/api/", 0) == 0) &&
            isAdminSessionCookie(req)) {
            return Server::HandlerResponse::Unhandled;
        }

        // Preserve query string for traversal/SQLi signature detection
        std::string fullPath = path;
        if (!req.params.empty() && req.method == "GET") {
            std::string qs;
            for (const auto& kv : req.params) {
                if (!qs.empty()) qs += "&";
                qs += kv.first + "=" + kv.second;
            }
            fullPath += "?" + qs;
        }

        std::string clientIp = getRealClientIp(req);
        honeytrap::server::SimulatedRequest sreq;
        sreq.clientIp = clientIp;
        sreq.sessionId = "ip-" + clientIp;
        sreq.method = req.method;
        sreq.path = fullPath;
        sreq.authToken = req.get_header_value("Authorization");
        sreq.body = (req.body.size() <= 8192) ? req.body : req.body.substr(0, 8192);

        honeytrap::server::TelemetryEvent ev = honeyTrap->processRequest(sreq);

        if (ev.action == "ROUTE_DECOY_MAZE" || ev.action == "TARPIT_CYCLE") {
            std::string contentType = "text/plain; charset=utf-8";
            if (ev.responseBody.find("<html") != std::string::npos ||
                ev.responseBody.find("<HTML") != std::string::npos) {
                contentType = "text/html; charset=utf-8";
            } else if (!ev.responseBody.empty() && ev.responseBody[0] == '{') {
                contentType = "application/json";
            }
            res.status = 200;
            res.set_content(ev.responseBody, contentType);
            return Server::HandlerResponse::Handled;
        }

        if (ev.action == "BLOCK_HARDENED" || ev.action == "RATE_LIMIT_STRIKE") {
            res.status = ev.statusCode;
            res.set_content(ev.responseBody, "application/json");
            return Server::HandlerResponse::Handled;
        }

        return Server::HandlerResponse::Unhandled;
    });

    svr.Post("/api/login", [](const Request& req, Response& res) {
        checkExpiredAccess();
        if (req.has_param("username") && req.has_param("password")) {
            std::string u = req.get_param_value("username");
            std::string p = req.get_param_value("password");
            std::string clientIp = getRealClientIp(req);
            try {
                User* loggedInUser = authManager->login(u, p);
                if (loggedInUser) {
                    std::string token = generateSessionToken();
                    {
                        std::lock_guard<std::mutex> lock(sessionMutex);
                        sessions[token] = loggedInUser;
                    }
                    res.set_header("Set-Cookie", "session=" + token + "; Path=/; HttpOnly");
                    res.set_content("{\"status\":\"success\", \"role\":\"" + loggedInUser->getRole() + "\"}", "application/json");
                    return;
                }
            } catch (const std::exception& e) {
                std::string err = e.what();
                honeyTrap->recordAuthFailure(clientIp, u);
                if(err == "ACCOUNT_LOCKED") {
                    res.status = 403;
                    res.set_content("{\"status\":\"locked\"}", "application/json");
                    return;
                }
                if(err == "ADMIN_LOCKED") {
                    std::string emergencyPass = authManager->generateSystemPassword();
                    std::cout << "\n==========================================================\n";
                    std::cout << "[SECURITY NOTICE] Admin Account Locked for 30 minutes!\n";
                    std::cout << "Emergency Backup Password: " << emergencyPass << "\n";
                    std::cout << "==========================================================\n\n";
                    res.status = 403;
                    res.set_content("{\"status\":\"admin_locked\"}", "application/json");
                    return;
                }
                if(err == "LAST_CHANCE") {
                    res.status = 401;
                    res.set_content("{\"status\":\"last_chance\"}", "application/json");
                    return;
                }
            }
            honeyTrap->recordAuthFailure(clientIp, u);
        }
        res.status = 401;
        res.set_content("{\"status\":\"failed\"}", "application/json");
    });

    svr.Post("/api/change_password", [](const Request& req, Response& res) {
        std::cout << "Handling /api/change_password for token from cookie..." << std::endl;
        User* currentUser = getSessionUser(req);
        if (!currentUser) { 
            std::cout << "No currentUser found in /api/change_password!" << std::endl;
            res.status = 401; 
            res.set_content("{\"status\":\"unauthorized\"}", "application/json"); 
            return; 
        }

        std::string oldPass = req.get_param_value("old_password");
        std::string newPass = req.get_param_value("new_password");
        
        std::cout << "User: " << currentUser->getUsername() << ", forceFlag: " << currentUser->isForcePasswordChange() << std::endl;

        if (newPass.length() < 4) {
            res.status = 400;
            res.set_content("{\"status\":\"weak_password\"}", "application/json");
            return;
        }

        bool ok = false;
        if (currentUser->isForcePasswordChange()) {
            ok = authManager->changePassword(currentUser->getUsername(), "", newPass, true);
        } else {
            ok = authManager->changePassword(currentUser->getUsername(), oldPass, newPass, false);
        }

        if (ok) {
            currentUser->setForcePasswordChange(false);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } else {
            res.status = 403;
            res.set_content("{\"status\":\"wrong_password\"}", "application/json");
        }
    });

    svr.Post("/api/register", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") {
            res.status = 403;
            res.set_content("{\"status\":\"unauthorized\"}", "application/json");
            return;
        }

        std::string u = req.get_param_value("username");
        std::string p = req.get_param_value("password");
        
        std::string role = "User"; // default
        if (u.find("admin_") == 0) {
            role = "Admin";
        } else if (u.find("guest_") == 0) {
            role = "Guest";
        }

        try {
            authManager->registerUser(u, p, role);
            res.set_content("{\"status\":\"registered\", \"role\":\"" + role + "\"}", "application/json");
        } catch (...) {
            res.status = 400;
            res.set_content("{\"status\":\"failed\"}", "application/json");
        }
    });

    svr.Post("/api/upload", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser) { res.status = 401; return; }

        std::string id = "FILE_" + std::to_string(time(0));
        std::string name = req.get_param_value("filename");
        std::string content = req.get_param_value("content");
        std::string reqRole = req.get_param_value("reqRole");

        try {
            fileManager->uploadFile(id, name, content, currentUser, reqRole);
            res.set_content("{\"status\":\"uploaded\"}", "application/json");
        } catch (...) { res.status = 500; }
    });

    svr.Get("/api/files", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if(!currentUser) currentUser = new GuestUser("Anonymous");

        std::string query = req.has_param("q") ? req.get_param_value("q") : "";
        auto files = fileManager->searchFiles(query, currentUser);
        
        std::string json = "[";
        for (size_t i = 0; i < files.size(); ++i) {
            json += "{\"id\":\"" + files[i].getId() + "\",\"name\":\"" + files[i].getName() + "\",\"role\":\"" + files[i].getRequiredRole() + "\",\"owner\":\"" + files[i].getOwner() + "\"}";
            if (i < files.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr.Get("/api/directory", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser) { res.status = 401; return; }
        
        auto users = authManager->getAllUsers();
        std::string json = "[";
        bool first = true;
        for(size_t i=0; i<users.size(); ++i) {
            std::string uStr = users[i];
            size_t delim1 = uStr.find(" | Role: ");
            size_t delim2 = uStr.find(" | Status: ");
            if (delim1 != std::string::npos && delim2 != std::string::npos) {
                std::string uname = uStr.substr(0, delim1);
                std::string role = uStr.substr(delim1 + 9, delim2 - (delim1 + 9));
                if (!first) json += ",";
                json += "{\"username\":\"" + uname + "\", \"role\":\"" + role + "\"}";
                first = false;
            }
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr.Get("/api/file/content", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser) { res.status = 401; return; }
        
        std::string fileId = req.get_param_value("id");
        auto files = fileManager->searchFiles("", currentUser);
        for(size_t i=0; i<files.size(); ++i) {
            if(files[i].getId() == fileId) {
                res.set_content(files[i].getContent(), "text/plain");
                return;
            }
        }
        res.status = 404;
    });

    // Delete API
    svr.Post("/api/delete", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser) { res.status = 401; return; }
        
        std::string fileId = req.get_param_value("fileId");
        try {
            fileManager->deleteFile(fileId, currentUser);
            res.set_content("{\"status\":\"deleted\"}", "application/json");
        } catch (...) {
            res.status = 403;
            res.set_content("{\"status\":\"unauthorized\"}", "application/json");
        }
    });

    // Admin APIs
    svr.Get("/api/admin/users", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }
        
        auto users = authManager->getAllUsers();
        std::string json = "[";
        for(size_t i=0; i<users.size(); ++i) {
            std::string uStr = users[i];
            
            size_t delim1 = uStr.find(" | Role: ");
            if (delim1 != std::string::npos) {
                std::string uname = uStr.substr(0, delim1);
                
                bool isOnline = false;
                for (auto const& [token, user] : sessions) {
                    if (user && user->getUsername() == uname) {
                        isOnline = true;
                        break;
                    }
                }
                
                if (uStr.find("Status: Active") != std::string::npos) {
                    if (isOnline) {
                        uStr.replace(uStr.find("Status: Active"), 14, "Status: Online");
                    } else {
                        uStr.replace(uStr.find("Status: Active"), 14, "Status: Offline");
                    }
                }
            }
            
            json += "\"" + uStr + "\"";
            if(i < users.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr.Post("/api/admin/unlock", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }
        
        std::string u = req.get_param_value("username");
        int duration = 0;
        if (req.has_param("duration")) {
            try {
                duration = std::stoi(req.get_param_value("duration"));
            } catch (...) {
                duration = 0;
            }
        }
        authManager->unlockUser(u, duration);
        res.set_content("{\"status\":\"unlocked\"}", "application/json");
    });

    svr.Post("/api/admin/lock", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }
        
        std::string u = req.get_param_value("username");
        authManager->lockUser(u);
        res.set_content("{\"status\":\"locked\"}", "application/json");
    });

    svr.Post("/api/admin/deleteUser", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }
        
        std::string u = req.get_param_value("username");
        if(u == currentUser->getUsername()) {
            res.status = 400;
            res.set_content("{\"status\":\"error\", \"message\":\"Cannot delete self\"}", "application/json");
            return;
        }
        
        authManager->deleteUser(u);
        res.set_content("{\"status\":\"deleted\"}", "application/json");
    });

    svr.Get("/api/admin/logs", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }

        auto escJson = [](const std::string& s) {
            std::string out;
            for (char c : s) {
                if      (c == '"')  out += "\\\"";
                else if (c == '\\') out += "\\\\";
                else if (c == '\n') out += "\\n";
                else if (c == '\r') out += "\\r";
                else                out += c;
            }
            return out;
        };

        const char* sql = "SELECT id, username, action, timestamp FROM audit_logs ORDER BY id DESC;";
        sqlite3_stmt* stmt = nullptr;
        std::string json = "[";
        bool first = true;

        if (sqlite3_prepare_v2(global_db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                int id = sqlite3_column_int(stmt, 0);
                std::string u = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
                std::string a = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
                std::string t = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));

                if (!first) json += ",";
                json += "{\"id\":" + std::to_string(id) + 
                        ",\"username\":\"" + escJson(u) + "\"" +
                        ",\"action\":\"" + escJson(a) + "\"" +
                        ",\"timestamp\":\"" + escJson(t) + "\"}";
                first = false;
            }
            sqlite3_finalize(stmt);
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr.Post("/api/unlock_request", [](const Request& req, Response& res) {
        std::string u = req.get_param_value("username");
        std::string reason = req.get_param_value("reason");
        authManager->submitUnlockRequest(u, reason);
        res.set_content("{\"status\":\"submitted\"}", "application/json");
    });

    svr.Get("/api/admin/unlock_requests", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }
        
        // Helper to escape special chars in JSON strings
        auto escJson = [](const std::string& s) {
            std::string out;
            for (char c : s) {
                if      (c == '"')  out += "\\\"";
                else if (c == '\\') out += "\\\\";
                else if (c == '\n') out += "\\n";
                else if (c == '\r') out += "\\r";
                else                out += c;
            }
            return out;
        };

        auto reqs = authManager->getUnlockRequests();
        std::string json = "[";
        bool first = true;
        for (size_t i = 0; i < reqs.size(); ++i) {
            size_t d1 = reqs[i].find("|");
            size_t d2 = reqs[i].find("|", d1 + 1);
            if(d1 != std::string::npos && d2 != std::string::npos) {
                std::string u = reqs[i].substr(0, d1);
                std::string r = reqs[i].substr(d1 + 1, d2 - d1 - 1);
                std::string t = reqs[i].substr(d2 + 1);
                if (!first) json += ",";
                json += "{\"username\":\"" + escJson(u) + "\", \"reason\":\"" + escJson(r) + "\", \"timestamp\":\"" + escJson(t) + "\"}";
                first = false;
            }
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr.Get("/api/stats", [](const Request& req, Response& res) {
        checkExpiredAccess();
        User* currentUser = getSessionUser(req);
        if (!currentUser) { res.status = 401; return; }

        auto countQuery = [](sqlite3* db, const char* sql) {
            sqlite3_stmt* s; int val = 0;
            if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) == SQLITE_OK) {
                if (sqlite3_step(s) == SQLITE_ROW) val = sqlite3_column_int(s, 0);
                sqlite3_finalize(s);
            }
            return val;
        };

        int totalFiles = countQuery(global_db, "SELECT COUNT(*) FROM files;");

        if (currentUser->getRole() == "Admin") {
            // Admin gets full system stats
            int totalUsers   = countQuery(global_db, "SELECT COUNT(*) FROM users;");
            int lockedUsers  = countQuery(global_db, "SELECT COUNT(*) FROM users WHERE locked=1;");
            int pendingReqs  = countQuery(global_db, "SELECT COUNT(*) FROM unlock_requests;");

            std::string json = "{\"totalUsers\":" + std::to_string(totalUsers)
                             + ",\"lockedUsers\":" + std::to_string(lockedUsers)
                             + ",\"totalFiles\":" + std::to_string(totalFiles)
                             + ",\"pendingRequests\":" + std::to_string(pendingReqs) + "}";
            res.set_content(json, "application/json");
        } else {
            // Regular users / guests only get file count
            std::string json = "{\"totalFiles\":" + std::to_string(totalFiles) + "}";
            res.set_content(json, "application/json");
        }
    });

    svr.Post("/api/admin/backup", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }
        
        fileManager->backupSystem();
        global_logger->generateReport("activity_report.txt");
        res.set_content("{\"status\":\"backup_complete\"}", "application/json");
    });

    auto escJson = [](const std::string& s) {
        std::string out;
        for (char c : s) {
            if      (c == '"')  out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else if (c == '\n') out += "\\n";
            else if (c == '\r') out += "\\r";
            else                out += c;
        }
        return out;
    };

    svr.Get("/api/admin/security_status", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }
        bool has = authManager->hasSecurityQuestions(currentUser->getUsername());
        res.set_content("{\"status\":\"success\", \"hasQuestions\":" + std::string(has ? "true" : "false") + "}", "application/json");
    });

    svr.Post("/api/admin/set_security", [](const Request& req, Response& res) {
        User* currentUser = getSessionUser(req);
        if (!currentUser || currentUser->getRole() != "Admin") { res.status = 403; return; }
        std::string q1 = req.get_param_value("q1");
        std::string a1 = req.get_param_value("a1");
        std::string q2 = req.get_param_value("q2");
        std::string a2 = req.get_param_value("a2");
        std::string q3 = req.get_param_value("q3");
        std::string a3 = req.get_param_value("a3");
        bool ok = authManager->setSecurityQuestions(currentUser->getUsername(), q1, a1, q2, a2, q3, a3);
        if(ok) res.set_content("{\"status\":\"success\"}", "application/json");
        else { res.status = 500; res.set_content("{\"status\":\"error\"}", "application/json"); }
    });

    svr.Get("/api/admin/get_security_questions", [&escJson](const Request& req, Response& res) {
        std::string u = req.get_param_value("username");
        // Verify user is actually admin
        bool isAdmin = false;
        const char* check_sql = "SELECT role FROM users WHERE username=?;";
        sqlite3_stmt* check_stmt;
        if(sqlite3_prepare_v2(global_db, check_sql, -1, &check_stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(check_stmt, 1, u.c_str(), -1, SQLITE_TRANSIENT);
            if(sqlite3_step(check_stmt) == SQLITE_ROW) {
                std::string r = reinterpret_cast<const char*>(sqlite3_column_text(check_stmt, 0));
                if(r == "Admin") isAdmin = true;
            }
            sqlite3_finalize(check_stmt);
        }
        
        if(!isAdmin) {
            res.status = 403;
            res.set_content("{\"status\":\"not_admin\"}", "application/json");
            return;
        }
        
        std::vector<std::string> qs = authManager->getSecurityQuestions(u);
        if(qs.size() == 3) {
            std::string json = "{\"status\":\"success\", \"q1\":\"" + escJson(qs[0]) + "\", \"q2\":\"" + escJson(qs[1]) + "\", \"q3\":\"" + escJson(qs[2]) + "\"}";
            res.set_content(json, "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"status\":\"not_found\"}", "application/json");
        }
    });

    svr.Post("/api/admin/verify_security", [](const Request& req, Response& res) {
        std::string u = req.get_param_value("username");
        std::string a1 = req.get_param_value("a1");
        std::string a2 = req.get_param_value("a2");
        std::string a3 = req.get_param_value("a3");
        
        bool ok = authManager->verifySecurityAnswers(u, a1, a2, a3);
        if(ok) {
            // Log user in, generate token, return success + force update password flag
            std::string token = generateSessionToken();
            // Ensure they are treated as Admin session
            Admin* sessionAdmin = new Admin(u, "bypass");
            sessionAdmin->setForcePasswordChange(true);
            sessions[token] = sessionAdmin; // fake password, session tracks username/role
            // Clear any locks
            authManager->unlockUser(u, 0); 
            
            res.set_header("Set-Cookie", "session=" + token + "; Path=/");
            res.set_content("{\"status\":\"success\", \"role\":\"Admin\", \"forcePasswordChange\":true}", "application/json");
        } else {
            res.status = 401;
            res.set_content("{\"status\":\"failed\"}", "application/json");
        }
    });

    // ═══ ADMIN-ONLY HONEYTRAP SECURITY MONITORING APIs ═══
    svr.Get("/api/security/overview", [](const Request& req, Response& res) {
        User* user = getSessionUser(req);
        if (!user || user->getRole() != "Admin") {
            res.status = 403;
            res.set_content("{\"error\":\"admin_required\"}", "application/json");
            return;
        }
        std::string json = "{\"state\":" + honeyTrap->buildStateJson() +
                           ",\"dsa\":" + honeyTrap->buildDsaJson() + "}";
        res.set_content(json, "application/json");
    });

    svr.Get("/api/security/forensics", [](const Request& req, Response& res) {
        User* user = getSessionUser(req);
        if (!user || user->getRole() != "Admin") {
            res.status = 403;
            res.set_content("Admin access required", "text/plain");
            return;
        }
        res.set_content(honeyTrap->buildForensicsReport(), "text/plain; charset=utf-8");
    });

    svr.Post("/api/security/reset", [](const Request& req, Response& res) {
        User* user = getSessionUser(req);
        if (!user || user->getRole() != "Admin") {
            res.status = 403;
            res.set_content("{\"error\":\"admin_required\"}", "application/json");
            return;
        }
        honeyTrap->reset();
        res.set_content("{\"reset\":true}", "application/json");
    });

    svr.Post("/api/security/sleep-toggle", [](const Request& req, Response& res) {
        User* user = getSessionUser(req);
        if (!user || user->getRole() != "Admin") {
            res.status = 403;
            res.set_content("{\"error\":\"admin_required\"}", "application/json");
            return;
        }
        bool next = !honeyTrap->applySleepDelays();
        honeyTrap->setApplySleepDelays(next);
        res.set_content(std::string("{\"applySleepDelays\":") + (next ? "true}" : "false}"), "application/json");
    });

    int port = 8080;
    const char* envPort = std::getenv("PORT");
    if (envPort) {
        try { port = std::stoi(envPort); } catch (...) {}
    }
    std::cout << "AegisGuard + HoneyTrapDSA Server listening on http://localhost:" << port << "\n";
    svr.listen("0.0.0.0", port);
    return 0;
}
