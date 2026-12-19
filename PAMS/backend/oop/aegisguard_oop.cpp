#include "aegisguard_oop.h"
#include <iostream>
#include <map>
#include <set>
#include <cctype>
#include <algorithm>

// Memory tracking for failed logins
std::map<std::string, int> failedLogins;

void displayFileMetadata(const File& f) {
    std::cout << "File: " << f.filename << " [Owner: " << f.owner << ", ReqRole: " << f.requiredRole << "]\n";
}

static bool exec_sql(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string e = (err ? err : "");
        sqlite3_free(err);
        throw std::runtime_error("SQL error: " + e);
    }
    return true;
}

bool initDatabase(sqlite3* db) {
    // Create tables one by one to ensure all are created even on existing DB
    sqlite3_exec(db, R"(CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password TEXT NOT NULL,
        role TEXT NOT NULL,
        locked INTEGER DEFAULT 0,
        access_expires TEXT DEFAULT NULL
    );)", nullptr, nullptr, nullptr);

    // Migration for older databases that do not have the access_expires column yet
    sqlite3_exec(db, "ALTER TABLE users ADD COLUMN access_expires TEXT DEFAULT NULL;", nullptr, nullptr, nullptr);

    sqlite3_exec(db, R"(CREATE TABLE IF NOT EXISTS files (
        fileId TEXT PRIMARY KEY,
        filename TEXT NOT NULL,
        content TEXT NOT NULL,
        owner TEXT NOT NULL,
        requiredRole TEXT NOT NULL
    );)", nullptr, nullptr, nullptr);

    // Always run this - ensures the table exists even on old databases
    sqlite3_exec(db, R"(CREATE TABLE IF NOT EXISTS unlock_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        reason TEXT NOT NULL,
        timestamp TEXT NOT NULL
    );)", nullptr, nullptr, nullptr);

    // Audit logs table
    sqlite3_exec(db, R"(CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        action TEXT NOT NULL,
        timestamp TEXT NOT NULL
    );)", nullptr, nullptr, nullptr);

    // Admin security questions table
    sqlite3_exec(db, R"(CREATE TABLE IF NOT EXISTS admin_security (
        username TEXT PRIMARY KEY,
        q1 TEXT NOT NULL, a1 TEXT NOT NULL,
        q2 TEXT NOT NULL, a2 TEXT NOT NULL,
        q3 TEXT NOT NULL, a3 TEXT NOT NULL
    );)", nullptr, nullptr, nullptr);

    // Seed default users
    sqlite3_exec(db, "INSERT OR IGNORE INTO users(username,password,role) VALUES('admin','admin123','Admin')", nullptr, nullptr, nullptr);
    sqlite3_exec(db, "INSERT OR IGNORE INTO users(username,password,role) VALUES('user','user123','User')", nullptr, nullptr, nullptr);

    return true;
}

User* AuthenticationManager::login(std::string username, std::string password) {
    if (username.empty() || password.empty()) {
        throw std::invalid_argument("Username and password cannot be empty");
    }

    // STEP 1: Check if user exists
    const char* check_sql = "SELECT role, locked FROM users WHERE username=?;";
    sqlite3_stmt* check_stmt;
    sqlite3_prepare_v2(db, check_sql, -1, &check_stmt, nullptr);
    sqlite3_bind_text(check_stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(check_stmt) != SQLITE_ROW) {
        sqlite3_finalize(check_stmt);
        logger->log("Failed login - username not found: " + username);
        return nullptr;
    }

    std::string role = reinterpret_cast<const char*>(sqlite3_column_text(check_stmt, 0));
    int locked = sqlite3_column_int(check_stmt, 1);
    sqlite3_finalize(check_stmt);

    // STEP 2: Account locked check — admin vs user handled differently
    if (locked == 1) {
        if (role == "Admin") {
            // Admin: Check if they are trying to log in with the emergency password
            std::string sysPass = generateSystemPassword();
            if (!sysPass.empty() && password == sysPass) {
                // Auto-unlock admin immediately
                const char* ul_sql = "UPDATE users SET locked=0, access_expires=NULL WHERE username=?;";
                sqlite3_stmt* ul_stmt = nullptr;
                sqlite3_prepare_v2(db, ul_sql, -1, &ul_stmt, nullptr);
                sqlite3_bind_text(ul_stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_step(ul_stmt);
                sqlite3_finalize(ul_stmt);
                failedLogins[username] = 0;
                logger->log("Admin emergency login bypassed lock and unlocked account", username);
                return new Admin(username, sysPass);
            }

            // Check if 30-min temporary lock has expired → auto-unlock
            const char* exp_sql = "SELECT CASE WHEN access_expires IS NOT NULL AND datetime('now','localtime') >= access_expires THEN 1 ELSE 0 END FROM users WHERE username=?;";
            sqlite3_stmt* exp_stmt = nullptr;
            bool expired = false;
            sqlite3_prepare_v2(db, exp_sql, -1, &exp_stmt, nullptr);
            sqlite3_bind_text(exp_stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(exp_stmt) == SQLITE_ROW) {
                expired = (sqlite3_column_int(exp_stmt, 0) == 1);
            }
            sqlite3_finalize(exp_stmt);

            if (expired) {
                // Auto-unlock admin after 30 minutes
                const char* ul_sql = "UPDATE users SET locked=0, access_expires=NULL WHERE username=?;";
                sqlite3_stmt* ul_stmt = nullptr;
                sqlite3_prepare_v2(db, ul_sql, -1, &ul_stmt, nullptr);
                sqlite3_bind_text(ul_stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_step(ul_stmt);
                sqlite3_finalize(ul_stmt);
                failedLogins[username] = 0;
                logger->log("Admin account auto-unlocked after 30-minute timeout", username);
                // Fall through to password verification
            } else {
                logger->log("ALERT: Admin login blocked - 30-min lock still active: " + username);
                throw std::runtime_error("ADMIN_LOCKED");
            }
        } else {
            // Regular user: permanent lock
            logger->log("ALERT: Login blocked - account is locked: " + username);
            throw std::runtime_error("ACCOUNT_LOCKED");
        }
    }

    // STEP 3: Verify primary password
    const char* pass_sql = "SELECT username FROM users WHERE username=? AND password=?;";
    sqlite3_stmt* pass_stmt;
    sqlite3_prepare_v2(db, pass_sql, -1, &pass_stmt, nullptr);
    sqlite3_bind_text(pass_stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(pass_stmt, 2, password.c_str(), -1, SQLITE_TRANSIENT);
    bool passCorrect = (sqlite3_step(pass_stmt) == SQLITE_ROW);
    sqlite3_finalize(pass_stmt);

    if (passCorrect) {
        failedLogins[username] = 0;
        logger->log("Login successful", username);
        if (role == "Admin") return new Admin(username, password);
        if (role == "User")  return new AuthorizedUser(username, password);
        return new GuestUser(username);
    }

    // STEP 3b: For Admin — also accept system-generated emergency password
    if (role == "Admin") {
        std::string sysPass = generateSystemPassword();
        if (!sysPass.empty() && password == sysPass) {
            failedLogins[username] = 0;
            logger->log("Admin emergency login via system-generated backup password", username);
            return new Admin(username, sysPass);
        }
    }

    // STEP 4: Wrong password — track failed attempts
    failedLogins[username]++;
    logger->log("Failed login attempt (" + std::to_string(failedLogins[username]) + ") for: " + username);

    if (failedLogins[username] == 2) {
        throw std::runtime_error("LAST_CHANCE");
    }

    if (failedLogins[username] >= 3) {
        if (role == "Admin") {
            // Admin: TEMPORARY lock — 30 minutes only
            logger->log("SECURITY ALERT: Admin account locked for 30 minutes: " + username);
            const char* lock_sql = "UPDATE users SET locked=1, access_expires = datetime('now', 'localtime', '+30 minutes') WHERE username=?;";
            sqlite3_stmt* lock_stmt = nullptr;
            sqlite3_prepare_v2(db, lock_sql, -1, &lock_stmt, nullptr);
            sqlite3_bind_text(lock_stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(lock_stmt);
            sqlite3_finalize(lock_stmt);
            throw std::runtime_error("ADMIN_LOCKED");
        } else {
            // Regular user: PERMANENT lock
            logger->log("SECURITY ALERT: Locking account - 3 failed attempts: " + username);
            const char* lock_sql = "UPDATE users SET locked=1 WHERE username=?;";
            sqlite3_stmt* lock_stmt = nullptr;
            sqlite3_prepare_v2(db, lock_sql, -1, &lock_stmt, nullptr);
            sqlite3_bind_text(lock_stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(lock_stmt);
            sqlite3_finalize(lock_stmt);
            throw std::runtime_error("ACCOUNT_LOCKED");
        }
    }

    return nullptr;
}

void AuthenticationManager::unlockUser(std::string username, int durationMinutes) {
    sqlite3_stmt* stmt = nullptr;
    if (durationMinutes > 0) {
        const char* sql = "UPDATE users SET locked=0, access_expires = datetime('now', 'localtime', '+' || ? || ' minutes') WHERE username=?;";
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        std::string durStr = std::to_string(durationMinutes);
        sqlite3_bind_text(stmt, 1, durStr.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, username.c_str(), -1, SQLITE_TRANSIENT);
    } else {
        const char* sql = "UPDATE users SET locked=0, access_expires = NULL WHERE username=?;";
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    }
    
    if (stmt) {
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }

    failedLogins[username] = 0;
    deleteUnlockRequest(username);
    
    if (durationMinutes > 0) {
        logger->log("Approved unlock for " + username + " with " + std::to_string(durationMinutes) + "-minute timer", "Admin");
    } else {
        logger->log("Approved unlock for " + username + " permanently", "Admin");
    }
}

void AuthenticationManager::lockUser(std::string username) {
    const char* sql = "UPDATE users SET locked=1 WHERE username=?;";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    logger->log("Manually blocked account: " + username, "Admin");
}

void AuthenticationManager::deleteUser(std::string username) {
    const char* sql = "DELETE FROM users WHERE username=?;";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    logger->log("Permanently deleted account: " + username, "Admin");
}

std::vector<std::string> AuthenticationManager::getAllUsers() {
    std::vector<std::string> users;
    const char* sql = "SELECT username, role, locked FROM users;";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        std::string u = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        std::string r = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        int locked = sqlite3_column_int(stmt, 2);
        users.push_back(u + " | Role: " + r + " | Status: " + (locked ? "LOCKED" : "Active"));
    }
    sqlite3_finalize(stmt);
    return users;
}

void AuthenticationManager::submitUnlockRequest(std::string username, std::string reason) {
    const char* sql = "INSERT INTO unlock_requests (username, reason, timestamp) VALUES (?, ?, datetime('now', 'localtime'));";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
}

std::vector<std::string> AuthenticationManager::getUnlockRequests() {
    std::vector<std::string> reqs;
    const char* sql = "SELECT username, reason, timestamp FROM unlock_requests;";
    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            std::string u = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            std::string r = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            std::string t = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
            reqs.push_back(u + "|" + r + "|" + t);
        }
    }
    sqlite3_finalize(stmt);
    return reqs;
}

void AuthenticationManager::deleteUnlockRequest(std::string username) {
    const char* sql = "DELETE FROM unlock_requests WHERE username=?;";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
}

bool AuthenticationManager::changePassword(std::string username, std::string oldPassword, std::string newPassword, bool force) {
    if (!force) {
        // First verify old password is correct
        const char* verify_sql = "SELECT username FROM users WHERE username=? AND password=?;";
        sqlite3_stmt* vstmt;
        sqlite3_prepare_v2(db, verify_sql, -1, &vstmt, nullptr);
        sqlite3_bind_text(vstmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(vstmt, 2, oldPassword.c_str(), -1, SQLITE_TRANSIENT);
        bool valid = (sqlite3_step(vstmt) == SQLITE_ROW);
        sqlite3_finalize(vstmt);

        if (!valid) {
            logger->log("ALERT: Failed password change (wrong current password)", username);
            return false;
        }
    }

    // Update to new password
    const char* update_sql = "UPDATE users SET password=? WHERE username=?;";
    sqlite3_stmt* ustmt;
    sqlite3_prepare_v2(db, update_sql, -1, &ustmt, nullptr);
    sqlite3_bind_text(ustmt, 1, newPassword.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(ustmt, 2, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(ustmt);
    sqlite3_finalize(ustmt);

    logger->log("Password changed successfully", username);
    return true;
}

void AuthenticationManager::registerUser(std::string username, std::string password, std::string role) {
    const char* sql = "INSERT INTO users(username, password, role) VALUES(?, ?, ?);";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, password.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, role.c_str(), -1, SQLITE_TRANSIENT);
    
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("Registration failed or user already exists");
    }
    sqlite3_finalize(stmt);
    logger->log("Registered new user: " + username + " with role: " + role, "Admin");
}

void FileManager::uploadFile(std::string id, std::string name, std::string content, User* u, std::string reqRole) {
    if(!u) throw std::invalid_argument("User cannot be null");
    
    // Simulate Encryption before storing
    std::string encryptedContent = SecurityUtils::xorEncryptDecrypt(content);
    
    const char* sql = "INSERT INTO files(fileId, filename, content, owner, requiredRole) VALUES(?, ?, ?, ?, ?);";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, encryptedContent.c_str(), encryptedContent.length(), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, u->getUsername().c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, reqRole.c_str(), -1, SQLITE_TRANSIENT);
    
    if (sqlite3_step(stmt) == SQLITE_DONE) {
        logger->log("Uploaded file securely: " + name, u->getUsername());
    } else {
        logger->log("File upload failed: " + name, u->getUsername());
        throw std::runtime_error("Database insertion failed");
    }
    sqlite3_finalize(stmt);
}

void FileManager::deleteFile(std::string id, User* u) {
    if(u->getRole() != "Admin") {
        logger->log("SECURITY ALERT: Unauthorized delete attempt on file: " + id, u->getUsername());
        throw std::runtime_error("UNAUTHORIZED_DELETE");
    }
    
    const char* sql = "DELETE FROM files WHERE fileId=?;";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, id.c_str(), -1, SQLITE_TRANSIENT);
    if(sqlite3_step(stmt) == SQLITE_DONE) {
        logger->log("Deleted file ID: " + id, u->getUsername());
    }
    sqlite3_finalize(stmt);
}

std::vector<File> FileManager::searchFiles(std::string query, User* u) {
    std::vector<File> result;
    const char* sql = "SELECT fileId, filename, content, owner, requiredRole FROM files WHERE filename LIKE ?;";
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    std::string q = "%" + query + "%";
    sqlite3_bind_text(stmt, 1, q.c_str(), -1, SQLITE_TRANSIENT);
    
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        std::string id = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        std::string name = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        const char* c_ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
        int c_len = sqlite3_column_bytes(stmt, 2);
        std::string content(c_ptr ? c_ptr : "", c_len);
        std::string owner = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));
        std::string reqRole = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4));
        
        // Decrypt content
        std::string decryptedContent = SecurityUtils::xorEncryptDecrypt(content);
        File f(id, name, decryptedContent, owner, reqRole);
        
        if (AccessControl::hasPermission(u, f)) {
            result.push_back(f);
        }
    }
    sqlite3_finalize(stmt);
    logger->log("Searched files for: " + query, u->getUsername());
    return result;
}

std::vector<File> FileManager::listFiles(User* u) {
    return searchFiles("", u); // Reuse search logic
}

// ═══════════════════════════════════════════════════════════════
// SYSTEM-GENERATED EMERGENCY PASSWORD ALGORITHM
// Takes all non-admin passwords → combine → extract unique letters
// (alphabetically sorted) + unique digits (ascending) → concatenate
// ═══════════════════════════════════════════════════════════════
std::string AuthenticationManager::generateSystemPassword() {
    const char* sql = "SELECT password FROM users WHERE role != 'Admin';";
    sqlite3_stmt* stmt = nullptr;
    std::string combined;

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* pw = sqlite3_column_text(stmt, 0);
            if (pw) combined += reinterpret_cast<const char*>(pw);
        }
    }
    sqlite3_finalize(stmt);

    if (combined.empty()) return ""; // No non-admin users yet

    // Step 1: Separate letters and digits, remove special chars
    std::set<char> uniqueLetters;
    std::set<char> uniqueDigits;

    for (unsigned char c : combined) {
        if (std::isalpha(c)) {
            uniqueLetters.insert(std::tolower(c)); // lowercase, unique, auto-sorted by set
        } else if (std::isdigit(c)) {
            uniqueDigits.insert(c); // unique, auto-sorted by set ('0' < '1' < ... < '9')
        }
        // Special chars are silently dropped
    }

    // Step 2: Combine — sorted unique letters first, then sorted unique digits
    std::string result;
    for (char c : uniqueLetters) result += c;
    for (char c : uniqueDigits)  result += c;

    return result;
}

bool AuthenticationManager::setSecurityQuestions(std::string username, std::string q1, std::string a1, std::string q2, std::string a2, std::string q3, std::string a3) {
    const char* sql = "INSERT OR REPLACE INTO admin_security (username, q1, a1, q2, a2, q3, a3) VALUES (?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, q1.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, a1.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, q2.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, a2.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, q3.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, a3.c_str(), -1, SQLITE_TRANSIENT);
    
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    if(ok) {
        logger->log("Set security questions", username);
    }
    return ok;
}

bool AuthenticationManager::hasSecurityQuestions(std::string username) {
    const char* sql = "SELECT username FROM admin_security WHERE username=?;";
    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    bool exists = (sqlite3_step(stmt) == SQLITE_ROW);
    sqlite3_finalize(stmt);
    return exists;
}

std::vector<std::string> AuthenticationManager::getSecurityQuestions(std::string username) {
    std::vector<std::string> questions;
    const char* sql = "SELECT q1, q2, q3 FROM admin_security WHERE username=?;";
    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return questions;
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        questions.push_back(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)));
        questions.push_back(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1)));
        questions.push_back(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2)));
    }
    sqlite3_finalize(stmt);
    return questions;
}

bool AuthenticationManager::verifySecurityAnswers(std::string username, std::string a1, std::string a2, std::string a3) {
    const char* sql = "SELECT a1, a2, a3 FROM admin_security WHERE username=?;";
    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    
    bool verified = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        std::string db_a1 = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        std::string db_a2 = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        std::string db_a3 = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
        
        // Simple case-sensitive string matching for simplicity (or we can do case-insensitive)
        if (db_a1 == a1 && db_a2 == a2 && db_a3 == a3) {
            verified = true;
            logger->log("Verified security questions successfully", username);
        } else {
            logger->log("Failed to verify security questions", username);
        }
    }
    sqlite3_finalize(stmt);
    return verified;
}
