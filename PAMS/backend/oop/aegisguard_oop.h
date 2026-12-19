#ifndef AEGISGUARD_OOP_H
#define AEGISGUARD_OOP_H

#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <stdexcept>
#include <ctime>
#include <cstdlib>
#include "../sqlite3.h"

// 8. File Encryption Simulation (Advanced Feature)
class SecurityUtils {
public:
    static std::string xorEncryptDecrypt(std::string data) {
        char key = 'K'; // Simple XOR key
        for (char& c : data) {
            c ^= key;
        }
        return data;
    }
};

class User {
protected:
    std::string username;
    std::string password;
    std::string role;
    bool locked;
    bool forcePasswordChange;

public:
    User(std::string u, std::string p, std::string r, bool isLocked = false) 
        : username(u), password(p), role(r), locked(isLocked), forcePasswordChange(false) {}
    virtual ~User() {}

    virtual std::string getRole() const = 0;
    
    std::string getUsername() const { return username; }
    bool isLocked() const { return locked; }
    
    bool isForcePasswordChange() const { return forcePasswordChange; }
    void setForcePasswordChange(bool f) { forcePasswordChange = f; }
    
    bool operator==(const User& other) const {
        return this->username == other.username;
    }
};

class Admin : public User {
public:
    Admin(std::string u, std::string p, bool isLocked=false) : User(u, p, "Admin", isLocked) {}
    std::string getRole() const override { return "Admin"; }
};

class AuthorizedUser : public User {
public:
    AuthorizedUser(std::string u, std::string p, bool isLocked=false) : User(u, p, "User", isLocked) {}
    std::string getRole() const override { return "User"; }
};

class GuestUser : public User {
public:
    GuestUser(std::string u) : User(u, "", "Guest", false) {}
    std::string getRole() const override { return "Guest"; }
};

class File {
private:
    std::string fileId;
    std::string filename;
    std::string content;
    std::string owner;
    std::string requiredRole;

public:
    File(std::string id, std::string name, std::string c, std::string o, std::string role) 
        : fileId(id), filename(name), content(c), owner(o), requiredRole(role) {}

    std::string getId() const { return fileId; }
    std::string getName() const { return filename; }
    std::string getContent() const { return content; }
    std::string getRequiredRole() const { return requiredRole; }
    std::string getOwner() const { return owner; }
    
    friend void displayFileMetadata(const File& f);
};

template <typename T>
class DataStore {
private:
    std::vector<T*> items;

public:
    ~DataStore() {
        for(auto item : items) {
            delete item;
        }
    }
    void add(T* item) {
        items.push_back(item);
    }
    std::vector<T*> getAll() const { return items; }
};

class SystemLogger {
private:
    std::string logFile;
    sqlite3* db;

public:
    SystemLogger(std::string file) : logFile(file), db(nullptr) {}

    void setDatabase(sqlite3* database) {
        db = database;
    }

    void log(const std::string& message) {
        std::ofstream out(logFile, std::ios::app);
        if(out.is_open()) {
            time_t now = time(0);
            char* dt = ctime(&now);
            std::string timeStr(dt);
            timeStr.pop_back();
            out << "[" << timeStr << "] " << message << "\n";
            out.close();
        }
    }

    void log(const std::string& action, const std::string& user) {
        log("User '" + user + "' performed: " + action);
        if (db) {
            const char* sql = "INSERT INTO audit_logs (username, action, timestamp) VALUES (?, ?, datetime('now', 'localtime'));";
            sqlite3_stmt* stmt = nullptr;
            if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(stmt, 1, user.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(stmt, 2, action.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_step(stmt);
                sqlite3_finalize(stmt);
            }
        }
    }
    
    void generateReport(const std::string& exportFilename) {
        std::ifstream in(logFile);
        std::ofstream out(exportFilename);
        if(in.is_open() && out.is_open()) {
            out << "=== AEGISGUARD SYSTEM ACTIVITY REPORT ===\n";
            std::string line;
            while(std::getline(in, line)) {
                out << line << "\n";
            }
        }
    }
};

class FileManager {
private:
    DataStore<File> fileStore;
    SystemLogger* logger;
    sqlite3* db;

public:
    FileManager(SystemLogger* l, sqlite3* database) : logger(l), db(database) {}

    void uploadFile(std::string id, std::string name, std::string content, User* u, std::string reqRole);
    std::vector<File> listFiles(User* u);
    void deleteFile(std::string id, User* u);
    std::vector<File> searchFiles(std::string query, User* u);
    
    void backupSystem() {
        logger->log("Initiated Database Backup");
        std::ifstream src("aegisguard.db", std::ios::binary);
        std::ofstream dst("aegisguard_backup.db", std::ios::binary);
        dst << src.rdbuf();
        logger->log("Database Backup Completed");
    }
};

class AccessControl {
public:
    static bool hasPermission(User* u, const File& f) {
        if (u->getRole() == "Admin") return true;
        if (f.getOwner() == u->getUsername()) return true; // User can view their own sent files

        std::string req = f.getRequiredRole();
        if (req.find("Role:") == 0) {
            std::string targetRole = req.substr(5);
            if (targetRole == "All") return true; // Everyone can see
            if (targetRole == u->getRole()) return true;
        } else {
            // Direct file sharing: f.requiredRole is username of the recipient
            if (req == u->getUsername()) return true;
        }
        return false;
    }
};

class AuthenticationManager {
private:
    sqlite3* db;
    SystemLogger* logger;

public:
    AuthenticationManager(sqlite3* d, SystemLogger* l) : db(d), logger(l) {}

    User* login(std::string username, std::string password);
    void registerUser(std::string username, std::string password, std::string role);
    void unlockUser(std::string username, int durationMinutes = 0);
    void lockUser(std::string username);
    void deleteUser(std::string username);
    std::vector<std::string> getAllUsers();

    void submitUnlockRequest(std::string username, std::string reason);
    std::vector<std::string> getUnlockRequests();
    void deleteUnlockRequest(std::string username);
    bool changePassword(std::string username, std::string oldPassword, std::string newPassword, bool force = false);
    std::string generateSystemPassword();  // Emergency admin backup password

    bool setSecurityQuestions(std::string username, std::string q1, std::string a1, std::string q2, std::string a2, std::string q3, std::string a3);
    bool hasSecurityQuestions(std::string username);
    std::vector<std::string> getSecurityQuestions(std::string username);
    bool verifySecurityAnswers(std::string username, std::string a1, std::string a2, std::string a3);
};

bool initDatabase(sqlite3* db);

#endif // AEGISGUARD_OOP_H
