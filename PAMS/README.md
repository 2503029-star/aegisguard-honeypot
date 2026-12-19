# PAMS - Protected Access Management System

**A modern, strict Object-Oriented Programming C++ Project.**

## 18 OOP Requirements Met:

1. **Classes and Objects:** Used across the entire project (`User`, `Admin`, `File`, `FileManager`, `SystemLogger`, `AuthenticationManager`, `AccessControl`).
2. **Encapsulation:** Class attributes are strictly `private` or `protected` and accessed via getters (e.g., `getUsername()`).
3. **Abstraction:** `User` is an abstract base class.
4. **Inheritance:** `Admin`, `AuthorizedUser`, and `GuestUser` inherit from `User`.
5. **Polymorphism:** The `getRole()` function is polymorphic and overridden in derived classes.
6. **Function Overloading:** `SystemLogger::log()` handles single strings or action/user string pairs.
7. **Operator Overloading:** `User::operator==` checks if two users have the same username.
8. **Constructors and Destructors:** Fully utilized, including virtual destructors `virtual ~User()` and dynamic cleanup in `~DataStore()`.
9. **Friend Functions:** `friend void displayFileMetadata(const File& f);` allows external metadata printing.
10. **Composition:** `FileManager` directly instantiates and owns a `DataStore<File>`.
11. **Aggregation:** `SystemLogger*` is passed to `FileManager` (it doesn't own the logger).
12. **Association:** `sqlite3*` database pointer is passed to managers.
13. **Virtual Functions:** `virtual std::string getRole() const = 0;`
14. **Abstract Classes:** The `User` class acts as an interface.
15. **File Handling:** `<fstream>` is used in `SystemLogger` to log activities to `system_log.txt`.
16. **Dynamic Memory Allocation:** Used for creating polymorphic objects `new Admin(...)` and `new GuestUser(...)`.
17. **Templates:** `template <typename T> class DataStore` handles dynamic item storage.
18. **Exception Handling:** `try`, `catch`, and `throw std::runtime_error` are used extensively for SQL errors and authentication failures.

## System Modules
- **Authentication**: Validates users against the database.
- **File Management**: Role-based uploads and downloads.
- **Logger**: Logs all actions (login attempts, uploads) to `system_log.txt`.
- **Database Manager**: Handles underlying SQLite integration.

## How to Compile & Run
1. Navigate to the `backend` folder.
2. Run `.\build.bat` in your PowerShell/CMD.
3. Once compiled, run `.\pam_server.exe`.
4. Open a browser and navigate to `http://localhost:8080`.

**Default Login:**
- **Username:** `admin` | **Password:** `admin123`
- **Username:** `user` | **Password:** `user123`
