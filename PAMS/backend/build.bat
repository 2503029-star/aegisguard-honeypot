@echo off
if not exist sqlite3.o (
    echo Compiling SQLite...
    gcc -c sqlite3.c -o sqlite3.o
    if %errorlevel% neq 0 exit /b %errorlevel%
) else (
    echo Using cached sqlite3.o
)

echo Compiling AegisGuard + HoneyTrapDSA Server...
g++ -std=c++17 -O2 -Isecurity main.cpp oop\aegisguard_oop.cpp ^
    security\dsa\SessionFSM.cpp ^
    security\dsa\PathTrie.cpp ^
    security\dsa\AlertHeap.cpp ^
    security\dsa\SessionCache.cpp ^
    security\dsa\DecoyMaze.cpp ^
    security\server\HardenedGuard.cpp ^
    security\server\HoneyTrapService.cpp ^
    sqlite3.o -o aegisguard_server.exe -lws2_32 -lpthread
if %errorlevel% neq 0 exit /b %errorlevel%

echo Compilation successful! You can now run aegisguard_server.exe
