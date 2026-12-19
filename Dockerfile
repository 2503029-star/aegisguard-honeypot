FROM gcc:13 AS builder

WORKDIR /app
COPY PAMS /app/PAMS

WORKDIR /app/PAMS/backend

# Compile SQLite3 C amalgamation
RUN gcc -O2 -c sqlite3.c -o sqlite3.o

# Compile AegisGuard + HoneyTrapDSA multi-threaded server (Linux POSIX)
RUN g++ -std=c++17 -O2 -Isecurity \
    main.cpp \
    oop/aegisguard_oop.cpp \
    security/dsa/SessionFSM.cpp \
    security/dsa/PathTrie.cpp \
    security/dsa/AlertHeap.cpp \
    security/dsa/SessionCache.cpp \
    security/dsa/DecoyMaze.cpp \
    security/server/HardenedGuard.cpp \
    security/server/HoneyTrapService.cpp \
    sqlite3.o \
    -o aegisguard_server \
    -lpthread -ldl

# Lightweight runtime stage
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 ca-certificates && rm -rf /var/lib/apt/lists/*

WORKDIR /app/PAMS/backend
COPY --from=builder /app/PAMS/backend/aegisguard_server /app/PAMS/backend/aegisguard_server
COPY --from=builder /app/PAMS/frontend /app/PAMS/frontend

ENV PORT=8080
EXPOSE 8080

CMD ["./aegisguard_server"]
