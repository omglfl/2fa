#pragma once

#include <sqlite3.h>

static inline int twofa_sqlite_bind_text(
    sqlite3_stmt *statement,
    int index,
    const char *value
) {
    return sqlite3_bind_text(statement, index, value, -1, SQLITE_TRANSIENT);
}

static inline int twofa_sqlite_bind_blob(
    sqlite3_stmt *statement,
    int index,
    const void *value,
    int length
) {
    return sqlite3_bind_blob(statement, index, value, length, SQLITE_TRANSIENT);
}
