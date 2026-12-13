#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

// Slot 0 is the separately provisioned owner. A guest ID is an index, never
// proof of authority. Validate the selected credential on every operation.
enum { RK_COUNT = 16, RK_NAME = 20, RK_SECRET = 32, RK_KEY = 37 };
enum { RK_EMPTY, RK_ACTIVE, RK_PAUSED, RK_PENDING };
enum { RK_LIST, RK_GRANT, RK_RENAME, RK_SUSPEND, RK_ENABLE, RK_REVOKE, RK_INVITE };
enum { RK_OK, RK_STALE, RK_INVALID, RK_STORAGE };
enum { RK_BODY = 6 + RK_NAME + RK_SECRET, RK_REQUEST = 28 + RK_BODY,
       RK_ROW = 1 + RK_NAME + 4, RK_LIST_SIZE = 5 + RK_ROW * RK_COUNT,
       RK_RESPONSE = 28 + RK_LIST_SIZE };

typedef struct {
    uint8_t state;
    char name[RK_NAME + 1];
    char key[RK_KEY + 1];
} rk_entry;
typedef struct {
    rk_entry entries[RK_COUNT + 1];
    uint32_t revision;
    int64_t last_ms[RK_COUNT + 1];
    bool storage_error;
} rk_registry;
typedef bool (*rk_store_fn)(uint8_t, const rk_entry *);

static inline uint32_t rk_get32(const uint8_t *b) {
    return (uint32_t)b[0] | (uint32_t)b[1]<<8 | (uint32_t)b[2]<<16 | (uint32_t)b[3]<<24;
}
static inline void rk_put32(uint8_t *b, uint32_t n) {
    for (unsigned i = 0; i < 4; ++i) b[i] = (uint8_t)(n >> (8*i));
}
static inline bool rk_name_ok(const char *s) {
    if (!s[0] || s[0] == ' ') return false;
    for (size_t i = 0; i <= RK_NAME; ++i) {
        if (!s[i]) return true;
        if (s[i] < 32 || s[i] > 126 || s[i] == '|') return false;
    }
    return false;
}
static inline bool rk_valid(uint8_t slot, const rk_entry *e) {
    if (!slot || slot > RK_COUNT || !rk_name_ok(e->name) ||
        e->state < RK_ACTIVE || e->state > RK_PENDING) return false;
    const char *k = e->key;
    if (k[0]!='R' || k[1]!='K' || k[2]!='0'+slot/10 || k[3]!='0'+slot%10 ||
        k[4]!='-' || k[RK_KEY]) return false;
    for (int i=5; i<RK_KEY; ++i)
        if (!(k[i]>='0' && k[i]<='9') && !(k[i]>='a' && k[i]<='f')) return false;
    return true;
}
static inline const char *rk_select(const rk_registry *db, const char *owner, uint8_t slot) {
    if (!owner || !owner[0] || slot > RK_COUNT) return NULL;
    if (!slot) return owner;
    return !db->storage_error && db->entries[slot].state == RK_ACTIVE ? db->entries[slot].key : NULL;
}

// Mutations require an authenticated administrator and a current revision.
// Only one small NVS record changes, and RAM is committed after durable storage.
static inline uint8_t rk_change(rk_registry *db, uint8_t op, uint8_t slot, uint32_t revision,
                                const char *name, const char *secret, rk_store_fn store) {
    if (db->storage_error) return RK_STORAGE;
    if (op == RK_LIST) return RK_OK;
    if (revision != db->revision) return RK_STALE;
    if (!slot || slot > RK_COUNT) return RK_INVALID;
    rk_entry next = db->entries[slot];
    if (op == RK_GRANT || op == RK_INVITE) {
        if (next.state || !secret || !name || !rk_name_ok(name)) return RK_INVALID;
        next.state = op == RK_GRANT ? RK_ACTIVE : RK_PENDING;
        next.key[0]='R'; next.key[1]='K'; next.key[2]=(char)('0'+slot/10);
        next.key[3]=(char)('0'+slot%10); next.key[4]='-';
        memcpy(next.key+5, secret, RK_SECRET);
    } else if (!next.state) return RK_INVALID;
    else if (op == RK_REVOKE) memset(&next,0,sizeof(next));
    else if (op == RK_ENABLE && next.state != RK_ACTIVE) next.state = RK_ACTIVE;
    else if (op == RK_SUSPEND && next.state == RK_ACTIVE) next.state = RK_PAUSED;
    else if (op != RK_RENAME) return RK_INVALID;
    if (op == RK_RENAME || op == RK_GRANT || op == RK_INVITE) {
        if (!name || !rk_name_ok(name)) return RK_INVALID;
        memset(next.name, 0, sizeof(next.name));
        memcpy(next.name, name, strlen(name));
    }
    if (next.state && !rk_valid(slot, &next)) return RK_INVALID;
    if (!memcmp(&next, &db->entries[slot], sizeof(next))) return RK_OK;
    if (!store(slot, &next)) return RK_STORAGE;
    db->entries[slot] = next;
    if (!next.state) db->last_ms[slot] = 0;
    db->revision = (db->revision + 1u) & 0x7fffffffu;
    return RK_OK;
}
static inline void rk_snapshot(const rk_registry *db, int64_t now, uint8_t result, uint8_t *out) {
    out[0] = result;
    rk_put32(out + 1, db->revision);
    for (int i=1; i<=RK_COUNT; ++i) {
        uint8_t *row = out + 5 + (i-1)*RK_ROW;
        row[0]=db->entries[i].state;
        memcpy(row+1, db->entries[i].name, RK_NAME);
        rk_put32(row+1+RK_NAME,db->last_ms[i] ? (uint32_t)((now-db->last_ms[i])/1000) : UINT32_MAX);
    }
}
