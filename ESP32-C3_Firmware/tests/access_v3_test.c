#include "ESPHome_Gate_Firmware/access_v3.h"
#include <stdio.h>
#include <assert.h>

static int writes;
static bool save(uint8_t slot, const rk_entry *entry) {
    assert(slot > 0 && slot <= RK_COUNT);
    assert(!entry->state || rk_valid(slot,entry));
    ++writes;
    return true;
}
static bool fail(uint8_t slot, const rk_entry *entry) {
    (void)slot; (void)entry; return false;
}
int main(void) {
    rk_registry db = {0};
    const char *secret = "0123456789abcdef0123456789abcdef";
    assert(!strcmp(rk_select(&db,"owner",0),"owner"));
    assert(!rk_select(&db,"owner",1) && !rk_select(&db,"owner",255));
    assert(rk_change(&db,RK_GRANT,0,0,"Fake owner",secret,save)==RK_INVALID);
    assert(rk_change(&db,RK_REVOKE,0,0,NULL,NULL,save)==RK_INVALID);
    assert(rk_change(&db,RK_GRANT,1,0,"",secret,save)==RK_INVALID);
    assert(rk_change(&db,RK_INVITE,1,0,"Guest",secret,save)==RK_OK);
    assert(!rk_select(&db,"owner",1));
    assert(rk_change(&db,RK_ENABLE,1,1,NULL,NULL,save)==RK_OK);
    assert(!strcmp(rk_select(&db,"owner",1),"RK01-0123456789abcdef0123456789abcdef"));
    assert(rk_change(&db,RK_GRANT,1,2,"Overwrite",secret,save)==RK_INVALID);
    assert(rk_change(&db,RK_SUSPEND,1,2,NULL,NULL,fail)==RK_STORAGE);
    assert(db.revision==2 && rk_select(&db,"owner",1));
    db.last_ms[1] = 10;
    uint8_t view[RK_LIST_SIZE];
    rk_snapshot(&db,3010,RK_OK,view);
    assert(rk_get32(view+1)==2 && view[5]==RK_ACTIVE && rk_get32(view+26)==3);
    for (size_t i=0; i<=sizeof(view)-RK_SECRET; ++i)
        assert(memcmp(view+i,secret,RK_SECRET));
    assert(rk_change(&db,RK_RENAME,1,2,"Guest",NULL,save)==RK_OK);
    assert(writes==2);
    assert(rk_change(&db,RK_SUSPEND,1,2,NULL,NULL,save)==RK_OK);
    assert(!rk_select(&db,"owner",1));
    assert(rk_change(&db,RK_ENABLE,1,3,NULL,NULL,save)==RK_OK);
    assert(rk_change(&db,RK_RENAME,1,4,"Watch",NULL,save)==RK_OK);
    assert(rk_change(&db,RK_REVOKE,1,5,NULL,NULL,save)==RK_OK);
    assert(!db.last_ms[1] && !rk_select(&db,"owner",1));
    for (int i=1;i<=RK_COUNT;i++)
        assert(rk_change(&db,RK_GRANT,i,db.revision,"Phone",secret,save)==RK_OK);
    assert(!strncmp(rk_select(&db,"owner",16),"RK16-",5));
    assert(rk_change(&db,RK_REVOKE,1,5,NULL,NULL,save)==RK_STALE);
    assert(rk_select(&db,"owner",1));
    assert(!rk_select(&db,"",1));
    db.storage_error=true;
    assert(!rk_select(&db,"owner",1));
    assert(rk_select(&db,"owner",0));
    puts("Access permissions, approval, revocation, privacy and persistence checks passed");
}