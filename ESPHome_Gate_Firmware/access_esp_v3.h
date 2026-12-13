#pragma once
#include "access_v3.h"
#include "key_v3.h"
#include <esp_random.h>
#include <nvs.h>
#include <psa/crypto.h>
#include <stdio.h>

// Used on one serialized context per controller. No writes for connections,
// authentication, activity timestamps, list reads, or presses.
static rk_registry rk_db;
static key_history_t rk_history;
static inline void rk_load(void) {
    memset(&rk_db, 0, sizeof(rk_db));
    rk_db.revision = esp_random() & 0x7fffffff;
    nvs_handle_t h;
    esp_err_t rc = nvs_open("rk_access1", NVS_READONLY, &h);
    if (rc == ESP_ERR_NVS_NOT_FOUND) return;
    if (rc != ESP_OK) { rk_db.storage_error = true; return; }
    for (uint8_t i=1; i<=RK_COUNT; ++i) {
        char field[8];
        snprintf(field,sizeof(field),"s%u", (unsigned)i);
        rk_entry e;
        size_t n=sizeof(e);
        rc=nvs_get_blob(h,field,&e,&n);
        if (rc == ESP_ERR_NVS_NOT_FOUND) continue;
        if (rc != ESP_OK || n != sizeof(e) || !rk_valid(i,&e)) {
            rk_db.storage_error=true;
            break;
        }
        rk_db.entries[i]=e;
    }
    nvs_close(h);
}
static inline bool rk_store(uint8_t slot, const rk_entry *e) {
    nvs_handle_t h;
    if (nvs_open("rk_access1", NVS_READWRITE, &h) != ESP_OK) return false;
    char field[8];
    snprintf(field,sizeof(field),"s%u",(unsigned)slot);
    esp_err_t rc=e->state ? nvs_set_blob(h,field,e,sizeof(*e)) : nvs_erase_key(h,field);
    if (rc == ESP_OK) rc=nvs_commit(h);
    nvs_close(h);
    return rc == ESP_OK;
}

static inline void rk_wipe(void *buf, size_t n) {
    volatile uint8_t *b=(volatile uint8_t *)buf;
    while (n--) *b++=0;
}

// Derive independent AES-GCM keys for the request and response. Both bind
// the device family, one-shot challenge and the client's random request IV.
static inline bool rk_cipher(key_mac_t mac, const char *owner, const char *binding,
                             const uint8_t nonce[16], const uint8_t request[RK_REQUEST],
                             bool reply, uint8_t *plain, uint8_t *response) {
    uint8_t info[80], key[32];
    const char *label = reply ? "RK-ACCESS-1-REPLY" : "RK-ACCESS-1";
    size_t a=strlen(label)+1, b=strlen(binding)+1;
    if (!owner || !owner[0] || a+b+28>sizeof(info)) return false;
    memcpy(info,label,a);
    memcpy(info+a,binding,b);
    memcpy(info+a+b,nonce,16);
    memcpy(info+a+b+16,request,12);
    if (!mac(info,a+b+28,owner,key)) return false;
    psa_key_attributes_t attrs=PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs,PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attrs,256);
    psa_set_key_usage_flags(&attrs,reply ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attrs,PSA_ALG_GCM);
    psa_key_id_t id=0;
    psa_status_t rc=psa_import_key(&attrs,key,sizeof(key),&id);
    rk_wipe(key,sizeof(key));
    psa_reset_key_attributes(&attrs);
    if (rc!=PSA_SUCCESS) return false;
    size_t length=0;
    if (reply) {
        esp_fill_random(response,12);
        rc=psa_aead_encrypt(id,PSA_ALG_GCM,response,12,request,RK_REQUEST,
                            plain,RK_LIST_SIZE,response+12,RK_RESPONSE-12,&length);
    } else {
        rc=psa_aead_decrypt(id,PSA_ALG_GCM,request,12,NULL,0,
                            request+12,RK_REQUEST-12,plain,RK_BODY,&length);
    }
    psa_destroy_key(id);
    return rc==PSA_SUCCESS && length==(size_t)(reply ? RK_RESPONSE-12 : RK_BODY);
}

// Return the changed slot even if the encrypted acknowledgment fails.
// The caller must invalidate removed/suspended sessions before returning.
static inline bool rk_admin(key_mac_t mac, const char *owner, const char *binding,
                            const uint8_t nonce[16], const uint8_t request[RK_REQUEST],
                            int64_t now, uint8_t response[RK_RESPONSE], uint8_t *changed) {
    uint8_t body[RK_BODY];
    *changed=0;
    if (!rk_cipher(mac,owner,binding,nonce,request,false,body,NULL)) {
        rk_wipe(body,sizeof(body));
        return false;
    }
    char name[RK_NAME+1]={0};
    memcpy(name,body+6,RK_NAME);
    const uint32_t before=rk_db.revision;
    uint8_t result=rk_change(&rk_db,body[0],body[1],rk_get32(body+2),name,
                             (const char *)body+6+RK_NAME,rk_store);
    if (before!=rk_db.revision) *changed=body[1];
    rk_wipe(body,sizeof(body));
    uint8_t list[RK_LIST_SIZE];
    rk_snapshot(&rk_db,now,result,list);
    return rk_cipher(mac,owner,binding,nonce,request,true,list,response);
}
