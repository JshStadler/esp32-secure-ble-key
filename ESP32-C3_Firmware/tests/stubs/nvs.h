#pragma once
#include <assert.h>
#include <string.h>
typedef int nvs_handle_t;
typedef int esp_err_t;
enum { ESP_OK, ESP_ERR_NVS_NOT_FOUND, NVS_READONLY, NVS_READWRITE };
static unsigned char saved_slot[128];
static size_t saved_length;
static int commits;
static inline int nvs_open(const char *name,int mode,nvs_handle_t *h) {
    assert(!strcmp(name,"rk_access1"));
    *h=mode;
    return ESP_OK;
}
static inline int nvs_get_blob(int h,const char *k,void *dest,size_t *n) {
    assert(h==NVS_READONLY);
    if (strcmp(k,"s7") || !saved_length) return ESP_ERR_NVS_NOT_FOUND;
    assert(*n>=saved_length);
    memcpy(dest,saved_slot,saved_length);
    *n=saved_length;
    return ESP_OK;
}
static inline int nvs_set_blob(int h,const char *k,const void *src,size_t n) {
    assert(h==NVS_READWRITE && !strcmp(k,"s7") && n<=sizeof(saved_slot));
    memcpy(saved_slot,src,n);
    saved_length=n;
    return ESP_OK;
}
static inline int nvs_erase_key(int h,const char *k) {
    assert(h==NVS_READWRITE && !strcmp(k,"s7"));
    saved_length=0;
    return ESP_OK;
}
static inline int nvs_commit(int h) { assert(h==NVS_READWRITE); ++commits; return ESP_OK; }
static inline void nvs_close(int h) { (void)h; }