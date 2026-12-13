#include "ESPHome_Gate_Firmware/access_esp_v3.h"
#include "ESPHome_Gate_Firmware/gate_mac.h"
#include <assert.h>

// AESGCM reference vectors generated independently with Python cryptography.
// This same request and reply are checked in the Kotlin tests.
static const char request_hex[]="101112131415161718191a1bc17416e9a0a4354e991d51f3f242f61e046f153203fcad2c72a6c7cc4d688e59f16fc94cb49a5547db39d76c9da7034368477b6370f3bf7b794f2ff17e6c6d92b56d244b4808309b75ed";
static const char response_hex[]="000102030405060708090a0b400fc69d5fbf05e62476453480ec9ae87d89b6cdc61a714dba068ae39ca3c82a12c6c24af9dd85ea77b78c505984cadd310f7eac000f18c1bbeaecb3c7873b786b4f7880534f7f213ef8d4b22819e2254171f26feb686f8da66cae4e2917042550f0f98889548800f9154077a7a2c02cdd004150687420034dbca33c1fa75db8a4247c372d1876b09b0ba3329df184f946380748ff1ac8a36e051b42cb2df8099406ac91fee0370c024fa998c4575bffc5bb16549c4abc8ed72990bf0510025a0eb20c1f5dbd1d73e32c5d351a1b77b74d5ac59f5105ea3906a22132975c2da33df5bd2e9f5f73b102709c0e30ea8116fd733f49261c53f4123b373d09ebf5bcee8698744741ee8dbea3caa92a1727a03e0793024da8eeb3377bb7497316f2b6e7c5583759258721d29119a2d7a7b7c4100af4a4fa024f6fe8e52ae332b75989c45d8547ef014b5099cf2d68c48a792b7641f11955e058cdc295d6783664bc58e142f24eef73925463d594094557b9c50e3cdafb5dce9872a8406b0b488112697f0ef66c94c2db2731c2172af6737adae256cc17b182cd24cc1c574b26f7f8295a65a11777";
static void decode(uint8_t *out, const char *hex, size_t n) {
    assert(strlen(hex)==2*n);
    for (size_t i=0;i<n;i++) assert(sscanf(hex+i*2,"%2hhx",out+i)==1);
}
int main(void) {
    uint8_t nonce[16], request[RK_REQUEST], expected[RK_RESPONSE], response[RK_RESPONSE], changed;
    esp_fill_random(nonce,sizeof(nonce));
    decode(request,request_hex,sizeof(request));
    decode(expected,response_hex,sizeof(expected));
    rk_load();
    assert(!key_history_active(&rk_history,0));
    for (int i=0;i<RK_REQUEST;i++) {
        request[i]^=1;
        assert(!rk_admin(gate_mac,"owner-test","car-main",nonce,request,100,response,&changed));
        request[i]^=1;
    }
    assert(!rk_admin(gate_mac,"guest","car-main",nonce,request,100,response,&changed));
    assert(!rk_admin(gate_mac,"owner-test","gate-main",nonce,request,100,response,&changed));
    assert(!commits);
    assert(rk_admin(gate_mac,"owner-test","car-main",nonce,request,100,response,&changed));
    assert(changed==7 && commits==1 && !memcmp(expected,response,RK_RESPONSE));
    nonce[0]^=1;
    assert(!rk_admin(gate_mac,"owner-test","car-main",nonce,request,100,response,&changed));
    assert(commits==1);
    rk_load();
    assert(!strcmp(rk_select(&rk_db,"owner-test",7),"RK07-0123456789abcdef0123456789abcdef"));
    assert(rk_change(&rk_db,RK_REVOKE,7,rk_db.revision,NULL,NULL,rk_store)==RK_OK);
    rk_load();
    assert(commits==2 && !rk_select(&rk_db,"owner-test",7));
    puts("Access AES-GCM, tampering, challenge rotation and NVS restart passed");
}