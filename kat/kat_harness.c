#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "aegis.h"
#include "aegis128x4_soft.h"
#include "aegis128x4_aesni.h"
#include "aegis128x4_avx2.h"
#include "aegis128x4_avx512.h"

static void
dump(const char *label, const uint8_t *buf, size_t len)
{
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

static void
gen_case(const char *name, const uint8_t *key, const uint8_t *iv)
{
    uint8_t out_dispatch[1024];
    uint8_t out_soft[1024];
    uint8_t out_aesni[1024];
    uint8_t out_avx2[1024];
    uint8_t out_avx512[1024];

    aegis128x4_stream(out_dispatch, sizeof(out_dispatch), iv, key);
    aegis128x4_soft_implementation.stream(out_soft, sizeof(out_soft), iv, key);
    aegis128x4_aesni_implementation.stream(out_aesni, sizeof(out_aesni), iv, key);
    aegis128x4_avx2_implementation.stream(out_avx2, sizeof(out_avx2), iv, key);
    aegis128x4_avx512_implementation.stream(out_avx512, sizeof(out_avx512), iv, key);

    fprintf(stderr, "[%s] dispatch==soft:%d aesni:%d avx2:%d avx512:%d\n", name,
            memcmp(out_dispatch, out_soft, sizeof(out_soft)) == 0,
            memcmp(out_dispatch, out_aesni, sizeof(out_aesni)) == 0,
            memcmp(out_dispatch, out_avx2, sizeof(out_avx2)) == 0,
            memcmp(out_dispatch, out_avx512, sizeof(out_avx512)) == 0);

    printf("  \"%s\": {\n", name);
    printf("    \"key\": \"");
    for (int i = 0; i < 16; i++) printf("%02x", key[i]);
    printf("\",\n    \"iv\": \"");
    for (int i = 0; i < 16; i++) printf("%02x", iv[i]);
    printf("\",\n    \"keystream_1024\": \"");
    for (size_t i = 0; i < 1024; i++) printf("%02x", out_soft[i]);
    printf("\"\n  }");
}

int
main(void)
{
    aegis128x4_pick_best_implementation();

    uint8_t key1[16], iv1[16];
    for (int i = 0; i < 16; i++) { key1[i] = (uint8_t)i; iv1[i] = (uint8_t)(0x80 + i); }

    uint8_t key2[16] = {0};
    uint8_t iv2[16] = {0};

    uint8_t key3[16], iv3[16];
    for (int i = 0; i < 16; i++) { key3[i] = (uint8_t)(0xff - i); iv3[i] = (uint8_t)(i * 7 + 1); }

    printf("{\n");
    gen_case("sequential", key1, iv1);
    printf(",\n");
    gen_case("all_zero", key2, iv2);
    printf(",\n");
    gen_case("mixed", key3, iv3);
    printf("\n}\n");

    return 0;
}
