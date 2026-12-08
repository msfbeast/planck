// Where TLS (mbedTLS) gets its memory.
//
// mbedTLS allocates through these two functions. The prebuilt Arduino libraries keep it in
// internal RAM (CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC), where an open connection takes ~58 KB. That
// starves Wi-Fi, which needs the same RAM for packet buffers and drops packets when it runs
// short: with the encrypted-DNS connection open, Travel mode forwarded ~0.4 Mbit/s instead of
// ~7. Defining the functions here replaces the library's versions (the linker then never pulls
// esp_mem.c.obj out of libmbedcrypto.a) and puts TLS in PSRAM, as ESP-IDF's
// CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC would.
#include <esp_heap_caps.h>

extern "C" void* esp_mbedtls_mem_calloc(size_t n, size_t size) {
    void* p = heap_caps_calloc(n, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : heap_caps_calloc(n, size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

extern "C" void esp_mbedtls_mem_free(void* ptr) {
    heap_caps_free(ptr);
}
