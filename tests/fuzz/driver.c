#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

extern void hl_gc_init(void);
extern void hl_gc_collect(void);
extern int32_t hlc_fuzz_run(const char *src_cstr);

static int g_inited = 0;
static uint64_t g_iters = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_inited) {
        hl_gc_init();
        g_inited = 1;
    }
    if (size > 65536) {
        return 0;
    }
    char *buf = (char *)malloc(size + 1);
    if (!buf) {
        return 0;
    }
    if (size > 0) {
        memcpy(buf, data, size);
    }
    buf[size] = '\0';
    (void)hlc_fuzz_run(buf);
    free(buf);
    g_iters += 1;
    if ((g_iters & 255ULL) == 0ULL) {
        hl_gc_collect();
    }
    return 0;
}
