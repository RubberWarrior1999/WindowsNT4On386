
#include <inttypes.h>
typedef struct { uint32_t pc, cr3, id; uint64_t hits; } nt4_p32_target;
static nt4_p32_target nt4_p32_targets[4096];
static int nt4_p32_lookup[8192], nt4_p32_count, nt4_p32_initialized;
static uint64_t nt4_p32_retired, nt4_p32_epoch;
static char nt4_p32_output[2048];
static void nt4_p32_init(void) {
    const char *cfg = getenv("NT4_PROFILE_V32_CFG");
    nt4_p32_initialized = 1;
    if (!cfg || strlen(cfg) > 1900) return;
    FILE *f = fopen(cfg, "rb"); if (!f) return;
    memset(nt4_p32_lookup, 0xff, sizeof(nt4_p32_lookup));
    while (nt4_p32_count < 4096) {
        unsigned pc, cr3, id;
        if (fscanf(f, "%x %x %x", &pc, &cr3, &id) != 3) break;
        int slot = (pc * 2654435761U) & 8191;
        while (nt4_p32_lookup[slot] >= 0) slot = (slot + 1) & 8191;
        nt4_p32_targets[nt4_p32_count] = (nt4_p32_target){pc, cr3, id, 0};
        nt4_p32_lookup[slot] = nt4_p32_count++;
    }
    fclose(f);
    snprintf(nt4_p32_output, sizeof(nt4_p32_output), "%s.%s.jsonl", cfg, NT4_PROFILE_ENGINE);
}
static void nt4_p32_flush(void) {
    FILE *f = fopen(nt4_p32_output, "ab"); if (!f) return;
    uint64_t epoch = ++nt4_p32_epoch;
    fprintf(f, "{\"version\":1,\"engine\":\"%s\",\"epoch\":%" PRIu64 ",\"retired_prefix\":%" PRIu64 ",\"targets\":[", NT4_PROFILE_ENGINE, epoch, nt4_p32_retired);
    for (int i = 0; i < nt4_p32_count; ++i) {
        nt4_p32_target *t = &nt4_p32_targets[i];
        fprintf(f, "%s[%u,%u,%u,%" PRIu64 "]", i ? "," : "", t->id, t->pc, t->cr3, t->hits);
    }
    fprintf(f, "],\"end_epoch\":%" PRIu64 "}\n", epoch);
    fclose(f);
}
static inline void nt4_p32_retire(uint32_t pc, uint32_t before_cr3) {
    if (!nt4_p32_initialized) nt4_p32_init();
    if (!nt4_p32_count) return;
    nt4_p32_retired++;
    int slot = (pc * 2654435761U) & 8191;
    while (nt4_p32_lookup[slot] >= 0) {
        nt4_p32_target *t = &nt4_p32_targets[nt4_p32_lookup[slot]];
        if (t->pc == pc && (!t->cr3 || t->cr3 == before_cr3)) t->hits++;
        slot = (slot + 1) & 8191;
    }
    if (!(nt4_p32_retired & ((1U << 20) - 1))) nt4_p32_flush();
}
