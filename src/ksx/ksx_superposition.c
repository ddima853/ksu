#include "ksx_superposition.h"
#include <sys/random.h>
#include <time.h>

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *state = x;
    return x;
}

int ksx_super_init(struct ksx_super *s, uint8_t block_id) {
    s->block_id = block_id;
    s->seq = 0;
    s->rng_state = (uint64_t)time(NULL) ^ 0xDEADBEEF;
    
    // Целевой Хёрст: рандом из [0.7, 0.8]
    uint32_t r;
    getrandom(&r, sizeof(r), 0);
    s->H_target = 0.7 + (double)(r % 1000) / 10000.0;  // 0.700 - 0.799
    
    // Генерируем cross_links: каждый пакет ссылается на другой в блоке
    // Простая схема: 11 ссылается на 00, 1 на 0 (пары)
    for (int i = 0; i < KSX_MAX_BLOCK; i++) {
        // Пакет i ссылается на пакет (i+1) % KSX_MAX_BLOCK
        s->cross_links[i] = (i + 1) % KSX_MAX_BLOCK;
    }
    return 0;
}

uint8_t ksx_super_decide(struct ksx_super *s, uint8_t real_type) {
    // 90% подмена, 10% как есть
    uint64_t r = xorshift64(&s->rng_state);
    double roll = (double)r / (double)UINT64_MAX;
    
    if (roll < 0.10) {
        // 10%: как есть
        return real_type;
    }
    
    // 90%: подмена
    switch (real_type) {
        case KSX_TYPE_11: return KSX_TYPE_00;  // большой -> маленький
        case KSX_TYPE_00: return KSX_TYPE_11;  // маленький -> большой
        case KSX_TYPE_1:  return KSX_TYPE_0;   // средний -> пустой
        case KSX_TYPE_0:  return KSX_TYPE_1;   // пустой -> средний
        default: return real_type;
    }
}

uint8_t ksx_super_crosslink(struct ksx_super *s, uint8_t seq) {
    return s->cross_links[seq % KSX_MAX_BLOCK];
}