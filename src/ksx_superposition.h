#ifndef KSX_SUPERPOSITION_H
#define KSX_SUPERPOSITION_H

#include <stdint.h>
#include "ksx_packet.h"

// Состояние суперпозиции для одного блока
struct ksx_super {
    uint8_t block_id;
    uint8_t seq;           // текущая позиция в блоке (0-7)
    uint8_t cross_links[KSX_MAX_BLOCK];  // куда указывает каждый пакет
    double  H_target;      // целевой Хёрст [0.7, 0.8]
    uint64_t rng_state;    // для воспроизводимости
};

int  ksx_super_init(struct ksx_super *s, uint8_t block_id);

// Решает: подменить тип или нет (90% подмена, 10% как есть)
// Возвращает apparent_type
uint8_t ksx_super_decide(struct ksx_super *s, uint8_t real_type);

// Генерирует cross_link для пакета seq
uint8_t ksx_super_crosslink(struct ksx_super *s, uint8_t seq);

#endif