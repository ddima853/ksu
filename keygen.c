#include <stdio.h>
#include <stdint.h>
#include <string.h>

int main(int argc, char *argv[]) {
    if (argc != 2) {
        printf("Использование: %s <имя>\n", argv[0]);
        printf("Имя должно быть не короче 4 символов\n");
        return 1;
    }

    const char *name = argv[1];
    size_t len = strlen(name);

    // Проверка минимальной длины (как в оригинале)
    if (len < 4) {
        printf("Ошибка: имя должно содержать минимум 4 символа\n");
        return 1;
    }

    // 1. Вычисляем FNV-1a хеш имени
    uint32_t hash = 0x811c9dc5;  // FNV offset basis
    for (size_t i = 0; i < len; i++) {
        hash = (hash ^ (uint8_t)name[i]) * 0x1000193;  // FNV prime
    }

    // 2. Генерируем три части серийника
    uint16_t part1 = (uint16_t)((len * 0x1234) ^ hash);
    uint16_t part2 = (uint16_t)(part1 * 3 + (hash >> 0xb));
    uint16_t part3 = (uint16_t)(part1 ^ part2 ^ 0xc0de);

    // 3. Выводим серийник в формате XXXX-XXXX-XXXX
    printf("Имя:    %s\n", name);
    printf("Serial: %04X-%04X-%04X\n", part1, part2, part3);

    return 0;
}