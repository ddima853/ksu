// common.h
#ifndef __COMMON_H
#define __COMMON_H

#ifndef __VMLINUX_H__
// Для userspace берём типы из ядерных заголовков (там уже есть __u8, __u16, __u32, __u64)
#include <linux/types.h>
#endif

struct event {
    __u8 is_ipv6;
    __u8 addr[16];
    __u16 sport;
    char payload[64];
};

#endif
