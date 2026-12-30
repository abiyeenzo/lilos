#pragma once
#include "lilos.h"

/* Champs reseau (gros-boutistes) et somme de controle Internet (RFC 1071). */

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static inline uint32_t csum_add(uint32_t sum, const uint8_t *d, uint32_t n) {
    while (n > 1) { sum += (uint32_t)(d[0] << 8 | d[1]); d += 2; n -= 2; }
    if (n) sum += (uint32_t)d[0] << 8;
    return sum;
}
static inline uint16_t csum_fin(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

/* Somme d'un segment UDP ou TCP, pseudo-en-tete compris. */
static inline uint16_t csum_l4(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg, uint32_t len) {
    uint8_t ph[12];
    wr32(ph, src); wr32(ph + 4, dst); ph[8] = 0; ph[9] = proto; wr16(ph + 10, (uint16_t)len);
    return csum_fin(csum_add(csum_add(0, ph, 12), seg, len));
}
