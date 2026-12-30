#include "lilos.h"

static uint8_t cmos(uint8_t reg) {
    outb(0x70, reg);
    return inb(0x71);
}

static uint8_t bcd(uint8_t v) {
    return (uint8_t)((v & 0x0F) + (v >> 4) * 10);
}

static void read_raw(uint8_t v[6]) {
    static const uint8_t regs[6] = { 0x00, 0x02, 0x04, 0x07, 0x08, 0x09 };
    while (cmos(0x0A) & 0x80)
        ;

    for (int i = 0; i < 6; i++) v[i] = cmos(regs[i]);
}

void rtc_read(struct rtc_time *t) {
    uint8_t a[6], b[6];
    read_raw(a);
    /* l'horloge peut avancer pendant la lecture : deux lectures identiques exigees */
    for (read_raw(b); memcmp(a, b, 6); read_raw(b)) memcpy(a, b, 6);

    uint8_t sec = a[0], min = a[1], hour = a[2], day = a[3], month = a[4], year = a[5];
    uint8_t mode = cmos(0x0B);
    int pm = hour & 0x80;

    hour &= 0x7F;
    if (!(mode & 0x04)) {
        sec = bcd(sec); min = bcd(min); hour = bcd(hour);
        day = bcd(day); month = bcd(month); year = bcd(year);
    }
    if (!(mode & 0x02))                 /* format 12 h : 12 AM = 0 h, 12 PM = 12 h */
        hour = (uint8_t)(hour % 12 + (pm ? 12 : 0));

    t->sec = sec;
    t->min = min;
    t->hour = hour;
    t->day = day;
    t->month = month;
    t->year = (uint16_t)(2000 + year);
}
