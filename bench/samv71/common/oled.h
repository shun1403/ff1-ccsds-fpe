/* oled.h — (fw_test/oled.h 에 두 배 글씨·가운데 정렬을 더한 공용 판) SSD1306 128x64 (Adafruit 326) on TWIHS0 (PA3 = TWD0, PA4 = TWCK0). 글자 칸 6x8, 21열 x 8줄. */
#ifndef OLED_H
#define OLED_H
#include <stdbool.h>
#include <stdint.h>

#define OLED_COLS 21
#define OLED_ROWS 8

/* mck: TWIHS0 주변장치 클록(Hz). 0x3D 다음 0x3C 순서로 찾고, 찾은 주소를 돌려준다(못 찾으면 0). */
uint8_t oled_init(uint32_t mck);
void oled_clear(void);
void oled_text(int row, const char *s);   /* 한 줄 전체를 다시 쓴다(남는 칸은 비움) */
bool oled_flush(void);                     /* 화면 버퍼 1024 바이트를 보낸다 */
/* 두 배 글씨(칸 12x16, 한 줄 10자): row 는 위쪽 페이지(0–6), 두 페이지를 차지. x 는 시작 열(점) */
void oled_text_big(int row, int x, const char *s);
/* 한 줄을 가운데 정렬해 쓴다 */
void oled_text_center(int row, const char *s);

#endif
