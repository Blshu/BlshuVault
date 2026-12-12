#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <EEPROM.h>
#include <avr/pgmspace.h>

LiquidCrystal_I2C lcd(0x27, 16, 2);

const int BTN_PIN = 2; // 2번 핀 -> GND 터치/스위치 승인
const int MAGIC_ADDR = 0;
const int KEY_ADDR = 1;
const int LOCK_ADDR = 33;
uint8_t secretKey[32];

enum State { IDLE, WAITING_TOUCH, WAITING_WIPE, SHOW_RESULT, LOCKED };
State currentState = IDLE;
String pendingPayload = "";
unsigned long stateTimer = 0;
const unsigned long TIMEOUT_MS = 15000;

// 3초 길게 누르기(락다운 토글) 감지용 변수
const unsigned long LONG_PRESS_MS = 3000;
unsigned long pressStartTime = 0;
bool isHoldingBtn = false;
bool holdFeedbackShown = false;
bool waitReleaseBeforeHold = false; // 승인 직후 눌림이 락다운으로 이어지는 것 방지

// 아두이노 IDE 전처리기 오류 방지용 구조체 및 함수 전방 선언
struct Sha256Ctx {
  uint32_t state[8];
  uint8_t buffer[64];
  uint32_t datalen;
  uint64_t bitlen;
};

void sha256_transform(struct Sha256Ctx* ctx, const uint8_t data[]);
void sha256_init(struct Sha256Ctx* ctx);
void sha256_update(struct Sha256Ctx* ctx, const uint8_t data[], size_t len);
void sha256_final(struct Sha256Ctx* ctx, uint8_t hash[]);

// FIPS 180-4 표준 SHA-256 라운드 상수 K
const uint32_t K_SHA256[64] PROGMEM = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

void sha256_transform(struct Sha256Ctx* ctx, const uint8_t data[]) {
  uint32_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];
  for (i = 0, j = 0; i < 16; ++i, j += 4)
    m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) | ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
  for (; i < 64; ++i) {
    uint32_t s0 = ROTR(m[i - 15], 7) ^ ROTR(m[i - 15], 18) ^ (m[i - 15] >> 3);
    uint32_t s1 = ROTR(m[i - 2], 17) ^ ROTR(m[i - 2], 19) ^ (m[i - 2] >> 10);
    m[i] = m[i - 16] + s0 + m[i - 7] + s1;
  }
  a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
  e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

  for (i = 0; i < 64; ++i) {
    uint32_t S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t k_val = pgm_read_dword(&K_SHA256[i]);
    t1 = h + S1 + ch + k_val + m[i];
    uint32_t S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    t2 = S0 + maj;

    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
  ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void sha256_init(struct Sha256Ctx* ctx) {
  ctx->datalen = 0;
  ctx->bitlen = 0;
  ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
  ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
  ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
  ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

void sha256_update(struct Sha256Ctx* ctx, const uint8_t data[], size_t len) {
  for (size_t i = 0; i < len; ++i) {
    ctx->buffer[ctx->datalen] = data[i];
    ctx->datalen++;
    if (ctx->datalen == 64) {
      sha256_transform(ctx, ctx->buffer);
      ctx->bitlen += 512;
      ctx->datalen = 0;
    }
  }
}

void sha256_final(struct Sha256Ctx* ctx, uint8_t hash[]) {
  uint32_t i = ctx->datalen;
  if (ctx->datalen < 56) {
    ctx->buffer[i++] = 0x80;
    while (i < 56) ctx->buffer[i++] = 0x00;
  } else {
    ctx->buffer[i++] = 0x80;
    while (i < 64) ctx->buffer[i++] = 0x00;
    sha256_transform(ctx, ctx->buffer);
    memset(ctx->buffer, 0, 56);
  }
  ctx->bitlen += ctx->datalen * 8;
  for (int j = 0; j < 8; j++) {
    ctx->buffer[63 - j] = (ctx->bitlen >> (j * 8)) & 0xFF;
  }
  sha256_transform(ctx, ctx->buffer);
  for (i = 0; i < 4; ++i) {
    for (int j = 0; j < 8; j++) {
      hash[i + j * 4] = (ctx->state[j] >> (24 - i * 8)) & 0xFF;
    }
  }
}

void hmac_sha256(const uint8_t* key, size_t keyLen, const uint8_t* msg, size_t msgLen, uint8_t out[32]) {
  uint8_t k_ipad[64];
  uint8_t k_opad[64];
  memset(k_ipad, 0x36, 64);
  memset(k_opad, 0x5c, 64);

  for (size_t i = 0; i < keyLen; i++) {
    k_ipad[i] ^= key[i];
    k_opad[i] ^= key[i];
  }

  struct Sha256Ctx ctx;
  uint8_t innerHash[32];

  sha256_init(&ctx);
  sha256_update(&ctx, k_ipad, 64);
  sha256_update(&ctx, msg, msgLen);
  sha256_final(&ctx, innerHash);

  sha256_init(&ctx);
  sha256_update(&ctx, k_opad, 64);
  sha256_update(&ctx, innerHash, 32);
  sha256_final(&ctx, out);
}

void generateAndSaveKey() {
  for (int i = 0; i < 32; i++) {
    uint8_t b = 0;
    for (int bit = 0; bit < 8; bit++) {
      b = (b << 1) | (analogRead(A0) & 0x01);
      delay(2);
    }
    secretKey[i] = b;
    EEPROM.write(KEY_ADDR + i, b);
  }
  EEPROM.write(MAGIC_ADDR, 0x56);
}

void loadKey() {
  if (EEPROM.read(MAGIC_ADDR) != 0x56) {
    generateAndSaveKey();
  } else {
    for (int i = 0; i < 32; i++) {
      secretKey[i] = EEPROM.read(KEY_ADDR + i);
    }
  }
}

void enterIdle() {
  currentState = IDLE;
  isHoldingBtn = false;
  holdFeedbackShown = false;
  EEPROM.update(LOCK_ADDR, 0x00); // 잠금 해제 기록
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("Blshu Vault v2.3");
  lcd.setCursor(0, 1);
  lcd.print("SHA256 | READY");
}

void enterLocked() {
  currentState = LOCKED;
  isHoldingBtn = false;
  holdFeedbackShown = false;
  waitReleaseBeforeHold = true;
  EEPROM.update(LOCK_ADDR, 0x4C); // 'L' -> 잠금 상태 영구 기록
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("HARDWARE LOCKED!");
  lcd.setCursor(0, 1);
  lcd.print("Hold 3s: Unlock");
}

void enterResult(const String& line1, const String& line2, unsigned long durationMs) {
  currentState = SHOW_RESULT;
  stateTimer = millis() + durationMs;
  waitReleaseBeforeHold = true;
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(line1);
  lcd.setCursor(0, 1);
  lcd.print(line2);
}

void setup() {
  Wire.begin();
  Serial.begin(9600);
  Serial.setTimeout(50);
  pinMode(BTN_PIN, INPUT_PULLUP);

  lcd.init();
  lcd.backlight();
  loadKey();
  if (EEPROM.read(LOCK_ADDR) == 0x4C) {
    enterLocked();
    waitReleaseBeforeHold = false; // 부팅 직후라 버튼 안 누르고 있으므로 바로 해제 가능하게!
  } else {
    enterIdle();
  }
}

void loop() {
  bool btnDown = (digitalRead(BTN_PIN) == LOW);

  // 직전 동작에서 버튼을 뗄 때까지 길게 누르기 감지 유예
  if (waitReleaseBeforeHold) {
    if (!btnDown) {
      waitReleaseBeforeHold = false;
    }
  }

  // 1. 시리얼 명령 처리
  if (Serial.available()) {
    String line = Serial.readStringUntil('\n');
    line.trim();

    if (line == "PING") {
      Serial.println("PONG:BLSHU_SHA256");
    }
    // 락다운 모드일 때는 PING 외 모든 민감 요청을 하드웨어 레벨에서 즉시 차단!
    else if (currentState == LOCKED) {
      Serial.println("ERR:DEVICE_LOCKED");
    }
    else if (line == "CANCEL" && (currentState == WAITING_TOUCH || currentState == WAITING_WIPE)) {
      Serial.println("ERR:CANCELED");
      enterResult("CANCELED", "", 1000);
    }
    else if (line == "WIPE") {
      currentState = WAITING_WIPE;
      stateTimer = millis();

      lcd.clear();
      lcd.setCursor(0, 0);
      lcd.print("WIPE KEY? TOUCH!");
      lcd.setCursor(0, 1);
      lcd.print("Press Switch!");
    }
    else if (line.startsWith("SETKEY:")) {
      String hexKey = line.substring(7);
      hexKey.trim();
      if (hexKey.length() != 64) {
        Serial.println("ERR:INVALID_KEY_LEN");
      } else {
        for (int i = 0; i < 32; i++) {
          char byteStr[3] = { hexKey[i * 2], hexKey[i * 2 + 1], '\0' };
          secretKey[i] = (uint8_t)strtol(byteStr, NULL, 16);
          EEPROM.write(KEY_ADDR + i, secretKey[i]);
        }
        EEPROM.write(MAGIC_ADDR, 0x56);
        Serial.println("OK:KEY_PROVISIONED");
        enterResult("Key Synced!", "256-bit Enrolled", 1500);
      }
    }
    else if (line.startsWith("SIGN:")) {
      pendingPayload = line.substring(5);
      currentState = WAITING_TOUCH;
      stateTimer = millis();

      lcd.clear();
      lcd.setCursor(0, 0);
      lcd.print("REQ: " + pendingPayload.substring(0, 11));
      lcd.setCursor(0, 1);
      lcd.print("Press Switch!");
    }
  }

  // 2. 상태 머신 처리
  if (currentState == IDLE || currentState == LOCKED) {
    if (!waitReleaseBeforeHold && btnDown) {
      if (!isHoldingBtn) {
        isHoldingBtn = true;
        pressStartTime = millis();
        holdFeedbackShown = false;
      } else {
        unsigned long held = millis() - pressStartTime;
        // 0.4초 이상 누르고 있으면 진행 안내 표시
        if (held >= 400 && !holdFeedbackShown) {
          holdFeedbackShown = true;
          lcd.setCursor(0, 1);
          if (currentState == IDLE) {
            lcd.print("Hold 3s: LOCK   ");
          } else {
            lcd.print("Hold 3s: UNLOCK ");
          }
        }
        // 3초 도달 시 락다운 토글!
        if (held >= LONG_PRESS_MS) {
          if (currentState == IDLE) {
            enterLocked();
          } else {
            waitReleaseBeforeHold = true;
            enterIdle();
          }
        }
      }
    } else if (isHoldingBtn && !btnDown) {
      // 3초 전에 손을 떼면 원래 상태 LCD 복구
      isHoldingBtn = false;
      holdFeedbackShown = false;
      if (currentState == IDLE) {
        enterIdle();
      } else {
        enterLocked();
      }
    }
  }
  else if (currentState == WAITING_TOUCH) {
    if (btnDown) {
      delay(25);
      if (digitalRead(BTN_PIN) == LOW) {
        uint8_t digest[32];
        hmac_sha256(secretKey, 32, (const uint8_t*)pendingPayload.c_str(), pendingPayload.length(), digest);

        char hexFull[65];
        for (int i = 0; i < 32; i++) {
          sprintf(&hexFull[i * 2], "%02x", digest[i]);
        }
        hexFull[64] = '\0';

        Serial.print("SIG:");
        Serial.println(hexFull);

        char hexShort[17];
        memcpy(hexShort, hexFull, 16);
        hexShort[16] = '\0';
        enterResult("APPROVED (SHA256)", String(hexShort), 2000);
      }
    }
    else if (millis() - stateTimer >= TIMEOUT_MS) {
      Serial.println("ERR:TIMEOUT");
      enterResult("TIMEOUT / DENIED", "", 1200);
    }
  }
  else if (currentState == WAITING_WIPE) {
    if (btnDown) {
      delay(25);
      if (digitalRead(BTN_PIN) == LOW) {
        EEPROM.write(MAGIC_ADDR, 0xFF);
        for (int i = 0; i < 32; i++) {
          EEPROM.write(KEY_ADDR + i, 0xFF);
        }
        generateAndSaveKey();

        Serial.println("OK:WIPED");
        enterResult("EEPROM WIPED!", "New Random Key", 1500);
      }
    }
    else if (millis() - stateTimer >= TIMEOUT_MS) {
      Serial.println("ERR:TIMEOUT");
      enterResult("WIPE CANCELED", "", 1200);
    }
  }
  else if (currentState == SHOW_RESULT) {
    if (millis() >= stateTimer) {
      enterIdle();
    }
  }
}