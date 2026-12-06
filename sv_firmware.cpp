#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <Arduino.h>
#include <esp_random.h>
#include <esp_timer.h>
#include <esp_system.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <LittleFS.h>
#include <AceRoutine.h>

#include "sv_api.h"
#include "secrets_encrypted.h"

using namespace ace_routine;

#if defined(GPS_HARDWARE)
#include <M5Unified.h>
#include <TinyGPSPlus.h>

#define GPS_RX_PIN 5
#define GPS_TX_PIN 6
#define GPS_BAUD 115200
#define GPS_FIX_WAIT_TIMEOUT_MS 60000

static TinyGPSPlus s_gps;
static HardwareSerial GPSSerial(1);
#endif

#if defined(WIFI_ENABLED)
#include <NTRIPClient.h>
#include <WiFi.h>
static NTRIPClient s_ntrip_c;
#endif

// Chiave AES-128 in plaintext nella Flash (incolmabile senza HW).
// Senza TEE o secure element (es. ATECC608A), è estraibile via dump flash
// o JTAG. Qualsiasi offuscamento software sarebbe security-through-obscurity.
// Mitigazioni hardware disponibili: ESP32-S3 Flash Encryption (eFuse),
// ATECC608A (Microchip), Infineon PSoC Edge (ref: AN241320).
// Nota: un compromesso di K_data compromette anche le credenziali .
static const uint8_t K_data[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE,
                                   0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88,
                                   0x09, 0xCF, 0x4F, 0x3C};
static const uint8_t K_trace[32] = {
    0x60, 0x3D, 0xEB, 0x10, 0x15, 0xCA, 0x71, 0xBE, 0x2B, 0x73, 0xAE,
    0xF0, 0x85, 0x7D, 0x77, 0x81, 0x1F, 0x35, 0x2C, 0x07, 0x3B, 0x61,
    0x08, 0xD7, 0x2D, 0x98, 0x10, 0xA3, 0x09, 0x14, 0xDF, 0xF4};

static uint32_t s_id_cnt = 0;
static uint64_t s_last_op_us = 0;  // [L4-2] timestamp ultima operazione per Δt
static uint32_t s_cal_tick_us = 0; // [L4-3] quanto di calibrazione globale
// Nonce deterministico per AES-128-GCM:
//   s_nonce_salt : 4 B casuali, fissati una volta in sv_init() per tutta
//                  la sessione. Differenzia crittograficamente i nonce
//                  prodotti da sessioni (boot) distinti.
//   s_nonce_ctr  : contatore a 64 bit, incrementato ad ogni gcm_seal().
//                  Garantisce unicità assoluta dei nonce nella sessione
//                  (nessun birthday-bound, indipendentemente dal numero
//                  di operazioni) rispetto al nonce puramente casuale.
// Layout nonce (12 B = SV_NONCE_LEN):
//   [0..3]  = s_nonce_salt  (4 B, fisso per sessione)
//   [4..11] = s_nonce_ctr   (8 B, little-endian, monotono crescente)
static uint8_t s_nonce_salt[4] = {0};
static uint64_t s_nonce_ctr = 0;
// ID sessione per anti-replay: casuale, fisso per tutta la sessione.
// Generato in sv_init() e copiato in ogni sv_trace_t all'init/clear.
static uint32_t s_session_id = 0;
sv_trace_t g_trace;

// ── Registry Nomi ────────────────────────────────────────────
static name_node_t *s_name_registry = NULL;
static uint16_t s_registry_count = 0; // [HRD-V15] contatore nodi registry

static bool is_name_registered(const char *name) {
  for (name_node_t *c = s_name_registry; c; c = c->next)
    if (strncmp(c->name, name, 32) == 0)
      return true;
  return false;
}

// Restituisce true se la registrazione è andata a buon fine,
// false se malloc fallisce (heap esaurito). Il chiamante (sv_init_var)
// deve propagare l'errore al codice applicativo.
static bool register_name(const char *name, sv_var_id_t var_id) {
  // Protezione floor dell'heap
  if (esp_get_free_heap_size() < SV_HEAP_MIN_FREE + sizeof(name_node_t)) {
    return false; // [HRD-V15] heap sotto soglia critica
  }
  name_node_t *node = (name_node_t *)malloc(sizeof(name_node_t));
  if (!node)
    return false; // [L8-ALLOC] propagazione errore malloc
  strncpy(node->name, name, 32);
  node->name[31] = '\0';
  node->var_id = var_id; // [Emanuel] consente lookup inverso nel JSON
  node->next = s_name_registry;
  s_name_registry = node;
  return true;
}

// Ricerca inversa var_id → nome simbolico: usata nella serializzazione JSON
// per fornire al verifier di il verificatore il nome della variabile output per ogni
// operazione, senza aggiungere un campo stringa nell'entry della trace.
static const char *lookup_var_name(sv_var_id_t var_id) {
  for (name_node_t *c = s_name_registry; c; c = c->next)
    if (c->var_id == var_id)
      return c->name;
  return "?"; // variabile legacy o non inizializzata con sv_init_var
}

// Svuota il registry globale: percorre tutta la lista e libera ogni nodo.
// Sicuro da chiamare all'inizio di ogni suite run perché avviene sempre
// prima che qualsiasi init() o lookup_var_name() venga eseguita nella
// suite corrente. Non tocca s_id_cnt: gli ID runtime continuano a salire
// monotonicamente attraverso le run, il che è corretto per l'HMAC chain.
void sv_registry_clear(void) {
  name_node_t *cur = s_name_registry;
  while (cur) {
    name_node_t *nxt = cur->next;
    free(cur);
    cur = nxt;
  }
  s_name_registry = NULL;
  s_registry_count = 0; // [HRD-V15] reset obbligatorio per idempotenza
}

// ── Timing (monotonic µs) ─────────────────────────────────────
// Sostituisce sv_now() basata su CLOCK_REALTIME.
// esp_timer_get_time() è un contatore hardware monotono non alterabile
// da codice applicativo e immune al drift del RTC. Risoluzione: 1 µs.
static inline uint64_t sv_now_us(void) {
  return (uint64_t)esp_timer_get_time();
}
static inline sv_id_t sv_next_id(void) { return ++s_id_cnt; }

static void sv_rng_fill(uint8_t *buf, size_t len) {
  size_t i = 0;
  while (i + 4 <= len) {
    uint32_t r = esp_random();
    memcpy(buf + i, &r, 4);
    i += 4;
  }
  if (i < len) {
    uint32_t r = esp_random();
    memcpy(buf + i, &r, len - i);
  }
}

// ── AES-128-GCM seal / unseal ─────────────────────────────────
// L'intero sv_hdr_t (incluso il nome simbolico) è AAD: qualsiasi modifica
// all'header invalida il GCM tag. Con il campo ts rimosso ,
// il GCM opera su 44 B di AAD invece di 52 B → ~15% più veloce.
//
// Il nonce è ora deterministico (non più puramente casuale):
//   blob[0..3]  = s_nonce_salt  (4 B fissi per sessione, init in sv_init())
//   blob[4..11] = s_nonce_ctr++ (8 B contatore little-endian, mai ripetuto)
// Questa costruzione elimina il rischio di collisione del nonce casuale puro
// (birthday bound su 96 bit ≈ 2^48 coppie di seal con la stessa chiave).
// Il contatore garantisce unicità assoluta; il salt garantisce separazione
// tra sessioni diverse. sv_rng_fill() rimane disponibile per altri usi.
//
// Vettori di attacco noti (revisione — §8):
//   1. FreeRTOS malevolo: un RTOS ostile potrebbe iniettare il software
//      protetto come task, ottenendo accesso alla RAM dove risiedono le
//      variabili criptate. Finché il GCM seal/unseal avviene in spazio utente,
//      qualsiasi task sullo stesso core può leggere i buffer in chiaro durante
//      la finestra tra unseal e ri-seal (~2 µs). SOLUZIONE: kernelizzazione
//      (spostare seal/unseal nel kernel, proteggere la RAM con MPU/PMP).
//   2. Manipolazione tempistiche: un attaccante può alterare i tempi fisici
//      (es. downclocking via register RTC) mantenendo inalterato l'ordine
//      della trace. Il delta_us risultante apparirebbe conforme al cal_tick_us
//      ma non corrisponderebbe al tempo reale trascorso. SOLUZIONE PARZIALE:
//      il cal_tick_us calibra il riferimento, ma senza un RTC hardware
//      tamper-proof la verifica temporale assoluta resta incolmabile.
//   3. Lettura blob in transito: durante mbedtls_gcm_crypt_and_tag, il
//      ciphertext è scritto progressivamente nel buffer blob. Su un sistema
//      multi-core (ESP32 dual-core) un thread malevolo sull'altro core
//      potrebbe leggere il blob parziale. MITIGAZIONE: le coroutine
//      AceRoutine sono single-core cooperative, non preemptive.
static int gcm_seal(const sv_hdr_t *hdr, const sv_raw_data_t *raw,
                    uint8_t *blob) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int ret = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, K_data, 128);
  if (ret != 0) {
    mbedtls_gcm_free(&ctx);
    return SV_ERR_CRYPTO_FAIL;
  }
  // Nonce = salt(4B) || contatore(8B little-endian)
  memcpy(blob, s_nonce_salt, 4);
  uint64_t ctr = s_nonce_ctr++;
  memcpy(blob + 4, &ctr, 8);
  ret = mbedtls_gcm_crypt_and_tag(
      &ctx, MBEDTLS_GCM_ENCRYPT, SV_PT_LEN, blob, SV_NONCE_LEN,
      (const uint8_t *)hdr, sizeof(sv_hdr_t), (const uint8_t *)raw,
      blob + SV_NONCE_LEN, SV_TAG_LEN, blob + SV_NONCE_LEN + SV_PT_LEN);
  mbedtls_gcm_free(&ctx);
  return (ret == 0) ? SV_OK : SV_ERR_CRYPTO_FAIL;
}

static int gcm_unseal(const sv_hdr_t *hdr, const uint8_t *blob,
                      sv_raw_data_t *raw) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int ret = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, K_data, 128);
  if (ret != 0) {
    mbedtls_gcm_free(&ctx);
    return SV_ERR_CRYPTO_FAIL;
  }
  ret = mbedtls_gcm_auth_decrypt(&ctx, SV_PT_LEN, blob, SV_NONCE_LEN,
                                 (const uint8_t *)hdr, sizeof(sv_hdr_t),
                                 blob + SV_NONCE_LEN + SV_PT_LEN, SV_TAG_LEN,
                                 blob + SV_NONCE_LEN, (uint8_t *)raw);
  mbedtls_gcm_free(&ctx);
  if (ret == MBEDTLS_ERR_GCM_AUTH_FAILED)
    return SV_ERR_AUTH_FAIL;
  return (ret == 0) ? SV_OK : SV_ERR_CRYPTO_FAIL;
}

static inline int sv_unseal(const sv_val_t *v, sv_raw_data_t *raw) {
  return gcm_unseal(&v->h, v->blob, raw);
}

// ── GCM per blocchi di byte variabili ────
// Generalizza gcm_seal() (fissa a SV_PT_LEN=4 byte) per supportare
// stringhe NMEA, struct C, e qualsiasi buffer trattato come array di byte.
//
// Layout blob_out (allocato dal CHIAMANTE, dimensione = SV_NONCE_LEN + data_len
// + SV_TAG_LEN):
//   [0..11]               = nonce (salt 4B + counter 8B, come gcm_seal)
//   [12..12+data_len-1]   = ciphertext (data_len byte)
//   [12+data_len..12+data_len+15] = GCM tag (16 byte)
//
// Il parametro data_len viene passato a mbedtls_gcm_crypt_and_tag al posto
// di SV_PT_LEN, che rimane invariato per le API scalari esistenti.
static int gcm_seal_block(const sv_hdr_t *hdr, const uint8_t *data,
                          size_t data_len, uint8_t *blob_out) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int ret = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, K_data, 128);
  if (ret != 0) {
    mbedtls_gcm_free(&ctx);
    return SV_ERR_CRYPTO_FAIL;
  }
  // Nonce = salt(4B) || contatore(8B little-endian)
  // Stesso schema deterministico di gcm_seal(): unicità assoluta garantita.
  memcpy(blob_out, s_nonce_salt, 4);
  uint64_t ctr = s_nonce_ctr++;
  memcpy(blob_out + 4, &ctr, 8);
  ret = mbedtls_gcm_crypt_and_tag(
      &ctx, MBEDTLS_GCM_ENCRYPT, data_len, blob_out, SV_NONCE_LEN,
      (const uint8_t *)hdr, sizeof(sv_hdr_t), data, blob_out + SV_NONCE_LEN,
      SV_TAG_LEN, blob_out + SV_NONCE_LEN + data_len);
  mbedtls_gcm_free(&ctx);
  return (ret == 0) ? SV_OK : SV_ERR_CRYPTO_FAIL;
}

// Dissigillatura GCM per blocchi di byte variabili.
// Speculare a gcm_seal_block(): verifica il tag GCM e decifra il ciphertext.
// Dopo la decifratura, il testo in chiaro è esposto in RAM.
// La finestra di vulnerabilità è limitata ai microsecondi del memcpy
// verso il buffer del chiamante. Senza kernelizzazione, un FreeRTOS
// malevolo potrebbe leggere data_out in questo intervallo.
static int gcm_unseal_block(const sv_hdr_t *hdr, const uint8_t *blob,
                            size_t data_len, uint8_t *data_out) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int ret = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, K_data, 128);
  if (ret != 0) {
    mbedtls_gcm_free(&ctx);
    return SV_ERR_CRYPTO_FAIL;
  }
  ret = mbedtls_gcm_auth_decrypt(&ctx, data_len, blob, SV_NONCE_LEN,
                                 (const uint8_t *)hdr, sizeof(sv_hdr_t),
                                 blob + SV_NONCE_LEN + data_len, SV_TAG_LEN,
                                 blob + SV_NONCE_LEN, data_out);
  mbedtls_gcm_free(&ctx);
  if (ret == MBEDTLS_ERR_GCM_AUTH_FAILED)
    return SV_ERR_AUTH_FAIL;
  return (ret == 0) ? SV_OK : SV_ERR_CRYPTO_FAIL;
}

// Dissigillatura di credenziali cifrate a build-time.
// Speculare a gcm_unseal_block(), ma utilizza sv_cred_hdr_t come AAD per
// garantire la separazione semantica tra credenziali e dati della traccia.
static int gcm_unseal_cred(const sv_cred_hdr_t *hdr, const uint8_t *blob,
                           size_t data_len, uint8_t *data_out) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int ret = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, K_data, 128);
  if (ret != 0) {
    mbedtls_gcm_free(&ctx);
    return SV_ERR_CRYPTO_FAIL; // was SV_ERR_ALLOC_FAIL
  }
  ret = mbedtls_gcm_auth_decrypt(&ctx, data_len, blob, SV_NONCE_LEN,
                                 (const uint8_t *)hdr, sizeof(sv_cred_hdr_t),
                                 blob + SV_NONCE_LEN + data_len, SV_TAG_LEN,
                                 blob + SV_NONCE_LEN, data_out);
  mbedtls_gcm_free(&ctx);
  if (ret == MBEDTLS_ERR_GCM_AUTH_FAILED)
    return SV_ERR_AUTH_FAIL;
  return (ret == 0) ? SV_OK : SV_ERR_CRYPTO_FAIL;
}

// ── Tabella op_code → stringa ─────────────────────────────────
// Usata durante la serializzazione JSON per il campo op_name richiesto
// da il verificatore per rendere le trace leggibili al workflow verifier.
static const char *sv_op_name(sv_op_t op) {
  switch (op) {
  case SV_OP_READ:
    return "READ";
  case SV_OP_EVENT:
    return "EVENT";
  case SV_OP_ADD:
    return "ADD";
  case SV_OP_SUB:
    return "SUB";
  case SV_OP_MUL:
    return "MUL";
  case SV_OP_DIV:
    return "DIV";
  case SV_OP_GT:
    return "GT";
  case SV_OP_LT:
    return "LT";
  case SV_OP_EQ:
    return "EQ";
  case SV_OP_AND:
    return "AND";
  case SV_OP_OR:
    return "OR";
  case SV_OP_NOT:
    return "NOT";
  case SV_OP_CONST:
    return "CONST";
  case SV_OP_CNT:
    return "CNT";
  case SV_OP_WRITE:
    return "WRITE";
  case SV_OP_AVG_N:
    return "AVG_N";
  case SV_OP_INIT:
    return "INIT";
  case SV_OP_ASSIGN:
    return "ASSIGN";
  case SV_OP_SEAL_BYTES: // [L7-BYTES]
    return "SEAL_BYTES";
  case SV_OP_UNSEAL_BYTES: // [L7-BYTES]
    return "UNSEAL_BYTES";
  case SV_OP_BIND:
    return "BIND";
  default:
    return "UNKNOWN";
  }
}

// ── Helper hex-encoding per chain_tag nel JSON ────────────────
static void bytes_to_hex(const uint8_t *src, size_t len, char *dst) {
  for (size_t i = 0; i < len; i++)
    snprintf(dst + i * 2, 3, "%02X", src[i]);
  dst[len * 2] = '\0';
}

// delta_api_us aggiunto come parametro: il tempo interno dell'API
// viene passato da ogni API pubblica e inserito nel payload HMAC.
static int trace_append_dynamic(sv_trace_t *trace, sv_op_t op, sv_id_t out_id,
                                sv_id_t in1, sv_id_t in2, sv_var_id_t var,
                                sv_src_id_t src, uint16_t meta,
                                uint32_t delta_api_us) {
  if (!trace)
    return SV_ERR_TRACE_FULL;

  // Limite strutturale trace entries per prevenire esaurimento heap
  if (trace->count >= SV_MAX_TRACE_ENTRIES) {
    return SV_ERR_TRACE_FULL;
  }

  // Crescita geometrica: raddoppio quando il buffer è pieno.
  if (trace->count >= trace->capacity) {
    size_t new_cap = (trace->capacity == 0) ? 16 : trace->capacity * 2;
    // Floor protection heap: evitare che la trace affami il sistema
    if (esp_get_free_heap_size() <
        SV_HEAP_MIN_FREE + new_cap * sizeof(sv_trace_entry_t)) {
      return SV_ERR_ALLOC_FAIL;
    }
    sv_trace_entry_t *p = (sv_trace_entry_t *)realloc(
        trace->entries, new_cap * sizeof(sv_trace_entry_t));
    if (!p)
      return SV_ERR_ALLOC_FAIL; // [L8-ALLOC] puntatore originale intatto
    trace->entries = p;
    trace->capacity = new_cap;
  }

  // Calcolo delta: microsecondi dall'ultima operazione registrata.
  // La prima entry dopo un sv_trace_clear() ha delta = 0.
  uint64_t now_us = sv_now_us();
  uint32_t delta_us =
      (s_last_op_us == 0) ? 0 : (uint32_t)(now_us - s_last_op_us);
  s_last_op_us = now_us;

  // Payload HMAC a 32 byte fissi (formato stabile per la blockchain).
  // delta_us (4 B) sostituisce tv_sec+tv_nsec (8 B) + 4 B di padding.
  uint8_t payload[32];
  size_t off = 0;
  uint32_t op32 = (uint32_t)op;
  uint16_t pad16 = 0;
  memcpy(payload + off, &op32, 4);
  off += 4;
  memcpy(payload + off, &out_id, 4);
  off += 4;
  memcpy(payload + off, &in1, 4);
  off += 4;
  memcpy(payload + off, &in2, 4);
  off += 4;
  memcpy(payload + off, &var, 2);
  off += 2;
  memcpy(payload + off, &src, 2);
  off += 2;
  memcpy(payload + off, &meta, 2);
  off += 2;
  memcpy(payload + off, &pad16, 2);
  off += 2;
  memcpy(payload + off, &delta_us, 4);
  off += 4;
  // delta_api_us sostituisce il padding finale (pad32): il tempo
  // interno dell'API è ora autenticato dalla blockchain crittografica della
  // trace. Qualsiasi tentativo di falsificare i tempi nel JSON romperà l'HMAC.
  memcpy(payload + off, &delta_api_us, 4);
  off += 4; // totale = 32 B

  // new_tag = HMAC-SHA256(K_trace, prev_tag || payload)
  uint8_t hmac_in[SV_HMAC_LEN + 32];
  memcpy(hmac_in, trace->chain_tag, SV_HMAC_LEN);
  memcpy(hmac_in + SV_HMAC_LEN, payload, 32);
  uint8_t new_tag[SV_HMAC_LEN];
  const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  int ret = mbedtls_md_hmac(md, K_trace, 32, hmac_in, sizeof(hmac_in), new_tag);
  if (ret != 0)
    return SV_ERR_CRYPTO_FAIL;

  sv_trace_entry_t *e = &trace->entries[trace->count++];
  e->op = op;
  e->out_id = out_id;
  e->in1_id = in1;
  e->in2_id = in2;
  e->out_var = var;
  e->meta_src = src;
  e->meta_u16 = meta;
  e->_pad = 0;
  e->delta_us = delta_us;
  e->delta_api_us = delta_api_us; // [R2L6]
  memcpy(e->chain_tag, new_tag, SV_HMAC_LEN);
  memcpy(trace->chain_tag, new_tag, SV_HMAC_LEN);
  return SV_OK;
}

// ── Cifratura + Trace (uso interno) ──────────────────────────
// Salva il var_id originale da sv_init_var prima del memset
// dell'header. Se la variabile era stata inizializzata con un nome simbolico,
// il var_id viene preservato così la lookup per nome continua a funzionare
// per tutta la vita della variabile, indipendentemente da quante operazioni
// vengono eseguite su di essa.
// api_start_us: timestamp di ingresso nell'API pubblica, usato per
//        calcolare delta_api_us = sv_now_us() - api_start_us.
static int seal_and_trace_at(sv_type_t type, sv_var_id_t var, sv_src_id_t src,
                             sv_id_t in1, sv_id_t in2, sv_op_t op,
                             uint16_t meta, const sv_raw_data_t *raw,
                             sv_trace_t *trace, sv_val_t *out,
                             uint64_t api_start_us) {
  char tmp_name[32] = {0};
  strncpy(tmp_name, out->h.name, 31);
  tmp_name[31] = '\0'; // [W5] garanzia null-terminazione
  // Preserva var_id se la variabile è stata inizializzata con init().
  // Le variabili legacy (var_id=0 inizialmente) ricevono il var passato.
  sv_var_id_t preserved_var_id = out->h.var_id;

  memset(&out->h, 0, sizeof(out->h));
  out->h.id = sv_next_id();
  out->h.var_id = (preserved_var_id != 0) ? preserved_var_id : var;
  out->h.src_id = src;
  out->h.type = type;
  // Nessun ts nell'header: il timing è nella trace come delta_us.
  strncpy(out->h.name, tmp_name, 31);
  out->blob_len = SV_BLOB_LEN;
  out->trace_ref = trace;

  int r = gcm_seal(&out->h, raw, out->blob);
  if (r != SV_OK)
    return r;
  // Calcolo delta_api_us: tempo interno dell'API (dalla prima
  // istruzione dell'API pubblica fino a qui, dopo il seal).
  uint32_t d_api = (uint32_t)(sv_now_us() - api_start_us);
  return trace_append_dynamic(trace, op, out->h.id, in1, in2, out->h.var_id,
                              src, meta, d_api);
}

static int seal_and_trace(sv_type_t type, sv_var_id_t var, sv_src_id_t src,
                          sv_id_t in1, sv_id_t in2, sv_op_t op, uint16_t meta,
                          const sv_raw_data_t *raw, sv_trace_t *trace,
                          sv_val_t *out, uint64_t api_start_us) {
  return seal_and_trace_at(type, var, src, in1, in2, op, meta, raw, trace, out,
                           api_start_us);
}

// ── Ciclo di vita Traccia ─────────────────────────────────────
void sv_trace_init(sv_trace_t *t) {
  if (!t)
    return;
  t->entries = NULL;
  t->count = 0;
  t->capacity = 0;
  t->cal_tick_us = 0;
  // Timestamp assoluto della creazione della trace
  t->init_us = sv_now_us();
  // Campi GPS inizializzati a zero; riempiti prima dell'export
  t->gps_lat = 0.0;
  t->gps_lng = 0.0;
  t->gps_sats = 0;
  t->gps_valid = false;
  t->gps_bounds_ok = false; // [HRD-V14]
  t->gps_hdop = 99.99; // [L8-HDOP] valore di default (nessuna informazione)
  t->session_id = s_session_id; // [HRD-V11]
  t->trace_seq = 0;             // [HRD-V11]
  t->flash_count = 0;
  t->use_flash = false;
  memset(t->chain_tag, 0, SV_HMAC_LEN);
}

void sv_trace_free(sv_trace_t *t) {
  if (t && t->entries)
    free(t->entries);
  if (t) {
    t->entries = NULL;
    t->count = 0;
    t->capacity = 0;
  }
}

// sv_trace_clear azzera anche s_last_op_us: la prima entry del nuovo
// batch avrà delta=0 (marcatore di inizio batch), non un delta spurio
// che comprende il tempo speso durante l'esportazione/trasmissione.
void sv_trace_clear(sv_trace_t *t) {
  if (t) {
    t->count = 0;
    // Reset timestamp testa del nuovo batch
    t->init_us = sv_now_us();
    t->trace_seq++; // [HRD-V11]
    t->flash_count = 0;
    memset(t->chain_tag, 0, SV_HMAC_LEN);
  }
  s_last_op_us = 0; // [L4-2] reset inter-op timer all'inizio di ogni batch
}

int sv_trace_count(const sv_trace_t *t) { return t ? (int)t->count : 0; }

// ── Persistenza asincrona su LittleFS ──────────────
// Inizializza il filesystem e prepara il file di trace.
void sv_trace_flash_init(sv_trace_t *t) {
  if (!t)
    return;
  t->use_flash = false;
#ifdef GPS_HARDWARE
  if (LittleFS.begin(true)) {
    t->use_flash = true;
    // Rimuove eventuali trace precedenti non esportate
    if (LittleFS.exists("/sv_trace.bin")) {
      LittleFS.remove("/sv_trace.bin");
    }
    Serial.println("[L6-FLASH] LittleFS inizializzato per persistenza trace.");
  } else {
    Serial.println("[L6-FLASH] Errore montaggio LittleFS!");
  }
#endif
}

// Flush condizionale delle entry dalla RAM alla Flash.
// Deve essere chiamato solo in contesti sicuri (es. yield) per non
// perturbare i delta temporali critici.
//
// Il blocco di flush dalla RAM alla Flash costituisce
// un'unità temporale atomica ai fini della verifica formale (revisione — §2).
// Durante il trasferimento non vi è possibilità di interferenza da processi
// esterni: le coroutine AceRoutine sono cooperative, quindi nessun altro
// codice utente può interrompere il flush a metà. il verificatore deve considerare
// l'intero blocco di flush come un'unica unità temporale di esecuzione
// nel grafo di verifica.
void sv_trace_flush_to_flash(sv_trace_t *t) {
#ifdef GPS_HARDWARE
  if (!t || !t->use_flash || t->count == 0)
    return;

  // Soglia di buffer per minimizzare scritture su flash (es. 32 entry)
  if (t->count < 32)
    return;

  File f = LittleFS.open("/sv_trace.bin", FILE_APPEND);
  if (!f)
    return;

  size_t written =
      f.write((uint8_t *)t->entries, t->count * sizeof(sv_trace_entry_t));
  f.close();

  if (written == t->count * sizeof(sv_trace_entry_t)) {
    t->flash_count += t->count;
    // Reset buffer RAM: manteniamo capacity ma azzeriamo count
    t->count = 0;
  }
#endif
}

// ── sv_init_var ───────────────────────────────────────────────
// Rimosso il campo ts dall'header: nessun clock_gettime() qui.
// var_id è passato esplicitamente a register_name per il lookup inverso.
sv_val_t sv_init_var(sv_type_t type, const char *name, sv_trace_t *trace_ref) {
  uint64_t api_t0 = sv_now_us(); // [R2L6] inizio misurazione interna API
  sv_val_t result;
  memset(&result, 0, sizeof(result));
  if (!name || !trace_ref)
    return result;

  if (is_name_registered(name)) {
    Serial.printf("[sv_init_var] ERRORE: '%s' gia' registrato\n", name);
    return result; // id==0 segnala errore al chiamante
  }

  // Protezione da DoS esaurimento heap
  if (s_registry_count >= SV_MAX_VARS) {
    Serial.printf(
        "[sv_init_var] ERRORE: [HRD-V15] Limite variabili raggiunto (%d)\n",
        SV_MAX_VARS);
    return result; // id==0 segnala errore al chiamante
  }

  result.h.id = sv_next_id();
  result.h.var_id = (sv_var_id_t)(result.h.id & 0xFFFF);
  result.h.type = type;
  // Nessun ts in h: il timing è nella trace come delta_us.
  strncpy(result.h.name, name, 31);
  result.blob_len = SV_BLOB_LEN;
  result.trace_ref = trace_ref;

  // Propagazione errore malloc da register_name().
  // Se l'allocazione del nodo di registry fallisce, la variabile non può
  // essere tracciata dal verifier (lookup_var_name restituirebbe "?").
  // Restituire una variabile con id=0 segnala l'errore al chiamante.
  if (!register_name(name, result.h.var_id)) {
    Serial.printf("[sv_init_var] ERRORE: allocazione fallita per '%s'\n", name);
    memset(&result, 0, sizeof(result));
    return result; // id==0 segnala errore al chiamante
  }
  s_registry_count++; // [HRD-V15]

  sv_raw_data_t zero;
  zero.u_val = 0;
  gcm_seal(&result.h, &zero, result.blob);
  // Calcolo delta_api_us per INIT
  uint32_t d_api = (uint32_t)(sv_now_us() - api_t0);
  trace_append_dynamic(trace_ref, SV_OP_INIT, result.h.id, 0, 0,
                       result.h.var_id, 0, 0, d_api);
  return result;
}

// ── assign — assegnamento esplicito ──────────────────────────
// Rimosso ts dall'header: nessun sv_now().
int assign(sv_val_t *var, int32_t value) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  if (!var || !var->trace_ref)
    return SV_ERR_CRYPTO_FAIL;
  char saved_name[32];
  strncpy(saved_name, var->h.name, 31);
  saved_name[31] = '\0'; // [W5] garanzia null-terminazione
  sv_var_id_t saved_vid = var->h.var_id;

  memset(&var->h, 0, sizeof(var->h));
  var->h.id = sv_next_id();
  var->h.var_id = saved_vid;
  var->h.type = SV_T_I32;
  strncpy(var->h.name, saved_name, 31);
  var->blob_len = SV_BLOB_LEN;

  sv_raw_data_t raw;
  raw.i_val = value;
  int r = gcm_seal(&var->h, &raw, var->blob);
  if (r != SV_OK)
    return r;
  uint32_t d_api = (uint32_t)(sv_now_us() - api_t0);
  return trace_append_dynamic(var->trace_ref, SV_OP_ASSIGN, var->h.id, 0, 0,
                              var->h.var_id, 0, 0, d_api);
}

int assign_f(sv_val_t *var, float value) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  if (!var || !var->trace_ref)
    return SV_ERR_CRYPTO_FAIL;
  char saved_name[32];
  strncpy(saved_name, var->h.name, 31);
  saved_name[31] = '\0'; // [W5] garanzia null-terminazione
  sv_var_id_t saved_vid = var->h.var_id;

  memset(&var->h, 0, sizeof(var->h));
  var->h.id = sv_next_id();
  var->h.var_id = saved_vid;
  var->h.type = SV_T_F32;
  strncpy(var->h.name, saved_name, 31);
  var->blob_len = SV_BLOB_LEN;

  sv_raw_data_t raw;
  raw.f_val = value;
  int r = gcm_seal(&var->h, &raw, var->blob);
  if (r != SV_OK)
    return r;
  uint32_t d_api = (uint32_t)(sv_now_us() - api_t0);
  return trace_append_dynamic(var->trace_ref, SV_OP_ASSIGN, var->h.id, 0, 0,
                              var->h.var_id, 0, 0, d_api);
}

// ── sv_calibrate ───────────────────────────────────────
// Misura il tempo medio di esecuzione dell'API più onerosa del sistema
// (sv_add: 2× unseal AES-GCM + operazione + seal AES-GCM + HMAC chain).
// Questo "quanto di tempo" viene usato dal server di il verificatore per rilevare
// ritardi anomali: se delta_us >> cal_tick_us*fattore, l'esecuzione è sospetta.
//
// IMPORTANTE — Idempotenza: questa funzione è chiamabile più volte (es. nel
// benchmark e all'avvio). Per questo NON usa sv_init_var(): quel percorso
// registrerebbe "_cal_a/b/c" nel registry globale dei nomi, e alla seconda
// chiamata is_name_registered() bloccherebbe la creazione, restituendo un
// sv_val_t vuoto (id=0). Tutti gli sv_add() successivi fallirebbero per
// autenticazione GCM e s_cal_tick_us risulterebbe corrotto a ~0, invalidando
// la verifica temporale di il verificatore per tutti i JSON successivi.
// La soluzione è costruire direttamente le sv_val_t interne con ID riservati
// (0xFFFA/B/C) che non passano per il registry e non entrano nella trace reale.
//
// Su hardware reale il jitter da interrupt UART GPS (115200 baud),
// tick FreeRTOS e ISR Wi-Fi può sovrastimare il cal_tick_us. Per minimizzarlo
// eleviamo la priorità del task al massimo durante la misurazione.
// NOTA: noInterrupts() NON è utilizzabile perché sull'ESP32-S3 l'acceleratore
// hardware AES-GCM richiede interrupt attivi — disabilitarli causa abort().
// L'averaging su n_samples compensa il jitter residuo.
uint32_t sv_calibrate(uint16_t n_samples) {
  if (n_samples == 0)
    n_samples = 8;

  // Crea una traccia temporanea dedicata alla calibrazione per non
  // inquinare g_trace con le operazioni di misura.
  sv_trace_t cal_trace;
  sv_trace_init(&cal_trace);

  // Costruisce le variabili di calibrazione bypassando sv_init_var() e il
  // registry globale: ID fissi 0xFFFA/B/C (riservati, non usati nell'app),
  // sigillatura diretta con valore 1.0f. Questo rende la funzione idempotente.
  sv_raw_data_t one;
  one.f_val = 1.0f;
  sv_val_t ca, cb, cc;
  memset(&ca, 0, sizeof(ca));
  memset(&cb, 0, sizeof(cb));
  memset(&cc, 0, sizeof(cc));

  ca.h.id = 0xFFFA;
  ca.h.var_id = 0xFFFA;
  ca.h.type = SV_T_F32;
  strncpy(ca.h.name, "_cal_a", 31);
  ca.blob_len = SV_BLOB_LEN;
  ca.trace_ref = &cal_trace;
  gcm_seal(&ca.h, &one, ca.blob);

  cb.h.id = 0xFFFB;
  cb.h.var_id = 0xFFFB;
  cb.h.type = SV_T_F32;
  strncpy(cb.h.name, "_cal_b", 31);
  cb.blob_len = SV_BLOB_LEN;
  cb.trace_ref = &cal_trace;
  gcm_seal(&cb.h, &one, cb.blob);

  cc.h.id = 0xFFFC;
  cc.h.var_id = 0xFFFC;
  cc.h.type = SV_T_F32;
  strncpy(cc.h.name, "_cal_c", 31);
  cc.blob_len = SV_BLOB_LEN;
  cc.trace_ref = &cal_trace;

  // Reset del timer inter-op per non contaminare la prima misura.
  s_last_op_us = 0;

  // Rimossa la manipolazione di priorità FreeRTOS
  // (vTaskPrioritySet). Sull'ESP32-S3 l'hardware AES-GCM e l'averaging su
  // n_samples=8 ammortizzano a sufficienza le preemption senza OS lock.

  uint64_t t0 = sv_now_us();
  for (uint16_t i = 0; i < n_samples; i++) {
    sv_add(&ca, &cb, 0, &cc);
  }
  uint64_t t1 = sv_now_us();

  sv_trace_free(&cal_trace);

  s_cal_tick_us = (uint32_t)((t1 - t0) / n_samples);
  g_trace.cal_tick_us = s_cal_tick_us;

  // Reset del timer: il primo delta della traccia reale parte da zero.
  s_last_op_us = 0;

  return s_cal_tick_us;
}

// ── ASYNC ISR: Bottone su GPIO4 ───────────────────────────────
#define BTN_GPIO 4

// us_isr sostituisce struct timespec ts_isr: stessa base temporale
// di esp_timer_get_time(), compatibile con il calcolo di delta_us.
typedef struct {
  uint32_t us_isr; // timestamp µs al momento dell'interrupt
  uint8_t press;
} sv_evt_t;

// Sostituzione di QueueHandle_t con un ring buffer C puro
// volatile
//
// La rimozione di FreeRTOS (R3L6) elimina un vettore di attacco
// critico: con un RTOS, un task malevolo poteva registrare una callback
// ISR propria sullo stesso GPIO, intercettando gli eventi prima del kernel.
// Il ring-buffer volatile C puro è accessibile solo dall'ISR registrata
// dal kernel (isr_btn_p4) e dal polling in user-space (sv_poll_button_P4).
// LIMITAZIONE RESIDUA: senza kernelizzazione, il codice utente potrebbe
// chiamare attachInterrupt() direttamente, sovrascrivendo la nostra ISR.
// La kernelizzazione risolverebbe anche questo (gestione interrupt nel kernel).
#define SV_EVT_RING_SIZE 16
static volatile sv_evt_t s_evt_ring[SV_EVT_RING_SIZE];
static volatile uint8_t s_evt_head = 0;
static volatile uint8_t s_evt_tail = 0;

static volatile uint32_t s_evt_dropped = 0;
static volatile uint8_t s_evt_overflow = 0;
static volatile uint32_t s_last_isr_us = 0;
static const uint32_t BTN_DEBOUNCE_US = 30000;
static bool s_btn_isr_attached = false;

static void IRAM_ATTR isr_btn_p4() {
  uint32_t now = (uint32_t)micros();
  if ((uint32_t)(now - s_last_isr_us) < BTN_DEBOUNCE_US)
    return;
  s_last_isr_us = now;
  uint8_t next_head = (s_evt_head + 1) % SV_EVT_RING_SIZE;
  if (next_head == s_evt_tail) {
    s_evt_dropped++;
    s_evt_overflow = 1;
    return;
  }
  // esp_timer_get_time() invece di clock_gettime(CLOCK_REALTIME):
  // stesso contatore usato ovunque nel kernel per coerenza del delta_us.
  s_evt_ring[s_evt_head].us_isr = (uint32_t)esp_timer_get_time();
  s_evt_ring[s_evt_head].press = 1;
  s_evt_head = next_head;
}

uint32_t sv_evt_dropped_count(void) { return (uint32_t)s_evt_dropped; }

// ── sv_init ───────────────────────────────────────────────────
// Rimossa settimeofday(): non usiamo più CLOCK_REALTIME.
// sv_calibrate() chiamata qui prima di qualsiasi altra operazione.
int sv_init(void) {
  s_id_cnt = 0;
  s_last_op_us = 0;
  s_cal_tick_us = 0;
  // Inizializza salt nonce con 4 byte casuali hardware.
  // Il salt è fisso per l'intera sessione: differenzia i nonce GCM
  // prodotti da sessioni diverse (diversi boot dello stesso device).
  uint32_t rnd_salt = esp_random();
  memcpy(s_nonce_salt, &rnd_salt, 4);
  s_session_id = esp_random(); // [HRD-V11] id di sessione per anti-replay
  s_nonce_ctr = 0;
  pinMode(12, OUTPUT);
  digitalWrite(12, LOW);
  return SV_OK;
}

// ── Sensor Reads ──────────────────────────────────────────────
int sv_read_temp_P3(sv_var_id_t var, sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  sv_raw_data_t raw;
  raw.f_val = 20.0f + (float)(esp_random() % 1001) / 100.0f;
  sv_trace_t *tr = out->trace_ref ? out->trace_ref : &g_trace;
  return seal_and_trace(SV_T_F32, var, 0x0003, 0, 0, SV_OP_READ, 0, &raw, tr,
                        out, api_t0);
}

int sv_avg_lastN_temp_P3(uint16_t N, sv_var_id_t var, sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  if (N == 0)
    return SV_ERR_SENSOR_FAIL;
  float sum = 0.0f;
  for (uint16_t i = 0; i < N; i++)
    sum += 20.0f + (float)(esp_random() % 1001) / 100.0f;
  sv_raw_data_t raw;
  raw.f_val = sum / (float)N;
  sv_trace_t *tr = out->trace_ref ? out->trace_ref : &g_trace;
  return seal_and_trace(SV_T_F32, var, 0x0003, 0, 0, SV_OP_AVG_N, N, &raw, tr,
                        out, api_t0);
}

// ── Async Button ──────────────────────────────────────────────
int sv_bind_button_P4(void) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  pinMode(BTN_GPIO, INPUT_PULLUP);
  s_evt_head = 0;
  s_evt_tail = 0;
  s_evt_dropped = 0;
  s_evt_overflow = 0;
  s_last_isr_us = 0;
  if (s_btn_isr_attached)
    detachInterrupt(digitalPinToInterrupt(BTN_GPIO));
  attachInterrupt(digitalPinToInterrupt(BTN_GPIO), isr_btn_p4, FALLING);
  s_btn_isr_attached = true;
  uint32_t d_api = (uint32_t)(sv_now_us() - api_t0);
  trace_append_dynamic(&g_trace, SV_OP_BIND, 0, 0, 0, 0, 0x0004, 0, d_api);
  return SV_OK;
}

int sv_poll_button_P4(sv_var_id_t var, sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  if (s_evt_overflow) {
    s_evt_overflow = 0;
    if (s_evt_head == s_evt_tail)
      return SV_ERR_QUEUE_FULL;
  }
  if (s_evt_head == s_evt_tail)
    return SV_ERR_NO_EVENT;
  // Copia manuale campo-per-campo: il C++ non consente
  // copy-construct implicito da volatile struct (errore: binding volatile ref).
  sv_evt_t e;
  e.us_isr = s_evt_ring[s_evt_tail].us_isr;
  e.press = s_evt_ring[s_evt_tail].press;
  s_evt_tail = (s_evt_tail + 1) % SV_EVT_RING_SIZE;
  sv_raw_data_t raw;
  raw.u_val = e.press ? 1u : 0u;
  sv_trace_t *tr = out->trace_ref ? out->trace_ref : &g_trace;
  // Per gli eventi ISR usiamo il timestamp del momento dell'interrupt
  // per calcolare il delta corretto rispetto all'ultima operazione kernel.
  // Salviamo temporaneamente s_last_op_us per non alterare il delta.
  uint64_t prev_last = s_last_op_us;
  s_last_op_us = (uint64_t)e.us_isr; // il "prev" per questo delta è l'ISR
  int r = seal_and_trace_at(SV_T_BOOL, var, 0x0004, 0, 0, SV_OP_EVENT, 1, &raw,
                            tr, out, api_t0);
  if (r != SV_OK) {
    s_last_op_us = prev_last;
  }
  return r;
}

// ── Operazioni Aritmetiche ────────────────────────────────────
int sv_add(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
           sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6] inizio misurazione interna API
  if (a->h.type != b->h.type)
    return SV_ERR_TYPE_MISMATCH;
  sv_trace_t *tr = a->trace_ref ? a->trace_ref : &g_trace;
  sv_raw_data_t ra, rb, rc;
  int r;
  if ((r = sv_unseal(a, &ra)) != SV_OK)
    return r;
  if ((r = sv_unseal(b, &rb)) != SV_OK)
    return r;
  if (a->h.type == SV_T_I32)
    rc.i_val = ra.i_val + rb.i_val;
  else
    rc.f_val = ra.f_val + rb.f_val;
  return seal_and_trace(a->h.type, var, 0, a->h.id, b->h.id, SV_OP_ADD, 0, &rc,
                        tr, out, api_t0);
}

int sv_sub(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
           sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  if (a->h.type != b->h.type)
    return SV_ERR_TYPE_MISMATCH;
  sv_trace_t *tr = a->trace_ref ? a->trace_ref : &g_trace;
  sv_raw_data_t ra, rb, rc;
  int r;
  if ((r = sv_unseal(a, &ra)) != SV_OK)
    return r;
  if ((r = sv_unseal(b, &rb)) != SV_OK)
    return r;
  if (a->h.type == SV_T_I32)
    rc.i_val = ra.i_val - rb.i_val;
  else
    rc.f_val = ra.f_val - rb.f_val;
  return seal_and_trace(a->h.type, var, 0, a->h.id, b->h.id, SV_OP_SUB, 0, &rc,
                        tr, out, api_t0);
}

int sv_mul(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
           sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  if (a->h.type != b->h.type)
    return SV_ERR_TYPE_MISMATCH;
  sv_trace_t *tr = a->trace_ref ? a->trace_ref : &g_trace;
  sv_raw_data_t ra, rb, rc;
  int r;
  if ((r = sv_unseal(a, &ra)) != SV_OK)
    return r;
  if ((r = sv_unseal(b, &rb)) != SV_OK)
    return r;
  if (a->h.type == SV_T_I32)
    rc.i_val = ra.i_val * rb.i_val;
  else
    rc.f_val = ra.f_val * rb.f_val;
  return seal_and_trace(a->h.type, var, 0, a->h.id, b->h.id, SV_OP_MUL, 0, &rc,
                        tr, out, api_t0);
}

int sv_div(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
           sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  if (a->h.type != b->h.type)
    return SV_ERR_TYPE_MISMATCH;
  sv_trace_t *tr = a->trace_ref ? a->trace_ref : &g_trace;
  sv_raw_data_t ra, rb, rc;
  int r;
  if ((r = sv_unseal(a, &ra)) != SV_OK)
    return r;
  if ((r = sv_unseal(b, &rb)) != SV_OK)
    return r;
  if (a->h.type == SV_T_I32) {
    if (!rb.i_val)
      return SV_ERR_CRYPTO_FAIL;
    rc.i_val = ra.i_val / rb.i_val;
  } else {
    // Controllo divisione per zero tramite bit-pattern IEEE 754
    // per evitare warning -Wfloat-equal. 0x7FFFFFFF maschera il sign bit:
    // u_val == 0x00000000 (+0.0f) o 0x80000000 (-0.0f) → divisore nullo.
    if ((rb.u_val & 0x7FFFFFFF) == 0)
      return SV_ERR_CRYPTO_FAIL;
    rc.f_val = ra.f_val / rb.f_val;
  }
  return seal_and_trace(a->h.type, var, 0, a->h.id, b->h.id, SV_OP_DIV, 0, &rc,
                        tr, out, api_t0);
}

static int sv_cmp(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
                  sv_op_t op, sv_bool_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  if (a->h.type != b->h.type)
    return SV_ERR_TYPE_MISMATCH;
  sv_trace_t *tr = a->trace_ref ? a->trace_ref : &g_trace;
  sv_raw_data_t ra, rb, rc;
  int r;
  if ((r = sv_unseal(a, &ra)) != SV_OK)
    return r;
  if ((r = sv_unseal(b, &rb)) != SV_OK)
    return r;
  bool res = false;
  if (a->h.type == SV_T_I32) {
    if (op == SV_OP_GT)
      res = (ra.i_val > rb.i_val);
    else if (op == SV_OP_LT)
      res = (ra.i_val < rb.i_val);
    else
      res = (ra.i_val == rb.i_val);
  } else {
    if (op == SV_OP_GT)
      res = (ra.f_val > rb.f_val);
    else if (op == SV_OP_LT)
      res = (ra.f_val < rb.f_val);
    else
      // Confronto bit-esatto tramite union u_val: evita -Wfloat-equal.
      // Per variabili sealed AES-GCM, il valore è un pattern di 4 byte
      // esatti; l'uguaglianza bit-a-bit è la semantica corretta.
      res = (ra.u_val == rb.u_val);
  }
  rc.u_val = res ? 1u : 0u;
  return seal_and_trace(SV_T_BOOL, var, 0, a->h.id, b->h.id, op, 0, &rc, tr,
                        &out->v, api_t0);
}
int sv_gt(const sv_val_t *a, const sv_val_t *b, sv_var_id_t v, sv_bool_t *o) {
  return sv_cmp(a, b, v, SV_OP_GT, o);
}
int sv_lt(const sv_val_t *a, const sv_val_t *b, sv_var_id_t v, sv_bool_t *o) {
  return sv_cmp(a, b, v, SV_OP_LT, o);
}
int sv_eq(const sv_val_t *a, const sv_val_t *b, sv_var_id_t v, sv_bool_t *o) {
  return sv_cmp(a, b, v, SV_OP_EQ, o);
}

int sv_const_i32(int32_t k, sv_var_id_t var, sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  sv_raw_data_t raw;
  raw.i_val = k;
  sv_trace_t *tr = out->trace_ref ? out->trace_ref : &g_trace;
  return seal_and_trace(SV_T_I32, var, 0, 0, 0, SV_OP_CONST,
                        (uint16_t)(k & 0xFFFF), &raw, tr, out, api_t0);
}
int sv_const_f32(float k, sv_var_id_t var, sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  sv_raw_data_t raw;
  raw.f_val = k;
  sv_trace_t *tr = out->trace_ref ? out->trace_ref : &g_trace;
  return seal_and_trace(SV_T_F32, var, 0, 0, 0, SV_OP_CONST,
                        (uint16_t)(raw.u_val >> 16), &raw, tr, out, api_t0);
}
int sv_inc(const sv_val_t *c, sv_var_id_t var, sv_val_t *out) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  sv_trace_t *tr = c->trace_ref ? c->trace_ref : &g_trace;
  sv_raw_data_t raw;
  int r = sv_unseal(c, &raw);
  if (r)
    return r;
  if (c->h.type == SV_T_I32)
    raw.i_val++;
  else
    raw.f_val += 1.f;
  return seal_and_trace(c->h.type, var, 0, c->h.id, 0, SV_OP_CNT, 0, &raw, tr,
                        out, api_t0);
}

int sv_write_fan_P12(const sv_bool_t *on) {
  uint64_t api_t0 = sv_now_us(); // [R2L6]
  sv_raw_data_t raw;
  int r = sv_unseal(&on->v, &raw);
  if (r != SV_OK)
    return r;
  digitalWrite(12, raw.u_val ? HIGH : LOW);
  sv_trace_t *tr = on->v.trace_ref ? on->v.trace_ref : &g_trace;
  sv_id_t wid = sv_next_id();
  uint32_t d_api = (uint32_t)(sv_now_us() - api_t0);
  return trace_append_dynamic(tr, SV_OP_WRITE, wid, on->v.h.id, 0, 0, 0x000C, 0,
                              d_api);
}

// ── Export Raw (diagnostica / benchmark interno) ──────────────
int sv_trace_export(sv_trace_t *t, uint8_t *buf, size_t cap, size_t *out_len) {
  if (!t)
    return SV_ERR_TRACE_FULL;
  size_t need = t->count * sizeof(sv_trace_entry_t);
  if (need > cap) {
    *out_len = 0;
    return SV_ERR_TRACE_FULL;
  }
  memcpy(buf, t->entries, need);
  *out_len = need;
  return SV_OK;
}

// ── sv_trace_export_json ───────────────────────────────
// Serializzazione JSON secondo il "Protocollo Stefano-Ennio"
// (nome ufficiale del formato di trace, revisione — 05.05.2026).
// Nessuna cifratura aggiuntiva on-device: la sicurezza del trasporto è
// garantita da TLS (HTTPS Wi-Fi M5Stack), come concordato a revisione.
//
// NOTA: questa è l'unica API del sistema il cui tempo di
// esecuzione NON è costante. La durata scala linearmente O(n) con il
// numero di entry nella trace. Tutte le altre API devono avere delta_api_us
// costante per categoria (verifica Riccardo, email 11.05.2026).
// Il tempo di questa API NON deve essere incluso nella
// verifica temporale da parte del verifier di il verificatore: è puro overhead
// di serializzazione estraneo al flusso di esecuzione del kernel
// (direttiva il verificatore, email 13.05.2026).
//
// Prospettiva futura (revisione — §9): il verificatore della trace
// non deve risiedere su un server Java centralizzato ma essere sviluppato
// come Smart Contract (es. Ethereum/Solidity) affinché la validazione
// avvenga in modo distribuito sui nodi della blockchain. Il costo gas
// è la criticità principale: per mitigarlo, il dispositivo può inviare
// un JSON sintetizzato (vedi sv_trace_export_summary / )
// anziché la cronologia completa.
//
// Formato JSON condiviso con il verificatore per il workflow verifier:
// {
//   "sv_api_version": 8,
//   "device_id": "ESP32_WOKWI" | "ATOM_GPS_V2",
//   "cal_tick_us": 1234,      ← quanto di riferimento per verifica temporale
//   "init_us": 123456789,     ← timestamp assoluto testa trace
//   "gps": {                  ← dati GPS (Atomic GPS Base v2.0)
//     "lat": 43.1381, "lng": 13.0684, "sats": 7, "valid": true,
//     "hdop": 1.20             ← precisione posizionamento
//   },
//   "count": N,
//   "entries": [
//     {
//       "seq": 0,
//       "op": 70,
//       "op_name": "INIT",    ← nome leggibile per il parser di il verificatore
//       "out_id": "00000001", ← ID runtime output (per HMAC chain)
//       "in1_id": "00000000", ← ID runtime in1 (data lineage)
//       "in2_id": "00000000", ← ID runtime in2 (data lineage)
//       "var_id": 1,          ← "ide" stabile di il verificatore per data flow
//       "var_name": "temperatura", ← nome simbolico (dal registry)
//       "delta_us": 0,        ← µs dall'operazione precedente
//       "delta_api_us": 123,  ← µs interni all'API (costante per cat.)
//       "chain_tag": "AABB..."
//     }, ...
//   ],
//   "final_tag": "AABB..."   ← commit MAC del batch
// }
int sv_trace_export_json(const sv_trace_t *trace, char **json_out,
                         size_t *json_len) {
  size_t total_count = trace ? trace->count : 0;
#ifdef GPS_HARDWARE
  if (trace && trace->use_flash)
    total_count += trace->flash_count;
#endif

  if (!trace || total_count == 0) {
    *json_out = NULL;
    *json_len = 0;
    return SV_ERR_NO_EVENT;
  }

  // [REVIEW FIX C1] Buffer header aumentato da 256 a 512 per
  // accogliere i nuovi campi anti-replay (V11) e diagnostici (V15).
  // +20 B/entry per delta_api_us
  size_t max_sz = 512 + total_count * 340 + 32;
  // Floor protection heap
  if (esp_get_free_heap_size() < SV_HEAP_MIN_FREE + max_sz) {
    return SV_ERR_ALLOC_FAIL;
  }
  char *json = (char *)malloc(max_sz);
  if (!json)
    return SV_ERR_ALLOC_FAIL; // [L8-ALLOC] malloc buffer JSON fallita

  // Tag finale dal running state, che copre anche le entry già su Flash
  char final_tag_hex[SV_HMAC_LEN * 2 + 1];
  bytes_to_hex(trace->chain_tag, SV_HMAC_LEN, final_tag_hex);

  size_t pos = 0;
  int n_header = snprintf(
      json + pos, max_sz - pos,
      "{\"sv_api_version\":%d,"
#ifdef GPS_HARDWARE
      "\"device_id\":\"ATOM_GPS_V2\","
#else
      "\"device_id\":\"ESP32_WOKWI\","
#endif
      "\"cal_tick_us\":%lu,"
      "\"init_us\":%llu,"
      "\"session_id\":%lu,"
      "\"trace_seq\":%lu,"
      "\"free_heap\":%u,"
      "\"gps\":{\"lat\":%.6f,\"lng\":%.6f,\"sats\":%lu,\"valid\":%s,"
      "\"hdop\":%.2f,\"bounds_ok\":%s},"
      "\"count\":%zu,"
      "\"entries\":[",
      SV_API_VERSION, (unsigned long)trace->cal_tick_us,
      (unsigned long long)trace->init_us, (unsigned long)trace->session_id,
      (unsigned long)trace->trace_seq, (unsigned int)esp_get_free_heap_size(),
      trace->gps_lat, trace->gps_lng, (unsigned long)trace->gps_sats,
      trace->gps_valid ? "true" : "false", trace->gps_hdop,
      trace->gps_bounds_ok ? "true" : "false", total_count);
  if (n_header > 0 && (size_t)n_header < max_sz - pos) {
    pos += n_header;
  }

  size_t global_seq = 0;

// Macro helper per formattare una singola entry, usata sia per la flash che per
// la RAM
#define FORMAT_ENTRY(e_ptr)                                                    \
  do {                                                                         \
    char etag[SV_HMAC_LEN * 2 + 1];                                            \
    bytes_to_hex((e_ptr)->chain_tag, SV_HMAC_LEN, etag);                       \
    const char *vname = lookup_var_name((e_ptr)->out_var);                     \
    char entry[360];                                                           \
    snprintf(entry, sizeof(entry),                                             \
             "%s{"                                                             \
             "\"seq\":%zu,"                                                    \
             "\"op\":%d,"                                                      \
             "\"op_name\":\"%s\","                                             \
             "\"out_id\":\"%08lX\","                                           \
             "\"in1_id\":\"%08lX\","                                           \
             "\"in2_id\":\"%08lX\","                                           \
             "\"var_id\":%u,"                                                  \
             "\"var_name\":\"%s\","                                            \
             "\"delta_us\":%lu,"                                               \
             "\"delta_api_us\":%lu,"                                           \
             "\"chain_tag\":\"%s\""                                            \
             "}",                                                              \
             (global_seq > 0) ? "," : "", global_seq, (int)(e_ptr)->op,        \
             sv_op_name((e_ptr)->op), (unsigned long)(e_ptr)->out_id,          \
             (unsigned long)(e_ptr)->in1_id, (unsigned long)(e_ptr)->in2_id,   \
             (unsigned)(e_ptr)->out_var, vname,                                \
             (unsigned long)(e_ptr)->delta_us,                                 \
             (unsigned long)(e_ptr)->delta_api_us, etag);                      \
    size_t elen = strlen(entry);                                               \
    if (pos + elen + 64 < max_sz) {                                            \
      memcpy(json + pos, entry, elen);                                         \
      pos += elen;                                                             \
    }                                                                          \
    global_seq++;                                                              \
  } while (0)

#ifdef GPS_HARDWARE
  if (trace->use_flash && trace->flash_count > 0) {
    File f = LittleFS.open("/sv_trace.bin", FILE_READ);
    if (f) {
      sv_trace_entry_t fe;
      while (f.read((uint8_t *)&fe, sizeof(sv_trace_entry_t)) ==
                 sizeof(sv_trace_entry_t) &&
             pos < max_sz - 128) {
        FORMAT_ENTRY(&fe);
      }
      f.close();
    }
  }
#endif

  for (size_t i = 0; i < trace->count && pos < max_sz - 128; i++) {
    const sv_trace_entry_t *e = &trace->entries[i];
    FORMAT_ENTRY(e);
  }

#undef FORMAT_ENTRY

  if (pos + 40 < max_sz) {
    int n_footer = snprintf(json + pos, max_sz - pos, "],\"final_tag\":\"%s\"}",
                            final_tag_hex);
    if (n_footer > 0 && (size_t)n_footer < max_sz - pos) {
      pos += n_footer;
    }
  }
  json[pos] = '\0';

  *json_out = json;
  *json_len = pos;
  return SV_OK;
}

// Pre-processing lato microcontrollore (revisione — §10).
// Invece di inviare la cronologia completa al verificatore on-chain,
// il dispositivo sintetizza i dati in un formato compatto a complessità
// lineare, riducendo drasticamente il costo gas dello Smart Contract.
//
// total_api_calls = trace->count della sessione corrente (batch),
// NON un contatore cumulativo lifetime. Nel contesto blockchain, ogni
// invio riguarda una singola sessione di esecuzione. Il valore viene
// resettato da sv_trace_clear() ad ogni inizio batch.
//
// Questo formato è progettato per essere consumabile da uno
// Smart Contract con costo gas O(n) dove n = numero di opcode distinti
// (tipicamente <20), non O(m) dove m = numero di entry nella trace.
int sv_trace_export_summary(const sv_trace_t *trace, char **json_out,
                            size_t *json_len) {
  size_t total_count = trace ? trace->count : 0;
#ifdef GPS_HARDWARE
  if (trace && trace->use_flash)
    total_count += trace->flash_count;
#endif

  if (!trace || total_count == 0) {
    *json_out = NULL;
    *json_len = 0;
    return SV_ERR_NO_EVENT;
  }

  size_t counts[100];
  memset(counts, 0, sizeof(counts));

#ifdef GPS_HARDWARE
  if (trace->use_flash && trace->flash_count > 0) {
    File f = LittleFS.open("/sv_trace.bin", FILE_READ);
    if (f) {
      sv_trace_entry_t fe;
      while (f.read((uint8_t *)&fe, sizeof(sv_trace_entry_t)) ==
             sizeof(sv_trace_entry_t)) {
        if (fe.op < 100) {
          counts[fe.op]++;
        }
      }
      f.close();
    }
  }
#endif

  for (size_t i = 0; i < trace->count; i++) {
    int op =
        (int)trace->entries[i].op; // [W2] evita narrowing sv_op_t → uint8_t
    if (op >= 0 && op < 100) {
      counts[op]++;
    }
  }

  // NOTA: max_sz = 1024 è sufficiente per l'istogramma compatto,
  // non necessita dell'incremento 256->512 come sv_trace_export_json().
  size_t max_sz = 1024;
  char *json = (char *)malloc(max_sz);
  if (!json)
    return SV_ERR_ALLOC_FAIL; // [L8-ALLOC] malloc buffer summary fallita

  char final_tag_hex[SV_HMAC_LEN * 2 + 1];
  bytes_to_hex(trace->chain_tag, SV_HMAC_LEN, final_tag_hex);

  size_t pos = 0;
  int n_header = snprintf(json + pos, max_sz - pos,
                          "{\"sv_api_version\":%d,"
#ifdef GPS_HARDWARE
                          "\"device_id\":\"ATOM_GPS_V2\","
#else
                          "\"device_id\":\"ESP32_WOKWI\","
#endif
                          "\"total_api_calls\":%zu,"
                          "\"api_histogram\":{",
                          SV_API_VERSION, total_count);
  if (n_header > 0 && (size_t)n_header < max_sz - pos) {
    pos += n_header;
  }

  bool first = true;
  for (int op = 0; op < 100; op++) {
    if (counts[op] > 0) {
      const char *name = sv_op_name((sv_op_t)op);
      int n_op;
      if (strcmp(name, "UNKNOWN") == 0) {
        char op_num_str[16];
        snprintf(op_num_str, sizeof(op_num_str), "OP_%d", op);
        n_op = snprintf(json + pos, max_sz - pos, "%s\"%s\":%zu",
                        first ? "" : ",", op_num_str, counts[op]);
      } else {
        n_op = snprintf(json + pos, max_sz - pos, "%s\"%s\":%zu",
                        first ? "" : ",", name, counts[op]);
      }
      if (n_op > 0 && (size_t)n_op < max_sz - pos) {
        pos += n_op;
      }
      first = false;
    }
  }

  int n_footer = snprintf(json + pos, max_sz - pos,
                          "},\"cal_tick_us\":%lu,\"final_tag\":\"%s\"}",
                          (unsigned long)trace->cal_tick_us, final_tag_hex);
  if (n_footer > 0 && (size_t)n_footer < max_sz - pos) {
    pos += n_footer;
  }

  json[pos] = '\0';
  *json_out = json;
  *json_len = pos;
  return SV_OK;
}

// ── sv_seal_bytes — Sigillatura blocco di byte variabile ───
// Il blob è allocato con malloc(): il chiamante DEVE
// invocare sv_block_free() dopo l'uso per evitare memory leak.
// data_len è registrato nella trace come meta_u16 (max 65535 byte,
// ma effettivamente limitato da SV_BLOCK_MAX_LEN = 256 per sicurezza heap).
int sv_seal_bytes(const void *data, size_t len, const char *name,
                  sv_var_id_t var, sv_trace_t *trace, sv_block_t *out) {
  uint64_t api_t0 = sv_now_us();
  if (!data || !out || !trace || len == 0 || len > SV_BLOCK_MAX_LEN)
    return SV_ERR_CRYPTO_FAIL;

  memset(&out->h, 0, sizeof(out->h));
  out->h.id = sv_next_id();
  out->h.var_id = var;
  out->h.type = SV_T_BYTES;
  if (name)
    strncpy(out->h.name, name, 31);
  out->data_len = len;
  out->blob_len = SV_NONCE_LEN + len + SV_TAG_LEN;
  // Floor protection heap prima della malloc del blob
  if (esp_get_free_heap_size() < SV_HEAP_MIN_FREE + out->blob_len) {
    return SV_ERR_ALLOC_FAIL;
  }
  out->blob = (uint8_t *)malloc(out->blob_len);
  if (!out->blob)
    return SV_ERR_ALLOC_FAIL; // [L8-ALLOC] malloc blob fallita (heap esaurito)
  out->trace_ref = trace;

  int r = gcm_seal_block(&out->h, (const uint8_t *)data, len, out->blob);
  if (r != SV_OK) {
    free(out->blob);
    out->blob = NULL;
    return r;
  }

  uint32_t d_api = (uint32_t)(sv_now_us() - api_t0);
  return trace_append_dynamic(trace, SV_OP_SEAL_BYTES, out->h.id, 0, 0, var, 0,
                              (uint16_t)(len & 0xFFFF), d_api);
}

// ── sv_unseal_bytes — Dissigillatura blocco di byte variabile ──
// Verifica l'integrità GCM e decifra il ciphertext nel buffer del chiamante.
// len DEVE corrispondere esattamente a sealed->data_len.
int sv_unseal_bytes(const sv_block_t *sealed, void *out_data, size_t len) {
  uint64_t api_t0 = sv_now_us();
  if (!sealed || !sealed->blob || !out_data || len != sealed->data_len)
    return SV_ERR_CRYPTO_FAIL;

  int r = gcm_unseal_block(&sealed->h, sealed->blob, len, (uint8_t *)out_data);
  if (r != SV_OK)
    return r;

  uint32_t d_api = (uint32_t)(sv_now_us() - api_t0);
  sv_trace_t *tr = sealed->trace_ref ? sealed->trace_ref : &g_trace;
  return trace_append_dynamic(tr, SV_OP_UNSEAL_BYTES, sealed->h.id, 0, 0,
                              sealed->h.var_id, 0, (uint16_t)(len & 0xFFFF),
                              d_api);
}

// ── sv_block_free — Liberazione blob ────────
// Libera il blob heap-allocated e azzera il puntatore.
// Azzera il contenuto prima di free() per non lasciare dati crittografici
// nella zona di heap liberata (defense in depth).
// Sicuro da chiamare più volte sullo stesso sv_block_t (idempotente).
void sv_block_free(sv_block_t *b) {
  if (b && b->blob) {
    memset(b->blob, 0, b->blob_len);
    free(b->blob);
    b->blob = NULL;
    b->blob_len = 0;
    b->data_len = 0;
  }
}

// Decifra una credenziale protetta da AES-128-GCM a build-time.
// La decifrazione avviene nello stack e i dati in chiaro devono essere
// azzerati subito dopo l'uso con memset().
int sv_cred_unseal(const uint8_t *blob, size_t plain_len, const char *cred_id,
                   char *out_plain, size_t out_cap) {
  if (!blob || !cred_id || !out_plain || out_cap < plain_len + 1)
    return SV_ERR_CRYPTO_FAIL;

  sv_cred_hdr_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.api_version = SV_API_VERSION;
  strncpy(hdr.cred_id, cred_id, sizeof(hdr.cred_id));

  // Floor protection heap
  if (esp_get_free_heap_size() < SV_HEAP_MIN_FREE + plain_len + 1) {
    return SV_ERR_ALLOC_FAIL;
  }
  uint8_t *temp_out = (uint8_t *)malloc(plain_len + 1);
  if (!temp_out)
    return SV_ERR_ALLOC_FAIL; // [L8-ALLOC]

  int r = gcm_unseal_cred(&hdr, blob, plain_len, temp_out);
  if (r == SV_OK) {
    temp_out[plain_len] = '\0';
    memcpy(out_plain, temp_out, plain_len + 1);
  }

  // Zeroise e libera memoria temporanea heap per sicurezza
  memset(temp_out, 0, plain_len + 1);
  free(temp_out);

  return r;
}

// ── GPS — Atomic GPS Base v2.0 ────────────────────────
#ifdef GPS_HARDWARE

static void gps_init(void) {
  GPSSerial.begin(GPS_BAUD, SERIAL_8N1, GPS_RX_PIN, GPS_TX_PIN);
  Serial.printf("[GPS] UART1 inizializzata (ATGM336H @ %lu bps)\n",
                (unsigned long)GPS_BAUD);
}

// Validazione range e NaN (IEEE 754) delle coordinate GPS.
// Impedisce l'iniezione di coordinate corrotte o malevole (es. NaN) che
// supererebbero il JSON parser del server (causando crash o data pollution).
// L'ordine è critico: isnan() DEVE precedere i confronti (<, >) poiché
// qualsiasi operazione relazionale su NaN restituisce false.
static bool sv_gps_validate(double lat, double lng) {
  if (isnan(lat) || isnan(lng))
    return false;
  if (lat < -90.0 || lat > 90.0)
    return false;
  if (lng < -180.0 || lng > 180.0)
    return false;
  return true;
}

static void gps_update(void) {
  while (GPSSerial.available() > 0) {
    s_gps.encode(GPSSerial.read());
  }
}

static void gps_fill_trace(sv_trace_t *t) {
  if (!t)
    return;
  // Drena il buffer UART prima di leggere s_gps: garantisce
  // che i frame NMEA più recenti siano processati da TinyGPSPlus a prescindere
  // da quando è stata effettuata l'ultima chiamata esplicita a gps_update().
  gps_update();
  t->gps_valid = s_gps.location.isValid();
  // Le coordinate vengono salvate SEMPRE, senza condizionale
  // su isValid(). TinyGPSPlus mantiene le ultime coordinate parsate anche da
  // frame NMEA con status 'V' (void / last-known position): in quel caso
  // s_gps.location.lat/lng() restituisce la stima più recente del modulo,
  // mentre isValid() == false segnala al verifier che il fix non è ancora
  // confermato con status 'A'. Questa è la ragione per cui il display
  // mostrava 43.13941 mentre il JSON riportava 0.0: il display leggeva
  // s_gps direttamente, il JSON perdeva i dati a causa dello zero-forzato.
  t->gps_lat = s_gps.location.lat();
  t->gps_lng = s_gps.location.lng();
  t->gps_bounds_ok = sv_gps_validate(t->gps_lat, t->gps_lng); // [HRD-V14]
  t->gps_sats = s_gps.satellites.value();
  // HDOP dalla sentenza $GPGSA del modulo ATGM336H.
  // TinyGPSPlus hdop.value() restituisce centesimi (es. 120 = HDOP 1.20),
  // quindi dividiamo per 100.0 per ottenere il valore reale.
  t->gps_hdop =
      s_gps.hdop.isValid() ? (double)s_gps.hdop.value() / 100.0 : 99.99;
}

#else // Simulazione (Wokwi / esp32dev)

static void gps_init(void) {
  Serial.println(F("[GPS] Simulazione Wokwi — GPS non disponibile"));
}
static void gps_update(void) { /* noop su Wokwi */ }
static void gps_fill_trace(sv_trace_t *t) {
  if (!t)
    return;
  t->gps_valid = false;
  t->gps_lat = 43.1381;                                       // Camerino, lat
  t->gps_lng = 13.0684;                                       // Camerino, lng
  t->gps_bounds_ok = sv_gps_validate(t->gps_lat, t->gps_lng); // [HRD-V14]
  t->gps_sats = 0;
  t->gps_hdop = 99.99; // [L8-HDOP] simulazione: nessun dato HDOP
}

#endif // GPS_HARDWARE

// ── Istanza della dispatch table — export table del kernel ────
// Questo è il punto di esportazione formale del kernel:
// l'equivalente della export directory di una DLL Windows o della
// symbol table di una shared library ELF. Il codice applicativo (Section 3)
// importa questo oggetto e chiama le API esclusivamente attraverso di esso.
//
// La dichiarazione const garantisce che il codice applicativo non possa
// sovrascrivere i puntatori (attacco di tipo "vtable hijacking"):
// su sistemi con MPU/MMU questa struct vivrebbe in una pagina di memoria
// con permessi rx (read + execute) per il codice utente, non rw.
//
// Nota: i simboli sv_xxx() referenziati qui sotto sono "interni alla DLL"
// (static linkage, non exported nel senso DLL): in un sistema con separazione
// kernel/utente reale, il codice applicativo non potrebbe linkarli
// direttamente. Solo sv_kernel è il simbolo esportato visibile all'esterno.
const sv_syscall_table_t sv_kernel = {
    .f_init = sv_init,
    .f_calibrate = sv_calibrate,
    .f_registry_clear = sv_registry_clear,
    .f_init_var = sv_init_var,
    .f_assign = assign,
    .f_assign_f = assign_f,
    .f_trace_init = sv_trace_init,
    .f_trace_free = sv_trace_free,
    .f_trace_clear = sv_trace_clear,
    .f_trace_count = sv_trace_count,
    .f_trace_flash_init = sv_trace_flash_init,
    .f_trace_flush_to_flash = sv_trace_flush_to_flash,
    .f_read_temp_P3 = sv_read_temp_P3,
    // API GPS rimosse interamente dal kernel (email
    // il verificatore 13.05.2026). L'acquisizione GPS avviene ora in
    // user-space tramite f_assign_f() su variabili sv_val_t standard.
    // API vettoriali rimosse: il batching usa array
    // nativi di sv_val_t nell'Application Layer.
    .f_avg_lastN_temp_P3 = sv_avg_lastN_temp_P3,
    .f_bind_button_P4 = sv_bind_button_P4,
    .f_poll_button_P4 = sv_poll_button_P4,
    .f_evt_dropped_count = sv_evt_dropped_count,
    .f_write_fan_P12 = sv_write_fan_P12,
    .f_add = sv_add,
    .f_sub = sv_sub,
    .f_mul = sv_mul,
    .f_div = sv_div,
    .f_gt = sv_gt,
    .f_lt = sv_lt,
    .f_eq = sv_eq,
    .f_const_i32 = sv_const_i32,
    .f_const_f32 = sv_const_f32,
    .f_inc = sv_inc,
    .f_trace_export = sv_trace_export,
    .f_trace_export_json = sv_trace_export_json,
    // Nuove API per blocchi di byte
    .f_seal_bytes = sv_seal_bytes,
    .f_unseal_bytes = sv_unseal_bytes,
    .f_block_free = sv_block_free,
    .f_cred_unseal = sv_cred_unseal,
    // Pre-processing trace per blockchain
    .f_trace_export_summary = sv_trace_export_summary,
    .f_gps_init = gps_init, // [X4]
    .f_gps_update = gps_update,
    .f_gps_fill_trace = gps_fill_trace,
};


// ── Modello di chiamata in Section 3 ─────────────────────────
// Questo blocco rappresenta il CODICE UTENTE (user-space).
// In un sistema con separazione kernel/utente reale, tutto ciò che segue
// non avrebbe visibilità sui simboli sv_xxx(): potrebbe accedere al kernel
// esclusivamente tramite sv_kernel (la dispatch table importata come DLL).
//
// In questa simulazione Wokwi/ESP32 (single-binary, no MMU completa) la
// separazione è per convenzione. I punti di ingresso principali — setup()
// e loop() — chiamano già attraverso sv_kernel per dimostrare il meccanismo.
// Tutte le funzioni helper in Section 3 (run_benchmarks, demo_pipeline_avgN,
// demo_async_button_window, task_poll_button, ecc.) chiamano il kernel
// esclusivamente attraverso sv_kernel.f_xxx(), coerentemente con il modello
// dispatch table / DLL import descritto dal il verificatore.
//
// L'unica eccezione documentata è g_trace: è una variabile globale del kernel
// il cui indirizzo è noto all'applicazione (come un "handle" del kernel).
// In un sistema reale sarebbe un opaque handle (intero) restituito da f_init().

// Ridirezione del macro init() attraverso la dispatch table:
// il codice applicativo non chiama sv_init_var() direttamente ma passa
// per sv_kernel.f_init_var(), esattamente come farebbe attraverso la PLT.
#undef init
#define init(type, name, trace_ref) sv_kernel.f_init_var(type, name, trace_ref)

#define VAR_TEMP1 0x0001
#define VAR_TEMP2 0x0002
#define VAR_SUM 0x0003
#define VAR_THR 0x0004
#define VAR_COND 0x0005
#define VAR_CNT 0x0006
#define VAR_ONE 0x0007
#define VAR_AVG 0x0008
#define VAR_BTN 0x0100
#define N_BENCH 10

static uint8_t s_export_buf[128 * sizeof(sv_trace_entry_t)];
static inline int64_t us_now_app(void) { return esp_timer_get_time(); }

struct Stats {
  int32_t min_us = INT32_MAX, max_us = 0;
  int64_t sum_us = 0;
  int errors = 0, count = 0;
  void record(int64_t t0, int64_t t1, int ret) {
    int32_t dt = (int32_t)(t1 - t0);
    if (dt < min_us)
      min_us = dt;
    if (dt > max_us)
      max_us = dt;
    sum_us += dt;
    if (ret != SV_OK)
      errors++;
    count++;
  }
  int32_t avg() const { return count ? (int32_t)(sum_us / count) : 0; }
};

static void sep() {
  Serial.println(F("  "
                   "───────────────────────────────────────────────────────────"
                   "───────────"));
}

static void print_banner() {
  Serial.println();
  Serial.println(F("╔══════════════════════════════════════════════════════════"
                   "══════════════╗"));
#ifdef GPS_HARDWARE
  Serial.println(F("║  SV-API Benchmark — AtomS3 GPS v2.0  (Lezione 8 — "
                   "05.06.2026)          ║"));
#else
  Serial.println(F("║  SV-API Benchmark — ESP32/Wokwi  (Lezione 8 — "
                   "05.06.2026)              ║"));
#endif
  Serial.println(F("║  AES-128-GCM sealed values  .  NTRIP Umbria RTK  .  "
                   "L8-CRED (cifr.)    ║"));
  Serial.println(F("║  Protocollo Stefano-Ennio JSON  .  verifier Emanuel  .  "
                   "API v8         ║"));
  Serial.println(F("╚══════════════════════════════════════════════════════════"
                   "══════════════╝"));
  Serial.println();
}

static void print_row(const char *name, int32_t avg_us, int32_t mn, int32_t mx,
                      const char *est, int errors) {
  char row[160];
  snprintf(row, sizeof(row), "  %-36s %7ld us  %7ld us  %7ld us   %-14s  %s",
           name, (long)avg_us, (long)mn, (long)mx, est,
           (errors == 0) ? "OK" : "ERR!");
  Serial.println(row);
}

static void run_benchmarks(void) {
  INT a = init(SV_T_F32, "bm_a", &g_trace);
  INT b = init(SV_T_F32, "bm_b", &g_trace);
  INT out = init(SV_T_F32, "bm_out", &g_trace);
  sv_bool_t bout;
  bout.v = init(SV_T_BOOL, "bm_cond", &g_trace);

  int r;
  int64_t t0, t1;
  Stats st;

  Serial.println(F("==========================================================="
                   "================"));
#ifdef GPS_HARDWARE
  Serial.printf("  MICRO-BENCHMARK  (N=%d per API, AtomS3 hardware)\n",
                N_BENCH);
#else
  Serial.printf(
      "  MICRO-BENCHMARK  (N=%d per API, Wokwi software simulation)\n",
      N_BENCH);
#endif
  Serial.printf("  Calibrazione: cal_tick_us = %lu us (riferimento sv_add)\n",
                (unsigned long)g_trace.cal_tick_us);
  Serial.println(F("==========================================================="
                   "================"));
  Serial.println(F("  API                                      avg        min  "
                   "      max   proposta      ok?"));
  sep();

  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    sv_kernel.f_trace_clear(&g_trace);
    t0 = us_now_app();
    r = sv_kernel.f_read_temp_P3(VAR_TEMP1, &a);
    t1 = us_now_app();
    st.record(t0, t1, r);
  }
  print_row("sv_read_temp_P3", st.avg(), st.min_us, st.max_us, "0.5-2.0 ms",
            st.errors);
  // Drain UART GPS durante i benchmark per evitare overflow
  // del buffer HardwareSerial (256 B) e non perdere frame NMEA con fix 'A'.
  sv_kernel.f_gps_update();
  yield();

  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    sv_kernel.f_trace_clear(&g_trace);
    t0 = us_now_app();
    r = sv_kernel.f_avg_lastN_temp_P3(10, VAR_AVG, &a);
    t1 = us_now_app();
    st.record(t0, t1, r);
  }
  print_row("sv_avg_lastN_temp_P3(10)", st.avg(), st.min_us, st.max_us,
            "see note", st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    sv_kernel.f_trace_clear(&g_trace);
    t0 = us_now_app();
    r = sv_kernel.f_const_f32(25.0f, VAR_THR, &b);
    t1 = us_now_app();
    st.record(t0, t1, r);
  }
  print_row("sv_const_f32", st.avg(), st.min_us, st.max_us, "0.1-1.0 ms",
            st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  sv_kernel.f_read_temp_P3(VAR_TEMP1, &a);
  sv_kernel.f_read_temp_P3(VAR_TEMP2, &b);
  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    sv_kernel.f_trace_clear(&g_trace);
    t0 = us_now_app();
    r = sv_kernel.f_add(&a, &b, VAR_SUM, &out);
    t1 = us_now_app();
    st.record(t0, t1, r);
  }
  print_row("sv_add (2×dec+add+seal)", st.avg(), st.min_us, st.max_us,
            "0.3-1.2 ms", st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  sv_kernel.f_const_f32(25.0f, VAR_THR, &b);
  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    sv_kernel.f_trace_clear(&g_trace);
    t0 = us_now_app();
    r = sv_kernel.f_gt(&a, &b, VAR_COND, &bout);
    t1 = us_now_app();
    st.record(t0, t1, r);
  }
  print_row("sv_gt (2×dec+cmp+seal)", st.avg(), st.min_us, st.max_us,
            "0.3-1.0 ms", st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    sv_kernel.f_trace_clear(&g_trace);
    t0 = us_now_app();
    r = sv_kernel.f_write_fan_P12(&bout);
    t1 = us_now_app();
    st.record(t0, t1, r);
  }
  print_row("sv_write_fan_P12", st.avg(), st.min_us, st.max_us, "0.1-0.5 ms",
            st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  // Benchmark export raw
  sv_kernel.f_trace_clear(&g_trace);
  sv_kernel.f_read_temp_P3(VAR_TEMP1, &a);
  sv_kernel.f_const_f32(25.0f, VAR_THR, &b);
  sv_kernel.f_gt(&a, &b, VAR_COND, &bout);
  sv_kernel.f_add(&a, &b, VAR_SUM, &out);
  sv_kernel.f_write_fan_P12(&bout);
  int n_entries = sv_kernel.f_trace_count(&g_trace);
  size_t exp_len = 0;
  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    t0 = us_now_app();
    r = sv_kernel.f_trace_export(&g_trace, s_export_buf, sizeof(s_export_buf),
                                 &exp_len);
    t1 = us_now_app();
    st.record(t0, t1, r);
  }
  print_row("sv_trace_export (raw binary)", st.avg(), st.min_us, st.max_us,
            "0.5-2.0 ms", st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  // Benchmark JSON export (formato per server il verificatore, trasmissione
  // HTTPS)
  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    char *jstr = NULL;
    size_t jlen = 0;
    t0 = us_now_app();
    r = sv_kernel.f_trace_export_json(&g_trace, &jstr, &jlen);
    t1 = us_now_app();
    st.record(t0, t1, r);
    if (jstr)
      free(jstr);
  }
  print_row("sv_trace_export_json (HTTPS)", st.avg(), st.min_us, st.max_us,
            "JSON+ready", st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  // Benchmark init + assign.
  // Il benchmark ora usa interamente la dispatch table:
  // f_init_var → f_const_i32 → f_assign. Nessun accesso diretto a funzioni
  // kernel-interne (gcm_seal). Ogni iterazione registra un nome "bench_tmp"
  // che viene trovato nel registry alle iterazioni successive (hit O(n)
  // trascurabile su registry piccolo, non influenza la misura di assign).
  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    sv_trace_t tmp;
    sv_kernel.f_trace_init(&tmp);
    // Usa sv_kernel.f_const_i32 (dispatch table) per creare una
    // variabile sealed valida, anziché chiamare gcm_seal() (kernel-interna)
    // direttamente dall'application layer. f_const_i32 sigilla il valore 0
    // con AES-GCM, poi f_assign sovrascrive con il nuovo valore 42:
    // la catena completa passa interamente attraverso la dispatch table.
    char bname[16];
    snprintf(bname, sizeof(bname), "bench_tmp%d", i);
    sv_val_t tv = sv_kernel.f_init_var(SV_T_I32, bname, &tmp);
    sv_kernel.f_const_i32(0, tv.h.var_id, &tv);
    t0 = us_now_app();
    sv_kernel.f_assign(&tv, 42);
    t1 = us_now_app();
    st.record(t0, t1, (tv.h.id != 0) ? SV_OK : SV_ERR_CRYPTO_FAIL);
    sv_kernel.f_trace_free(&tmp);
  }
  print_row("init + assign (2×GCM+HMAC)", st.avg(), st.min_us, st.max_us,
            "2×seal+trace", st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  // Benchmark sv_calibrate — eseguita una sola volta (label "boot
  // once"). Non ha senso misurarla in loop: è progettata per girare una volta
  // all'avvio. Grazie a è ora idempotente (variabili interne con ID
  // riservati 0xFFFA/B/C, bypass del registry), ma eseguirla N_BENCH volte di
  // fila moltiplica inutilmente il costo: ogni chiamata fa n_samples veri
  // sv_add con AES-GCM software, ~0.7 ms l'uno su Wokwi. Prima del fix, le
  // iterazioni 2-N fallivano silenziosamente (bug registry) e quindi erano
  // quasi istantanee — comportamento corretto per caso. Questa singola chiamata
  // con n_samples=8 misura il costo reale E aggiorna s_cal_tick_us al valore
  // definitivo usato nei JSON del live mode.
  st = Stats{};
  {
    t0 = us_now_app();
    uint32_t c = sv_kernel.f_calibrate(8);
    t1 = us_now_app();
    st.record(t0, t1, SV_OK);
    (void)c;
  }
  print_row("sv_calibrate (8×sv_add avg)", st.avg(), st.min_us, st.max_us,
            "boot once", st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  // Benchmark decifrazione credenziale GCM build-time
  st = Stats{};
  for (int i = 0; i < N_BENCH; i++) {
    char test_out[16];
    t0 = us_now_app();
    r = sv_kernel.f_cred_unseal(BLOB_WIFI_PASS, CRED_WIFI_PASS_LEN,
                                AAD_WIFI_PASS, test_out, sizeof(test_out));
    t1 = us_now_app();
    st.record(t0, t1, r);
  }
  print_row("sv_cred_unseal (1×GCM unseal)", st.avg(), st.min_us, st.max_us,
            "0.1-0.3 ms", st.errors);
  sv_kernel.f_gps_update(); // [R3L5-GPS-BENCH] drain UART buffer
  yield();

  sep();
  Serial.println(F("  MEMORY FOOTPRINT"));
  sep();
  Serial.printf(
      "  sizeof(sv_hdr_t)          = %zu B  (era 52 B con timespec)\n",
      sizeof(sv_hdr_t));
  Serial.printf("  sizeof(sv_val_t)          = %zu B\n", sizeof(sv_val_t));
  Serial.printf(
      "  sizeof(sv_trace_entry_t)  = %zu B  (era 64 B con timespec)\n",
      sizeof(sv_trace_entry_t));
  Serial.printf("  g_trace heap (cap=%zu)     = %zu B\n", g_trace.capacity,
                g_trace.capacity * sizeof(sv_trace_entry_t));
  Serial.printf("  raw export batch          = %d entries -> %zu B\n",
                n_entries, exp_len);
  Serial.printf("  cal_tick_us (riferimento) = %lu us\n",
                (unsigned long)g_trace.cal_tick_us);
  Serial.println();
}

static void demo_gps_secure_vector(void) {
  Serial.println(F("==========================================================="
                   "================"));
  Serial.println(F("  GPS SECURE BATCH DEMO  (Application Layer Polling)"));
  Serial.println(
      F("  Batching R3L6: array nativo sv_val_t, acquisizione esplicita"));
  sep();
  sv_kernel.f_trace_clear(&g_trace);

  const int N = 3; // campioni GPS (lat+lng) da acquisire

  sv_val_t batch_lat[N];
  sv_val_t batch_lng[N];

  // Le variabili contenitore vengono inizializzate FUORI dal ciclo per non
  // saturare il registry con nomi duplicati ad ogni iterazione.
  for (int i = 0; i < N; i++) {
    char name_lat[16], name_lng[16];
    snprintf(name_lat, sizeof(name_lat), "batch_lat_%d", i);
    snprintf(name_lng, sizeof(name_lng), "batch_lng_%d", i);
    batch_lat[i] = sv_kernel.f_init_var(SV_T_F32, name_lat, &g_trace);
    batch_lng[i] = sv_kernel.f_init_var(SV_T_F32, name_lng, &g_trace);
  }

  // ── Fase 1: ACQUISIZIONE ─────────────────────────────────────────────────
  int64_t t_acq0 = us_now_app();
  for (int i = 0; i < N; i++) {
    // Il GPS è interrogato dal codice utente (non sicuro).
    // TinyGPSPlus decodifica, poi f_assign_f sigilla il dato float in una
    // variabile sv_val_t. L'opcode è SV_OP_ASSIGN, non un "fake-sicuro"
    // READ_GPS.
#ifdef GPS_HARDWARE
    // In un sistema reale ci sarebbe un yield() e poi un
    // while(!s_gps.encode(Serial1.read()))
    sv_kernel.f_gps_update(); // Svuota buffer UART
    float raw_lat = (float)s_gps.location.lat();
    float raw_lng = (float)s_gps.location.lng();
#else
    float raw_lat = 43.1381f + (i * 0.0001f);
    float raw_lng = 13.0684f + (i * 0.0001f);
#endif

    sv_kernel.f_assign_f(&batch_lat[i], raw_lat);
    sv_kernel.f_assign_f(&batch_lng[i], raw_lng);
    sv_kernel.f_trace_flush_to_flash(
        &g_trace); // [L6-FLASH] [R3L6-OVERHEAD] Flush asincrono
  }
  int64_t t_acq1 = us_now_app();

  // ── Fase 2: ELABORAZIONE ─────────────────────────────────────────────────
  INT sum_lat = sv_kernel.f_init_var(SV_T_F32, "gps_lat_sum", &g_trace);
  INT sum_lng = sv_kernel.f_init_var(SV_T_F32, "gps_lng_sum", &g_trace);

  sv_kernel.f_assign_f(&sum_lat, 0.0f);
  sv_kernel.f_assign_f(&sum_lng, 0.0f);

  int64_t t_elab0 = us_now_app();
  for (int i = 0; i < N; i++) {
    sv_kernel.f_add(&sum_lat, &batch_lat[i], VAR_SUM, &sum_lat);
    sv_kernel.f_add(&sum_lng, &batch_lng[i], VAR_SUM, &sum_lng);
  }
  int64_t t_elab1 = us_now_app();

  int64_t us_acq = t_acq1 - t_acq0;
  int64_t us_elab = t_elab1 - t_elab0;

  Serial.printf("  Trace entries        : %d\n",
                sv_kernel.f_trace_count(&g_trace));
  Serial.printf("  Fase acquisizione    : %lld us (%.3f ms)  [%d f_assign]\n",
                us_acq, us_acq / 1000.0, N * 2);
  Serial.printf("  Fase elaborazione    : %lld us (%.3f ms)  [%d sv_add]\n",
                us_elab, us_elab / 1000.0, N * 2);

  // Rimossa l'analisi economica di sv_vec_put.
  Serial.println(
      F("  [R3L6-CLEANUP-VEC] Nota: il batching ora usa array nativi."));
  Serial.println(F(
      "  Costo: ogni assegnazione (f_assign) esegue un seal AES-GCM intero,"));
  Serial.println(
      F("  esponendo il reale carico crittografico invece di un HMAC nudo."));
  Serial.println();
}

static void demo_pipeline_avgN(void) {
  Serial.println(F("==========================================================="
                   "================"));
  Serial.println(F("  PIPELINE DEMO  AVG_N -> CONST -> GT -> WRITE"));
  Serial.println(
      F("  Mostra anche il JSON che verrebbe trasmesso via HTTPS a Emanuel."));
  sep();
  sv_kernel.f_trace_clear(&g_trace);

  INT avg_v = init(SV_T_F32, "pipe_avg", &g_trace);
  INT thr_v = init(SV_T_F32, "pipe_thr", &g_trace);
  sv_bool_t cond_v;
  cond_v.v = init(SV_T_BOOL, "pipe_cond", &g_trace);

  int64_t ts = us_now_app();
  sv_kernel.f_avg_lastN_temp_P3(10, VAR_AVG, &avg_v);
  sv_kernel.f_const_f32(25.0f, VAR_THR, &thr_v);
  sv_kernel.f_gt(&avg_v, &thr_v, VAR_COND, &cond_v);
  sv_kernel.f_write_fan_P12(&cond_v);
  int64_t te = us_now_app();

  Serial.printf("  Pipeline total  : %lld us (%.3f ms)\n", te - ts,
                (te - ts) / 1000.0);
  Serial.printf("  Trace entries   : %d\n", sv_kernel.f_trace_count(&g_trace));
  Serial.printf("  GPIO12 (fan)    : %s\n",
                digitalRead(12) ? "HIGH (ON)" : "LOW (OFF)");

  // Drain aggiuntivo del buffer UART prima di gps_fill_trace():
  // anche se gps_fill_trace() chiama gps_update() internamente, questo drain
  // preventivo garantisce che l'ultimo frame NMEA disponibile sia nel buffer
  // software prima che gps_fill_trace() lo processi. Rilevante soprattutto
  // quando la demo GPS secure vector ha consumato l'ultimo burst di dati UART
  // e il modulo sta per inviare il frame successivo.
  sv_kernel.f_gps_update();
  // Assicurati di popolare i campi GPS nella trace prima dell'export.
  // gps_fill_trace() chiama gps_update() internamente .
  sv_kernel.f_gps_fill_trace(&g_trace);

  // Output della precisione GPS richiesto dal il verificatore (§3).
  // Essenziale per confrontare il sistema a basso costo (~€50) con gli
  // strumenti professionali dei geometri (migliaia di euro).
  Serial.printf("  GPS HDOP        : %.2f  (%s)\n", g_trace.gps_hdop,
                g_trace.gps_hdop < 1.0    ? "ideale"
                : g_trace.gps_hdop < 2.0  ? "eccellente"
                : g_trace.gps_hdop < 5.0  ? "buono"
                : g_trace.gps_hdop < 10.0 ? "moderato"
                                          : "scarso");

  // Stampa la traccia JSON completa come richiesto da il verificatore:
  // la trace intera (non troncata a 200 char) contiene tutti i campi necessari
  // al verifier Python per la verifica del data flow.
  char *jstr = NULL;
  size_t jlen = 0;
  if (sv_kernel.f_trace_export_json(&g_trace, &jstr, &jlen) == SV_OK && jstr) {
    Serial.printf("  JSON size       : %zu bytes\n", jlen);
    Serial.println(F("  JSON completo   :"));
    // Stampa il JSON in blocchi da 128 caratteri per compatibilità con tutti
    // i monitor seriali (alcuni troncano le righe molto lunghe).
    const size_t CHUNK = 128;
    for (size_t off = 0; off < jlen; off += CHUNK) {
      size_t to_print = (jlen - off < CHUNK) ? (jlen - off) : CHUNK;
      Serial.write(jstr + off, to_print);
    }
    Serial.println();
    free(jstr);
  }

  // JSON summary compatto per blockchain
  char *sstr = NULL;
  size_t slen = 0;
  if (sv_kernel.f_trace_export_summary(&g_trace, &sstr, &slen) == SV_OK &&
      sstr) {
    Serial.printf("  Summary size    : %zu bytes\n", slen);
    Serial.println(F("  Summary (blockchain):"));
    Serial.println(sstr);
    free(sstr);
  }
  Serial.println();
}

static void demo_async_button_window(void) {
  Serial.println(F("==========================================================="
                   "================"));
  Serial.println(
      F("  ASYNC DEMO  BUTTON P4  ISR -> ring-buffer -> sv_poll_button_P4"));
  // L'AtomS3 con Atomic GPS Base v2.0 non dispone di un
  // pulsante fisico su GPIO4 (unico pulsante: reset/screen su GPIO41).
  // La demo è architetturale: dimostra il meccanismo ISR -> ring-buffer
  // del kernel senza dipendenze FreeRTOS. Funzionale su Wokwi o con
  // pulsante esterno collegato a GPIO4.
  Serial.println(F("  Demo architetturale ISR/ring-buffer (5s window)."));
  Serial.println(F("  (AtomS3: nessun pulsante fisico su GPIO4)"));
  sep();
  sv_kernel.f_bind_button_P4();
  sv_kernel.f_trace_clear(&g_trace);

  INT ev = init(SV_T_BOOL, "async_btn", &g_trace);
  uint32_t start = millis();
  int got = 0;
  while (millis() - start < 5000) {
    int r = sv_kernel.f_poll_button_P4(VAR_BTN, &ev);
    if (r == SV_OK) {
      got++;
      // Mostra delta_us invece del timestamp assoluto
      uint32_t last_delta =
          (g_trace.count > 0) ? g_trace.entries[g_trace.count - 1].delta_us : 0;
      Serial.printf("  event #%d  delta_us=%lu  trace=%d  dropped=%lu\n", got,
                    (unsigned long)last_delta,
                    sv_kernel.f_trace_count(&g_trace),
                    (unsigned long)sv_kernel.f_evt_dropped_count());
    }
    yield();
  }
  Serial.printf("  Events in 5s: %d  dropped=%lu\n", got,
                (unsigned long)sv_kernel.f_evt_dropped_count());
  Serial.println();
}


// Configurazione client NTRIP per GNSS RTK
// Server primario: Regione Umbria (gpsumbria.regione.umbria.it)
// Più vicino geograficamente (~30 km da Camerino vs ~100 km dall'Abruzzo)
// → migliore precisione RTK (~1-3 cm vs ~10 cm, vedi ).
// Server secondario (Abruzzo) mantenuto come riferimento commentato.
//
// NOTA PER IL TEST COMPLETO CON CONNESSIONE HTTP AL CASTER:
// 1. Registrarsi sul portale GNSS della Regione desiderata.
// 2. Ottenute le credenziali in secrets.h, eseguire encrypt_credentials.py
//    per generare il file secrets_encrypted.h contenente i blob cifrati.
// 3. Decommentare '-DWIFI_ENABLED' in platformio.ini (o abilitarlo in
// sketch.ino)
//    e caricare il firmware.
//
// La precisione della correzione RTK degrada con la distanza
// dal server di riferimento: ~1 cm a 10 km, ~10 cm a 100 km (revisione — §6).
// L'Umbria (Norcia) offre una precisione stimata ~1-3 cm grazie alla
// distanza ridotta (revisione — §3).
#define NTRIP_HOST "gpsumbria.regione.umbria.it"
#define NTRIP_PORT 2101
#define NTRIP_MOUNT "VRS30"
// Server Abruzzo (mantenuto come riferimento, revisione):
// #define NTRIP_HOST "gnss-rtk.regione.abruzzo.it"
// #define NTRIP_PORT 2101
// #define NTRIP_MOUNT "near_MSM"

static void demo_ntrip_rtk(void) {
  Serial.println(F("==========================================================="
                   "================"));
  Serial.println(F("  NTRIP RTK DEMO  — Rendere sicuro un codice insicuro"));
  Serial.println(
      F("  [L7-NTRIP] Pattern: ricezione RTCM -> seal -> unseal -> verifica"));
  Serial.println(F(
      "  [L8-UMBRIA] Server: gpsumbria.regione.umbria.it:2101  Mount: VRS30"));
  sep();

#ifdef WIFI_ENABLED
  // --- Decifrazione credenziali sullo stack ---
  char wifi_ssid[32] = {0};
  char wifi_pass[32] = {0};
  char ntrip_user[32] = {0};
  char ntrip_pass[32] = {0};

  // Decifrazione tramite 4 chiamate GCM unseal (totale ~1 ms)
  int r1 = sv_kernel.f_cred_unseal(BLOB_WIFI_SSID, CRED_WIFI_SSID_LEN,
                                   AAD_WIFI_SSID, wifi_ssid, sizeof(wifi_ssid));
  int r2 = sv_kernel.f_cred_unseal(BLOB_WIFI_PASS, CRED_WIFI_PASS_LEN,
                                   AAD_WIFI_PASS, wifi_pass, sizeof(wifi_pass));
  int r3 =
      sv_kernel.f_cred_unseal(BLOB_NTRIP_USER, CRED_NTRIP_USER_LEN,
                              AAD_NTRIP_USER, ntrip_user, sizeof(ntrip_user));
  int r4 =
      sv_kernel.f_cred_unseal(BLOB_NTRIP_PASS, CRED_NTRIP_PASS_LEN,
                              AAD_NTRIP_PASS, ntrip_pass, sizeof(ntrip_pass));
  if (r1 || r2 || r3 || r4) {
    Serial.println(F("  [L8-CRED] ERRORE: Decifrazione credenziali FALLITA."));
    // Pulizia precauzionale
    memset(wifi_ssid, 0, sizeof(wifi_ssid));
    memset(wifi_pass, 0, sizeof(wifi_pass));
    memset(ntrip_user, 0, sizeof(ntrip_user));
    memset(ntrip_pass, 0, sizeof(ntrip_pass));
    return;
  }

  // Ramo Wi-Fi reale: connessione al caster, ricezione RTCM,
  // sigillatura con f_seal_bytes, verifica con f_unseal_bytes.
  // L'ATGM336H non supporta input RTCM: il demo è
  // architetturale. I dati RTCM vengono sigillati e registrati nella trace,
  // ma la correzione RTK effettiva non è applicabile con questo hardware.
  Serial.printf("  Target SSID: \"%s\"\n", wifi_ssid);
  Serial.printf("  Target PASS: \"%c***%c\" (%d chars)\n", wifi_pass[0],
                wifi_pass[strlen(wifi_pass) - 1], (int)strlen(wifi_pass));

  // [DEBUG] Scansione reti visibili per diagnostica
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(true);
  delay(500);
  Serial.println(F("  [SCAN] Scansione reti Wi-Fi visibili..."));
  int n = WiFi.scanNetworks();
  if (n == 0) {
    Serial.println(F("  [SCAN] Nessuna rete trovata!"));
  } else {
    Serial.printf("  [SCAN] %d reti trovate:\n", n);
    for (int i = 0; i < n; i++) {
      Serial.printf("    %d) \"%s\"  RSSI=%d  Ch=%d  %s\n", i + 1,
                    WiFi.SSID(i).c_str(), WiFi.RSSI(i), WiFi.channel(i),
                    (WiFi.encryptionType(i) == WIFI_AUTH_OPEN) ? "OPEN"
                                                               : "SECURED");
    }
  }
  WiFi.scanDelete();

  // Reset radio completo dopo scan per evitare lock
  WiFi.disconnect(true);
  WiFi.mode(WIFI_OFF);
  delay(500);
  WiFi.mode(WIFI_STA);
  delay(200);

  // Connessione con retry (2 tentativi)
  for (int attempt = 1; attempt <= 2 && WiFi.status() != WL_CONNECTED;
       attempt++) {
    Serial.printf("\n  [CONNECT] Tentativo %d/2...\n", attempt);
    WiFi.begin(wifi_ssid, wifi_pass);
    uint32_t start_connect = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start_connect < 15000) {
      delay(500);
      Serial.printf(".");
    }
    Serial.printf(" status=%d\n", WiFi.status());
    if (WiFi.status() != WL_CONNECTED && attempt < 2) {
      Serial.println(F("  Retry..."));
      WiFi.disconnect(true);
      delay(1000);
    }
  }

  if (WiFi.status() != WL_CONNECTED) {
    Serial.printf("  Connessione Wi-Fi FALLITA. Status=%d\n", WiFi.status());
    Serial.println(F("  Suggerimenti:"));
    Serial.println(F("    - Rete a 2.4 GHz (ESP32-S3 non supporta 5 GHz!)"));
    Serial.println(
        F("    - iPhone: abilita 'Massimizza la compatibilita'' dell'hotspot"));
    Serial.println(F("    - SSID e password esatti (case-sensitive!)"));
    // Zeroizzazione credenziali anche in caso di errore
    memset(wifi_ssid, 0, sizeof(wifi_ssid));
    memset(wifi_pass, 0, sizeof(wifi_pass));
    memset(ntrip_user, 0, sizeof(ntrip_user));
    memset(ntrip_pass, 0, sizeof(ntrip_pass));
    return;
  }
  Serial.printf("  Wi-Fi CONNESSO! IP=%s\n", WiFi.localIP().toString().c_str());
  Serial.println(F("  Wi-Fi connesso. Connessione a Caster NTRIP..."));
  // Stampa esplicita del caster target: essenziale per il debug
  // della connessione RTK e per verificare che si stia usando il server
  // corretto.
  Serial.printf("  [L8-UMBRIA] Caster: %s:%d  Mount: %s\n", NTRIP_HOST,
                NTRIP_PORT, NTRIP_MOUNT);

  int port = NTRIP_PORT;
  if (!s_ntrip_c.reqRaw((char *)NTRIP_HOST, port, (char *)NTRIP_MOUNT,
                        (char *)ntrip_user, (char *)ntrip_pass)) {
    Serial.println(F("  Connessione a Caster NTRIP FALLITA."));
    // Zeroizzazione credenziali anche in caso di errore
    memset(wifi_ssid, 0, sizeof(wifi_ssid));
    memset(wifi_pass, 0, sizeof(wifi_pass));
    memset(ntrip_user, 0, sizeof(ntrip_user));
    memset(ntrip_pass, 0, sizeof(ntrip_pass));
    return;
  }
  Serial.println(F("  Connessione a Caster NTRIP OK. Ricezione dati RTCM3..."));

  // Drain delle righe header HTTP residue dopo "ICY 200 OK".
  // La libreria NTRIPClient::reqRaw() consuma solo la prima riga della
  // risposta ("ICY 200 OK\r\n") ma il caster può inviare header aggiuntivi
  // (Server, Content-Type, ecc.) prima della riga vuota "\r\n" che precede
  // i dati RTCM3 binari. Senza questo drain, il primo byte letto era un
  // carattere ASCII di un header HTTP e non il preamble 0xD3.
  {
    char hdr_line[128];
    uint32_t hdr_timeout = millis();
    while (millis() - hdr_timeout < 5000) {
      if (s_ntrip_c.available()) {
        int hlen = 0;
        while (s_ntrip_c.available() && hlen < (int)sizeof(hdr_line) - 1) {
          char c = (char)s_ntrip_c.WiFiClient::read();
          hdr_line[hlen++] = c;
          if (c == '\n') break;
        }
        hdr_line[hlen] = '\0';
        // Riga vuota ("\r\n" o "\n") = fine header HTTP, i dati RTCM3 seguono
        if (hlen <= 2 && (hdr_line[0] == '\r' || hdr_line[0] == '\n')) break;
      } else {
        delay(10);
      }
    }
  }

  uint8_t rtcm_buf[64];
  size_t rtcm_len = 0;
  uint32_t start_recv = millis();
  while (rtcm_len < sizeof(rtcm_buf) && millis() - start_recv < 5000) {
    if (s_ntrip_c.available()) {
      rtcm_buf[rtcm_len++] = (uint8_t)s_ntrip_c.WiFiClient::read();
    } else {
      yield();
    }
  }

  if (rtcm_len == 0) {
    Serial.println(F("  Nessun dato RTCM ricevuto (timeout)."));
    // Zeroizzazione credenziali
    memset(wifi_ssid, 0, sizeof(wifi_ssid));
    memset(wifi_pass, 0, sizeof(wifi_pass));
    memset(ntrip_user, 0, sizeof(ntrip_user));
    memset(ntrip_pass, 0, sizeof(ntrip_pass));
    return;
  }

  // Validazione semantica RTCM3: preamble 0xD3.
  // Evita l'iniezione di dati arbitrari spacciati per correzioni RTK.
  if (rtcm_buf[0] != 0xD3) {
    Serial.println(F("  [HRD-V14] ERRORE: Preamble RTCM3 non valido (atteso "
                     "0xD3). Dati scartati."));
    memset(wifi_ssid, 0, sizeof(wifi_ssid));
    memset(wifi_pass, 0, sizeof(wifi_pass));
    memset(ntrip_user, 0, sizeof(ntrip_user));
    memset(ntrip_pass, 0, sizeof(ntrip_pass));
    return;
  }

  Serial.printf("  Ricevuti %zu byte di correzione RTCM3 reale.\n", rtcm_len);

  sv_kernel.f_trace_clear(&g_trace);
  sv_block_t sealed_rtcm;
  memset(&sealed_rtcm, 0, sizeof(sealed_rtcm));

  int64_t t0 = us_now_app();
  int r = sv_kernel.f_seal_bytes(rtcm_buf, rtcm_len, "ntrip_rtcm", 0x2001,
                                 &g_trace, &sealed_rtcm);
  int64_t t1 = us_now_app();
  Serial.printf("  seal_bytes(%zu B) : %s  %lld us\n", rtcm_len,
                (r == SV_OK) ? "OK" : "ERR", t1 - t0);

  uint8_t recovered[64];
  t0 = us_now_app();
  r = sv_kernel.f_unseal_bytes(&sealed_rtcm, recovered, rtcm_len);
  t1 = us_now_app();
  bool match = (memcmp(rtcm_buf, recovered, rtcm_len) == 0);
  Serial.printf("  unseal_bytes     : %s  %lld us  integrity=%s\n",
                (r == SV_OK) ? "OK" : "ERR", t1 - t0,
                match ? "VERIFIED" : "CORRUPTED!");

  Serial.printf("  Trace entries    : %d\n", sv_kernel.f_trace_count(&g_trace));
  sv_kernel.f_block_free(&sealed_rtcm);

  // Zeroizzazione immediata dopo l'uso:
  // il plaintext vive sullo stack solo durante la connessione.
  memset(wifi_ssid, 0, sizeof(wifi_ssid));
  memset(wifi_pass, 0, sizeof(wifi_pass));
  memset(ntrip_user, 0, sizeof(ntrip_user));
  memset(ntrip_pass, 0, sizeof(ntrip_pass));

#else
  // Simulazione Wokwi / hardware senza Wi-Fi:
  // frame RTCM3 fittizio di 32 byte per dimostrare il pattern di sigillatura.
  sv_kernel.f_trace_clear(&g_trace);

  static const uint8_t fake_rtcm[32] = {
      0xD3, 0x00, 0x1C, /* RTCM3 preamble + length */
      0x43, 0xA0, 0x00, 0x80, 0x48, 0x00, 0x00, 0x00, 0x20, 0x00,
      0x80, 0x00, 0xA0, 0x81, 0x49, 0x06, 0x17, 0xB6, 0xDA, 0x6D,
      0xB6, 0x80, 0x00, 0x00, 0x00, 0x00, 0x6F, 0x0A, 0xC7 /* CRC24Q */
  };

  sv_block_t sealed_rtcm;
  memset(&sealed_rtcm, 0, sizeof(sealed_rtcm));
  int64_t t0 = us_now_app();
  int r = sv_kernel.f_seal_bytes(fake_rtcm, sizeof(fake_rtcm), "ntrip_rtcm",
                                 0x2001, &g_trace, &sealed_rtcm);
  int64_t t1 = us_now_app();
  Serial.printf("  seal_bytes(%zu B) : %s  %lld us\n", sizeof(fake_rtcm),
                (r == SV_OK) ? "OK" : "ERR", t1 - t0);

  uint8_t recovered[32];
  t0 = us_now_app();
  r = sv_kernel.f_unseal_bytes(&sealed_rtcm, recovered, sizeof(recovered));
  t1 = us_now_app();
  bool match = (memcmp(fake_rtcm, recovered, sizeof(fake_rtcm)) == 0);
  Serial.printf("  unseal_bytes     : %s  %lld us  integrity=%s\n",
                (r == SV_OK) ? "OK" : "ERR", t1 - t0,
                match ? "VERIFIED" : "CORRUPTED!");

  Serial.printf("  Trace entries    : %d\n", sv_kernel.f_trace_count(&g_trace));
  sv_kernel.f_block_free(&sealed_rtcm);
#endif
  Serial.println();
}

// ── LIVE MODE ─────────────────────────────────────────────────
static bool s_live_mode = false;
// Flag di completamento suite: sostituisce il while(true) finale.
// Quando true, loop() restituisce subito (yield + return) senza bloccarsi.
// Strutturalmente più corretto per Arduino: mantiene il watchdog soddisfatto
// e rende esplicita l'intenzione ("suite completata, sistema in idle").
static bool s_suite_done = false;
// s_last_ctrl_ms e s_last_export_ms rimossi:
// il timing è ora gestito da COROUTINE_DELAY(1000) e COROUTINE_DELAY(5000)
// nelle coroutine processingTask ed exportTask.

static INT s_live_ev;
static INT s_live_avg;
static INT s_live_thr;
static sv_bool_t s_live_cond;
static bool s_live_vars_init = false;

static void live_init_vars_once(void) {
  if (s_live_vars_init)
    return;
  s_live_ev = init(SV_T_BOOL, "live_ev", &g_trace);
  s_live_avg = init(SV_T_F32, "live_avg", &g_trace);
  s_live_thr = init(SV_T_F32, "live_thr", &g_trace);
  s_live_cond.v = init(SV_T_BOOL, "live_cond", &g_trace);
  s_live_vars_init = true;
}

// Refactoring asincrono basato sull'uso della libreria
// AceRoutine Le vecchie funzioni di task manuali (basate su millis() e static
// state) sono state sostituite da coroutine stackless, che proteggono le struct
// in RAM.
//
// Il sistema opera in paradigma soft real-time (soft time
// sharing), idoneo all'acquisizione dati dove sono tollerabili brevi
// latenze (revisione — §3). NON applicabile a contesti hard real-time
// (es. FreeRTOS per controllo reattivo in millisecondi di componenti
// hardware critici: freni, attuatori, sistemi di sicurezza). La concorrenza
// è realizzata tramite coroutine cooperative (AceRoutine), non preemptive:
// ogni task deve cedere volontariamente la CPU (YIELD/DELAY), e un task
// malevolo o bloccante può impedire l'esecuzione degli altri.
//
// Le macro AceRoutine come nodi di biforcazione del grafo
// (email il verificatore 14.05.2026).
// Le coroutine AceRoutine non realizzano vera concorrenza, ma multitasking
// cooperativo. Le macro COROUTINE_YIELD(), COROUTINE_DELAY() e
// COROUTINE_LOOP() sono punti di sospensione/ripresa dove il controllo
// torna allo scheduler. Nel grafo di verifica del workflow, ogni invocazione
// di queste macro diventa un NODO DI BIFORCAZIONE dell'esecuzione:
// il verifier di il verificatore non sa quale coroutine verrà schedulata dopo
// un YIELD (non-determinismo asincrono), ma verifica che le operazioni
// kernel lungo ogni ramo (ASSIGN, ADD, GT, WRITE, ecc.) siano corrette.
//
// Distinzione fondamentale (il verificatore):
//   - VALIDITÀ STRUTTURALE: verificabile con l'architettura attuale.
//     L'extractor di il verificatore può marcare le API AceRoutine con un flag
//     per trattarle come branch-point nel grafo.
//   - VALIDITÀ TEMPORALE: NON verificabile finché AceRoutine vive in
//     user-space. Un attaccante può manipolare i tempi di scheduling;
//     i delta_gap_us inter-coroutine non sono fidati. Richiede la
//     kernelizzazione dello scheduler (vedi ).

COROUTINE(acqGpsTask) {
  COROUTINE_LOOP() {
    if (s_live_mode && s_live_vars_init) {
      // Polling GPS non bloccante
      sv_kernel.f_gps_update();

      int r = sv_kernel.f_poll_button_P4(VAR_BTN, &s_live_ev);
      if (r == SV_OK) {
        uint32_t d = (g_trace.count > 0)
                         ? g_trace.entries[g_trace.count - 1].delta_us
                         : 0;
        Serial.printf("  [LIVE] BTN  delta_us=%lu  trace=%d\n",
                      (unsigned long)d, sv_kernel.f_trace_count(&g_trace));
      }
    }
    // Nodo di biforcazione nel grafo: l'estrattore di il verificatore
    // deve operare con un flag (-c) per distinguere la modalità pura
    // (single-thread) dalla modalità coroutine-aware (branch-point).
    COROUTINE_YIELD(); // Cede la CPU cooperativamente
  }
}

COROUTINE(processingTask) {
  COROUTINE_LOOP() {
    COROUTINE_DELAY(1000); // Sostituisce task_control_every_1s
    if (s_live_mode && s_live_vars_init) {
      // Sequenza atomica: avg → soglia → confronto → attuazione
      sv_kernel.f_avg_lastN_temp_P3(10, VAR_AVG, &s_live_avg);
      sv_kernel.f_const_f32(25.0f, VAR_THR, &s_live_thr);
      sv_kernel.f_gt(&s_live_avg, &s_live_thr, VAR_COND, &s_live_cond);
      sv_kernel.f_write_fan_P12(&s_live_cond);
      Serial.printf("  [LIVE] CTRL  fan=%s  trace=%d\n",
                    digitalRead(12) ? "ON" : "OFF",
                    sv_kernel.f_trace_count(&g_trace));
    }
    // Branch-point: fine ciclo processingTask.
    COROUTINE_YIELD(); // coerenza con acqGpsTask
  }
}

COROUTINE(exportTask) {
  COROUTINE_LOOP() {
    COROUTINE_DELAY(5000); // Sostituisce task_export_every_5s
    if (s_live_mode && s_live_vars_init) {
      int n = sv_kernel.f_trace_count(&g_trace);
      if (n > 0) {
        sv_kernel.f_gps_fill_trace(&g_trace);
        char *jstr = NULL;
        size_t jlen = 0;
        if (sv_kernel.f_trace_export_json(&g_trace, &jstr, &jlen) == SV_OK &&
            jstr) {
          Serial.printf(
              "  [LIVE] JSON  %d entries  %zu bytes  → pronto per HTTPS\n", n,
              jlen);
          // TODO Trasmissione HTTPS al server di il verificatore...
          // Il JSON viaggia in plaintext su HTTP/Serial, suscettibile
          // a MITM. Tuttavia, la catena HMAC (chain_tag) e il final_tag
          // garantiscono l'integrità crittografica end-to-end: qualsiasi
          // manomissione in transito renderà invalido il check al server.
          // In futuro, il pinning del certificato HTTPS eviterà MITM alla
          // fonte.
          free(jstr);
        }
        // Flush prima del clear
        // Nonostante LittleFS, le operazioni I/O restano a ~2us
        // grazie alla natura asincrona della coroutine e al buffering hardware.
        sv_kernel.f_trace_flush_to_flash(&g_trace);
        sv_kernel.f_trace_clear(&g_trace);
      }
    }
    // Branch-point: fine ciclo exportTask.
    COROUTINE_YIELD(); // coerenza con acqGpsTask
  }
}

// ── Arduino entry points ──────────────────────────────────────
// setup() e loop() sono i punti di ingresso del codice
// applicativo: qui il meccanismo di chiamata passa esplicitamente per
// sv_kernel (la dispatch table), modellandolo come system call / DLL import.
void setup(void) {
  // Attendi per permettere alla porta USB CDC di enumerarsi correttamente su PC
  // prima di inizializzare l'hardware, per evitare crash o blocco della COM
  delay(3000);
  Serial.begin(115200);

  // Attendi che la connessione seriale sia stabilita su USB CDC (max 5
  // secondi)
  uint32_t start_ser = millis();
  while (!Serial && (millis() - start_ser < 5000)) {
    delay(10);
  }

#ifdef GPS_HARDWARE
  // Inizializza la board M5Unified dopo aver avviato la seriale nativa
  auto cfg = M5.config();
  cfg.serial_baudrate = 0; // Impedisce a M5 di reimpostare la seriale
  M5.begin(cfg);
  M5.Display.setRotation(1);
  M5.Display.fillScreen(TFT_BLACK);
  M5.Display.setTextSize(2);
  M5.Display.setTextColor(TFT_GREEN);
  M5.Display.setCursor(10, 10);
  M5.Display.println("SV-API v9");
  M5.Display.setTextColor(TFT_WHITE);
  M5.Display.println("Booting...");
#endif

  // Inizializzazione GPS via dispatch table (Atomic GPS Base v2.0)
  sv_kernel.f_gps_init();

  // Chiamate attraverso sv_kernel: il codice applicativo non sa nulla
  // dell'implementazione interna — conosce solo la dispatch table.
  sv_kernel.f_init();
  sv_kernel.f_trace_init(&g_trace);
  sv_kernel.f_trace_flash_init(&g_trace); // [L6-FLASH] Inizializza persistenza

  // Calibrazione all'avvio attraverso la dispatch table.
  // Il risultato viene incluso in ogni JSON esportato come riferimento
  // temporale per il verifier di il verificatore.
  uint32_t cal = sv_kernel.f_calibrate(8);

  sv_kernel.f_bind_button_P4();

  Serial.println();
  Serial.println(F("╔══════════════════════════════════════════════════════════"
                   "══════════════╗"));
#ifdef GPS_HARDWARE
  Serial.println(F("║   SV-API — Atom GPS v2.0 (v9)           DISPOSITIVO "
                   "PRONTO           ║"));
#else
  Serial.println(F("║   SV-API — ESP32/Wokwi  (v9)            DISPOSITIVO "
                   "PRONTO           ║"));
#endif
  Serial.println(F("╠══════════════════════════════════════════════════════════"
                   "══════════════╣"));
  Serial.printf("║   Calibrazione: %5lu us/op (sv_add)                         "
                "          ║\n",
                (unsigned long)cal);
  Serial.println(F("║   Premi INVIO nel Serial Monitor per avviare la suite    "
                   "             ║"));
  Serial.println(F("╚══════════════════════════════════════════════════════════"
                   "══════════════╝"));
  Serial.flush();

  // Inizializzazione obbligatoria dello scheduler di AceRoutine.
  // Processa la linked list delle coroutine definite staticamente. Senza questa
  // chiamata, la lista rimane non inizializzata e CoroutineScheduler::loop()
  // causerebbe un Null Pointer Dereference (LoadProhibited a 0x00000000).
  // Lo scheduler AceRoutine vive ancora in spazio utente
  // (Application Layer). In una futura iterazione architetturale, dovrà essere
  // spostato all'interno del kernel (Sezione 2) per impedire al codice utente
  // di ritardare la coroutine processingTask con un while(1) malevolo.
  // La verifica STRUTTURALE della traccia è già garantita: le
  // macro YIELD/DELAY sono nodi di biforcazione nel grafo (email
  // Prof. 14.05.2026). La verifica TEMPORALE inter-coroutine richiede la
  // kernelizzazione (v7).
  //
  // La kernelizzazione delle coroutine richiederebbe la
  // riscrittura quasi integrale del sistema di gestione dei task (revisione —
  // §4). L'obiettivo architetturale è mantenere un kernel unico e generale: le
  // singole applicazioni e i driver hardware (es. interfacce GSM, GPS, sensori
  // industriali) devono poter essere aggiornati o sostituiti a run-time senza
  // costringere a riprogrammare un kernel personalizzato per ogni variante del
  // dispositivo. Questo è il principio fondamentale dei sistemi operativi: il
  // kernel è stabile, le applicazioni cambiano.
  CoroutineScheduler::setup();
}

// La "Suite" di test iniziali viene mantenuta nel loop
// con esecuzione bloccante/nativa per evitare Kernel Panic (LoadProhibited)
// o corruzione di memoria con l'hardware M5.Display durante il context switch.
void loop(void) {
  if (!s_suite_done) {
    // Su hardware reale (GPS_HARDWARE) la suite parte automaticamente dopo
    // GPS_FIX_WAIT_TIMEOUT_MS (60 s), perché il terminale VS Code non riesce
    // a inviare input all'ESP32-S3 via USB-Serial/JTAG. Su Wokwi si attende
    // l'INVIO manuale.
    static uint32_t last_prompt_ms = 0;
    static bool auto_started = false;
    static uint32_t wait_start_ms = millis(); // [FIX2] Timestamp inizio attesa GPS

    while (!auto_started) {
#ifdef GPS_HARDWARE
      // Polling continuo del GPS durante l'attesa per svuotare il buffer UART
      sv_kernel.f_gps_update();

      // Auto-start dopo GPS_FIX_WAIT_TIMEOUT_MS senza fix GPS né INVIO
      if (millis() - wait_start_ms >= GPS_FIX_WAIT_TIMEOUT_MS) {
        Serial.printf(">>> Timeout %lus — auto-start senza fix GPS <<<\n",
                      (unsigned long)(GPS_FIX_WAIT_TIMEOUT_MS / 1000));
        auto_started = true;
        break;
      }

      // Mostra le coordinate o l'attesa.
      if (s_gps.location.isValid()) {
        Serial.println(F(">>> Fix GPS confermato! Auto-start hardware <<<"));
        auto_started = true;
      } else {
        if (millis() - last_prompt_ms >= 1000) {
          Serial.println(F(">>> Attesa segnale GPS... (premi INVIO per forzare avvio) <<<"));
          Serial.flush();
          M5.Display.fillScreen(TFT_BLACK);

          // Intestazione
          M5.Display.setTextSize(2); // Testo grande (12x16)
          M5.Display.setTextColor(TFT_CYAN, TFT_BLACK);
          M5.Display.setCursor(4, 5);
          M5.Display.println("GPS WAIT");

          // Linea di separazione
          M5.Display.drawLine(0, 25, 128, 25, TFT_WHITE);

          // Dati in tempo reale (testo più piccolo per farli entrare)
          M5.Display.setTextSize(1); // Testo piccolo (6x8)
          M5.Display.setCursor(4, 32);
          M5.Display.setTextColor(TFT_YELLOW, TFT_BLACK);
          M5.Display.printf("Satelliti : %lu\n",
                            (unsigned long)s_gps.satellites.value());

          M5.Display.setCursor(4, 44);
          M5.Display.printf("Fix Valido: %s\n",
                            s_gps.location.isValid() ? "SI" : "NO");

          // Visualizzazione HDOP sul display durante attesa GPS
          M5.Display.setCursor(4, 56);
          M5.Display.setTextColor(TFT_GREEN, TFT_BLACK);
          M5.Display.printf(
              "HDOP: %.1f\n",
              s_gps.hdop.isValid() ? (double)s_gps.hdop.value() / 100.0 : 99.9);

          // Mostra le coordinate in diretta se il fix è valido
          M5.Display.setCursor(4, 68);
          M5.Display.setTextColor(TFT_WHITE, TFT_BLACK);
          M5.Display.println("Ricerca segnale...");

          // Indicatore di attesa
          M5.Display.drawLine(0, 90, 128, 90, TFT_WHITE);
          M5.Display.setCursor(4, 100);
          M5.Display.setTextSize(1);
          M5.Display.setTextColor(TFT_ORANGE, TFT_BLACK);
          M5.Display.println("In attesa di INVIO...");

          last_prompt_ms = millis();
        }
      }
      if (Serial.available()) {
        while (Serial.available())
          Serial.read();
        auto_started = true;
      } else {
        yield();
      }
#else
      if (millis() - last_prompt_ms >= 3000) {
        Serial.println(F(">>> In attesa — premi INVIO nel Serial Monitor <<<"));
        Serial.flush();
        last_prompt_ms = millis();
      }
      if (Serial.available()) {
        while (Serial.available())
          Serial.read();
        auto_started = true;
      } else {
        yield();
      }
#endif
    }

    // Pulizia registry e trace prima di ogni suite run attraverso sv_kernel.
    // In un sistema reale questi sarebbero system call verso il kernel:
    // il codice utente non può accedere direttamente alle strutture interne.
    sv_kernel.f_registry_clear();
    sv_kernel.f_trace_clear(&g_trace);

    print_banner();
    run_benchmarks();
    yield();
    demo_gps_secure_vector();
    yield();
    demo_pipeline_avgN();
    yield();
    demo_async_button_window();
    yield();
    demo_ntrip_rtk(); // [L7-NTRIP] [FIX-M2] Demo NTRIP RTK
    yield();

    Serial.println(
        F("==========================================================="
          "================"));
    Serial.println(
        F("  SUITE COMPLETATA.  Live mode: decommentare s_live_mode = true."));
    Serial.println(F("  Il JSON e il Summary prodotti sono pronti per Emanuel "
                     "e Blockchain."));
    Serial.println(
        F("==========================================================="
          "================"));
    Serial.flush();

    sv_kernel.f_trace_clear(&g_trace);

    // Segnala il completamento. Per passare al live mode,
    // decommentare s_live_mode = true all'inizio del file o qui sotto.
    s_suite_done = true;
#ifdef GPS_HARDWARE
    // Layout finale riassuntivo sullo schermo 128x128
    M5.Display.fillScreen(TFT_DARKGREEN);

    // Titolo
    M5.Display.setTextSize(2);
    M5.Display.setTextColor(TFT_WHITE, TFT_DARKGREEN);
    M5.Display.setCursor(4, 5);
    M5.Display.println("SUITE OK!");

    M5.Display.drawLine(0, 25, 128, 25, TFT_WHITE);

    // Dati spaziotemporali estratti
    M5.Display.setTextSize(1);
    M5.Display.setCursor(4, 32);
    M5.Display.setTextColor(TFT_YELLOW, TFT_DARKGREEN);
    M5.Display.printf("Satelliti : %lu\n",
                      (unsigned long)s_gps.satellites.value());

    // Visualizzazione HDOP sul display finale
    M5.Display.setCursor(4, 43);
    M5.Display.setTextColor(TFT_GREEN, TFT_DARKGREEN);
    M5.Display.printf("HDOP: %.1f\n", s_gps.hdop.isValid()
                                          ? (double)s_gps.hdop.value() / 100.0
                                          : 99.9);

    M5.Display.setCursor(4, 54);
    M5.Display.setTextColor(TFT_CYAN, TFT_DARKGREEN);
    M5.Display.print("Lat: ");
    M5.Display.setTextColor(TFT_WHITE, TFT_DARKGREEN);
    M5.Display.println(s_gps.location.lat(), 5);

    M5.Display.setCursor(4, 65);
    M5.Display.setTextColor(TFT_CYAN, TFT_DARKGREEN);
    M5.Display.print("Lng: ");
    M5.Display.setTextColor(TFT_WHITE, TFT_DARKGREEN);
    M5.Display.println(s_gps.location.lng(), 5);

    M5.Display.setCursor(4, 76);
    M5.Display.setTextColor(TFT_CYAN, TFT_DARKGREEN);
    M5.Display.print("Cal: ");
    M5.Display.setTextColor(TFT_ORANGE, TFT_DARKGREEN);
    M5.Display.printf("%lu us\n", (unsigned long)g_trace.cal_tick_us);

    // Footer JSON
    M5.Display.drawLine(0, 88, 128, 88, TFT_WHITE);
    M5.Display.setCursor(18, 100);
    M5.Display.setTextSize(2);
    M5.Display.setTextColor(TFT_GREENYELLOW, TFT_DARKGREEN);
    M5.Display.println("JSON");
    M5.Display.setCursor(26, 115);
    M5.Display.setTextSize(1);
    M5.Display.println("PRONTO");

    // Mirror to Serial Monitor
    Serial.println(F("  --- Riepilogo Display M5Stack ---"));
    Serial.println(F("  SUITE OK!"));
    Serial.printf("  satelliti: %lu\n", (unsigned long)s_gps.satellites.value());
    Serial.printf("  HDOP: %.1f\n", s_gps.hdop.isValid() ? (double)s_gps.hdop.value() / 100.0 : 99.9);
    Serial.printf("  Lat: %.5f\n", s_gps.location.lat());
    Serial.printf("  Lng: %.5f\n", s_gps.location.lng());
    Serial.printf("  Cal: %lu us\n", (unsigned long)g_trace.cal_tick_us);
    Serial.println(F("  Json Pronto"));
    Serial.println(F("  ---------------------------------"));
#endif
    return;
  }

  // Scheduler di sistema cooperativo per la fase LIVE
  // Inizia a girare solo quando la suite di boot ha terminato le operazioni.
  // Inizializza una tantum le variabili necessarie se siamo in Live Mode.
  if (s_live_mode) {
    live_init_vars_once();
    // loop dello scheduler. Spostarlo nel kernel è la priorità
    // v7.
    CoroutineScheduler::loop(); // [L6-COROUTINE] Solo in live mode
  } else {
    sv_kernel.f_trace_flush_to_flash(&g_trace); // [L6-FLASH] flush idle
    yield();
  }
}
