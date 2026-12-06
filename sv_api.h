#ifndef SV_API_H
#define SV_API_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define SV_API_VERSION 9

#define SV_OK 0
#define SV_ERR_CRYPTO_FAIL 0x5001
#define SV_ERR_AUTH_FAIL 0x5002
#define SV_ERR_TYPE_MISMATCH 0x5003
#define SV_ERR_TRACE_FULL 0x5004
#define SV_ERR_QUEUE_FULL 0x5005
#define SV_ERR_NO_EVENT 0x5006
#define SV_ERR_SENSOR_FAIL 0x5007
#define SV_ERR_DUP_NAME 0x5008   // nome già registrato nel registry
#define SV_ERR_ALLOC_FAIL 0x5009 // [L8-ALLOC] allocazione dinamica fallita

// Limiti strutturali contro esaurimento heap (DoS).
// Impediscono a un loop di sv_init_var() o sv_seal_bytes() di consumare
// l'intero heap ESP32-S3 (~320 KB). I limiti sono conservativi: coprono
// tutti gli use case ragionevoli del firmware lasciando margine per stack,
// ISR e buffer UART GPS (256 B HardwareSerial).
#define SV_MAX_VARS 256           // max variabili registrabili nel registry
#define SV_MAX_TRACE_ENTRIES 4096 // max entry nella trace prima di rifiutare
#define SV_HEAP_MIN_FREE 16384    // 16 KB di heap minimo riservato (safety net)

#define SV_NONCE_LEN 12
#define SV_TAG_LEN 16
#define SV_HMAC_LEN 32 // HMAC-SHA256 output
#define SV_PT_LEN 4    // payload in chiaro (sizeof union)
#define SV_BLOB_LEN (SV_NONCE_LEN + SV_PT_LEN + SV_TAG_LEN) // = 32

typedef uint32_t sv_id_t;     // ID runtime dell'oggetto (monotono crescente)
typedef uint16_t sv_var_id_t; // ID logico variabile (stabile tra reassignment)
typedef uint16_t sv_src_id_t; // ID logico sensore/porta

typedef enum {
  SV_T_I32 = 1,
  SV_T_F32 = 2,
  SV_T_BOOL = 3,
  SV_T_BYTES = 4
} sv_type_t;
// SV_T_BYTES: tipo per blocchi di byte di lunghezza variabile.
// Usato da sv_seal_bytes()/sv_unseal_bytes() per sigillare stringhe NMEA,
// struct C, e qualsiasi buffer trattato come generico array di byte.
// Il cast di ricostruzione è responsabilità del chiamante.

typedef enum {
  SV_OP_READ = 1,
  SV_OP_EVENT = 2,
  SV_OP_ADD = 10,
  SV_OP_SUB = 11,
  SV_OP_MUL = 12,
  SV_OP_DIV = 13,
  SV_OP_GT = 20,
  SV_OP_LT = 22,
  SV_OP_EQ = 24,
  SV_OP_AND = 30,
  SV_OP_OR = 31,
  SV_OP_NOT = 32,
  SV_OP_CONST = 40,
  SV_OP_CNT = 41,
  SV_OP_WRITE = 50,
  SV_OP_AVG_N = 60,
  SV_OP_INIT = 70,
  SV_OP_ASSIGN = 71,
  SV_OP_SEAL_BYTES = 72,   // [L7-BYTES] Sigillatura blocco di byte variabile
  SV_OP_UNSEAL_BYTES = 73, // [L7-BYTES] Dissigillatura blocco di byte variabile
  SV_OP_BIND = 80          // setup ISR/hardware registrato nella traccia
} sv_op_t;

// ── Entry della Traccia ───────────────────────────────────────
// delta_us sostituisce struct timespec ts (8 B → 4 B per entry).
// Il server confronta delta_us con il quanto di calibrazione (cal_tick_us)
// per rilevare downclocking o ritardi artificiali tra le operazioni.
// delta_api_us aggiunto per la misurazione a due livelli:
//   delta_api_us = tempo interno dell'API (deve essere costante per categoria)
//   delta_gap_us = delta_us − delta_api_us (gap inter-API, superficie di
//   attacco)
typedef struct {
  sv_op_t op;
  sv_id_t out_id;        // ID runtime dell'oggetto prodotto
  sv_id_t in1_id;        // ID runtime del primo operando (0 se assente)
  sv_id_t in2_id;        // ID runtime del secondo operando (0 se assente)
  sv_var_id_t out_var;   // ID logico della variabile output
  sv_src_id_t meta_src;  // porta sorgente (per READ/EVENT)
  uint16_t meta_u16;     // metadato contestuale (es. N per AVG_N)
  uint16_t _pad;         // padding per allineamento
  uint32_t delta_us;     // [L4-2] µs totali dall'operazione precedente
  uint32_t delta_api_us; // [R2L6] µs di esecuzione interna dell'API
  uint8_t chain_tag[SV_HMAC_LEN]; // HMAC chained tag (blockchain della trace)
} sv_trace_entry_t; // 64 bytes [R2L6] (era 60 B, ora allineato a potenza di 2)

// ── Contesto Dinamico della Traccia ──────────────────────────
// cal_tick_us memorizza il risultato di sv_calibrate() per
// includerlo nel JSON esportato come riferimento per il verifier.
typedef struct {
  sv_trace_entry_t *entries; // buffer heap-managed (malloc/realloc)
  size_t count;
  size_t capacity;
  uint8_t chain_tag[SV_HMAC_LEN]; // stato HMAC running per questa trace
  uint32_t cal_tick_us;           // [L4-3] quanto di calibrazione (µs/op)
  // Timestamp assoluto di inizializzazione della trace
  uint64_t init_us;
  // Dati GPS (Atomic GPS Base v2.0)
  double gps_lat;    // latitudine (WGS84)
  double gps_lng;    // longitudine (WGS84)
  uint32_t gps_sats; // satelliti visibili
  bool gps_valid;    // true se fix GPS valido
  // Horizontal Dilution of Precision — indicatore di qualità
  // della posizione GPS. Richiesto dal il verificatore (revisione — §3)
  // per confrontare la precisione del sistema a basso costo con gli
  // strumenti professionali. HDOP < 1: ideale, 1-2: eccellente,
  // 2-5: buono, 5-10: moderato, > 10: scarso.
  double gps_hdop;
  // Validazione bounds WGS84: indica se le coordinate GPS hanno
  // superato il controllo di range (lat ∈ [-90,90], lng ∈ [-180,180]) e il
  // NaN check IEEE 754. Separato da gps_valid (che indica solo se TinyGPSPlus
  // ha confermato il fix con status 'A') per evitare ambiguità semantica.
  bool gps_bounds_ok;
  // Anti-replay: identificativi univoci per ogni batch di trace.
  // session_id: casuale, fisso per tutta la sessione (boot). Identifica
  //   univocamente il device+sessione.
  // trace_seq: contatore monotono incrementato ad ogni sv_trace_clear().
  //   Identifica univocamente ogni batch all'interno di una sessione.
  // NOTA: questi campi non transitano nel payload HMAC da 32 byte di
  // trace_append_dynamic(). La protezione anti-replay è applicativa (il
  // verifier rifiuta in base ai valori che legge nel JSON), non crittografica.
  // La robustezza crittografica end-to-end risiede nel final_tag, che
  // autentica l'intera sequenza di operazioni.
  uint32_t session_id;
  uint32_t trace_seq;
  // Persistenza Flash asincrona
  size_t flash_count; // numero di entry persistite su Flash
  bool use_flash;     // flag abilitazione persistenza su LittleFS
} sv_trace_t;

extern sv_trace_t g_trace;

// ── Header Sigillato (entra nell'AAD del GCM) ─────────────────
// ts (struct timespec, 8 B) rimosso: il timing vive nella trace
// come delta_us, non nella variabile individuale. AAD ora = 44 B (era 52 B).
// trace_ref NON è qui: è un puntatore runtime e non deve entrare nell'AAD.
typedef struct __attribute__((packed)) {
  sv_id_t id;         // versione runtime (nuovo ad ogni write)
  sv_var_id_t var_id; // ID logico stabile tra reassignment
  sv_src_id_t src_id; // 0 = non è una lettura hardware
  sv_type_t type;     // tipo del payload
  char name[32];      // nome simbolico — autenticato dall'AAD GCM
} sv_hdr_t;           // 44 bytes

// ── Union Interna per Dati in Chiaro ─────────────────────────
typedef union {
  int32_t i_val;  // SV_T_I32
  float f_val;    // SV_T_F32
  uint32_t u_val; // SV_T_BOOL / pattern raw
} sv_raw_data_t;

// ── Valore Sigillato ──────────────────────────────────────────
// trace_ref qui, FUORI dall'header: non entra nell'AAD GCM.
typedef struct {
  sv_hdr_t h;
  uint16_t blob_len;
  uint8_t blob[SV_BLOB_LEN];
  sv_trace_t *trace_ref;
} sv_val_t;

typedef struct {
  sv_val_t v;
} sv_bool_t;

// Blocco di byte sigillato — tipo separato da
// sv_val_t. Mantiene sv_val_t intatto per i valori scalari (Opzione C del
// piano).
//
// OWNERSHIP: il campo blob è allocato con malloc() da sv_seal_bytes().
// Il chiamante DEVE invocare sv_block_free() dopo l'uso.
// Su un microcontrollore embedded, dimenticare sv_block_free() in un loop
// causa esaurimento silenzioso del heap ESP32-S3 (~320 KB disponibili).
// sv_block_free() è idempotente: sicuro chiamarla più volte sullo stesso
// blocco.
#define SV_BLOCK_MAX_LEN 256 // cap massimo per evitare frammentazione heap
typedef struct {
  sv_hdr_t h;            // header autenticato (stesso AAD di sv_val_t)
  size_t data_len;       // lunghezza originale del blocco in chiaro
  size_t blob_len;       // = SV_NONCE_LEN + data_len + SV_TAG_LEN
  uint8_t *blob;         // heap-allocated, free con sv_block_free()
  sv_trace_t *trace_ref; // trace associata (per unseal)
} sv_block_t;

// Header autenticato per credenziali cifrate.
// Serve come AAD nel GCM: autentica il nome della credenziale
// e la versione del firmware. Separazione semantica garantita:
// un blob credenziale non puo' essere spacciato per un sv_val_t
// (AAD diverso → tag GCM incompatibile).
typedef struct __attribute__((packed)) {
  uint8_t api_version; // = SV_API_VERSION (9)
  char cred_id[23];    // es. "SV_CRED_WIFI_PASS"\0...
  uint8_t _pad[8];     // padding a 32 byte (potenza di 2)
} sv_cred_hdr_t;       // 32 byte

// Identificatori AAD per ogni credenziale:
#define AAD_WIFI_SSID "SV_CRED_WIFI_SSID"   // 17 char + \0
#define AAD_WIFI_PASS "SV_CRED_WIFI_PASS"   // 17 char + \0
#define AAD_NTRIP_USER "SV_CRED_NTRIP_USER" // 18 char + \0
#define AAD_NTRIP_PASS "SV_CRED_NTRIP_PASS" // 18 char + \0

// ── Macro C-Like ──────────────────────────────────────────────
#define INT sv_val_t
#define DOUBLE sv_val_t
#define FLOAT sv_val_t
#define UNSIGNED_LONG sv_val_t

// ── Registry dei Nomi ─────────────────────────────────────────
// var_id aggiunto per la ricerca inversa (var_id → name) durante
// la serializzazione JSON richiesta da il verificatore per il data flow verifier.
typedef struct name_node_s {
  char name[32];
  sv_var_id_t var_id; // chiave per lookup inverso
  struct name_node_s *next;
} name_node_t;

// ── Prototipi API Pubbliche ───────────────────────────────────
int sv_init(void);
uint32_t sv_calibrate(uint16_t n_samples); // [L4-3] calibrazione temporale

sv_val_t sv_init_var(sv_type_t type, const char *name, sv_trace_t *trace_ref);
#define init(type, name, trace_ref) sv_init_var(type, name, trace_ref)

int assign(sv_val_t *var, int32_t value);
int assign_f(sv_val_t *var, float value);

void sv_trace_init(sv_trace_t *t);
void sv_trace_free(sv_trace_t *t);
void sv_trace_clear(sv_trace_t *t);
int sv_trace_count(const sv_trace_t *t);

// Svuota il registry globale dei nomi: libera tutti i nodi e azzera il
// puntatore. Va chiamata all'inizio di ogni suite run (non nel boot) così
// ogni pressione di INVIO parte con un registry pulito. Non tocca s_id_cnt
// né la trace: quelli rimangono indipendenti.
void sv_registry_clear(void);

int sv_read_temp_P3(sv_var_id_t var, sv_val_t *out);

int sv_bind_button_P4(void);
int sv_poll_button_P4(sv_var_id_t var, sv_val_t *out);
uint32_t sv_evt_dropped_count(void);

int sv_add(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
           sv_val_t *out);
int sv_sub(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
           sv_val_t *out);
int sv_mul(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
           sv_val_t *out);
int sv_div(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
           sv_val_t *out);
int sv_gt(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
          sv_bool_t *out);
int sv_lt(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
          sv_bool_t *out);
int sv_eq(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
          sv_bool_t *out);

int sv_const_i32(int32_t k, sv_var_id_t var, sv_val_t *out);
int sv_const_f32(float k, sv_var_id_t var, sv_val_t *out);
int sv_inc(const sv_val_t *c, sv_var_id_t var, sv_val_t *out);
int sv_write_fan_P12(const sv_bool_t *on);
int sv_avg_lastN_temp_P3(uint16_t N, sv_var_id_t var, sv_val_t *out);

// API per blocchi di byte di lunghezza variabile.
// Sigillano/dissigillano un buffer arbitrario (stringhe NMEA, struct C, ecc.)
// usando AES-128-GCM con lo stesso schema nonce del kernel scalare.
int sv_seal_bytes(const void *data, size_t len, const char *name,
                  sv_var_id_t var, sv_trace_t *trace, sv_block_t *out);
int sv_unseal_bytes(const sv_block_t *sealed, void *out_data, size_t len);
// Libera il blob heap-allocated e azzera il puntatore.
void sv_block_free(sv_block_t *b);

// Decifra una credenziale protetta da AES-128-GCM a build-time.
// La decifrazione avviene nello stack e i dati in chiaro devono essere
// azzerati subito dopo l'uso con memset().
int sv_cred_unseal(const uint8_t *blob, size_t plain_len, const char *cred_id,
                   char *out_plain, size_t out_cap);

int sv_trace_export(sv_trace_t *t, uint8_t *buf, size_t cap, size_t *out_len);

// Rinominata da sv_trace_export_json_blob: la sicurezza del
// trasporto è affidata a HTTPS (Wi-Fi ESP32/M5Stack), non a cifratura
// aggiuntiva on-device. La funzione produce JSON leggibile pronto per
// l'invio. Il chiamante deve free() il buffer restituito in *json_out.
// La serializzazione JSON maschera la rimozione degli opcode
// hardware-specifici (GPS/VEC) sfruttando l'opcode generico ASSIGN.
// Questo garantisce compatibilità col verifier di il verificatore senza variare
// lo schema del payload.
int sv_trace_export_json(const sv_trace_t *trace, char **json_out,
                         size_t *json_len);

// Pre-processing trace per blockchain (revisione — §10).
// Produce un JSON sintetizzato con istogramma per opcode, consumabile da
// uno Smart Contract con costo gas O(n) dove n = opcode distinti.
// Il chiamante deve free() il buffer restituito in *json_out.
int sv_trace_export_summary(const sv_trace_t *trace, char **json_out,
                            size_t *json_len);

// ── Tabella delle System Call — dispatch table del kernel ─────
// Le API sono "system call" vere: chiamate esterne dal
// codice utente al kernel, NON semplici funzioni nello stesso spazio
// di indirizzamento. In C il meccanismo equivalente a quello delle DLL
// (o delle shared library su Linux) è una struct di puntatori a funzione
// che costituisce l'UNICO punto di accesso esportato dal kernel.
//
// Analogia con i sistemi operativi:
//   - Windows DLL  : import table → LoadLibrary/GetProcAddress
//   - Linux SO     : PLT (Procedure Linkage Table) → ld.so
//   - ARM Cortex-M : SVC (Supervisor Call) + vettore di dispatch
//   - x86 Linux    : INT 0x80 / SYSCALL + sys_call_table
//
// Su questo ESP32/Wokwi non c'è MMU completa quindi la separazione
// è per convenzione (come accadeva nei sistemi MS-DOS con INT 21h):
// il codice applicativo DOVREBBE chiamare solo attraverso sv_kernel,
// mai i simboli sv_xxx direttamente. Questi ultimi sono "interni alla DLL"
// e sarebbero invisibili al linker del codice utente in un sistema reale.
//
// La tabella è const: una volta inizializzata dal kernel all'avvio,
// non può essere sovrascritta dal codice applicativo. Su sistemi con MPU
// (es. ESP32-S3 con PMP, o Cortex-M con MPU) vivrebbe in una regione
// di memoria marked read-only per il codice in user-mode.
typedef struct {
  // — Inizializzazione e calibrazione —
  int (*f_init)(void);
  uint32_t (*f_calibrate)(uint16_t n_samples);
  void (*f_registry_clear)(void);
  // — Ciclo di vita variabili —
  sv_val_t (*f_init_var)(sv_type_t type, const char *name,
                         sv_trace_t *trace_ref);
  int (*f_assign)(sv_val_t *var, int32_t value);
  int (*f_assign_f)(sv_val_t *var, float value);
  // — Ciclo di vita traccia —
  void (*f_trace_init)(sv_trace_t *t);
  void (*f_trace_free)(sv_trace_t *t);
  void (*f_trace_clear)(sv_trace_t *t);
  int (*f_trace_count)(const sv_trace_t *t);
  void (*f_trace_flash_init)(sv_trace_t *t);     // [L6-FLASH]
  void (*f_trace_flush_to_flash)(sv_trace_t *t); // [L6-FLASH]
  // — I/O hardware protetto —
  int (*f_read_temp_P3)(sv_var_id_t var, sv_val_t *out);
  int (*f_avg_lastN_temp_P3)(uint16_t N, sv_var_id_t var, sv_val_t *out);
  int (*f_bind_button_P4)(void);
  int (*f_poll_button_P4)(sv_var_id_t var, sv_val_t *out);
  uint32_t (*f_evt_dropped_count)(void);
  int (*f_write_fan_P12)(const sv_bool_t *on);

  // — Operazioni aritmetiche e logiche su variabili protette —
  int (*f_add)(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
               sv_val_t *out);
  int (*f_sub)(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
               sv_val_t *out);
  int (*f_mul)(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
               sv_val_t *out);
  int (*f_div)(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
               sv_val_t *out);
  int (*f_gt)(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
              sv_bool_t *out);
  int (*f_lt)(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
              sv_bool_t *out);
  int (*f_eq)(const sv_val_t *a, const sv_val_t *b, sv_var_id_t var,
              sv_bool_t *out);
  int (*f_const_i32)(int32_t k, sv_var_id_t var, sv_val_t *out);
  int (*f_const_f32)(float k, sv_var_id_t var, sv_val_t *out);
  int (*f_inc)(const sv_val_t *c, sv_var_id_t var, sv_val_t *out);
  // — Export trace —
  int (*f_trace_export)(sv_trace_t *t, uint8_t *buf, size_t cap,
                        size_t *out_len);
  int (*f_trace_export_json)(const sv_trace_t *trace, char **json_out,
                             size_t *json_len);
  // — Sigillatura blocchi di byte —
  int (*f_seal_bytes)(const void *data, size_t len, const char *name,
                      sv_var_id_t var, sv_trace_t *trace, sv_block_t *out);
  int (*f_unseal_bytes)(const sv_block_t *sealed, void *out_data, size_t len);
  void (*f_block_free)(sv_block_t *b);
  // — Decifrazione credenziali —
  int (*f_cred_unseal)(const uint8_t *blob, size_t plain_len,
                       const char *cred_id, char *out_plain, size_t out_cap);
  // — Pre-processing trace —
  int (*f_trace_export_summary)(const sv_trace_t *trace, char **json_out,
                                size_t *json_len);
  // — GPS (Atomic GPS Base v2.0) — 
  void (*f_gps_init)(void); // [X4] inizializzazione hardware GPS
  void (*f_gps_update)(void);
  void (*f_gps_fill_trace)(sv_trace_t *t);
} sv_syscall_table_t;

// L'istanza è dichiarata extern: il kernel la definisce in Section 2,
// il codice applicativo la importa esattamente come farebbe con una DLL.
extern const sv_syscall_table_t sv_kernel;

#endif // SV_API_H
