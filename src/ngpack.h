/*
 * ngpack - shared declarations.
 */
#ifndef NGPACK_H
#define NGPACK_H

#include <stddef.h>
#include <stdint.h>

#ifndef NGPACK_VERSION
#define NGPACK_VERSION "2.0.0"
#endif

/* ------------------------------------------------------------------------ */
/* util.c                                                                   */

typedef struct {
    uint8_t *data;
    size_t size;
} Buf;

#if defined(__GNUC__) || defined(__clang__)
#define NG_NORETURN __attribute__((noreturn))
#elif defined(_MSC_VER)
#define NG_NORETURN __declspec(noreturn)
#else
#define NG_NORETURN
#endif

NG_NORETURN void die(const char *fmt, ...);
void warn(const char *fmt, ...);
void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);

uint16_t rd16(const uint8_t *p);
uint32_t rd32(const uint8_t *p);
void wr16(uint8_t *p, uint16_t v);
void wr32(uint8_t *p, uint32_t v);
uint32_t align_up(uint32_t v, uint32_t a);

Buf read_file(const char *path);
void write_file(const char *path, const uint8_t *data, size_t size);

/* growable output buffer */
typedef struct {
    uint8_t *data;
    size_t size, cap;
} Out;

void out_reserve(Out *o, size_t extra);
void out_bytes(Out *o, const void *p, size_t n);
void out_zero(Out *o, size_t n);
void out_u16(Out *o, uint16_t v);
void out_u32(Out *o, uint32_t v);
void out_align(Out *o, size_t a);

/* ------------------------------------------------------------------------ */
/* container.c - packed executable = E32 stub + gzip(LXCE) + u32 offset      */

typedef struct {
    Buf stub;             /* points into the parsed file */
    Buf payload;          /* decompressed LXCE image (owned) */
    uint32_t payload_offset;
    size_t packed_size;   /* whole gzip member */
    size_t slack;         /* unexpected bytes between gzip member and trailer */
} Container;

int looks_like_e32(const uint8_t *d, size_t n);
int looks_like_lxce(const uint8_t *d, size_t n);
int looks_like_packed(const uint8_t *d, size_t n);

/* Returns NULL on success or an error message. */
const char *parse_container(const Buf *file, Container *c);
Buf build_container(const Buf *stub, const Buf *payload, int level);

/* ------------------------------------------------------------------------ */
/* image.c - LXCE and E32 images, converted through a common model          */

typedef struct {
    char *name;           /* e.g. "EUSER[100039e5].DLL" */
    uint32_t count;
    uint32_t *ordinals;
} ImportDll;

/*
 * Neutral program model. Its address layout is the E32 one:
 *
 *   code_va                text (text_size bytes)
 *   code_va + text_size    import address table: one slot per import
 *   data_va                initialised data (data_size bytes), then bss
 *
 * Every word listed in relocs holds an absolute address in this layout.
 * data_va is always at or above the end of the E32 code section, so text
 * and data addresses never overlap.
 */
typedef struct {
    int is_dll;
    uint32_t code_va;
    uint8_t *text;
    uint32_t text_size;
    ImportDll *dlls;
    uint32_t ndlls;
    uint32_t nimports;
    uint32_t data_va;
    uint8_t *data;
    uint32_t data_size;
    uint32_t bss_size;
    uint32_t entry;       /* EXE: entry point; DLL: export ordinal 1 */
    uint32_t *relocs;     /* addresses of relocated words, sorted */
    uint32_t nrelocs;
    uint32_t nstray;      /* relocated values outside every section (treated as data) */
} Image;

void image_free(Image *im);

/* All return NULL on success or an error message (static or in errbuf). */
const char *lxce_to_image(const Buf *lxce, int is_dll, Image *im);
const char *e32_to_image(const Buf *e32, Image *im);
Buf image_to_lxce(const Image *im);
/* hdr_template: E32 image whose UIDs, flags, heap/stack, version etc. are copied */
Buf image_to_e32(const Image *im, const Buf *hdr_template);

/* Human-readable descriptions for "info". */
void describe_lxce(const Buf *lxce);
void describe_e32(const Buf *e32);

/* E32 helpers */
uint32_t e32_uid_checksum(uint32_t uid1, uint32_t uid2, uint32_t uid3);
int e32_is_dll(const Buf *e32);

#endif
