/*
 * ngpack - LXCE and E32 images.
 *
 * LXCE (the payload inside a packed executable) is a flattened ARM PE image,
 * as produced by the Symbian 6.x arm-epoc-pe toolchain:
 *
 *   0x00 char[4] "LXCE"
 *   0x04 u32     version (1)
 *   0x08 u32     image base (RVAs below are relative to this)
 *   0x0C u32     entry point: EXE startup code, or a DLL's export ordinal 1
 *   0x10 5 x { u32 vaddr; u32 size; }   text, bss, data, imports, relocs
 *   0x38 section data for every section except bss, in that order
 *
 *   imports: PE import descriptors (by ordinal), lookup tables, IATs, names
 *   relocs:  PE base relocation blocks (IMAGE_REL_BASED_HIGHLOW only)
 *
 * E32 is the native Symbian 6.x (EKA1) executable format, in the same flavour
 * as the loader stubs: 0x7C byte header, code = text + import address table
 * (ordinals) + export directory, inferred (type 3) relocations.
 *
 * Both are converted through the Image model declared in ngpack.h.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ngpack.h"

/* E32 header field offsets (Symbian 6.x / EKA1) */
enum {
    H_UID1 = 0x00, H_UID2 = 0x04, H_UID3 = 0x08, H_UIDCK = 0x0C, H_SIG = 0x10,
    H_CPU = 0x14, H_CKCODE = 0x18, H_CKDATA = 0x1C, H_VERSION = 0x20, H_TIME = 0x24,
    H_FLAGS = 0x2C, H_CODESZ = 0x30, H_DATASZ = 0x34, H_HEAPMIN = 0x38, H_HEAPMAX = 0x3C,
    H_STACK = 0x40, H_BSS = 0x44, H_ENTRY = 0x48, H_CODEBASE = 0x4C, H_DATABASE = 0x50,
    H_DLLCNT = 0x54, H_EXPOFF = 0x58, H_EXPCNT = 0x5C, H_TEXTSZ = 0x60, H_CODEOFF = 0x64,
    H_DATAOFF = 0x68, H_IMPOFF = 0x6C, H_CRELOC = 0x70, H_DRELOC = 0x74, H_PRIO = 0x78,
    E32_HDR = 0x7C
};

#define E32_FLAG_DLL     0x01u
#define REL_INFERRED     0x3000u
#define PE_REL_HIGHLOW   3u
#define LXCE_HDR         0x38u
#define LXCE_FILE_ALIGN  0x200u
#define PAGE             0x1000u

static char errbuf[512];

#define FAIL(...)                                          \
    do {                                                   \
        snprintf(errbuf, sizeof errbuf, __VA_ARGS__);      \
        image_free(im);                                    \
        return errbuf;                                     \
    } while (0)

static const char *const lxce_section_names[5] = {"text", "bss", "data", "imports", "relocs"};

/* ------------------------------------------------------------------------ */
/* helpers                                                                  */

void image_free(Image *im)
{
    uint32_t i;
    if (!im)
        return;
    for (i = 0; i < im->ndlls; i++) {
        free(im->dlls[i].name);
        free(im->dlls[i].ordinals);
    }
    free(im->dlls);
    free(im->text);
    free(im->data);
    free(im->relocs);
    memset(im, 0, sizeof *im);
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static void sort_relocs(Image *im)
{
    uint32_t i, n = 0;
    if (!im->nrelocs)
        return;
    qsort(im->relocs, im->nrelocs, sizeof(uint32_t), cmp_u32);
    for (i = 0; i < im->nrelocs; i++)
        if (n == 0 || im->relocs[n - 1] != im->relocs[i])
            im->relocs[n++] = im->relocs[i];
    im->nrelocs = n;
}

static uint32_t sum32(const uint8_t *p, size_t n)
{
    uint32_t s = 0;
    size_t i;
    for (i = 0; i + 4 <= n; i += 4)
        s += rd32(p + i);
    if (i < n) {
        uint8_t tail[4] = {0, 0, 0, 0};
        memcpy(tail, p + i, n - i);
        s += rd32(tail);
    }
    return s;
}

static uint16_t crc_ccitt(const uint8_t *p, size_t n)
{
    uint16_t crc = 0;
    size_t i;
    int b;
    for (i = 0; i < n; i++) {
        crc ^= (uint16_t)(p[i] << 8);
        for (b = 0; b < 8; b++)
            crc = (uint16_t)((crc & 0x8000) ? (crc << 1) ^ 0x1021 : crc << 1);
    }
    return crc;
}

uint32_t e32_uid_checksum(uint32_t uid1, uint32_t uid2, uint32_t uid3)
{
    uint8_t u[12], even[6], odd[6];
    int i;
    wr32(u, uid1);
    wr32(u + 4, uid2);
    wr32(u + 8, uid3);
    for (i = 0; i < 6; i++) {
        even[i] = u[2 * i];
        odd[i] = u[2 * i + 1];
    }
    return ((uint32_t)crc_ccitt(odd, 6) << 16) | crc_ccitt(even, 6);
}

int e32_is_dll(const Buf *e32)
{
    return (rd32(e32->data + H_FLAGS) & E32_FLAG_DLL) != 0;
}

static uint32_t code_size_of(const Image *im)
{
    return im->text_size + 4 * (im->nimports + 1) + (im->is_dll ? 4u : 0u);
}

static int has_data(const Image *im)
{
    return im->data_size || im->bss_size;
}

/* Is a C string terminated inside [p, end)? */
static int str_ok(const uint8_t *p, const uint8_t *end)
{
    while (p < end)
        if (*p++ == 0)
            return 1;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* LXCE -> Image                                                            */

typedef struct {
    uint32_t va, size, off; /* off: file offset, 0 for bss */
} LxSec;

static int lxce_sections(const Buf *lx, LxSec s[5], uint32_t *base, uint32_t *entry)
{
    uint32_t off = LXCE_HDR;
    int k;
    if (!looks_like_lxce(lx->data, lx->size))
        return 0;
    *base = rd32(lx->data + 0x08);
    *entry = rd32(lx->data + 0x0C);
    for (k = 0; k < 5; k++) {
        s[k].va = rd32(lx->data + 0x10 + 8 * k);
        s[k].size = rd32(lx->data + 0x14 + 8 * k);
        s[k].off = 0;
        if (k != 1) {
            s[k].off = off;
            off += s[k].size;
        }
    }
    return 1;
}

const char *lxce_to_image(const Buf *lx, int is_dll, Image *im)
{
    LxSec s[5];
    uint32_t base, entry, k, i;
    uint64_t total = LXCE_HDR;
    uint32_t dva_old = 0, dsz = 0, bss = 0, text_va, text_size, iat_va, code_end;
    uint32_t ddelta = 0, nsites = 0;
    uint32_t *iat_old = NULL, *prefix = NULL, *sites = NULL;
    int hd;

    memset(im, 0, sizeof *im);
    if (!lxce_sections(lx, s, &base, &entry))
        FAIL("not an LXCE image");
    for (k = 0; k < 5; k++)
        if (k != 1)
            total += s[k].size;
    if (total != lx->size)
        FAIL("LXCE section sizes add up to %llu bytes but the image is %llu bytes",
             (unsigned long long)total, (unsigned long long)lx->size);
    if (s[0].size == 0)
        FAIL("LXCE image has no text section");

    im->is_dll = is_dll;
    text_va = s[0].va;
    text_size = s[0].size;

    /* data + bss, laid out contiguously as E32 requires */
    hd = s[1].size || s[2].size;
    if (hd) {
        bss = s[1].size;
        if (s[2].size == 0) {
            dva_old = s[1].va;
            dsz = 0;
        } else {
            dva_old = s[2].va;
            dsz = s[2].size;
            if (bss) {
                if (s[1].va < s[2].va + s[2].size)
                    FAIL("LXCE bss (0x%08X) does not follow data (0x%08X..0x%08X)",
                         (unsigned)s[1].va, (unsigned)s[2].va, (unsigned)(s[2].va + s[2].size));
                dsz = s[1].va - s[2].va; /* pad data up to the start of bss */
            }
        }
        if (!(dva_old + dsz + bss <= text_va || dva_old >= text_va + text_size))
            FAIL("LXCE data/bss overlap the text section");
    }

    im->code_va = text_va;
    im->text_size = text_size;
    im->text = (uint8_t *)xmalloc(text_size);
    memcpy(im->text, lx->data + s[0].off, text_size);
    im->data_size = dsz;
    im->bss_size = bss;
    if (dsz) {
        im->data = (uint8_t *)xcalloc(dsz, 1);
        memcpy(im->data, lx->data + s[2].off, s[2].size);
    }

    /* imports */
    if (s[3].size) {
        const uint8_t *sec = lx->data + s[3].off;
        uint32_t isz = s[3].size, irva = s[3].va - base, cap = 0;
#define IMP_OFF(rva) ((rva) - irva)
#define IMP_IN(rva, n) ((rva) >= irva && (uint64_t)(rva) - irva + (n) <= isz)
        for (i = 0;; i++) {
            const uint8_t *d;
            uint32_t ilt, name, iat, src, cnt = 0, j;
            ImportDll *dll;
            if ((uint64_t)20 * (i + 1) > isz)
                FAIL("LXCE import descriptor table is not terminated");
            d = sec + 20 * i;
            ilt = rd32(d);
            name = rd32(d + 12);
            iat = rd32(d + 16);
            if (!ilt && !name && !iat && !rd32(d + 4) && !rd32(d + 8))
                break;
            src = ilt ? ilt : iat;
            if (!IMP_IN(name, 1) || !str_ok(sec + IMP_OFF(name), sec + isz))
                FAIL("LXCE import %u: DLL name is outside the import section", (unsigned)i);
            if (!IMP_IN(src, 4) || !IMP_IN(iat, 4))
                FAIL("LXCE import %u: thunk table is outside the import section", (unsigned)i);
            while (1) {
                if (!IMP_IN(src + 4 * cnt, 4))
                    FAIL("LXCE import %u: thunk table is not terminated", (unsigned)i);
                if (rd32(sec + IMP_OFF(src) + 4 * cnt) == 0)
                    break;
                cnt++;
            }
            if (!IMP_IN(iat, 4 * cnt))
                FAIL("LXCE import %u: address table is outside the import section", (unsigned)i);
            if (im->ndlls == cap) {
                cap = cap ? cap * 2 : 16;
                im->dlls = (ImportDll *)xrealloc(im->dlls, cap * sizeof *im->dlls);
                iat_old = (uint32_t *)xrealloc(iat_old, cap * sizeof *iat_old);
            }
            dll = &im->dlls[im->ndlls];
            dll->name = xstrdup((const char *)sec + IMP_OFF(name));
            dll->count = cnt;
            dll->ordinals = (uint32_t *)xmalloc((cnt ? cnt : 1) * sizeof(uint32_t));
            iat_old[im->ndlls] = base + iat;
            im->ndlls++;
            for (j = 0; j < cnt; j++) {
                uint32_t t = rd32(sec + IMP_OFF(src) + 4 * j);
                if (!(t & 0x80000000u)) {
                    free(iat_old);
                    FAIL("LXCE import from %s is by name; only ordinal imports are supported",
                         dll->name);
                }
                dll->ordinals[j] = t & 0xFFFFu;
            }
            im->nimports += cnt;
        }
#undef IMP_IN
#undef IMP_OFF
    }
    prefix = (uint32_t *)xmalloc((im->ndlls + 1) * sizeof(uint32_t));
    prefix[0] = 0;
    for (i = 0; i < im->ndlls; i++)
        prefix[i + 1] = prefix[i] + im->dlls[i].count;

    /* E32 layout: IAT right after text, data no lower than the end of code */
    iat_va = text_va + text_size;
    code_end = text_va + code_size_of(im);
    if (hd) {
        im->data_va = dva_old;
        if (dva_old >= text_va && dva_old < align_up(code_end, PAGE))
            im->data_va = align_up(code_end, PAGE);
        ddelta = im->data_va - dva_old;
    }

    /* relocations */
    if (s[4].size) {
        const uint8_t *sec = lx->data + s[4].off;
        uint32_t rsz = s[4].size, q = 0, cap = 0;
        while (q + 8 <= rsz) {
            uint32_t page = rd32(sec + q), bs = rd32(sec + q + 4), e;
            if (bs == 0)
                break;
            if (bs < 8 || (uint64_t)q + bs > rsz) {
                free(iat_old);
                free(prefix);
                free(sites);
                FAIL("LXCE relocation block at +0x%X is malformed", (unsigned)q);
            }
            for (e = 8; e + 2 <= bs; e += 2) {
                uint16_t ent = rd16(sec + q + e);
                if ((ent >> 12) == 0)
                    continue;
                if ((ent >> 12) != PE_REL_HIGHLOW) {
                    free(iat_old);
                    free(prefix);
                    free(sites);
                    FAIL("LXCE relocation type %u is not supported", (unsigned)(ent >> 12));
                }
                if (nsites == cap) {
                    cap = cap ? cap * 2 : 1024;
                    sites = (uint32_t *)xrealloc(sites, cap * sizeof *sites);
                }
                sites[nsites++] = base + page + (ent & 0xFFFu);
            }
            q += bs;
        }
    }

    im->relocs = (uint32_t *)xmalloc((nsites ? nsites : 1) * sizeof(uint32_t));
    for (i = 0; i < nsites; i++) {
        uint32_t site = sites[i], v, nv;
        uint8_t *w;
        if (site >= text_va && (uint64_t)site + 4 <= (uint64_t)text_va + text_size) {
            w = im->text + (site - text_va);
            im->relocs[im->nrelocs++] = site;
        } else if (dsz && site >= dva_old && (uint64_t)site + 4 <= (uint64_t)dva_old + dsz) {
            w = im->data + (site - dva_old);
            im->relocs[im->nrelocs++] = site + ddelta;
        } else {
            free(iat_old);
            free(prefix);
            free(sites);
            FAIL("relocation at 0x%08X is outside text and data", (unsigned)site);
        }
        v = rd32(w);
        if (hd && v >= dva_old && (uint64_t)v <= (uint64_t)dva_old + dsz + bss) {
            nv = v + ddelta;
        } else if (v >= text_va && (uint64_t)v <= (uint64_t)text_va + text_size) {
            nv = v;
        } else {
            uint32_t j;
            nv = 0;
            for (j = 0; j < im->ndlls; j++) {
                if (v >= iat_old[j] && v < iat_old[j] + 4 * im->dlls[j].count &&
                    (v - iat_old[j]) % 4 == 0) {
                    nv = iat_va + 4 * (prefix[j] + (v - iat_old[j]) / 4);
                    break;
                }
            }
            if (j == im->ndlls) {
                /* Outside every section (e.g. a computed address used as a bound).
                 * The E32 loader relocates such values with the data delta. */
                nv = v + ddelta;
                im->nstray++;
            }
        }
        wr32(w, nv);
    }
    free(iat_old);
    free(prefix);
    free(sites);
    sort_relocs(im);

    if (entry < text_va || entry >= text_va + text_size)
        FAIL("LXCE entry point 0x%08X is outside the text section", (unsigned)entry);
    im->entry = entry;
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* E32 -> Image                                                             */

/* Calls cb for every relocation entry in an E32 relocation section. */
typedef const char *(*RelocCb)(void *ctx, uint32_t offset, unsigned type);

static const char *walk_e32_relocs(const Buf *e, uint32_t off, const char *what, RelocCb cb,
                                   void *ctx)
{
    uint32_t size, q;
    if (!off)
        return NULL;
    if ((uint64_t)off + 8 > e->size) {
        snprintf(errbuf, sizeof errbuf, "E32 %s relocation section is outside the file", what);
        return errbuf;
    }
    size = rd32(e->data + off);
    if ((uint64_t)off + 8 + size > e->size) {
        snprintf(errbuf, sizeof errbuf, "E32 %s relocation section is truncated", what);
        return errbuf;
    }
    for (q = 0; q + 8 <= size;) {
        const uint8_t *b = e->data + off + 8 + q;
        uint32_t page = rd32(b), bs = rd32(b + 4), i;
        if (bs < 8 || q + bs > size) {
            snprintf(errbuf, sizeof errbuf, "E32 %s relocation block is malformed", what);
            return errbuf;
        }
        for (i = 8; i + 2 <= bs; i += 2) {
            uint16_t ent = rd16(b + i);
            const char *err;
            if ((ent >> 12) == 0)
                continue;
            if ((err = cb(ctx, page + (ent & 0xFFFu), ent >> 12)) != NULL)
                return err;
        }
        q += bs;
    }
    return NULL;
}

typedef struct {
    const Buf *e;
    Image *im;
    int in_data;           /* walking data relocations */
    uint32_t codebase, codesz, textsz, database, datasz, bss, ddelta;
    uint32_t cap;
} E32Ctx;

static const char *e32_reloc_cb(void *vctx, uint32_t offset, unsigned type)
{
    E32Ctx *c = (E32Ctx *)vctx;
    Image *im = c->im;
    uint8_t *w;
    uint32_t v, nv, site;

    if (!c->in_data) {
        if ((uint64_t)offset + 4 > c->textsz) {
            snprintf(errbuf, sizeof errbuf,
                     "E32 code relocation at +0x%X is outside the text section", (unsigned)offset);
            return errbuf;
        }
        w = im->text + offset;
        site = im->code_va + offset;
    } else {
        if ((uint64_t)offset + 4 > c->datasz) {
            snprintf(errbuf, sizeof errbuf,
                     "E32 data relocation at +0x%X is outside the data section", (unsigned)offset);
            return errbuf;
        }
        w = im->data + offset;
        site = im->data_va + offset;
    }
    if (type != 1 && type != 2 && type != 3) {
        snprintf(errbuf, sizeof errbuf, "E32 relocation type %u is not supported", type);
        return errbuf;
    }
    v = rd32(w);
    if (type == 3)
        type = (v >= c->codebase && v - c->codebase < c->codesz) ? 1 : 2;
    if (type == 1) {
        uint64_t text_end = (uint64_t)c->codebase + c->textsz;
        int in_text = v >= c->codebase && (uint64_t)v <= text_end;
        int in_iat = (uint64_t)v >= text_end && (uint64_t)v < text_end + 4u * im->nimports &&
                     ((uint64_t)v - text_end) % 4 == 0;
        if (!in_text && !in_iat) {
            snprintf(errbuf, sizeof errbuf,
                     "value 0x%08X relocated at 0x%08X points into the E32 code section but not "
                     "into text or the import address table", (unsigned)v, (unsigned)site);
            return errbuf;
        }
        nv = v; /* text and IAT sit at the same addresses in the model */
    } else {
        if (v < c->database || (uint64_t)v > (uint64_t)c->database + c->datasz + c->bss)
            im->nstray++; /* outside data too: still relocated with the data delta */
        nv = v + c->ddelta;
    }
    wr32(w, nv);
    if (im->nrelocs == c->cap) {
        c->cap = c->cap ? c->cap * 2 : 1024;
        im->relocs = (uint32_t *)xrealloc(im->relocs, c->cap * sizeof(uint32_t));
    }
    im->relocs[im->nrelocs++] = site;
    return NULL;
}

const char *e32_to_image(const Buf *e, Image *im)
{
    const uint8_t *h = e->data;
    uint32_t codeoff, codesz, textsz, dataoff, datasz, bss, dllcnt, impoff, expoff, expcnt;
    uint32_t codebase, database, i, k = 0;
    uint32_t code_end_model;
    E32Ctx ctx;
    const char *err;

    memset(im, 0, sizeof *im);
    if (!looks_like_e32(e->data, e->size))
        FAIL("not a Symbian E32 image (no 'EPOC' signature)");
    if (looks_like_packed(e->data, e->size))
        FAIL("this is a packed executable; unpack it first");

    codeoff = rd32(h + H_CODEOFF);
    codesz = rd32(h + H_CODESZ);
    textsz = rd32(h + H_TEXTSZ);
    dataoff = rd32(h + H_DATAOFF);
    datasz = rd32(h + H_DATASZ);
    bss = rd32(h + H_BSS);
    dllcnt = rd32(h + H_DLLCNT);
    impoff = rd32(h + H_IMPOFF);
    expoff = rd32(h + H_EXPOFF);
    expcnt = rd32(h + H_EXPCNT);
    codebase = rd32(h + H_CODEBASE);
    database = rd32(h + H_DATABASE);

    if (codeoff < E32_HDR || (uint64_t)codeoff + codesz > e->size)
        FAIL("E32 code section is outside the file");
    if (textsz > codesz)
        FAIL("E32 text size is larger than the code size");
    if (datasz && (dataoff < E32_HDR || (uint64_t)dataoff + datasz > e->size))
        FAIL("E32 data section is outside the file");

    im->is_dll = (rd32(h + H_FLAGS) & E32_FLAG_DLL) != 0;
    im->code_va = codebase;
    im->text_size = textsz;
    im->text = (uint8_t *)xmalloc(textsz ? textsz : 1);
    memcpy(im->text, h + codeoff, textsz);

    /* imports: E32ImportBlock { u32 name offset; u32 count; u32 ordinals[count]; } */
    if (dllcnt) {
        const uint8_t *sec;
        uint32_t isz, p = 4;
        if (!impoff || (uint64_t)impoff + 4 > e->size)
            FAIL("E32 import section is outside the file");
        sec = h + impoff;
        isz = rd32(sec);
        if ((uint64_t)impoff + isz > e->size)
            FAIL("E32 import section is truncated");
        im->dlls = (ImportDll *)xcalloc(dllcnt, sizeof *im->dlls);
        for (i = 0; i < dllcnt; i++) {
            uint32_t nameoff, cnt, j;
            if ((uint64_t)p + 8 > isz)
                FAIL("E32 import block %u is outside the import section", (unsigned)i);
            nameoff = rd32(sec + p);
            cnt = rd32(sec + p + 4);
            p += 8;
            if ((uint64_t)p + 4ull * cnt > isz)
                FAIL("E32 import block %u is truncated", (unsigned)i);
            if (nameoff >= isz || !str_ok(sec + nameoff, sec + isz))
                FAIL("E32 import block %u: bad DLL name offset", (unsigned)i);
            im->dlls[i].name = xstrdup((const char *)sec + nameoff);
            im->dlls[i].count = cnt;
            im->dlls[i].ordinals = (uint32_t *)xmalloc((cnt ? cnt : 1) * sizeof(uint32_t));
            im->ndlls = i + 1;
            for (j = 0; j < cnt; j++)
                im->dlls[i].ordinals[j] = rd32(sec + p + 4 * j);
            p += 4 * cnt;
            im->nimports += cnt;
        }
        if ((uint64_t)textsz + 4ull * im->nimports > codesz)
            FAIL("E32 import address table does not fit in the code section");
        for (i = 0; i < im->ndlls; i++) {
            uint32_t j;
            for (j = 0; j < im->dlls[i].count; j++, k++) {
                uint32_t slot = rd32(h + codeoff + textsz + 4 * k);
                if (slot != im->dlls[i].ordinals[j])
                    FAIL("E32 import address table slot %u (0x%X) does not match the import "
                         "section (%s ordinal %u)", (unsigned)k, (unsigned)slot,
                         im->dlls[i].name, (unsigned)im->dlls[i].ordinals[j]);
            }
        }
    }

    /* entry point */
    if (im->is_dll) {
        if (expcnt == 0)
            FAIL("E32 DLL has no exports; the LXCE format needs export ordinal 1");
        if (expcnt > 1)
            FAIL("E32 DLL has %u exports; the LXCE format can only carry one", (unsigned)expcnt);
        if (expoff < codeoff || (uint64_t)expoff + 4 > (uint64_t)codeoff + codesz)
            FAIL("E32 export directory is outside the code section");
        im->entry = codebase + rd32(h + expoff);
        if (rd32(h + H_ENTRY) != 0)
            warn("E32 DLL entry point is not at the start of the code; the LXCE format "
                 "assumes it is");
    } else {
        im->entry = codebase + rd32(h + H_ENTRY);
    }
    if (im->entry < codebase || im->entry - codebase >= textsz)
        FAIL("E32 entry point / export is outside the text section");

    /* data: keep it clear of the model's code section */
    im->data_size = datasz;
    im->bss_size = bss;
    if (datasz) {
        im->data = (uint8_t *)xmalloc(datasz);
        memcpy(im->data, h + dataoff, datasz);
    }
    memset(&ctx, 0, sizeof ctx);
    if (datasz || bss) {
        uint32_t limit;
        code_end_model = codebase + code_size_of(im);
        limit = align_up(code_end_model > codebase + codesz ? code_end_model : codebase + codesz,
                         PAGE);
        im->data_va = database;
        if ((uint64_t)database + datasz + bss > codebase && database < limit)
            im->data_va = limit;
        ctx.ddelta = im->data_va - database;
    }

    /* relocations */
    ctx.e = e;
    ctx.im = im;
    ctx.codebase = codebase;
    ctx.codesz = codesz;
    ctx.textsz = textsz;
    ctx.database = database;
    ctx.datasz = datasz;
    ctx.bss = bss;
    ctx.in_data = 0;
    if ((err = walk_e32_relocs(e, rd32(h + H_CRELOC), "code", e32_reloc_cb, &ctx)) != NULL) {
        image_free(im);
        return err;
    }
    ctx.in_data = 1;
    if ((err = walk_e32_relocs(e, rd32(h + H_DRELOC), "data", e32_reloc_cb, &ctx)) != NULL) {
        image_free(im);
        return err;
    }
    sort_relocs(im);
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Image -> E32                                                             */

static void build_e32_relocs(Out *o, const uint32_t *offs, uint32_t n)
{
    uint32_t i = 0, count = 0;
    size_t start;
    out_u32(o, 0); /* size of blocks, patched below */
    out_u32(o, 0); /* number of relocations */
    start = o->size;
    while (i < n) {
        uint32_t page = offs[i] & ~(PAGE - 1), j = i;
        size_t blk = o->size;
        out_u32(o, page);
        out_u32(o, 0);
        while (j < n && (offs[j] & ~(PAGE - 1)) == page) {
            out_u16(o, (uint16_t)(REL_INFERRED | (offs[j] & (PAGE - 1))));
            j++;
        }
        if ((j - i) & 1)
            out_u16(o, 0);
        wr32(o->data + blk + 4, (uint32_t)(o->size - blk));
        count += j - i;
        i = j;
    }
    wr32(o->data + start - 8, (uint32_t)(o->size - start));
    wr32(o->data + start - 4, count);
}

Buf image_to_e32(const Image *im, const Buf *tmpl)
{
    Out code = {NULL, 0, 0}, imp = {NULL, 0, 0}, crel = {NULL, 0, 0}, drel = {NULL, 0, 0};
    Out f = {NULL, 0, 0};
    uint32_t *coffs, *doffs, nc = 0, nd = 0, i, j, nameoff;
    uint32_t flags, codeoff, dataoff = 0, impoff = 0, creloff = 0, dreloff = 0;
    uint8_t hdr[E32_HDR];
    Buf res;

    if (!looks_like_e32(tmpl->data, tmpl->size))
        die("E32 header template is not an E32 image");

    /* code = text + IAT (ordinals, 0-terminated) + export directory */
    out_bytes(&code, im->text, im->text_size);
    for (i = 0; i < im->ndlls; i++)
        for (j = 0; j < im->dlls[i].count; j++)
            out_u32(&code, im->dlls[i].ordinals[j]);
    out_u32(&code, 0);
    if (im->is_dll)
        out_u32(&code, im->entry - im->code_va);
    if (has_data(im) && im->data_va < im->code_va + code.size &&
        (uint64_t)im->data_va + im->data_size + im->bss_size > im->code_va)
        die("internal error: data overlaps code in E32 layout");

    /* import section */
    if (im->ndlls) {
        out_u32(&imp, 0);
        nameoff = 4;
        for (i = 0; i < im->ndlls; i++)
            nameoff += 8 + 4 * im->dlls[i].count;
        for (i = 0; i < im->ndlls; i++) {
            out_u32(&imp, nameoff);
            out_u32(&imp, im->dlls[i].count);
            for (j = 0; j < im->dlls[i].count; j++)
                out_u32(&imp, im->dlls[i].ordinals[j]);
            nameoff += (uint32_t)strlen(im->dlls[i].name) + 1;
        }
        for (i = 0; i < im->ndlls; i++)
            out_bytes(&imp, im->dlls[i].name, strlen(im->dlls[i].name) + 1);
        out_align(&imp, 4);
        wr32(imp.data, (uint32_t)imp.size);
    }

    /* relocations, split into code and data */
    coffs = (uint32_t *)xmalloc((im->nrelocs + 1) * sizeof(uint32_t));
    doffs = (uint32_t *)xmalloc((im->nrelocs + 1) * sizeof(uint32_t));
    for (i = 0; i < im->nrelocs; i++) {
        uint32_t s = im->relocs[i];
        if (s >= im->code_va && s - im->code_va < im->text_size)
            coffs[nc++] = s - im->code_va;
        else
            doffs[nd++] = s - im->data_va;
    }
    if (nc)
        build_e32_relocs(&crel, coffs, nc);
    if (nd)
        build_e32_relocs(&drel, doffs, nd);
    free(coffs);
    free(doffs);

    /* file layout: header, code, data, imports, code relocs, data relocs */
    codeoff = E32_HDR;
    out_zero(&f, E32_HDR);
    out_bytes(&f, code.data, code.size);
    if (im->data_size) {
        dataoff = (uint32_t)f.size;
        out_bytes(&f, im->data, im->data_size);
        out_align(&f, 4);
    }
    if (imp.size) {
        impoff = (uint32_t)f.size;
        out_bytes(&f, imp.data, imp.size);
    }
    if (crel.size) {
        creloff = (uint32_t)f.size;
        out_bytes(&f, crel.data, crel.size);
    }
    if (drel.size) {
        dreloff = (uint32_t)f.size;
        out_bytes(&f, drel.data, drel.size);
    }

    /* header: identity from the template, layout from the image */
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr + H_UID1, tmpl->data + H_UID1, 12);
    wr32(hdr + H_UIDCK, e32_uid_checksum(rd32(hdr), rd32(hdr + 4), rd32(hdr + 8)));
    memcpy(hdr + H_SIG, "EPOC", 4);
    wr32(hdr + H_CPU, rd32(tmpl->data + H_CPU));
    wr32(hdr + H_CKCODE, sum32(code.data, code.size));
    wr32(hdr + H_CKDATA, im->data_size ? sum32(im->data, im->data_size) : 0);
    memcpy(hdr + H_VERSION, tmpl->data + H_VERSION, 4);
    memcpy(hdr + H_TIME, tmpl->data + H_TIME, 8);
    flags = rd32(tmpl->data + H_FLAGS);
    flags = im->is_dll ? (flags | E32_FLAG_DLL) : (flags & ~E32_FLAG_DLL);
    wr32(hdr + H_FLAGS, flags);
    wr32(hdr + H_CODESZ, (uint32_t)code.size);
    wr32(hdr + H_DATASZ, im->data_size);
    wr32(hdr + H_HEAPMIN, rd32(tmpl->data + H_HEAPMIN));
    wr32(hdr + H_HEAPMAX, rd32(tmpl->data + H_HEAPMAX));
    wr32(hdr + H_STACK, rd32(tmpl->data + H_STACK));
    wr32(hdr + H_BSS, im->bss_size);
    wr32(hdr + H_ENTRY, im->is_dll ? 0 : im->entry - im->code_va);
    wr32(hdr + H_CODEBASE, im->code_va);
    wr32(hdr + H_DATABASE, has_data(im) ? im->data_va : 0);
    wr32(hdr + H_DLLCNT, im->ndlls);
    wr32(hdr + H_EXPOFF, im->is_dll ? codeoff + (uint32_t)code.size - 4 : 0);
    wr32(hdr + H_EXPCNT, im->is_dll ? 1 : 0);
    wr32(hdr + H_TEXTSZ, im->text_size);
    wr32(hdr + H_CODEOFF, codeoff);
    wr32(hdr + H_DATAOFF, dataoff);
    wr32(hdr + H_IMPOFF, impoff);
    wr32(hdr + H_CRELOC, creloff);
    wr32(hdr + H_DRELOC, dreloff);
    wr32(hdr + H_PRIO, rd32(tmpl->data + H_PRIO));
    memcpy(f.data, hdr, sizeof hdr);

    free(code.data);
    free(imp.data);
    free(crel.data);
    free(drel.data);
    res.data = f.data;
    res.size = f.size;
    return res;
}

/* ------------------------------------------------------------------------ */
/* Image -> LXCE                                                            */

Buf image_to_lxce(const Image *im)
{
    Out o = {NULL, 0, 0}, imp = {NULL, 0, 0}, rel = {NULL, 0, 0};
    uint8_t *text, *data = NULL;
    uint32_t text_l = align_up(im->text_size, LXCE_FILE_ALIGN);
    uint32_t lowest, base, end, imp_va, rel_va, iat_va = im->code_va + im->text_size;
    uint32_t *pe_slot = NULL, i, j, k;
    int hd = has_data(im);
    Buf res;

    text = (uint8_t *)xcalloc(text_l, 1);
    memcpy(text, im->text, im->text_size);
    if (im->data_size) {
        data = (uint8_t *)xmalloc(im->data_size);
        memcpy(data, im->data, im->data_size);
    }

    lowest = im->code_va;
    if (hd && im->data_va < lowest)
        lowest = im->data_va;
    base = lowest & ~(PAGE - 1);
    if (base >= PAGE)
        base -= PAGE;

    end = im->code_va + text_l;
    if (hd && im->data_va + im->data_size + im->bss_size > end)
        end = im->data_va + im->data_size + im->bss_size;
    imp_va = align_up(end, PAGE);

    /* import section: descriptors, lookup tables, address tables, names */
    if (im->ndlls) {
        uint32_t desc_sz = 20 * (im->ndlls + 1), ilt_off = desc_sz, thunks = 0, iat_off, name_off;
        for (i = 0; i < im->ndlls; i++)
            thunks += 4 * (im->dlls[i].count + 1);
        iat_off = ilt_off + thunks;
        name_off = iat_off + thunks;
        pe_slot = (uint32_t *)xmalloc((im->nimports + 1) * sizeof(uint32_t));

        out_zero(&imp, name_off);
        {
            uint32_t t = 0;
            for (i = 0, k = 0; i < im->ndlls; i++) {
                uint8_t *d = imp.data + 20 * i;
                wr32(d, imp_va - base + ilt_off + t);
                wr32(d + 12, imp_va - base + (uint32_t)imp.size);
                wr32(d + 16, imp_va - base + iat_off + t);
                for (j = 0; j < im->dlls[i].count; j++, k++) {
                    wr32(imp.data + ilt_off + t, 0x80000000u | im->dlls[i].ordinals[j]);
                    wr32(imp.data + iat_off + t, 0x80000000u | im->dlls[i].ordinals[j]);
                    pe_slot[k] = imp_va + iat_off + t;
                    t += 4;
                }
                t += 4; /* terminator */
                out_bytes(&imp, im->dlls[i].name, strlen(im->dlls[i].name) + 1);
                out_align(&imp, 2);
            }
        }
        out_align(&imp, LXCE_FILE_ALIGN);
    }

    /* relocations: translate values into the LXCE layout and emit PE blocks */
    for (i = 0; i < im->nrelocs; i++) {
        uint32_t s = im->relocs[i], v, nv;
        uint8_t *w;
        if (s >= im->code_va && s - im->code_va < im->text_size)
            w = text + (s - im->code_va);
        else
            w = data + (s - im->data_va);
        v = rd32(w);
        if (im->nimports && v >= iat_va && v - iat_va < 4 * im->nimports && (v - iat_va) % 4 == 0)
            nv = pe_slot[(v - iat_va) / 4];
        else if (v >= im->code_va && v - im->code_va <= im->text_size)
            nv = v;
        else
            nv = v; /* data, bss, or a stray value: data keeps its address in LXCE */
        wr32(w, nv);
    }
    i = 0;
    while (i < im->nrelocs) {
        uint32_t page = (im->relocs[i] - base) & ~(PAGE - 1);
        size_t blk = rel.size;
        out_u32(&rel, page);
        out_u32(&rel, 0);
        j = i;
        while (j < im->nrelocs && ((im->relocs[j] - base) & ~(PAGE - 1)) == page) {
            out_u16(&rel, (uint16_t)((PE_REL_HIGHLOW << 12) | ((im->relocs[j] - base) & (PAGE - 1))));
            j++;
        }
        if ((j - i) & 1)
            out_u16(&rel, 0);
        wr32(rel.data + blk + 4, (uint32_t)(rel.size - blk));
        i = j;
    }
    out_zero(&rel, 8); /* end marker */
    out_align(&rel, LXCE_FILE_ALIGN);
    rel_va = align_up(imp_va + (uint32_t)imp.size, PAGE);

    /* assemble */
    out_bytes(&o, "LXCE", 4);
    out_u32(&o, 1);
    out_u32(&o, base);
    out_u32(&o, im->entry);
    out_u32(&o, im->code_va);
    out_u32(&o, text_l);
    out_u32(&o, im->bss_size ? im->data_va + im->data_size : 0);
    out_u32(&o, im->bss_size);
    out_u32(&o, im->data_size ? im->data_va : 0);
    out_u32(&o, im->data_size);
    out_u32(&o, imp.size ? imp_va : 0);
    out_u32(&o, (uint32_t)imp.size);
    out_u32(&o, rel_va);
    out_u32(&o, (uint32_t)rel.size);
    out_bytes(&o, text, text_l);
    if (im->data_size)
        out_bytes(&o, data, im->data_size);
    out_bytes(&o, imp.data, imp.size);
    out_bytes(&o, rel.data, rel.size);

    free(text);
    free(data);
    free(pe_slot);
    free(imp.data);
    free(rel.data);
    res.data = o.data;
    res.size = o.size;
    return res;
}

/* ------------------------------------------------------------------------ */
/* descriptions                                                             */

void describe_lxce(const Buf *lx)
{
    LxSec s[5];
    uint32_t base, entry, k;
    uint64_t total = LXCE_HDR;
    if (!lxce_sections(lx, s, &base, &entry)) {
        printf("  not an LXCE image\n");
        return;
    }
    printf("  LXCE version  : %u\n", (unsigned)rd32(lx->data + 4));
    printf("  image base    : 0x%08X\n", (unsigned)base);
    printf("  entry point   : 0x%08X\n", (unsigned)entry);
    printf("  sections      :  name      vaddr       size        file offset\n");
    for (k = 0; k < 5; k++) {
        printf("                   %-8s  0x%08X  0x%08X  ", lxce_section_names[k],
               (unsigned)s[k].va, (unsigned)s[k].size);
        if (k == 1)
            printf("(not stored)\n");
        else
            printf("0x%08X\n", (unsigned)s[k].off);
        if (k != 1)
            total += s[k].size;
    }
    if (total != lx->size)
        printf("  consistency   : WARNING: sections add up to %llu bytes, image is %llu\n",
               (unsigned long long)total, (unsigned long long)lx->size);
    else
        printf("  consistency   : OK\n");
}

void describe_e32(const Buf *e)
{
    const uint8_t *h = e->data;
    uint32_t uid1 = rd32(h), uid2 = rd32(h + 4), uid3 = rd32(h + 8);
    uint32_t codeoff = rd32(h + H_CODEOFF), codesz = rd32(h + H_CODESZ);
    uint32_t dataoff = rd32(h + H_DATAOFF), datasz = rd32(h + H_DATASZ);
    uint32_t ck, i, p;
    int code_ok = (uint64_t)codeoff + codesz <= e->size;
    int data_ok = !datasz || (uint64_t)dataoff + datasz <= e->size;

    printf("  UIDs          : 0x%08X 0x%08X 0x%08X\n", (unsigned)uid1, (unsigned)uid2,
           (unsigned)uid3);
    ck = e32_uid_checksum(uid1, uid2, uid3);
    printf("  UID checksum  : 0x%08X (%s)\n", (unsigned)rd32(h + H_UIDCK),
           ck == rd32(h + H_UIDCK) ? "OK" : "BAD");
    printf("  type          : %s\n", (rd32(h + H_FLAGS) & E32_FLAG_DLL) ? "DLL" : "EXE");
    printf("  flags         : 0x%08X\n", (unsigned)rd32(h + H_FLAGS));
    printf("  code          : base 0x%08X, size 0x%X (text 0x%X), file offset 0x%X\n",
           (unsigned)rd32(h + H_CODEBASE), (unsigned)codesz, (unsigned)rd32(h + H_TEXTSZ),
           (unsigned)codeoff);
    printf("  data          : base 0x%08X, size 0x%X, bss 0x%X\n",
           (unsigned)rd32(h + H_DATABASE), (unsigned)datasz, (unsigned)rd32(h + H_BSS));
    printf("  entry point   : code + 0x%X\n", (unsigned)rd32(h + H_ENTRY));
    printf("  heap / stack  : 0x%X-0x%X / 0x%X\n", (unsigned)rd32(h + H_HEAPMIN),
           (unsigned)rd32(h + H_HEAPMAX), (unsigned)rd32(h + H_STACK));
    printf("  exports       : %u\n", (unsigned)rd32(h + H_EXPCNT));
    if (code_ok)
        printf("  code checksum : 0x%08X (%s)\n", (unsigned)rd32(h + H_CKCODE),
               sum32(h + codeoff, codesz) == rd32(h + H_CKCODE) ? "OK" : "BAD");
    else
        printf("  code checksum : code section is outside the file\n");
    if (datasz) {
        if (data_ok)
            printf("  data checksum : 0x%08X (%s)\n", (unsigned)rd32(h + H_CKDATA),
                   sum32(h + dataoff, datasz) == rd32(h + H_CKDATA) ? "OK" : "BAD");
        else
            printf("  data checksum : data section is outside the file\n");
    }

    /* imports */
    if (rd32(h + H_DLLCNT) && rd32(h + H_IMPOFF) && (uint64_t)rd32(h + H_IMPOFF) + 4 <= e->size) {
        const uint8_t *sec = h + rd32(h + H_IMPOFF);
        uint32_t isz = rd32(sec), total = 0;
        if ((uint64_t)rd32(h + H_IMPOFF) + isz > e->size)
            isz = (uint32_t)(e->size - rd32(h + H_IMPOFF));
        printf("  imports       : %u DLLs\n", (unsigned)rd32(h + H_DLLCNT));
        for (i = 0, p = 4; i < rd32(h + H_DLLCNT) && p + 8 <= isz; i++) {
            uint32_t nameoff = rd32(sec + p), cnt = rd32(sec + p + 4);
            const char *name = (nameoff < isz && str_ok(sec + nameoff, sec + isz))
                                   ? (const char *)sec + nameoff
                                   : "(bad name)";
            printf("                  %4u x %s\n", (unsigned)cnt, name);
            total += cnt;
            p += 8 + 4 * cnt;
        }
        printf("                  %4u total\n", (unsigned)total);
    }
    for (i = 0; i < 2; i++) {
        uint32_t off = rd32(h + (i ? H_DRELOC : H_CRELOC));
        if (off && (uint64_t)off + 8 <= e->size)
            printf("  %s relocs   : %u\n", i ? "data" : "code", (unsigned)rd32(h + off + 4));
    }
}
