/*
 * ngpack - small helpers.
 */
#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ngpack.h"

void die(const char *fmt, ...)
{
    va_list ap;
    fputs("error: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

void warn(const char *fmt, ...)
{
    va_list ap;
    fputs("warning: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p)
        die("out of memory");
    return p;
}

void *xcalloc(size_t n, size_t sz)
{
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p)
        die("out of memory");
    return p;
}

void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q)
        die("out of memory");
    return q;
}

char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = (char *)xmalloc(n);
    memcpy(d, s, n);
    return d;
}

uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

uint32_t align_up(uint32_t v, uint32_t a)
{
    return (v + a - 1) & ~(a - 1);
}

Buf read_file(const char *path)
{
    Buf b = {NULL, 0};
    FILE *f = fopen(path, "rb");
    long len;
    if (!f)
        die("cannot open '%s'", path);
    if (fseek(f, 0, SEEK_END) != 0 || (len = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0)
        die("cannot determine size of '%s'", path);
    b.size = (size_t)len;
    b.data = (uint8_t *)xmalloc(b.size);
    if (b.size && fread(b.data, 1, b.size, f) != b.size)
        die("read failed for '%s'", path);
    fclose(f);
    return b;
}

void write_file(const char *path, const uint8_t *data, size_t size)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        die("cannot create '%s'", path);
    if (size && fwrite(data, 1, size, f) != size)
        die("write failed for '%s'", path);
    if (fclose(f) != 0)
        die("write failed for '%s'", path);
}

void out_reserve(Out *o, size_t extra)
{
    if (o->size + extra > o->cap) {
        size_t cap = o->cap ? o->cap : 4096;
        while (cap < o->size + extra)
            cap *= 2;
        o->data = (uint8_t *)xrealloc(o->data, cap);
        o->cap = cap;
    }
}

void out_bytes(Out *o, const void *p, size_t n)
{
    out_reserve(o, n);
    if (n)
        memcpy(o->data + o->size, p, n);
    o->size += n;
}

void out_zero(Out *o, size_t n)
{
    out_reserve(o, n);
    memset(o->data + o->size, 0, n);
    o->size += n;
}

void out_u16(Out *o, uint16_t v)
{
    out_reserve(o, 2);
    wr16(o->data + o->size, v);
    o->size += 2;
}

void out_u32(Out *o, uint32_t v)
{
    out_reserve(o, 4);
    wr32(o->data + o->size, v);
    o->size += 4;
}

void out_align(Out *o, size_t a)
{
    size_t pad = (a - o->size % a) % a;
    out_zero(o, pad);
}
