/*
 * ngpack - packed executable container.
 *
 *   +------------------------+  0
 *   | E32 loader stub        |  ordinary Symbian E32Image ("EPOC" at 0x10)
 *   +------------------------+  payload offset
 *   | gzip member            |  1f 8b 08 ... deflate ... CRC32 ISIZE
 *   +------------------------+  file size - 4
 *   | u32 payload offset     |  where the gzip member starts
 *   +------------------------+  file size
 *
 * The stub loads e:\system\libs\ecstb.dll, which reads the gzip member from
 * the file and runs the LXCE image inside it.
 */
#include <stdlib.h>
#include <string.h>

#include <zlib.h>

#include "ngpack.h"

#define E32_MIN_HEADER 0x7C
#define GZIP_MIN       18

int looks_like_e32(const uint8_t *d, size_t n)
{
    return n >= E32_MIN_HEADER && memcmp(d + 0x10, "EPOC", 4) == 0;
}

int looks_like_lxce(const uint8_t *d, size_t n)
{
    return n >= 0x38 && memcmp(d, "LXCE", 4) == 0;
}

int looks_like_packed(const uint8_t *d, size_t n)
{
    uint32_t off;
    if (!looks_like_e32(d, n) || n < E32_MIN_HEADER + GZIP_MIN + 4)
        return 0;
    off = rd32(d + n - 4);
    return off >= E32_MIN_HEADER && (size_t)off + GZIP_MIN <= n - 4 && d[off] == 0x1F &&
           d[off + 1] == 0x8B;
}

static uint32_t crc_of(const uint8_t *p, size_t n)
{
    uLong c = crc32(0L, Z_NULL, 0);
    while (n) {
        uInt chunk = n > 0x40000000u ? 0x40000000u : (uInt)n;
        c = crc32(c, p, chunk);
        p += chunk;
        n -= chunk;
    }
    return (uint32_t)c;
}

static int inflate_raw(const uint8_t *src, size_t src_len, size_t hint, Buf *out,
                       size_t *consumed, const char **err)
{
    z_stream zs;
    size_t cap = hint ? hint : src_len * 4 + 1024;
    int rc;

    memset(&zs, 0, sizeof zs);
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
        *err = "inflateInit2 failed";
        return -1;
    }
    out->data = (uint8_t *)xmalloc(cap);
    zs.next_in = (Bytef *)src;
    zs.avail_in = (uInt)src_len;
    do {
        if (zs.total_out == cap) {
            cap *= 2;
            out->data = (uint8_t *)xrealloc(out->data, cap);
        }
        zs.next_out = out->data + zs.total_out;
        zs.avail_out = (uInt)(cap - zs.total_out);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc == Z_BUF_ERROR && zs.avail_in == 0) {
            *err = "compressed data is truncated";
            goto fail;
        }
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
            *err = zs.msg ? zs.msg : "inflate failed";
            goto fail;
        }
    } while (rc != Z_STREAM_END);
    out->size = zs.total_out;
    *consumed = zs.total_in;
    inflateEnd(&zs);
    return 0;

fail:
    inflateEnd(&zs);
    free(out->data);
    out->data = NULL;
    return -1;
}

const char *parse_container(const Buf *file, Container *c)
{
    const uint8_t *d = file->data;
    size_t end, p, consumed = 0;
    uint32_t off, hint;
    uint8_t flg;
    const char *err = NULL;

    memset(c, 0, sizeof *c);
    if (!looks_like_e32(d, file->size))
        return "not a Symbian E32 image (no 'EPOC' signature)";
    if (!looks_like_packed(d, file->size))
        return "no packed payload found (trailer does not point at a gzip member); "
               "this is probably a plain, uncompressed E32 image";

    end = file->size - 4;
    off = rd32(d + end);
    if (d[off + 2] != 8)
        return "gzip member is not deflate-compressed";

    flg = d[off + 3];
    p = off + 10;
    if (flg & 0x04) { /* FEXTRA */
        if (p + 2 > end)
            return "gzip header is truncated";
        p += 2 + (size_t)rd16(d + p);
    }
    if (flg & 0x08) { /* FNAME */
        while (p < end && d[p])
            p++;
        p++;
    }
    if (flg & 0x10) { /* FCOMMENT */
        while (p < end && d[p])
            p++;
        p++;
    }
    if (flg & 0x02) /* FHCRC */
        p += 2;
    if (p >= end)
        return "gzip header is truncated";

    hint = rd32(d + end - 4); /* gzip ISIZE when there is no slack; only a size hint */
    if (hint > (256u << 20))
        hint = 0;
    if (inflate_raw(d + p, end - p, hint, &c->payload, &consumed, &err) != 0)
        return err;
    p += consumed;
    if (p + 8 > end) {
        free(c->payload.data);
        return "gzip trailer is missing";
    }
    if (rd32(d + p) != crc_of(c->payload.data, c->payload.size)) {
        free(c->payload.data);
        return "gzip CRC32 mismatch (file is corrupt)";
    }
    if (rd32(d + p + 4) != (uint32_t)c->payload.size) {
        free(c->payload.data);
        return "gzip ISIZE mismatch (file is corrupt)";
    }

    c->stub.data = file->data;
    c->stub.size = off;
    c->payload_offset = off;
    c->packed_size = p + 8 - off;
    c->slack = end - (p + 8);
    return NULL;
}

Buf build_container(const Buf *stub, const Buf *payload, int level)
{
    Out o = {NULL, 0, 0};
    z_stream zs;
    Buf res;
    Container check;
    const char *err;
    uLong bound;
    int rc;

    if (!looks_like_e32(stub->data, stub->size))
        die("stub is not a Symbian E32 image (no 'EPOC' signature)");

    out_bytes(&o, stub->data, stub->size);

    /* gzip header, matching the retail files: no flags, mtime 0, OS = NTFS */
    {
        uint8_t hdr[10] = {0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0x0B};
        hdr[8] = (uint8_t)(level >= 9 ? 2 : (level <= 1 ? 4 : 0));
        out_bytes(&o, hdr, sizeof hdr);
    }

    memset(&zs, 0, sizeof zs);
    if (deflateInit2(&zs, level, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        die("deflateInit2 failed");
    bound = deflateBound(&zs, (uLong)payload->size);
    out_reserve(&o, bound + 12);
    zs.next_in = (Bytef *)payload->data;
    zs.avail_in = (uInt)payload->size;
    zs.next_out = o.data + o.size;
    zs.avail_out = (uInt)bound;
    rc = deflate(&zs, Z_FINISH);
    if (rc != Z_STREAM_END)
        die("deflate failed");
    o.size += zs.total_out;
    deflateEnd(&zs);

    out_u32(&o, crc_of(payload->data, payload->size));
    out_u32(&o, (uint32_t)payload->size);
    out_u32(&o, (uint32_t)stub->size);

    res.data = o.data;
    res.size = o.size;

    /* self-check: the result must unpack to exactly what went in */
    err = parse_container(&res, &check);
    if (err)
        die("internal error: packed file does not parse: %s", err);
    if (check.payload.size != payload->size ||
        memcmp(check.payload.data, payload->data, payload->size) != 0 ||
        check.stub.size != stub->size)
        die("internal error: packed file does not round-trip");
    free(check.payload.data);
    return res;
}
