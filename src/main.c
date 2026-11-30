/*
 * ngpack - unpack / pack / repack the compressed Symbian executables used by
 * N-Gage games (ecstb.dll loader stub + gzip LXCE payload).
 */
#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ngpack.h"

static int buf_eq(const Buf *a, const Buf *b)
{
    return a->size == b->size && memcmp(a->data, b->data, a->size) == 0;
}

static char *concat(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    char *s = (char *)xmalloc(la + lb + 1);
    memcpy(s, a, la);
    memcpy(s + la, b, lb + 1);
    return s;
}

/* "dir/tonyhawk.exe" -> "dir/tonyhawk_unpacked.exe" */
static char *default_unpacked_name(const char *in)
{
    const char *slash = strrchr(in, '/'), *bslash = strrchr(in, '\\'), *dot;
    const char *name = in;
    size_t stem;
    char *out;
    if (slash && slash + 1 > name)
        name = slash + 1;
    if (bslash && bslash + 1 > name)
        name = bslash + 1;
    dot = strrchr(name, '.');
    stem = dot ? (size_t)(dot - in) : strlen(in);
    out = (char *)xmalloc(strlen(in) + 16);
    memcpy(out, in, stem);
    strcpy(out + stem, "_unpacked");
    strcat(out, dot ? dot : "");
    return out;
}

static int parse_level(const char *s)
{
    char *endp;
    long v = strtol(s, &endp, 10);
    if (*s == '\0' || *endp != '\0' || v < 1 || v > 9)
        die("compression level must be 1..9 (got '%s')", s);
    return (int)v;
}

/* LXCE payload -> E32 image, using the stub as header template. Verified. */
static Buf lxce_to_e32(const Buf *lxce, const Buf *stub)
{
    Image im, back;
    Buf e32, again;
    const char *err;

    if ((err = lxce_to_image(lxce, e32_is_dll(stub), &im)) != NULL)
        die("cannot convert LXCE payload: %s", err);
    if (im.nstray)
        printf("note: %u relocated value%s point%s outside every section; relocated with the "
               "data section, as the E32 loader does\n", (unsigned)im.nstray,
               im.nstray == 1 ? "" : "s", im.nstray == 1 ? "s" : "");
    if (im.is_dll && im.data_size + im.bss_size)
        warn("this DLL has writable static data; Symbian 6.x refuses to load such DLLs "
             "directly (the packed original works because the stub's loader handles it)");
    e32 = image_to_e32(&im, stub);
    image_free(&im);

    /* self-check: reading the E32 back must give the same E32 again */
    if ((err = e32_to_image(&e32, &back)) != NULL)
        die("internal error: generated E32 image does not parse: %s", err);
    again = image_to_e32(&back, stub);
    image_free(&back);
    if (!buf_eq(&e32, &again))
        die("internal error: generated E32 image does not round-trip");
    free(again.data);
    return e32;
}

/* E32 image -> LXCE payload. Verified against the input. */
static Buf e32_to_lxce(const Buf *e32, const Buf *stub, int force)
{
    Image im, back;
    Buf lxce, a, b;
    const char *err;

    if ((err = e32_to_image(e32, &im)) != NULL)
        die("cannot convert E32 image: %s", err);
    if (im.is_dll != e32_is_dll(stub)) {
        if (!force)
            die("the E32 image is %s but the loader stub is %s (use -f to pack anyway)",
                im.is_dll ? "a DLL" : "an EXE", e32_is_dll(stub) ? "a DLL" : "an EXE");
        warn("the E32 image is %s but the loader stub is %s", im.is_dll ? "a DLL" : "an EXE",
             e32_is_dll(stub) ? "a DLL" : "an EXE");
    }
    if (memcmp(e32->data, stub->data, 12) != 0)
        warn("the E32 image's UIDs differ from the loader stub's; the packed file keeps the "
             "stub's UIDs");
    if (im.is_dll && im.data_size + im.bss_size)
        warn("this DLL has writable static data, which Symbian 6.x only allows when it is "
             "loaded through the stub");

    lxce = image_to_lxce(&im);

    /* self-check: the LXCE must describe the same program as the E32 input */
    a = image_to_e32(&im, e32);
    image_free(&im);
    if ((err = lxce_to_image(&lxce, e32_is_dll(e32), &back)) != NULL)
        die("internal error: generated LXCE image does not parse: %s", err);
    b = image_to_e32(&back, e32);
    image_free(&back);
    if (!buf_eq(&a, &b))
        die("internal error: generated LXCE image does not match the E32 input");
    free(a.data);
    free(b.data);
    return lxce;
}

/* Reads a pack input (E32 or LXCE) and returns the LXCE payload to compress. */
static Buf load_payload(const char *path, const Buf *stub, int force)
{
    Buf in = read_file(path), lxce;
    if (looks_like_lxce(in.data, in.size)) {
        Image im;
        const char *err = lxce_to_image(&in, e32_is_dll(stub), &im);
        if (err) {
            if (!force)
                die("%s: %s (use -f to pack anyway)", path, err);
            warn("%s: %s", path, err);
        }
        image_free(&im);
        return in;
    }
    if (looks_like_packed(in.data, in.size))
        die("%s is already packed", path);
    if (!looks_like_e32(in.data, in.size))
        die("%s is neither an E32 image nor an LXCE image", path);
    lxce = e32_to_lxce(&in, stub, force);
    free(in.data);
    return lxce;
}

static void report_packed(const char *out, const Buf *stub, const Buf *payload, const Buf *res)
{
    printf("wrote %s (%lu bytes: stub %lu, payload %lu -> %lu compressed)\n", out,
           (unsigned long)res->size, (unsigned long)stub->size, (unsigned long)payload->size,
           (unsigned long)(res->size - stub->size - 4));
}

/* ------------------------------------------------------------------------ */
/* commands                                                                 */

static int cmd_info(int argc, char **argv)
{
    int i, rc = 0;
    if (argc < 1)
        die("info: expected at least one file");
    for (i = 0; i < argc; i++) {
        Buf file = read_file(argv[i]);
        printf("%s\n", argv[i]);
        if (looks_like_packed(file.data, file.size)) {
            Container c;
            const char *err = parse_container(&file, &c);
            if (err) {
                printf("  error: %s\n", err);
                rc = 1;
            } else {
                printf("  format        : packed executable (loader stub + gzip LXCE)\n");
                printf("  stub          : %lu bytes, %s, UIDs 0x%08X 0x%08X 0x%08X\n",
                       (unsigned long)c.stub.size, e32_is_dll(&c.stub) ? "DLL" : "EXE",
                       (unsigned)rd32(c.stub.data), (unsigned)rd32(c.stub.data + 4),
                       (unsigned)rd32(c.stub.data + 8));
                printf("  packed size   : %lu bytes (gzip)\n", (unsigned long)c.packed_size);
                printf("  unpacked size : %lu bytes\n", (unsigned long)c.payload.size);
                if (c.slack)
                    printf("  WARNING       : %lu unexpected bytes between gzip data and trailer\n",
                           (unsigned long)c.slack);
                describe_lxce(&c.payload);
                free(c.payload.data);
            }
        } else if (looks_like_e32(file.data, file.size)) {
            printf("  format        : E32 image\n");
            describe_e32(&file);
        } else if (looks_like_lxce(file.data, file.size)) {
            printf("  format        : LXCE image\n");
            describe_lxce(&file);
        } else {
            printf("  error: not a packed executable, E32 image or LXCE image\n");
            rc = 1;
        }
        free(file.data);
    }
    return rc;
}

static int cmd_unpack(int argc, char **argv)
{
    const char *in = NULL, *out = NULL, *err;
    int raw = 0, i;
    Buf file;
    Container c;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out = argv[++i];
        else if (strcmp(argv[i], "--raw") == 0) raw = 1;
        else if (!in) in = argv[i];
        else die("unpack: unexpected argument '%s'", argv[i]);
    }
    if (!in)
        die("unpack: expected an input file");

    file = read_file(in);
    if ((err = parse_container(&file, &c)) != NULL)
        die("%s: %s", in, err);
    if (c.slack)
        warn("%lu unexpected bytes between gzip data and trailer were dropped",
             (unsigned long)c.slack);

    if (raw) {
        const char *base = out ? out : in;
        char *stub_path = concat(base, ".stub"), *lxce_path = concat(base, ".lxce");
        write_file(stub_path, c.stub.data, c.stub.size);
        write_file(lxce_path, c.payload.data, c.payload.size);
        printf("wrote %s (%lu bytes)\n", stub_path, (unsigned long)c.stub.size);
        printf("wrote %s (%lu bytes)\n", lxce_path, (unsigned long)c.payload.size);
        free(stub_path);
        free(lxce_path);
    } else {
        char *path = out ? xstrdup(out) : default_unpacked_name(in);
        Buf e32 = lxce_to_e32(&c.payload, &c.stub);
        write_file(path, e32.data, e32.size);
        printf("wrote %s (%lu bytes, E32 %s)\n", path, (unsigned long)e32.size,
               e32_is_dll(&e32) ? "DLL" : "EXE");
        free(e32.data);
        free(path);
    }
    free(c.payload.data);
    free(file.data);
    return 0;
}

/* Gets the loader stub from a packed executable or a raw .stub file. */
#define MAX_STUB_SIZE 0x4000 /* the retail stubs are about 1 KB */

static Buf load_stub(const char *path, Buf *owner, int force)
{
    Buf s;
    *owner = read_file(path);
    if (looks_like_packed(owner->data, owner->size)) {
        s.data = owner->data;
        s.size = rd32(owner->data + owner->size - 4);
        return s;
    }
    if (!looks_like_e32(owner->data, owner->size))
        die("%s is not a packed executable or an E32 loader stub", path);
    if (owner->size > MAX_STUB_SIZE) {
        if (!force)
            die("%s is %lu bytes, too big for a loader stub; pass the original packed file or "
                "a .stub from 'unpack --raw' (use -f to use it anyway)",
                path, (unsigned long)owner->size);
        warn("%s does not look like a loader stub", path);
    }
    return *owner;
}

static int cmd_pack(int argc, char **argv)
{
    const char *pos[3];
    int npos = 0, level = 9, force = 0, i;
    Buf owner, stub, payload, res;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-l") == 0 && i + 1 < argc) level = parse_level(argv[++i]);
        else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--force") == 0) force = 1;
        else if (npos < 3) pos[npos++] = argv[i];
        else die("pack: unexpected argument '%s'", argv[i]);
    }
    if (npos != 3)
        die("pack: expected <input.e32|input.lxce> <stub source> <output>");

    stub = load_stub(pos[1], &owner, force);
    payload = load_payload(pos[0], &stub, force);
    res = build_container(&stub, &payload, level);
    write_file(pos[2], res.data, res.size);
    report_packed(pos[2], &stub, &payload, &res);

    free(owner.data);
    free(payload.data);
    free(res.data);
    return 0;
}

static int cmd_repack(int argc, char **argv)
{
    const char *pos[2], *replacement = NULL, *err;
    int npos = 0, level = 9, force = 0, i;
    Buf file, payload, res;
    Container c;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-l") == 0 && i + 1 < argc) level = parse_level(argv[++i]);
        else if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--payload") == 0) && i + 1 < argc)
            replacement = argv[++i];
        else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--force") == 0) force = 1;
        else if (npos < 2) pos[npos++] = argv[i];
        else die("repack: unexpected argument '%s'", argv[i]);
    }
    if (npos != 2)
        die("repack: expected <input> <output>");

    file = read_file(pos[0]);
    if ((err = parse_container(&file, &c)) != NULL)
        die("%s: %s", pos[0], err);
    if (replacement) {
        payload = load_payload(replacement, &c.stub, force);
    } else {
        payload = c.payload;
        c.payload.data = NULL;
    }

    res = build_container(&c.stub, &payload, level);
    write_file(pos[1], res.data, res.size); /* input is fully in memory, so in == out is fine */
    report_packed(pos[1], &c.stub, &payload, &res);

    free(payload.data);
    free(c.payload.data);
    free(file.data);
    free(res.data);
    return 0;
}

static void usage(FILE *f)
{
    fputs("ngpack " NGPACK_VERSION " - N-Gage packed executable tool\n"
          "\n"
          "usage:\n"
          "  ngpack info   <file>...                   describe packed, E32 or LXCE files\n"
          "  ngpack unpack <packed> [-o <out>]         write a plain E32 image\n"
          "                                            (default <name>_unpacked.<ext>)\n"
          "  ngpack unpack <packed> --raw [-o <base>]  write <base>.stub and <base>.lxce\n"
          "  ngpack pack   <in> <stub> <out>           pack an E32 or LXCE image; <stub> is\n"
          "                                            a packed original or a .stub file\n"
          "  ngpack repack <packed> <out> [-p <in>]    recompress, keeping the original stub;\n"
          "                                            -p swaps in an edited E32 or LXCE image\n"
          "\n"
          "options:\n"
          "  -l <1-9>   compression level (default 9)\n"
          "  -f         pack even if consistency checks fail\n",
          f);
}

int main(int argc, char **argv)
{
    const char *cmd;
    if (argc < 2) {
        usage(stderr);
        return 1;
    }
    cmd = argv[1];
    if (strcmp(cmd, "info") == 0) return cmd_info(argc - 2, argv + 2);
    if (strcmp(cmd, "unpack") == 0) return cmd_unpack(argc - 2, argv + 2);
    if (strcmp(cmd, "pack") == 0) return cmd_pack(argc - 2, argv + 2);
    if (strcmp(cmd, "repack") == 0) return cmd_repack(argc - 2, argv + 2);
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0) {
        usage(stdout);
        return 0;
    }
    fprintf(stderr, "unknown command '%s'\n\n", cmd);
    usage(stderr);
    return 1;
}
