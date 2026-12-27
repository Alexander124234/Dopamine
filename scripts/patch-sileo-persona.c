#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Sileo 2.5.1 arm64. The two calls below test for iOS 13 and select a
 * persona-based root spawn. Returning false selects Sileo's existing
 * giveMeRoot fallback. Sign the result with the original entitlements and
 * trust its CDHash before installing it on a device. The bundled resource
 * was made from the installed Sileo binary, not from a modified source tree. */

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s stock-Sileo patched-Sileo\n", argv[0]);
        return 2;
    }
    FILE *in = fopen(argv[1], "rb");
    if (!in) return 3;
    if (fseek(in, 0, SEEK_END)) return 4;
    long size = ftell(in);
    if (size != 4539872 || fseek(in, 0, SEEK_SET)) {
        fprintf(stderr, "unsupported Sileo binary size\n");
        return 5;
    }
    unsigned char *buf = malloc((size_t)size);
    if (!buf) return 6;
    if (fread(buf, 1, (size_t)size, in) != (size_t)size || fclose(in)) return 7;
    const size_t offsets[2] = {0x9ea4, 0x170110};
    const unsigned char originals[2][4] = {{0x66, 0x7b, 0x0b, 0x94}, {0xcb, 0xe2, 0x05, 0x94}};
    const unsigned char fallback[4] = {0x00, 0x00, 0x80, 0x52};
    for (int i = 0; i < 2; i++) {
        if (memcmp(buf + offsets[i], originals[i], 4)) {
            fprintf(stderr, "unsupported Sileo instruction at offset %#zx\n", offsets[i]);
            free(buf);
            return 8 + i;
        }
        memcpy(buf + offsets[i], fallback, 4);
    }
    FILE *out = fopen(argv[2], "wb");
    if (!out) return 10;
    int ok = fwrite(buf, 1, (size_t)size, out) == (size_t)size && fclose(out) == 0;
    free(buf);
    return ok ? 0 : 11;
}
