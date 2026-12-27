#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Sileo 2.5.1's rootless giveMeRoot still checks the sealed root path.
 * Change only its two references to the app path; retain its parent-process
 * validation and privilege checks. The replacement string fits in unused
 * __TEXT padding, which is covered by the new code signature. */
enum { path_offset = 0x4700, path_ref_a = 0x4004, path_ref_b = 0x40a0 };

static uint32_t read32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void write32(unsigned char *p, uint32_t value)
{
    for (int i = 0; i < 4; i++) p[i] = (unsigned char)(value >> (8 * i));
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s input-giveMeRoot output-giveMeRoot\n", argv[0]);
        return 2;
    }
    FILE *in = fopen(argv[1], "rb");
    if (!in) { perror(argv[1]); return 1; }
    if (fseek(in, 0, SEEK_END) || ftell(in) < 0) { perror("input size"); fclose(in); return 1; }
    long length = ftell(in);
    if (length < path_offset + 128 || fseek(in, 0, SEEK_SET)) {
        fprintf(stderr, "unexpected helper size\n"); fclose(in); return 1;
    }
    unsigned char *bytes = malloc((size_t)length);
    if (!bytes) { perror("malloc"); fclose(in); return 1; }
    size_t amount = fread(bytes, 1, (size_t)length, in);
    int close_status = fclose(in);
    if (amount != (size_t)length || close_status) {
        perror("read helper"); free(bytes); return 1;
    }
    static const char old_path[] = "/Applications/Sileo.app/Sileo";
    static const char new_path[] = "/var/jb/Applications/Sileo.app/Sileo";
    if (read32(bytes) != 0xfeedfacf || length != 52336 ||
        memcmp(bytes + 0x44b4, old_path, sizeof old_path) ||
        read32(bytes + path_ref_a) != 0x9112d000 ||
        read32(bytes + path_ref_b) != 0x9112d000) {
        fprintf(stderr, "unsupported Sileo helper build\n"); free(bytes); return 1;
    }
    for (size_t i = 0; i < 128; i++) {
        if (bytes[path_offset + i]) {
            fprintf(stderr, "replacement area is occupied\n"); free(bytes); return 1;
        }
    }
    memcpy(bytes + path_offset, new_path, sizeof new_path);
    uint32_t instruction = (0x9112d000u & ~(0xfffu << 10)) | (0x700u << 10);
    write32(bytes + path_ref_a, instruction);
    write32(bytes + path_ref_b, instruction);
    FILE *out = fopen(argv[2], "wb");
    if (!out) { perror(argv[2]); free(bytes); return 1; }
    amount = fwrite(bytes, 1, (size_t)length, out);
    close_status = fclose(out);
    if (amount != (size_t)length || close_status) {
        perror("write helper"); free(bytes); return 1;
    }
    free(bytes);
    return 0;
}
