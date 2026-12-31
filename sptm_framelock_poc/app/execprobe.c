#include <stdint.h>

__attribute__((used)) volatile uint64_t execprobe_page[2048] = {
    0x1122334455667788ULL, 0x8877665544332211ULL
};

int execprobe_anchor(void)
{
    return (int)execprobe_page[0];
}
