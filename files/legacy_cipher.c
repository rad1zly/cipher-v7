/*
 * Legacy keystream cipher - reference implementation, recovered from
 * old build artifacts. DO NOT USE FOR NEW DEPLOYMENTS.
 *
 *   state   : 24-bit LFSR, polynomial x^24 + x^4 + x^3 + x + 1
 *   filter  : f(b0..b5) = (b0 & b3) ^ (b1 & b2) ^ b5
 *   clock   : 6 LFSR steps per output bit, 8 bits per output byte
 *
 * The state is loaded once at process start and never modified except
 * by the LFSR step. The output is XORed with the input to produce
 * ciphertext.
 *
 * The original author left the build notes in a separate file
 * (build_notes.txt). The state was meant to be loaded from a config
 * blob; the production deployments used a static key because nobody
 * wanted to wire up /dev/urandom in 2014.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define N 24
static const unsigned TAP[] = {0, 1, 3, 4};

static uint32_t lfsr_step(uint32_t s) {
    unsigned fb = 0;
    for (unsigned i = 0; i < sizeof(TAP)/sizeof(TAP[0]); ++i)
        fb ^= (s >> TAP[i]) & 1u;
    return ((s >> 1) | (fb << (N - 1))) & ((1u << N) - 1u);
}

static unsigned filter6(unsigned six) {
    unsigned b0 = (six >> 0) & 1u;
    unsigned b1 = (six >> 1) & 1u;
    unsigned b2 = (six >> 2) & 1u;
    unsigned b3 = (six >> 3) & 1u;
    unsigned b5 = (six >> 5) & 1u;
    return (b0 & b3) ^ (b1 & b2) ^ b5;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <state_hex> <input_file> <output_file>\n", argv[0]);
        return 2;
    }
    uint32_t state = (uint32_t)strtoul(argv[1], NULL, 16) & ((1u << N) - 1u);
    if (state == 0) state = 1;

    FILE *fi = fopen(argv[2], "rb");
    if (!fi) { perror("input"); return 1; }
    FILE *fo = fopen(argv[3], "wb");
    if (!fo) { perror("output"); return 1; }

    int c;
    while ((c = fgetc(fi)) != EOF) {
        unsigned byte = 0;
        for (unsigned bit = 0; bit < 8; ++bit) {
            unsigned six = 0;
            for (unsigned k = 0; k < 6; ++k) {
                unsigned b; uint32_t ns;
                b = state & 1u;
                ns = lfsr_step(state);
                state = ns;
                six |= (b << k);
            }
            byte |= (filter6(six) & 1u) << bit;
        }
        fputc((unsigned)c ^ byte, fo);
    }
    fclose(fi);
    fclose(fo);
    return 0;
}
