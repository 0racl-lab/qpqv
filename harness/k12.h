// Portable KangarooTwelve for short messages (< 8 KiB), used only by the test harness.
#pragma once
#include <cstdint>
#include <cstring>

namespace k12impl
{
    static const uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL };
    static const int ROT[25] = { 0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14 };

    static inline uint64_t rol(uint64_t x, int n) { return n ? (x << n) | (x >> (64 - n)) : x; }

    static void keccakP12(uint64_t A[25])
    {
        for (int r = 12; r < 24; r++)
        {
            uint64_t C[5], D[5], B[25];
            for (int x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
            for (int x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rol(C[(x + 1) % 5], 1);
            for (int i = 0; i < 25; i++) A[i] ^= D[i % 5];
            for (int x = 0; x < 5; x++)
                for (int y = 0; y < 5; y++)
                    B[y + 5 * ((2 * x + 3 * y) % 5)] = rol(A[x + 5 * y], ROT[x + 5 * y]);
            for (int x = 0; x < 5; x++)
                for (int y = 0; y < 5; y++)
                    A[x + 5 * y] = B[x + 5 * y] ^ ((~B[(x + 1) % 5 + 5 * y]) & B[(x + 2) % 5 + 5 * y]);
            A[0] ^= RC[r];
        }
    }

    // K12(M, C = empty) for |M| + 1 <= 8192: TurboSHAKE128(M || 0x00, D = 0x07)
    static void k12(const void* in, size_t len, void* out, size_t outLen)
    {
        const size_t rate = 168;
        uint64_t A[25] = { 0 };
        uint8_t* S = (uint8_t*)A;
        const uint8_t* M = (const uint8_t*)in;
        size_t total = len + 1, pos = 0, off = 0;
        while (pos < total)
        {
            uint8_t b = pos < len ? M[pos] : 0x00;
            S[off++] ^= b; pos++;
            if (off == rate) { keccakP12(A); off = 0; }
        }
        S[off] ^= 0x07;
        S[rate - 1] ^= 0x80;
        keccakP12(A);
        uint8_t* o = (uint8_t*)out;
        size_t done = 0;
        while (done < outLen)
        {
            size_t n = outLen - done < rate ? outLen - done : rate;
            memcpy(o + done, S, n);
            done += n;
            if (done < outLen) keccakP12(A);
        }
    }
}

static inline void KangarooTwelve(const void* input, unsigned int len, void* output, unsigned int outLen)
{
    k12impl::k12(input, len, output, outLen);
}
