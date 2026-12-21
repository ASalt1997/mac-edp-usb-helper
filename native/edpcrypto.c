#include <stdint.h>
#include <stddef.h>
#include <string.h>

static uint8_t AES_SBOX[256];
static uint8_t AES_INV_SBOX[256];
static uint8_t SM4_SBOX[256];
static int TABLES_READY = 0;

static uint8_t gf_mul(uint8_t a, uint8_t b, uint16_t poly) {
    uint16_t p = 0;
    uint16_t aa = a;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= aa;
        aa <<= 1;
        if (aa & 0x100) aa ^= poly;
        b >>= 1;
    }
    return (uint8_t)p;
}

static uint8_t gf_inv(uint8_t a, uint16_t poly) {
    if (a == 0) return 0;
    uint8_t r = 1;
    uint8_t base = a;
    int exp = 254;
    while (exp > 0) {
        if (exp & 1) r = gf_mul(r, base, poly);
        base = gf_mul(base, base, poly);
        exp >>= 1;
    }
    return r;
}

static uint8_t rotl8(uint8_t x, int n) {
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

static uint8_t sm4_affine(uint8_t x) {
    uint8_t out = (uint8_t)(x ^ rotl8(x, 1) ^ rotl8(x, 3) ^ rotl8(x, 6) ^ rotl8(x, 7));
    return (uint8_t)(out ^ 0xd3);
}

static void init_tables(void) {
    if (TABLES_READY) return;
    for (int x = 0; x < 256; x++) {
        uint8_t inv = gf_inv((uint8_t)x, 0x11b);
        uint8_t s = (uint8_t)(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63);
        AES_SBOX[x] = s;
        AES_INV_SBOX[s] = (uint8_t)x;

        uint8_t u = sm4_affine((uint8_t)x);
        uint8_t v = gf_inv(u, 0x1f5);
        SM4_SBOX[x] = sm4_affine(v);
    }
    TABLES_READY = 1;
}

static uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t sm4_tau(uint32_t a) {
    return ((uint32_t)SM4_SBOX[(a >> 24) & 0xff] << 24) |
           ((uint32_t)SM4_SBOX[(a >> 16) & 0xff] << 16) |
           ((uint32_t)SM4_SBOX[(a >> 8) & 0xff] << 8) |
           ((uint32_t)SM4_SBOX[a & 0xff]);
}

void edp_sm4_ecb(uint8_t *buf, size_t len, const uint8_t key[16], int encrypt) {
    init_tables();
    static const uint32_t fk[4] = {0xa3b1bac6u, 0x56aa3350u, 0x677d9197u, 0xb27022dcu};
    uint32_t k[36];
    uint32_t rk[32];
    for (int i = 0; i < 4; i++) k[i] = load_be32(key + 4 * i) ^ fk[i];
    for (int i = 0; i < 32; i++) {
        uint32_t ck = 0;
        for (int j = 0; j < 4; j++) ck = (ck << 8) | (uint32_t)((4 * i + j) * 7 & 0xff);
        uint32_t t = sm4_tau(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ ck);
        rk[i] = k[i + 4] = k[i] ^ t ^ rotl32(t, 13) ^ rotl32(t, 23);
    }
    for (size_t off = 0; off + 16 <= len; off += 16) {
        uint32_t x[36];
        for (int j = 0; j < 4; j++) x[j] = load_be32(buf + off + 4 * j);
        for (int i = 0; i < 32; i++) {
            uint32_t t = sm4_tau(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[encrypt ? i : 31 - i]);
            x[i + 4] = x[i] ^ t ^ rotl32(t, 2) ^ rotl32(t, 10) ^ rotl32(t, 18) ^ rotl32(t, 24);
        }
        for (int j = 0; j < 4; j++) store_be32(buf + off + 4 * j, x[35 - j]);
    }
}

static void aes128_expand_key(const uint8_t key[16], uint8_t rk[176]) {
    init_tables();
    memcpy(rk, key, 16);
    uint8_t rcon = 1;
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4] = {rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]};
        if ((i & 15) == 0) {
            uint8_t tmp = t[0];
            t[0] = AES_SBOX[t[1]] ^ rcon;
            t[1] = AES_SBOX[t[2]];
            t[2] = AES_SBOX[t[3]];
            t[3] = AES_SBOX[tmp];
            rcon = gf_mul(rcon, 2, 0x11b);
        }
        for (int j = 0; j < 4; j++) rk[i + j] = rk[i - 16 + j] ^ t[j];
    }
}

static void aes128_decrypt_block_with_rk(const uint8_t in[16], uint8_t out[16], const uint8_t rk[176]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[160 + i];

    for (int round = 9; round >= 0; round--) {
        uint8_t t[16];
        t[0] = AES_INV_SBOX[s[0]];   t[4] = AES_INV_SBOX[s[4]];   t[8]  = AES_INV_SBOX[s[8]];   t[12] = AES_INV_SBOX[s[12]];
        t[1] = AES_INV_SBOX[s[13]];  t[5] = AES_INV_SBOX[s[1]];   t[9]  = AES_INV_SBOX[s[5]];   t[13] = AES_INV_SBOX[s[9]];
        t[2] = AES_INV_SBOX[s[10]];  t[6] = AES_INV_SBOX[s[14]];  t[10] = AES_INV_SBOX[s[2]];   t[14] = AES_INV_SBOX[s[6]];
        t[3] = AES_INV_SBOX[s[7]];   t[7] = AES_INV_SBOX[s[11]];  t[11] = AES_INV_SBOX[s[15]];  t[15] = AES_INV_SBOX[s[3]];

        for (int i = 0; i < 16; i++) t[i] ^= rk[round * 16 + i];

        if (round > 0) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                s[4 * c + 0] = gf_mul(a0, 0x0e, 0x11b) ^ gf_mul(a1, 0x0b, 0x11b) ^ gf_mul(a2, 0x0d, 0x11b) ^ gf_mul(a3, 0x09, 0x11b);
                s[4 * c + 1] = gf_mul(a0, 0x09, 0x11b) ^ gf_mul(a1, 0x0e, 0x11b) ^ gf_mul(a2, 0x0b, 0x11b) ^ gf_mul(a3, 0x0d, 0x11b);
                s[4 * c + 2] = gf_mul(a0, 0x0d, 0x11b) ^ gf_mul(a1, 0x09, 0x11b) ^ gf_mul(a2, 0x0e, 0x11b) ^ gf_mul(a3, 0x0b, 0x11b);
                s[4 * c + 3] = gf_mul(a0, 0x0b, 0x11b) ^ gf_mul(a1, 0x0d, 0x11b) ^ gf_mul(a2, 0x09, 0x11b) ^ gf_mul(a3, 0x0e, 0x11b);
            }
        } else {
            memcpy(out, t, 16);
        }
    }
}

static void aes128_encrypt_block_with_rk(const uint8_t in[16], uint8_t out[16], const uint8_t rk[176]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];

    for (int round = 1; round <= 10; round++) {
        uint8_t t[16];
        t[0] = AES_SBOX[s[0]];   t[4] = AES_SBOX[s[4]];   t[8]  = AES_SBOX[s[8]];   t[12] = AES_SBOX[s[12]];
        t[1] = AES_SBOX[s[5]];   t[5] = AES_SBOX[s[9]];   t[9]  = AES_SBOX[s[13]];  t[13] = AES_SBOX[s[1]];
        t[2] = AES_SBOX[s[10]];  t[6] = AES_SBOX[s[14]];  t[10] = AES_SBOX[s[2]];   t[14] = AES_SBOX[s[6]];
        t[3] = AES_SBOX[s[15]];  t[7] = AES_SBOX[s[3]];   t[11] = AES_SBOX[s[7]];   t[15] = AES_SBOX[s[11]];

        if (round < 10) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                s[4 * c + 0] = gf_mul(a0, 2, 0x11b) ^ gf_mul(a1, 3, 0x11b) ^ a2 ^ a3 ^ rk[round * 16 + 4 * c + 0];
                s[4 * c + 1] = a0 ^ gf_mul(a1, 2, 0x11b) ^ gf_mul(a2, 3, 0x11b) ^ a3 ^ rk[round * 16 + 4 * c + 1];
                s[4 * c + 2] = a0 ^ a1 ^ gf_mul(a2, 2, 0x11b) ^ gf_mul(a3, 3, 0x11b) ^ rk[round * 16 + 4 * c + 2];
                s[4 * c + 3] = gf_mul(a0, 3, 0x11b) ^ a1 ^ a2 ^ gf_mul(a3, 2, 0x11b) ^ rk[round * 16 + 4 * c + 3];
            }
        } else {
            for (int i = 0; i < 16; i++) out[i] = t[i] ^ rk[160 + i];
        }
    }
}

void edp_aes128_ecb(uint8_t *buf, size_t len, const uint8_t key[16], int encrypt) {
    init_tables();
    uint8_t rk[176];
    aes128_expand_key(key, rk);
    for (size_t off = 0; off + 16 <= len; off += 16) {
        uint8_t tmp[16];
        if (encrypt) {
            aes128_encrypt_block_with_rk(buf + off, tmp, rk);
        } else {
            aes128_decrypt_block_with_rk(buf + off, tmp, rk);
        }
        memcpy(buf + off, tmp, 16);
    }
}

void edp_header_decrypt(const uint8_t *in, uint8_t *out, size_t len, const uint8_t mk[4], uint64_t base_offset) {
    init_tables();
    static const uint8_t base_key[16] = "EDPSECDISK200709";
    uint8_t ak[16];
    for (int i = 0; i < 16; i++) ak[i] = base_key[i] ^ mk[i & 3];
    uint8_t base_rk[176];
    aes128_expand_key(ak, base_rk);

    for (size_t pos = 0; pos + 16 <= len; pos += 16) {
        uint64_t off = base_offset + pos;
        uint8_t mod_rk[176];
        for (int i = 0; i < 176; i += 8) {
            uint64_t w;
            memcpy(&w, base_rk + i, 8);
            w ^= off;
            memcpy(mod_rk + i, &w, 8);
        }
        aes128_decrypt_block_with_rk(in + pos, out + pos, mod_rk);
    }
}

int edp_find_master_key(const uint8_t block0[16], uint16_t folded, uint8_t out_mk[4]) {
    init_tables();
    static const uint8_t base_key[16] = "EDPSECDISK200709";
    for (uint32_t low = 0; low < 65536u; low++) {
        uint32_t val = low | (((low ^ folded) & 0xffffu) << 16);
        uint8_t mk[4] = {
            (uint8_t)(val & 0xff),
            (uint8_t)((val >> 8) & 0xff),
            (uint8_t)((val >> 16) & 0xff),
            (uint8_t)((val >> 24) & 0xff)
        };
        uint8_t ak[16];
        for (int i = 0; i < 16; i++) ak[i] = base_key[i] ^ mk[i & 3];
        uint8_t rk[176];
        uint8_t pt[16];
        aes128_expand_key(ak, rk);
        aes128_decrypt_block_with_rk(block0, pt, rk);
        if (pt[0] == 'E' && pt[1] == 'D' && pt[2] == 'P' && pt[3] == 'F') {
            memcpy(out_mk, mk, 4);
            return 1;
        }
    }
    return 0;
}
