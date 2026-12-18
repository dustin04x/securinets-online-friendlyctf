/*
 * Bro Thinks He's Him - Securinets ISITCOM CTF
 * Reverse Engineering, Easy, Linux x86-64
 *
 * Author-side source. The player only receives the compiled binary and
 * dist/README.txt. See writeup/solution.md for the intended analysis path.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PASSWORD_LEN 15
#define FLAG_ENC_LEN 39

/* Transformed password bytes: g_target[i] = transform(password[i], i, state). */
const unsigned char g_target[PASSWORD_LEN] = {
    0x29, 0x2a, 0x8f, 0x65, 0xa5, 0xe4, 0x78,
    0xda, 0x1c, 0xeb, 0x96, 0x91, 0x4d, 0xdf, 0x03
};

/* Flag bytes XOR-masked with a username-seed-derived keystream. */
const unsigned char g_flag_encoded[FLAG_ENC_LEN] = {
    0xd4, 0xdb, 0x96, 0x59, 0x11, 0xf3, 0xbf, 0x6d, 0x4b, 0x05,
    0xe4, 0xb7, 0x52, 0x06, 0xca, 0x8f, 0xba, 0x55, 0x07, 0xee,
    0xe3, 0x55, 0x35, 0x10, 0x9e, 0x88, 0x76, 0x61, 0xd4, 0xaa,
    0xca, 0x6f, 0x56, 0xed, 0x8a, 0x64, 0x72, 0x17, 0xcc
};

const char g_expected_user[] = "bro";

uint8_t rotl8(uint8_t value, unsigned int count)
{
    count &= 7u;
    if (count == 0u) {
        return value;
    }
    return (uint8_t)((value << count) | (value >> (8u - count)));
}

uint8_t rotr8(uint8_t value, unsigned int count)
{
    count &= 7u;
    if (count == 0u) {
        return value;
    }
    return (uint8_t)((value >> count) | (value << (8u - count)));
}

uint32_t rotl32(uint32_t value, unsigned int count)
{
    count &= 31u;
    if (count == 0u) {
        return value;
    }
    return (value << count) | (value >> (32u - count));
}

/*
 * Deterministic username hash: 32-bit FNV-1a, folded to one byte.
 * The resulting value seeds the password state machine.
 */
uint8_t username_seed(const char *username)
{
    uint32_t hash = 2166136261u;
    const unsigned char *p = (const unsigned char *)username;

    while (*p != '\0') {
        hash ^= (uint32_t)*p;
        hash *= 16777619u;
        p++;
    }

    return (uint8_t)(hash ^ (hash >> 8) ^ (hash >> 16) ^ (hash >> 24));
}

/*
 * Real credential check. Every password byte is transformed with XOR,
 * addition, a data-dependent rotation, and a final XOR. A small evolving
 * state ties each position to the previous one.
 */
int verify_credentials(const char *username, const char *password)
{
    size_t i;
    uint8_t state;

    if (strlen(password) != PASSWORD_LEN) {
        return 0;
    }

    state = username_seed(username);

    for (i = 0; i < PASSWORD_LEN; i++) {
        uint8_t key = (uint8_t)(state ^ (uint8_t)(0x5du * (i + 1u)) ^ 0xa7u);
        uint8_t value = (uint8_t)password[i];
        unsigned int rotation;

        value ^= key;
        value = (uint8_t)(value + 0x23u + 7u * i);
        rotation = ((unsigned int)(state & 7u) + (unsigned int)(i & 7u)) & 7u;
        value = rotl8(value, rotation);
        value ^= 0xc3u;

        if (value != g_target[i]) {
            return 0;
        }

        state = (uint8_t)(state * 33u + value + i);
    }

    return 1;
}

/* Rebuild and print the flag only after authentication succeeds. */
void reveal_flag(const char *username)
{
    char flag[FLAG_ENC_LEN + 1];
    uint8_t seed = username_seed(username);
    size_t i;

    for (i = 0; i < FLAG_ENC_LEN; i++) {
        uint8_t key = (uint8_t)(seed + 0x37u * (i + 1u));
        flag[i] = (char)(g_flag_encoded[i] ^ key);
    }
    flag[FLAG_ENC_LEN] = '\0';

    printf("%s\n", flag);
}

/* ------------------------------------------------------------------ */
/* Decoy validators. They are real, reachable functions but their      */
/* results never gate access and they do not touch the real secret.    */
/* ------------------------------------------------------------------ */

int verify_legacy_checksum(const char *input)
{
    uint32_t acc = 0x1337c0deu;
    const unsigned char *p = (const unsigned char *)input;

    while (*p != '\0') {
        acc = (acc * 31u + (uint32_t)*p) ^ 0x5a5a5a5au;
        p++;
    }

    return (acc & 0xffffu) == 0x4242u;
}

int verify_admin_override(const char *input)
{
    uint8_t hash = 0x42u;
    const unsigned char *p = (const unsigned char *)input;

    while (*p != '\0') {
        hash = (uint8_t)((hash << 3) | (hash >> 5));
        hash ^= (uint8_t)*p;
        p++;
    }

    return hash == 0x9du;
}

int verify_military_crypto(const char *input)
{
    uint32_t state = 0xdeadbeefu;
    const unsigned char *p = (const unsigned char *)input;

    while (*p != '\0') {
        state = rotl32(state, 5u) ^ (uint32_t)*p;
        state += 0x9e3779b9u;
        p++;
    }

    return (state & 0xffu) == 0xa5u;
}

/* ------------------------------------------------------------------ */

static void strip_newline(char *text)
{
    size_t length = strlen(text);

    while (length > 0u && (text[length - 1u] == '\n' || text[length - 1u] == '\r')) {
        text[length - 1u] = '\0';
        length--;
    }
}

int main(void)
{
    char username[64];
    char password[128];
    volatile int decoy_sink = 0;

    printf("=== Bro Thinks He's Him: Secure Auth System v3.7 ===\n");
    printf("Enter username: ");
    fflush(stdout);

    if (fgets(username, sizeof(username), stdin) == NULL) {
        printf("ACCESS DENIED. SKILL ISSUE.\n");
        return 1;
    }
    strip_newline(username);

    printf("Enter password: ");
    fflush(stdout);

    if (fgets(password, sizeof(password), stdin) == NULL) {
        printf("ACCESS DENIED. SKILL ISSUE.\n");
        return 1;
    }
    strip_newline(password);

    /* Decoy checks are executed, but their results are intentionally unused. */
    decoy_sink ^= verify_legacy_checksum(password);
    decoy_sink ^= verify_admin_override(password);
    decoy_sink ^= verify_military_crypto(password);
    (void)decoy_sink;

    if (strcmp(username, g_expected_user) != 0 ||
        !verify_credentials(username, password)) {
        printf("ACCESS DENIED. SKILL ISSUE.\n");
        return 1;
    }

    printf("ACCESS GRANTED. Here is your flag:\n");
    reveal_flag(username);

    return 0;
}
