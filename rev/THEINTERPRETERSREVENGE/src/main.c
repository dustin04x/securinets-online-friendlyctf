#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "vm.h"
#include "generated_blob.h"

/*──────────────────────────────────────────────────────────────
  Layer A decode: inverse of position-dependent XOR + ROL8
  ─────────────────────────────────────────────────────────────*/
static uint8_t ror8(uint8_t val, int shift) {
    shift &= 7;
    if (shift == 0) return val;
    return (uint8_t)((val >> shift) | (val << (8 - shift)));
}

/* Decode the embedded bytecode blob.
   Header: magic(4) + version(2) + code_size(4) + data_size(4) + seed(4) = 18 bytes
   Returns 0 on success, -1 on failure. */
static int decode_blob(const unsigned char *blob, size_t blob_size,
                       uint8_t **code_out, size_t *code_size_out,
                       uint8_t **data_out, size_t *data_size_out,
                       uint32_t *seed_out) {
    if (blob_size < 18) return -1;

    uint32_t magic = (uint32_t)blob[0] | ((uint32_t)blob[1] << 8) |
                     ((uint32_t)blob[2] << 16) | ((uint32_t)blob[3] << 24);
    uint16_t version = (uint16_t)blob[4] | ((uint16_t)blob[5] << 8);
    uint32_t code_size = (uint32_t)blob[6] | ((uint32_t)blob[7] << 8) |
                         ((uint32_t)blob[8] << 16) | ((uint32_t)blob[9] << 24);
    uint32_t data_size = (uint32_t)blob[10] | ((uint32_t)blob[11] << 8) |
                         ((uint32_t)blob[12] << 16) | ((uint32_t)blob[13] << 24);
    uint32_t seed = (uint32_t)blob[14] | ((uint32_t)blob[15] << 8) |
                    ((uint32_t)blob[16] << 16) | ((uint32_t)blob[17] << 24);

    if (magic != 0x4952564D) return -1;
    if (version != 1) return -1;
    if (18 + code_size + data_size > blob_size) return -1;

    /* Layer A decode code section */
    uint8_t *code = (uint8_t *)malloc(code_size);
    if (!code) return -1;
    for (uint32_t i = 0; i < code_size; i++) {
        uint32_t mask = (seed + i * 0x3D + ((i >> 2) * 0x17)) & 0xFF;
        uint8_t rored = ror8(blob[18 + i], (i % 5) + 1);
        code[i] = rored ^ mask;
    }

    /* Layer A decode data section */
    uint8_t *data = (uint8_t *)malloc(data_size);
    if (!data) { free(code); return -1; }
    for (uint32_t i = 0; i < data_size; i++) {
        uint32_t mask = (seed + i * 0x3D + ((i >> 2) * 0x17)) & 0xFF;
        uint8_t rored = ror8(blob[18 + code_size + i], (i % 5) + 1);
        data[i] = rored ^ mask;
    }

    *code_out = code;
    *code_size_out = code_size;
    *data_out = data;
    *data_size_out = data_size;
    *seed_out = seed;
    return 0;
}

int main(void) {
    uint8_t *code = NULL, *data = NULL;
    size_t code_size, data_size;
    uint32_t seed;

    if (decode_blob(g_blob_data, BLOB_TOTAL_SIZE,
                    &code, &code_size, &data, &data_size, &seed) != 0) {
        fprintf(stderr, "Failed to decode bytecode blob\n");
        return 1;
    }

    vm_t vm;
    vm_init(&vm);

    /* Load VM memory initialization data into bank 2 (validation tables) */
    if (VM_BANK2_BASE + data_size > VM_MEMORY_SIZE) {
        fprintf(stderr, "Data section too large\n");
        free(code); free(data);
        return 1;
    }
    memcpy(vm.memory + VM_BANK2_BASE, data, data_size);

    /* Read user input */
    printf("Enter flag:\n>");
    fflush(stdout);

    char input_buf[128];
    if (!fgets(input_buf, sizeof(input_buf), stdin)) {
        printf("Invalid input.\n");
        free(code); free(data);
        return 1;
    }

    /* Strip newline */
    size_t len = strlen(input_buf);
    while (len > 0 && (input_buf[len - 1] == '\n' || input_buf[len - 1] == '\r')) {
        input_buf[--len] = 0;
    }

    /* Validate input length: exactly 40 bytes */
    if (len != 40) {
        printf("Invalid input.\n");
        free(code); free(data);
        return 0;
    }

    /* Validate ASCII: printable characters only */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)input_buf[i];
        if (c < 32 || c > 126) {
            printf("Invalid input.\n");
            free(code); free(data);
            return 0;
        }
    }

    /* Copy input into VM memory bank 1 at input offset */
    vm_set_input(&vm, (const uint8_t *)input_buf, len);

    /* Execute the VM (all three stages in one code stream) */
    if (vm_execute(&vm, code, code_size) != 0) {
        printf("Invalid input.\n");
        free(code); free(data);
        return 0;
    }

    /* Check VM validation result */
    int result = vm_get_result(&vm);
    if (result == 1) {
        printf("Validation successful.\n");
    } else {
        printf("Invalid input.\n");
    }

    free(code);
    free(data);
    return 0;
}