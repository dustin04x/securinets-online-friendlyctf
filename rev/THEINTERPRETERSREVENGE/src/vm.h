#ifndef VM_H
#define VM_H

#include <stdint.h>
#include <stddef.h>

/* VM Registers: 16 general-purpose 32-bit registers */
#define VM_NUM_REGS 16

/* VM Memory: 12 KB, three banks of 4 KB each */
#define VM_MEMORY_SIZE 0x3000   /* 12 KB */
#define VM_BANK_SIZE   0x1000   /* 4 KB per bank */
#define VM_NUM_BANKS   3

/* Bank base addresses */
#define VM_BANK0_BASE  0x0000   /* Bootstrap code/data (read-only) */
#define VM_BANK1_BASE  0x1000   /* Input + primary VM working memory */
#define VM_BANK2_BASE  0x2000   /* Validation tables + final state */

/* Bank select register index */
#define REG_BANKSEL    8        /* R8 = bank select for memory ops */

/* Special internal state (not directly accessible as registers) */
#define VM_STATE_DECODE_KEY  0  /* Internal decode key for stateful decoding */
#define VM_STATE_VMODE       1  /* Internal VM mode register */

/* Memory-mapped addresses within banks (offsets from bank base) */
#define VM_INPUT_OFFSET    0x000   /* Input buffer in bank 1 */
#define VM_SBOX1_OFFSET    0x000   /* SBOX1 in bank 2 */
#define VM_TARGET1_OFFSET  0x100   /* TARGET1 in bank 2 */
#define VM_Y1_OFFSET       0x178   /* Y1 results in bank 2 */
#define VM_SBOX2_OFFSET    0x1A0   /* SBOX2 in bank 2 */
#define VM_TARGET2_OFFSET  0x2A0   /* TARGET2 in bank 2 */
#define VM_Y2_OFFSET       0x2C8   /* Y2 results in bank 2 */
#define VM_FLAG_OFFSET     0x2F0   /* Pass/fail flag in bank 2 */
#define VM_STATE2_OFFSET   0x2F4   /* State2 seed in bank 2 */

/* Semantic opcode IDs (before state-dependent remapping) */
#define OP_HALT      0x00
#define OP_MOVI      0x01
#define OP_MOV       0x02
#define OP_LOAD8R    0x03
#define OP_STORE8R   0x04
#define OP_ADD       0x05
#define OP_SUB       0x06
#define OP_MUL       0x07
#define OP_XOR       0x08
#define OP_AND       0x09
#define OP_OR        0x0A
#define OP_NOT       0x0B
#define OP_ROL       0x0C
#define OP_ROR       0x0D
#define OP_SHL       0x0E
#define OP_SHR       0x0F
#define OP_CMP       0x10
#define OP_JMP       0x11
#define OP_JZ        0x12
#define OP_JNZ       0x13
#define OP_CALL      0x14
#define OP_RET       0x15
#define OP_PUSH      0x16
#define OP_POP       0x17
#define OP_SETKEY    0x18   /* Set decode_key from register */
#define OP_GETKEY    0x19   /* Get decode_key into register */
#define OP_SETMODE   0x1A   /* Set VM mode from register */
#define OP_BANKSEL   0x1B   /* Set bank select from register */
#define OP_MIX       0x1C   /* Three-operand mix: dst = (src1 + src2) XOR (src1 << 3) */

#define NUM_OPCODES 0x1D

/* VM state structure */
typedef struct {
    uint32_t reg[VM_NUM_REGS];   /* General-purpose registers */
    uint32_t pc;                 /* Program counter (byte address in code) */
    uint32_t sp;                 /* Stack pointer */
    uint32_t decode_key_base;    /* Decode key base (set by SETKEY) */
    uint32_t vm_mode;            /* VM execution mode (internal) */
    uint8_t  memory[VM_MEMORY_SIZE]; /* Three banks */
    uint8_t  stack[VM_BANK_SIZE];  /* Dedicated stack (4 KB) */
    uint8_t  zf;                 /* Zero flag */
    uint8_t  halted;             /* Halt flag */
    uint8_t  error;              /* Error flag */
    uint8_t  stage;              /* Current execution stage (0=bootstrap,1=primary,2=validation) */
} vm_t;

/* Initialize VM */
void vm_init(vm_t *vm);

/* Execute VM program. Returns 0 on halt, -1 on error. */
int vm_execute(vm_t *vm, const uint8_t *code, size_t code_size);

/* Set input buffer in VM memory bank 1 */
void vm_set_input(vm_t *vm, const uint8_t *input, size_t len);

/* Get validation result from VM memory */
int vm_get_result(vm_t *vm);

#endif /* VM_H */