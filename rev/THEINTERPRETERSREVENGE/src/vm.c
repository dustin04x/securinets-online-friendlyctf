#include "vm.h"
#include <string.h>

/*──────────────────────────────────────────────────────────────
  Helper: 32-bit rotate left / right
 ─────────────────────────────────────────────────────────────*/
static uint32_t rol32(uint32_t val, int shift) {
    shift &= 31;
    if (shift == 0) return val;
    return (val << shift) | (val >> (32 - shift));
}

static uint32_t ror32(uint32_t val, int shift) {
    shift &= 31;
    if (shift == 0) return val;
    return (val >> shift) | (val << (32 - shift));
}

static uint8_t rol8(uint8_t val, int shift) {
    shift &= 7;
    if (shift == 0) return val;
    return (uint8_t)((val << shift) | (val >> (8 - shift)));
}

/*──────────────────────────────────────────────────────────────
  VM initialization
  ─────────────────────────────────────────────────────────────*/
void vm_init(vm_t *vm) {
    memset(vm, 0, sizeof(*vm));
    vm->pc = 0;
    vm->sp = VM_BANK_SIZE;        /* Stack grows down from top of stack area */
    vm->decode_key_base = 0x12345678;  /* Initial decode key (bootstrap stage) */
    vm->vm_mode = 0;
    vm->zf = 0;
    vm->halted = 0;
    vm->error = 0;
    vm->stage = 0;
}

void vm_set_input(vm_t *vm, const uint8_t *input, size_t len) {
    if (len > VM_BANK_SIZE - VM_INPUT_OFFSET) {
        len = VM_BANK_SIZE - VM_INPUT_OFFSET;
    }
    memcpy(vm->memory + VM_BANK1_BASE + VM_INPUT_OFFSET, input, len);
}

int vm_get_result(vm_t *vm) {
    uint32_t addr = VM_BANK2_BASE + VM_FLAG_OFFSET;
    if (addr + 1 > VM_MEMORY_SIZE) return -1;
    return vm->memory[addr];
}

/*──────────────────────────────────────────────────────────────
  Memory access with bank selection
  ─────────────────────────────────────────────────────────────*/
static int vm_mem_read(vm_t *vm, uint32_t bank, uint32_t offset, uint8_t *val) {
    if (bank >= VM_NUM_BANKS) { vm->error = 1; return -1; }
    if (offset >= VM_BANK_SIZE) { vm->error = 1; return -1; }
    uint32_t addr = bank * VM_BANK_SIZE + offset;
    if (addr >= VM_MEMORY_SIZE) { vm->error = 1; return -1; }
    *val = vm->memory[addr];
    return 0;
}

static int vm_mem_write(vm_t *vm, uint32_t bank, uint32_t offset, uint8_t val) {
    if (bank >= VM_NUM_BANKS) { vm->error = 1; return -1; }
    if (offset >= VM_BANK_SIZE) { vm->error = 1; return -1; }
    uint32_t addr = bank * VM_BANK_SIZE + offset;
    if (addr >= VM_MEMORY_SIZE) { vm->error = 1; return -1; }
    vm->memory[addr] = val;
    return 0;
}

/*──────────────────────────────────────────────────────────────
  Stack operations (dedicated stack area)
  ─────────────────────────────────────────────────────────────*/
static int vm_stack_push(vm_t *vm, uint32_t val) {
    if (vm->sp < 4) { vm->error = 1; return -1; }
    vm->sp -= 4;
    vm->stack[vm->sp + 0] = (val >> 24) & 0xFF;
    vm->stack[vm->sp + 1] = (val >> 16) & 0xFF;
    vm->stack[vm->sp + 2] = (val >> 8) & 0xFF;
    vm->stack[vm->sp + 3] = val & 0xFF;
    return 0;
}

static int vm_stack_pop(vm_t *vm, uint32_t *val) {
    if (vm->sp + 4 > VM_BANK_SIZE) { vm->error = 1; return -1; }
    *val = ((uint32_t)vm->stack[vm->sp + 0] << 24) |
           ((uint32_t)vm->stack[vm->sp + 1] << 16) |
           ((uint32_t)vm->stack[vm->sp + 2] << 8) |
           ((uint32_t)vm->stack[vm->sp + 3]);
    vm->sp += 4;
    return 0;
}

/*──────────────────────────────────────────────────────────────
  STATEFUL INSTRUCTION DECODE

  The same raw opcode byte decodes to different semantic opcodes
  depending on the current decode key base and instruction position.

  Decode (per-PC effective key):
    eff_key = ROL32(decode_key_base + pc * 0x9E3779B9, (pc * 3) & 31)
    key_byte = (eff_key >> ((pc * 5) % 28)) & 0xFF
    mixed    = raw_opcode XOR key_byte
    semantic = ROL8(mixed, (eff_key >> 16) & 7) % NUM_OPCODES

  SETKEY instruction sets decode_key_base, which changes the decoding
  context for all subsequent instructions until the next SETKEY.
  This makes static analysis require reconstructing the key base for
  each code region — the same bytes at different positions decode
  differently, and the same position decodes differently under
  different key bases.
  ─────────────────────────────────────────────────────────────*/
static uint8_t vm_decode_opcode(vm_t *vm, uint8_t raw_opcode) {
    uint32_t eff_key = rol32(vm->decode_key_base + vm->pc * 0x9E3779B9,
                            (vm->pc * 3) & 31);
    uint8_t key_byte = (uint8_t)((eff_key >> ((vm->pc * 5) % 28)) & 0xFF);
    uint8_t mixed = (uint8_t)(raw_opcode ^ key_byte);
    uint8_t rot = (uint8_t)((eff_key >> 16) & 7);
    uint8_t sem = (uint8_t)(rol8(mixed, rot) % NUM_OPCODES);
    return sem;
}

/*──────────────────────────────────────────────────────────────
  Instruction fetch and operand reading
  ─────────────────────────────────────────────────────────────*/
static int vm_fetch_raw(vm_t *vm, const uint8_t *code, size_t code_size,
                        uint8_t *raw) {
    if (vm->pc >= code_size) { vm->error = 1; return -1; }
    *raw = code[vm->pc];
    vm->pc += 1;
    return 0;
}

static int vm_read_u8(vm_t *vm, const uint8_t *code, size_t code_size,
                      uint8_t *val) {
    if (vm->pc + 1 > code_size) { vm->error = 1; return -1; }
    *val = code[vm->pc];
    vm->pc += 1;
    return 0;
}

static int vm_read_u16(vm_t *vm, const uint8_t *code, size_t code_size,
                       uint16_t *val) {
    if (vm->pc + 2 > code_size) { vm->error = 1; return -1; }
    *val = (uint16_t)code[vm->pc] | ((uint16_t)code[vm->pc + 1] << 8);
    vm->pc += 2;
    return 0;
}

static int vm_read_u32(vm_t *vm, const uint8_t *code, size_t code_size,
                       uint32_t *val) {
    if (vm->pc + 4 > code_size) { vm->error = 1; return -1; }
    *val =  (uint32_t)code[vm->pc] |
           ((uint32_t)code[vm->pc + 1] << 8) |
           ((uint32_t)code[vm->pc + 2] << 16) |
           ((uint32_t)code[vm->pc + 3] << 24);
    vm->pc += 4;
    return 0;
}

/*──────────────────────────────────────────────────────────────
  Main execution loop
  ─────────────────────────────────────────────────────────────*/
int vm_execute(vm_t *vm, const uint8_t *code, size_t code_size) {
    vm->halted = 0;
    vm->error = 0;

    while (!vm->halted && !vm->error) {
        uint8_t raw_opcode;
        if (vm_fetch_raw(vm, code, code_size, &raw_opcode) != 0) return -1;

        /* Stateful decode: raw -> semantic */
        uint8_t sem_opcode = vm_decode_opcode(vm, raw_opcode);

        switch (sem_opcode) {
        /*──────────────── Program control ────────────────*/
        case OP_HALT:
            vm->halted = 1;
            break;

        case OP_MOVI: {
            uint8_t reg;
            uint32_t imm;
            if (vm_read_u8(vm, code, code_size, &reg) != 0) return -1;
            if (vm_read_u32(vm, code, code_size, &imm) != 0) return -1;
            if (reg >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[reg] = imm;
            break;
        }

        case OP_MOV: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = vm->reg[src];
            break;
        }

        case OP_LOAD8R: {
            uint8_t dst, base, idx;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &base) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &idx) != 0) return -1;
            if (dst >= VM_NUM_REGS || base >= VM_NUM_REGS || idx >= VM_NUM_REGS) {
                vm->error = 1; return -1;
            }
            uint32_t bank = vm->reg[REG_BANKSEL];
            uint32_t offset = vm->reg[base] + vm->reg[idx];
            uint8_t val;
            if (vm_mem_read(vm, bank, offset, &val) != 0) return -1;
            vm->reg[dst] = val;
            break;
        }

        case OP_STORE8R: {
            uint8_t src, base, idx;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &base) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &idx) != 0) return -1;
            if (src >= VM_NUM_REGS || base >= VM_NUM_REGS || idx >= VM_NUM_REGS) {
                vm->error = 1; return -1;
            }
            uint32_t bank = vm->reg[REG_BANKSEL];
            uint32_t offset = vm->reg[base] + vm->reg[idx];
            if (vm_mem_write(vm, bank, offset, (uint8_t)vm->reg[src]) != 0) return -1;
            break;
        }

        /*──────────────── Arithmetic ────────────────*/
        case OP_ADD: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = (vm->reg[dst] + vm->reg[src]) & 0xFFFFFFFF;
            break;
        }

        case OP_SUB: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = (vm->reg[dst] - vm->reg[src]) & 0xFFFFFFFF;
            break;
        }

        case OP_MUL: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = (vm->reg[dst] * vm->reg[src]) & 0xFFFFFFFF;
            break;
        }

        case OP_XOR: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = vm->reg[dst] ^ vm->reg[src];
            break;
        }

        case OP_AND: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = vm->reg[dst] & vm->reg[src];
            break;
        }

        case OP_OR: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = vm->reg[dst] | vm->reg[src];
            break;
        }

        case OP_NOT: {
            uint8_t dst;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (dst >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = (~vm->reg[dst]) & 0xFFFFFFFF;
            break;
        }

        /*──────────────── Bitwise ────────────────*/
        case OP_ROL: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = rol32(vm->reg[dst], (int)vm->reg[src]);
            break;
        }

        case OP_ROR: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = ror32(vm->reg[dst], (int)vm->reg[src]);
            break;
        }

        case OP_SHL: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = (vm->reg[dst] << (vm->reg[src] & 31)) & 0xFFFFFFFF;
            break;
        }

        case OP_SHR: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[dst] = (vm->reg[dst] >> (vm->reg[src] & 31)) & 0xFFFFFFFF;
            break;
        }

        /*──────────────── Comparison ────────────────*/
        case OP_CMP: {
            uint8_t dst, src;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src) != 0) return -1;
            if (dst >= VM_NUM_REGS || src >= VM_NUM_REGS) { vm->error = 1; return -1; }
            uint32_t diff = (vm->reg[dst] - vm->reg[src]) & 0xFFFFFFFF;
            vm->zf = (diff == 0) ? 1 : 0;
            break;
        }

        /*──────────────── Control flow ────────────────*/
        case OP_JMP: {
            int16_t offset;
            if (vm_read_u16(vm, code, code_size, (uint16_t *)&offset) != 0) return -1;
            uint32_t target = vm->pc + (uint32_t)offset;
            if (target >= code_size) { vm->error = 1; return -1; }
            vm->pc = target;
            break;
        }

        case OP_JZ: {
            int16_t offset;
            if (vm_read_u16(vm, code, code_size, (uint16_t *)&offset) != 0) return -1;
            if (vm->zf) {
                uint32_t target = vm->pc + (uint32_t)offset;
                if (target >= code_size) { vm->error = 1; return -1; }
                vm->pc = target;
            }
            break;
        }

        case OP_JNZ: {
            int16_t offset;
            if (vm_read_u16(vm, code, code_size, (uint16_t *)&offset) != 0) return -1;
            if (!vm->zf) {
                uint32_t target = vm->pc + (uint32_t)offset;
                if (target >= code_size) { vm->error = 1; return -1; }
                vm->pc = target;
            }
            break;
        }

        case OP_CALL: {
            int16_t offset;
            if (vm_read_u16(vm, code, code_size, (uint16_t *)&offset) != 0) return -1;
            if (vm_stack_push(vm, vm->pc) != 0) return -1;
            uint32_t target = vm->pc + (uint32_t)offset;
            if (target >= code_size) { vm->error = 1; return -1; }
            vm->pc = target;
            break;
        }

        case OP_RET: {
            uint32_t ret_addr;
            if (vm_stack_pop(vm, &ret_addr) != 0) return -1;
            if (ret_addr >= code_size) { vm->error = 1; return -1; }
            vm->pc = ret_addr;
            break;
        }

        case OP_PUSH: {
            uint8_t reg;
            if (vm_read_u8(vm, code, code_size, &reg) != 0) return -1;
            if (reg >= VM_NUM_REGS) { vm->error = 1; return -1; }
            if (vm_stack_push(vm, vm->reg[reg]) != 0) return -1;
            break;
        }

        case OP_POP: {
            uint8_t reg;
            if (vm_read_u8(vm, code, code_size, &reg) != 0) return -1;
            if (reg >= VM_NUM_REGS) { vm->error = 1; return -1; }
            uint32_t val;
            if (vm_stack_pop(vm, &val) != 0) return -1;
            vm->reg[reg] = val;
            break;
        }

        /*──────────────── State-dependent opcodes ────────────────*/
        case OP_SETKEY: {
            uint8_t reg;
            if (vm_read_u8(vm, code, code_size, &reg) != 0) return -1;
            if (reg >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->decode_key_base = vm->reg[reg];
            break;
        }

        case OP_GETKEY: {
            uint8_t reg;
            if (vm_read_u8(vm, code, code_size, &reg) != 0) return -1;
            if (reg >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[reg] = vm->decode_key_base;
            break;
        }

        case OP_SETMODE: {
            uint8_t reg;
            if (vm_read_u8(vm, code, code_size, &reg) != 0) return -1;
            if (reg >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->vm_mode = vm->reg[reg] & 0xFF;
            break;
        }

        case OP_BANKSEL: {
            uint8_t reg;
            if (vm_read_u8(vm, code, code_size, &reg) != 0) return -1;
            if (reg >= VM_NUM_REGS) { vm->error = 1; return -1; }
            vm->reg[REG_BANKSEL] = vm->reg[reg] & 0xFF;
            break;
        }

        case OP_MIX: {
            uint8_t dst, src1, src2;
            if (vm_read_u8(vm, code, code_size, &dst) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src1) != 0) return -1;
            if (vm_read_u8(vm, code, code_size, &src2) != 0) return -1;
            if (dst >= VM_NUM_REGS || src1 >= VM_NUM_REGS || src2 >= VM_NUM_REGS) {
                vm->error = 1; return -1;
            }
            /* dst = (src1 + src2) XOR (src1 << 3) */
            uint32_t s1 = vm->reg[src1];
            uint32_t s2 = vm->reg[src2];
            vm->reg[dst] = ((s1 + s2) & 0xFFFFFFFF) ^ ((s1 << 3) & 0xFFFFFFFF);
            break;
        }

        default:
            vm->error = 1;
            return -1;
        }

        /* Decode key is derived from pc, no per-instruction update needed */
    }

    if (vm->error) return -1;
    return 0;
}