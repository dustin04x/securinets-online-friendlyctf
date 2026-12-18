# ISA definition for The Interpreter's Revenge custom VM (Hardened Edition)
# AUTHOR ONLY - never distributed

# Semantic opcode IDs (before state-dependent remapping)
OP_HALT     = 0x00
OP_MOVI     = 0x01
OP_MOV      = 0x02
OP_LOAD8R   = 0x03
OP_STORE8R  = 0x04
OP_ADD      = 0x05
OP_SUB      = 0x06
OP_MUL      = 0x07
OP_XOR      = 0x08
OP_AND      = 0x09
OP_OR       = 0x0A
OP_NOT      = 0x0B
OP_ROL      = 0x0C
OP_ROR      = 0x0D
OP_SHL      = 0x0E
OP_SHR      = 0x0F
OP_CMP      = 0x10
OP_JMP      = 0x11
OP_JZ       = 0x12
OP_JNZ      = 0x13
OP_CALL     = 0x14
OP_RET      = 0x15
OP_PUSH     = 0x16
OP_POP      = 0x17
OP_SETKEY   = 0x18   # Set decode_key from register
OP_GETKEY   = 0x19   # Get decode_key into register
OP_SETMODE  = 0x1A   # Set VM mode from register
OP_BANKSEL  = 0x1B   # Set bank select from register
OP_MIX      = 0x1C   # Three-operand mix: dst = (src1 + src2) XOR (src1 << 3)

NUM_OPCODES = 0x1D

# Operand type flags
OPTYPE_NONE   = 0
OPTYPE_REG    = 1
OPTYPE_IMM32  = 2
OPTYPE_REL16  = 3

# Instruction format definitions
# (opcode, operand_types, size_in_bytes)
ISA = {
    OP_HALT:     (OP_HALT,     [], 1),
    OP_MOVI:     (OP_MOVI,     [OPTYPE_REG, OPTYPE_IMM32], 6),
    OP_MOV:      (OP_MOV,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_LOAD8R:   (OP_LOAD8R,   [OPTYPE_REG, OPTYPE_REG, OPTYPE_REG], 4),
    OP_STORE8R:  (OP_STORE8R,  [OPTYPE_REG, OPTYPE_REG, OPTYPE_REG], 4),
    OP_ADD:      (OP_ADD,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_SUB:      (OP_SUB,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_MUL:      (OP_MUL,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_XOR:      (OP_XOR,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_AND:      (OP_AND,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_OR:       (OP_OR,       [OPTYPE_REG, OPTYPE_REG], 3),
    OP_NOT:      (OP_NOT,      [OPTYPE_REG], 2),
    OP_ROL:      (OP_ROL,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_ROR:      (OP_ROR,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_SHL:      (OP_SHL,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_SHR:      (OP_SHR,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_CMP:      (OP_CMP,      [OPTYPE_REG, OPTYPE_REG], 3),
    OP_JMP:      (OP_JMP,      [OPTYPE_REL16], 3),
    OP_JZ:       (OP_JZ,       [OPTYPE_REL16], 3),
    OP_JNZ:      (OP_JNZ,      [OPTYPE_REL16], 3),
    OP_CALL:     (OP_CALL,     [OPTYPE_REL16], 3),
    OP_RET:      (OP_RET,      [], 1),
    OP_PUSH:     (OP_PUSH,     [OPTYPE_REG], 2),
    OP_POP:      (OP_POP,      [OPTYPE_REG], 2),
    OP_SETKEY:   (OP_SETKEY,   [OPTYPE_REG], 2),
    OP_GETKEY:   (OP_GETKEY,   [OPTYPE_REG], 2),
    OP_SETMODE:  (OP_SETMODE,  [OPTYPE_REG], 2),
    OP_BANKSEL:  (OP_BANKSEL,  [OPTYPE_REG], 2),
    OP_MIX:      (OP_MIX,      [OPTYPE_REG, OPTYPE_REG, OPTYPE_REG], 4),
}

NUM_REGISTERS = 16
REG_BANKSEL = 8
REG_NAMES = [f"R{i}" for i in range(NUM_REGISTERS)]

def reg_num(name):
    if name.startswith('R'):
        n = int(name[1:])
        if 0 <= n < NUM_REGISTERS:
            return n
    raise ValueError(f"Invalid register: {name}")

def reg_name(n):
    return REG_NAMES[n]

# Opcode names for disassembly
OPCODE_NAMES = {
    OP_HALT:     "HALT",
    OP_MOVI:     "MOVI",
    OP_MOV:      "MOV",
    OP_LOAD8R:   "LOAD8R",
    OP_STORE8R:  "STORE8R",
    OP_ADD:      "ADD",
    OP_SUB:      "SUB",
    OP_MUL:      "MUL",
    OP_XOR:      "XOR",
    OP_AND:      "AND",
    OP_OR:       "OR",
    OP_NOT:      "NOT",
    OP_ROL:      "ROL",
    OP_ROR:      "ROR",
    OP_SHL:      "SHL",
    OP_SHR:      "SHR",
    OP_CMP:      "CMP",
    OP_JMP:      "JMP",
    OP_JZ:       "JZ",
    OP_JNZ:      "JNZ",
    OP_CALL:     "CALL",
    OP_RET:      "RET",
    OP_PUSH:     "PUSH",
    OP_POP:      "POP",
    OP_SETKEY:   "SETKEY",
    OP_GETKEY:   "GETKEY",
    OP_SETMODE:  "SETMODE",
    OP_BANKSEL:  "BANKSEL",
    OP_MIX:      "MIX",
}

def opcode_name(op):
    return OPCODE_NAMES.get(op, f"UNKNOWN_{op:#x}")

# VM memory map (bank offsets)
VM_INPUT_OFFSET   = 0x000   # Input buffer in bank 1
VM_SBOX1_OFFSET   = 0x000   # SBOX1 in bank 2
VM_TARGET1_OFFSET = 0x100   # TARGET1 in bank 2
VM_Y1_OFFSET      = 0x178   # Y1 results in bank 2
VM_SBOX2_OFFSET   = 0x1A0   # SBOX2 in bank 2
VM_TARGET2_OFFSET = 0x2A0   # TARGET2 in bank 2
VM_Y2_OFFSET      = 0x2C8   # Y2 results in bank 2
VM_FLAG_OFFSET    = 0x2F0   # Pass/fail flag in bank 2
VM_STATE2_OFFSET  = 0x2F4   # State2 seed in bank 2

VM_BANK_SIZE = 0x1000
VM_NUM_BANKS = 3
VM_MEMORY_SIZE = VM_BANK_SIZE * VM_NUM_BANKS  # 0x3000 = 12 KB

# Flag length
FLAG_LENGTH = 40

# Initial state for Round 1 validation
INITIAL_STATE1 = 0x6D2B79F5

# Seed for table generation
TABLE_SEED = 0x1A2B3C4D

# Decode key constants
BOOTSTRAP_DECODE_KEY = 0x12345678   # Stage 1 initial decode key
PRIMARY_DECODE_KEY   = 0x9E3779B9   # Stage 2 initial decode key

# Static opcode mapping for tests (identity-compatible with raw_to_sem in test_vm.py)
# SEM_TO_RAW[sem] = (sem * 0x4D + 0xA3) & 0xFF
# RAW_TO_SEM[raw] = ((raw - 0xA3) * 0x85) & 0xFF  (modular inverse of 0x4D mod 256)
SEM_TO_RAW = {}
RAW_TO_SEM = {}
for _sem in range(NUM_OPCODES):
    _raw = (_sem * 0x4D + 0xA3) & 0xFF
    SEM_TO_RAW[_sem] = _raw
    RAW_TO_SEM[_raw] = _sem