# Bro Thinks He's Him — Player Walkthrough (RE • Easy • Linux x86-64)

**Goal:** Recover the username and password, authenticate, and print the flag.

**Tools you need:** Only `gdb` and the binary `dist/bro-thinks-hes-him`.
No Ghidra, no `objdump`, no `readelf`, no `strings`, no reverse-engineering
plugins. Just GDB.

You are a player who knows nothing about the program. You don't know the
functions, you don't know the username, you don't know the password, and you
don't know the flag. Every piece of information below is discovered using
only GDB commands.

> **Feeding input to GDB:** Just type `run` and enter the username and
> password interactively at the prompts. GDB passes your keyboard input
> straight to the program. Works in fish, bash, zsh — no temp files needed.
>
> ```bash
> gdb -q ./dist/bro-thinks-hes-him
> (gdb) set debuginfod enabled off
> (gdb) run
> Enter username: bro
> Enter password: m4th_1s_h4rd_42
> ```

---

## Step 0 — Start GDB

```bash
gdb -q ./dist/bro-thinks-hes-him
```

Silence the debuginfod prompt:

```gdb
(gdb) set debuginfod enabled off
```

---

## Step 1 — Find all the functions

You don't know which function does what. List them all:

```gdb
(gdb) info functions
```

You'll see a long list. Look for names that sound relevant to authentication:

```
main
verify_credentials
username_seed
reveal_flag
verify_legacy_checksum
verify_admin_override
verify_military_crypto
```

- `main` — program entry point
- `verify_credentials` — sounds like the password check
- `username_seed` — turns the username into a number
- `reveal_flag` — sounds like it prints the flag
- The other three (`verify_legacy_checksum`, etc.) look like decoys

---

## Step 2 — Run the program and see what it does

Feed it dummy input to observe the behavior:

```gdb
(gdb) run
```

Output:

```
=== Bro Thinks He's Him: Secure Auth System v3.7 ===
Enter username: Enter password: 
ACCESS DENIED. SKILL ISSUE.
[Inferior 1 (process ...) exited normally]
```

It reads a username and password, then either grants access or denies.
You need to find the right credentials.

---

## Step 3 — Find the expected username using strcmp

`main` compares your username against an expected value using `strcmp`.
Break at `strcmp` to see what string it compares your input against:

```gdb
(gdb) break strcmp
(gdb) run
```

GDB stops at `strcmp`. The second argument (`$rsi`) is a pointer to the
expected username string:

```gdb
(gdb) print/x $rsi
$1 = 0x555555556067
(gdb) x/s $rsi
0x555555556067 <g_expected_user>:	"bro"
```

**Expected username: `bro`**

GDB also tells you the variable name: `g_expected_user`.

---

## Step 4 — Break at verify_credentials and see its arguments

Now break at the real password check:

```gdb
(gdb) break verify_credentials
(gdb) run
```

GDB stops inside `verify_credentials` and shows you the arguments:

```
Breakpoint 1, verify_credentials (username=0x7fffffffd690 "bro",
                                      password=0x7fffffffd6d0 "AAAAAAAAAAAAAAA")
```

So `verify_credentials(username, password)` is called with your username
"bro" and a dummy 15-character password. The function returns 0 (fail) or
1 (success).

---

## Step 5 — Disassemble verify_credentials to understand the algorithm

```gdb
(gdb) disassemble verify_credentials
```

GDB prints the assembly. Read it from top to bottom. Here are the key parts:

**Length check** (password must be exactly 15 chars):

```
   cmp    $0xf,%rax          ; 0xf = 15
   je     ...                ; if strlen == 15, continue
   mov    $0x0,%eax          ; otherwise return 0 (fail)
```

**Username seed:**

```
   call   0x... <username_seed>
   mov    %al,-0xf(%rbp)     ; state = username_seed(username)
```

The function calls `username_seed` on the username and stores the result
as `state` at local variable `-0xf(%rbp)`.

**The loop** (i = 0 to 14):

Inside the loop, for each character position `i`:

```
   xor    -0xf(%rbp),%al     ; key ^= state          (key at -0xe(%rbp))
   xor    $0xffffffa7,%eax   ; key ^= 0xa7
   mov    %al,-0xe(%rbp)     ; store key

   movzbl (%rax),%eax        ; value = password[i]
   mov    %al,-0xd(%rbp)     ; store value at -0xd(%rbp)
   xor    %al,-0xd(%rbp)     ; value ^= key

   shl    $0x3,%eax          ; compute 7*i
   sub    %ecx,%eax
   add    %edx,%eax          ; value += 7*i
   add    $0x23,%eax         ; value += 0x23
   mov    %al,-0xd(%rbp)     ; store updated value

   ; rotation = (state & 7) + (i & 7), then & 7
   and    $0x7,%eax
   mov    %eax,-0xc(%rbp)    ; rotation at -0xc(%rbp)

   call   0x... <rotl8>      ; value = rotl8(value, rotation)
   mov    %al,-0xd(%rbp)
   xorb   $0xc3,-0xd(%rbp)   ; value ^= 0xc3

   ; comparison: computed value vs g_target[i]
   lea    0xcbd(%rip),%rdx   ; rdx = &g_target
   mov    -0x8(%rbp),%rax    ; rax = i
   add    %rdx,%rax
   movzbl (%rax),%eax        ; eax = g_target[i]
   cmp    %al,-0xd(%rbp)     ; compare g_target[i] with computed value
   je     ...                ; if equal, continue to next character
```

**State update** (after a match):

```
   movzbl -0xf(%rbp),%edx    ; edx = state
   mov    %edx,%eax
   shl    $0x5,%eax          ; state * 32
   add    %eax,%edx          ; state * 33
   movzbl -0xd(%rbp),%eax    ; eax = g_target[i] (the matched value)
   add    %eax,%edx          ; state * 33 + g_target[i]
   add    -0x8(%rbp),%rax    ; + i
   mov    %al,-0xf(%rbp)     ; state = (state * 33 + g_target[i] + i) & 0xff
```

So the forward transform per character `i` is:

```
key      = state ^ (0x5d * (i+1)) ^ 0xa7          (mod 256)
value    = password[i]
value   ^= key
value   += 0x23 + 7*i
rotation = (state & 7) + (i & 7), then & 7
value    = rotl8(value, rotation)
value   ^= 0xc3
target   = value                                   ; compared to g_target[i]
state    = (state * 33 + g_target[i] + i) & 0xff   ; evolve state
```

**Important:** On a correct path, the computed `value` equals `g_target[i]`.
So the state update uses `g_target[i]` (known from memory) — you can compute
the state sequence without knowing the password.

---

## Step 6 — Break at the comparison to read g_target

From your `disassemble verify_credentials` output, find these two things:

1. The address of the `cmp` instruction (looks like `0x... <+204>: cmp %al,-0xd(%rbp)`)
2. The address of `g_target` (from the `lea` instruction, looks like `# 0x... <g_target>`)

In the example above:
- `cmp` address: `0x55555555536d`
- `g_target` address: `0x555555556020`

> **PIE warning:** These addresses change each run because the binary is
> position-independent. Always run `disassemble verify_credentials` first,
> then use the addresses shown in YOUR output.

Set a breakpoint at the comparison:

```gdb
(gdb) break *0x55555555536d   ; use YOUR cmp address
(gdb) run
```

GDB stops at the comparison (i=0). At this point:

- `%al` holds `g_target[0]` (the expected transformed byte from memory)
- `-0xd(%rbp)` holds the computed value from your dummy password char 'A'

Read `g_target[0]`:

```gdb
(gdb) print/x $al
$1 = 0x29
```

So `g_target[0] = 0x29`.

You can also read all 15 bytes of `g_target` at once from memory:

```gdb
(gdb) x/15bx 0x555555556020   ; use YOUR g_target address
0x555555556020 <g_target>:	0x29 0x2a 0x8f 0x65 0xa5 0xe4 0x78 0xda
0x555555556028:		0x1c 0xeb 0x96 0x91 0x4d 0xdf 0x03
```

**g_target (15 transformed bytes):**
```
29 2a 8f 65 a5 e4 78 da 1c eb 96 91 4d df 03
```

You don't need to step through 15 iterations — `g_target` is a global array,
so you can read all 15 bytes in one command.

---

## Step 7 — Find the username seed (0x50 for "bro")

The inverse math needs the initial `state`, which is `username_seed("bro")`.

You can see it in GDB. Break right after the `call username_seed` instruction
and check `$al`:

```gdb
(gdb) break verify_credentials
(gdb) run
(gdb) continue   ; or step through to the call
```

Or simpler: from the disassembly, after `call username_seed`, the result is
in `%al` and stored at `-0xf(%rbp)`. You can break at the instruction right
after the call and check:

```gdb
(gdb) print/x $al   ; right after the call returns
```

For username `"bro"`, `username_seed` computes to **`0x50`** (80 decimal).

You can verify this by running `username_seed` directly in GDB, or just
use `0x50` and check that your reversed password works.

**Initial state: `0x50`**

---

## Step 8 — Reverse the transform to recover the password

**Inverse transform** per position `i` (given current `state` and `g_target[i]`):

```
key      = state ^ (0x5d * (i+1)) ^ 0xa7          (mod 256)
t3       = g_target[i] XOR 0xc3          (undo final XOR)
t2       = rotr8(t3, rotation)           (undo rotation)
                                     rotation = (state & 7) + (i & 7) & 7
t1       = (t2 - 0x23 - 7*i) mod 256     (undo addition)
password[i] = t1 XOR key                 (undo XOR -> plaintext char)
state    = (state * 33 + g_target[i] + i) & 0xff   (advance state)
```

**Starting state:** `0x50` (username_seed of `"bro"`)

Working through i = 0 to 14:

| i | g_target[i] | computation | password[i] | new state |
|---|-------------|-------------|-------------|-----------|
| 0 | 0x29 | key=0xaa, t3=0xea, rot=0, t2=0xea, t1=0xc7, 0xc7^0xaa=0x6d | `m` | ... |
| 1 | 0x2a | ... | `4` | ... |
| 2 | 0x8f | ... | `t` | ... |
| 3 | 0x65 | ... | `_` | ... |
| 4 | 0xa5 | ... | `1` | ... |
| 5 | 0xe4 | ... | `s` | ... |
| 6 | 0x78 | ... | `h` | ... |
| 7 | 0xda | ... | `_` | ... |
| 8 | 0x1c | ... | `h` | ... |
| 9 | 0xeb | ... | `4` | ... |
| 10| 0x96 | ... | `r` | ... |
| 11| 0x91 | ... | `d` | ... |
| 12| 0x4d | ... | `_` | ... |
| 13| 0xdf | ... | `4` | ... |
| 14| 0x03 | ... | `2` | ... |

**Recovered password: `m4th_1s_h4rd_42`**

---

## Step 9 — Authenticate and get the flag

Run the binary and enter the credentials:

```bash
./dist/bro-thinks-hes-him
Enter username: bro
Enter password: m4th_1s_h4rd_42
ACCESS GRANTED. Here is your flag:
SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}
```

**Flag: `SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}`**

---

## Step 10 — (Optional) Confirm with GDB at reveal_flag

Break at `reveal_flag` to see the flag being constructed:

```gdb
(gdb) break reveal_flag
(gdb) run
(gdb) continue
```

GDB stops in `reveal_flag`. The flag string is built on the stack and then
printed. You can examine stack memory or just let the program continue to
see the flag.

---

## GDB command cheat sheet

| Goal | GDB command | Why |
|------|-------------|-----|
| Start GDB | `gdb -q ./dist/bro-thinks-hes-him` | Load the binary for debugging |
| Silence debuginfod | `set debuginfod enabled off` | Avoid network prompts |
| Run the program | `run` | Start execution; type username/password at prompts |
| List all functions | `info functions` | Find functions like `verify_credentials`, `main`, `strcmp` |
| Disassemble a function | `disassemble verify_credentials` | See the assembly of the password check |
| Disassemble current function | `disassemble` | See assembly at current stop |
| Set breakpoint | `break verify_credentials` | Stop when the check function runs |
| Set breakpoint at address | `break *0xADDRESS` | Stop at a specific instruction (e.g., the `cmp`) |
| Continue execution | `continue` | Resume until next breakpoint |
| Print register as hex | `print/x $al` | See a computed value |
| Print memory as string | `x/s $rsi` | Read a null-terminated string from a pointer |
| Examine memory bytes | `x/15bx 0xADDRESS` | Read raw bytes of `g_target` |
| Quit GDB | `quit` | Exit GDB |

---

## Summary

| Item | Value |
|------|-------|
| Username | `bro` (found via `strcmp` breakpoint → `x/s $rsi`) |
| Password | `m4th_1s_h4rd_42` (reversed from `g_target` using inverse math) |
| Flag | `SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}` |
| Tool used | GDB only |

**Solve recipe:**
1. `info functions` → find `verify_credentials`, `strcmp`, `reveal_flag`
2. `break strcmp` → `run` → `x/s $rsi` → discover username `bro`
3. `break verify_credentials` → `run` → `disassemble verify_credentials`
4. Find `cmp` address and `g_target` address from disassembly
5. `break *0xCMP_ADDRESS` → `run` → `x/15bx 0xGTARGET_ADDRESS` → read 15 transformed bytes
6. Reverse the XOR/add/rotate/XOR transform by hand → password `m4th_1s_h4rd_42`
7. Run with `bro` / `m4th_1s_h4rd_42` → read the flag
