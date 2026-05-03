#!/usr/bin/env python3
import struct

with open('roulette','rb') as f:
    data = f.read()
def read(vaddr, n):
    off = vaddr - 0x499000 + 0x99000
    return data[off:off+n]

T_499d60 = list(struct.unpack('<27I', read(0x499d60, 27*4)))
T_499de0 = list(struct.unpack('<27I', read(0x499de0, 27*4)))
T_499e60 = list(struct.unpack('<27I', read(0x499e60, 27*4)))  # r10
T_499ee0 = list(struct.unpack('<27I', read(0x499ee0, 27*4)))  # r8
T_499ce0 = list(struct.unpack('<27I', read(0x499ce0, 27*4)))  # expected XOR

MASK = 0xffffffff

def rol(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & MASK if n else x & MASK

def crt(a, m, b, n):
    # Returns x mod (m*n) such that x ≡ a (mod m), x ≡ b (mod n)
    # Using formula in sub_401cd0
    # Actually compute directly
    M = m * n
    # find inverses
    # x = a*n*(n^-1 mod m) + b*m*(m^-1 mod n) mod M
    g, p, q = ext_gcd(n % m, m)
    inv_n_mod_m = p % m
    g, p, q = ext_gcd(m % n, n)
    inv_m_mod_n = p % n
    x = (a * n * inv_n_mod_m + b * m * inv_m_mod_n) % M
    return x & MASK  # function returns 32-bit

def ext_gcd(a, b):
    if b == 0: return a, 1, 0
    g, p, q = ext_gcd(b, a%b)
    return g, q, p - (a//b)*q

def vm(r0, r1, r2):
    R = [0]*8
    R[0] = r0; R[1] = r1; R[2] = r2
    R[3] = R[1]                    # slot0 implicit mov
    R[3] = (R[3] + 0x6c8e9cf5) & MASK   # slot1 op5
    R[3] = R[3] ^ R[0]              # slot2 op2
    R[3] = rol(R[3], R[2] & 31)     # slot3 op8
    R[3] = (R[3] * 0x7feb352d) & MASK  # slot4 op6
    R[3] = (R[3] + 0x846ca68b) & MASK  # slot5 op5
    R[4] = R[0]                     # slot6 implicit mov
    R[4] = rol(R[4], 7)             # slot7 op7
    R[5] = R[1]                     # slot8 implicit
    R[5] = R[5] ^ R[4]              # slot9 op2
    R[4] = R[2]                     # slot10 implicit
    R[4] = (R[4] * 0x9e3779b9) & MASK # slot11 op6
    R[5] = (R[5] + R[4]) & MASK     # slot12 op4
    R[4] = R[5]                     # slot13 implicit
    R[4] = R[4] >> 0x10              # slot14 op9
    R[5] = R[5] ^ R[4]               # slot15 op2
    R[5] = (R[5] * 0x85ebca6b) & MASK # slot16 op6
    R[6] = R[5]                     # slot17 implicit
    R[6] = R[6] ^ R[3]              # slot18 op2
    R[6] = rol(R[6], 0xb)           # slot19 op7
    R[6] = (R[6] + 0xc2b2ae35) & MASK # slot20 op5
    R[7] = R[6]                     # slot21 implicit
    R[7] = R[7] >> 0xd               # slot22 op9
    R[6] = R[6] ^ R[7]              # slot23 op2
    R[6] = (R[6] * 0x27d4eb2f) & MASK # slot24 op6
    R[7] = R[3]                     # slot25 implicit
    R[7] = rol(R[7], 3)             # slot26 op7
    R[6] = R[6] ^ R[7]              # slot27 op2
    R[6] = R[6] ^ 0xa5a5a5a5         # slot28 op3
    return R[6]

def solve():
    r15 = 0
    rbx = 0x8aa115a0
    out = bytearray()
    for i in range(27):
        r8 = T_499ee0[i]
        r10 = T_499e60[i]
        # rdi_5
        a = (rol((i*0x45d9f3b) & MASK ^ 0x8aa115a0, (i % 13 + 3))) % r8
        rdi_5 = T_499de0[i] ^ a
        # arg3
        b = (rol(r15 ^ 0x28d88f59, (i % 11 + 5))) % r10
        arg3 = b ^ T_499d60[i]
        rax_12 = crt(rdi_5, r8, arg3, r10)
        # vm
        out_vm = vm(rax_12, rbx, i)
        # input uint32
        rdi_6 = out_vm ^ T_499ce0[i]
        # store as 4 little-endian bytes
        out += rdi_6.to_bytes(4, 'little')
        # update rbx
        # rbx = rol((rax_12*0x45d9f3b) ^ rbx ^ rdi_6, (i%5 + 7)) + r15 - 0x61c88647
        rbx = (rol(((rax_12 * 0x45d9f3b) & MASK) ^ rbx ^ rdi_6, (i % 5 + 7)) + r15 - 0x61c88647) & MASK
        r15 = (r15 + 0x7f4a7c15) & MASK
    print(f"final rbx={rbx:#x} (expect 0x6286239c)")
    return out

result = solve()
# Last 2 bytes are padding (zeros expected at positions 106, 107)
print(f"Total bytes: {len(result)}")
print(f"Last bytes: {result[104:].hex()}")
print(f"Input (first 106): {result[:106]!r}")
# Write to file
with open('input.bin','wb') as f:
    f.write(result[:106])
