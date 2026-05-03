"""
Akari / Light Up solver for the_akari challenge.

Strategy: constraint propagation over all ~9.4M open cells.
- State per open cell: UNKNOWN / LIGHT / NOT_LIGHT.
- Per open cell track the "line" of open cells visible to it (horiz + vert segments bounded by walls).
- Rules propagated in a work-queue until fixpoint:
  (R1) Any open cell orthogonally adjacent to a '0' clue -> NOT_LIGHT.
  (R2) Clue numbered N: count its 4-neighbor open cells. If #LIGHT == N -> remaining UNKNOWN -> NOT_LIGHT.
       If #LIGHT + #UNKNOWN == N -> all UNKNOWN -> LIGHT.
  (R3) If a cell is LIGHT, every other open cell in its horiz & vert segment -> NOT_LIGHT.
  (R4) A cell must be lit. Its "candidate lighters" = itself + other UNKNOWN cells in its segments
       that aren't already NOT_LIGHT. If only one candidate -> that candidate is LIGHT.
       (If a cell sees a LIGHT in its segments, it is lit and no constraint.)
  (R5) For lit-constraint: if a cell is NOT_LIGHT and not-yet-lit, track reduced candidate set.
"""

import sys
import gzip
import numpy as np
from array import array

sys.setrecursionlimit(10**7)

print("Loading board...")
with gzip.open("board.txt.gz", "rb") as f:
    board_str = f.read().decode()
lines = board_str.splitlines()
H = len(lines)
W = len(lines[0])
print(f"H={H} W={W}")

# Flat char array
flat = np.frombuffer(("".join(lines)).encode(), dtype=np.uint8).reshape(H, W)
SPACE = ord(' ')
HASH = ord('#')

# State: 0=UNKNOWN, 1=LIGHT, 2=NOT_LIGHT. Only meaningful for open cells.
# For walls we leave 0.
state = np.zeros((H, W), dtype=np.uint8)
open_mask = (flat == SPACE)
print("open cells:", int(open_mask.sum()))

# Precompute for each open cell, the horizontal segment endpoints and vertical segment endpoints.
# horiz_start[r,c] = smallest c' such that all cells (r, c'..c) are open.
# horiz_end[r,c] = largest c' such that all cells (r, c..c') are open.
# Similarly vertical.
print("Computing segments...")
horiz_start = np.zeros((H, W), dtype=np.int32)
horiz_end = np.zeros((H, W), dtype=np.int32)
vert_start = np.zeros((H, W), dtype=np.int32)
vert_end = np.zeros((H, W), dtype=np.int32)

for r in range(H):
    row = open_mask[r]
    c = 0
    while c < W:
        if row[c]:
            s = c
            while c < W and row[c]:
                c += 1
            e = c - 1
            horiz_start[r, s:e+1] = s
            horiz_end[r, s:e+1] = e
        else:
            c += 1

for c in range(W):
    col = open_mask[:, c]
    r = 0
    while r < H:
        if col[r]:
            s = r
            while r < H and col[r]:
                r += 1
            e = r - 1
            vert_start[s:e+1, c] = s
            vert_end[s:e+1, c] = e
        else:
            r += 1

print("Segments computed.")

# Light-count remaining per clue. We'll track clues as a list of (r,c,n).
# Neighbor open cells per clue (list per clue).
print("Indexing clues...")
clue_positions = []
clue_value = []
clue_neighbors = []  # list of list of (r,c)
clue_of_cell = {}    # (r,c) -> list of clue idx

is_clue = (flat >= ord('0')) & (flat <= ord('4'))
clue_rcs = np.argwhere(is_clue)
for idx, (r, c) in enumerate(clue_rcs):
    r = int(r); c = int(c)
    n = flat[r, c] - ord('0')
    nbrs = []
    for dr, dc in ((-1,0),(1,0),(0,-1),(0,1)):
        rr, cc = r+dr, c+dc
        if 0 <= rr < H and 0 <= cc < W and open_mask[rr, cc]:
            nbrs.append((rr, cc))
    clue_positions.append((r, c))
    clue_value.append(int(n))
    clue_neighbors.append(nbrs)
    for cell in nbrs:
        clue_of_cell.setdefault(cell, []).append(idx)

num_clues = len(clue_positions)
print(f"clues: {num_clues}")

# For each open cell, the set of clues that reference it is in clue_of_cell.
# For fast candidate lookup for R4, we need "for each unlit open cell, which UNKNOWN cells in its row/col segment could light it".
# We won't precompute all candidates — we'll do it on demand.

# For the "must be lit" rule, track per-open-cell whether it has at least one LIGHT in its segments.
# We use: lit_by_row[r,c] = 0 or 1; lit_by_col[r,c] = 0 or 1. If either -> lit.
# When a light is placed at (r,c), mark row lit_by_row[r, horiz_start..horiz_end]=1 and col similarly.
lit_by_row = np.zeros((H, W), dtype=np.uint8)
lit_by_col = np.zeros((H, W), dtype=np.uint8)

# Worklist
from collections import deque
q = deque()

def set_state(r, c, s):
    """Set state of cell (r,c) to s (1=LIGHT, 2=NOT_LIGHT). Returns True if changed."""
    cur = state[r, c]
    if cur == s:
        return False
    if cur != 0:
        raise RuntimeError(f"Contradiction at ({r},{c}): was {cur}, new {s}")
    state[r, c] = s
    q.append((r, c))
    return True

print("Initial propagation: clue=0 forces NOT_LIGHT on neighbors.")
for idx, (r, c) in enumerate(clue_positions):
    if clue_value[idx] == 0:
        for (rr, cc) in clue_neighbors[idx]:
            set_state(rr, cc, 2)

# Also: if a clue has N == #neighbors, all neighbors are LIGHT.
# If clue has N == 0 we already handled it (which sets all neighbors NOT_LIGHT).
for idx, (r, c) in enumerate(clue_positions):
    n = clue_value[idx]
    nbrs = clue_neighbors[idx]
    if n > 0 and n == len(nbrs):
        for (rr, cc) in nbrs:
            set_state(rr, cc, 1)

print(f"After initial clue propagation: queue size {len(q)}")

# Clue state: count of LIGHT and UNKNOWN among its neighbors.
clue_light_count = [0] * num_clues
clue_unknown_count = [len(ns) for ns in clue_neighbors]

# Now we re-process the queue. When we set a cell, we update:
# - clues that reference this cell (decrement unknown; if LIGHT, increment light; apply R2)
# - if LIGHT: all other open cells in same row-segment and col-segment become NOT_LIGHT; also mark lit
# - after cells are NOT_LIGHT, some must-be-lit cell may have only one candidate left (R4) — this requires a reverse index
#
# For R4 we need, for each open cell X, the set of UNKNOWN cells in X's row+col segment (excluding X if X is NOT_LIGHT... actually X itself could be LIGHT).
# Efficient approach: maintain per-row-segment and per-col-segment counts of UNKNOWN & LIGHT.
# Row segments: identified by (r, seg_id_row). Build lookup.
print("Building segment indexes...")

# row_seg_id[r,c] = index into row_segs
row_seg_id = np.full((H, W), -1, dtype=np.int32)
col_seg_id = np.full((H, W), -1, dtype=np.int32)
row_segs = []  # list of (r, s, e)
col_segs = []

for r in range(H):
    row = open_mask[r]
    c = 0
    while c < W:
        if row[c]:
            s = c
            while c < W and row[c]:
                c += 1
            e = c - 1
            sid = len(row_segs)
            row_segs.append((r, s, e))
            row_seg_id[r, s:e+1] = sid
        else:
            c += 1

for c in range(W):
    col = open_mask[:, c]
    r = 0
    while r < H:
        if col[r]:
            s = r
            while r < H and col[r]:
                r += 1
            e = r - 1
            sid = len(col_segs)
            col_segs.append((c, s, e))
            col_seg_id[s:e+1, c] = sid
        else:
            r += 1

n_row_segs = len(row_segs)
n_col_segs = len(col_segs)
print(f"row segs: {n_row_segs}, col segs: {n_col_segs}")

# Per-segment: total open cells, unknown count, light count.
row_seg_unknown = np.array([e - s + 1 for (_, s, e) in row_segs], dtype=np.int32)
row_seg_light = np.zeros(n_row_segs, dtype=np.int32)
col_seg_unknown = np.array([e - s + 1 for (_, s, e) in col_segs], dtype=np.int32)
col_seg_light = np.zeros(n_col_segs, dtype=np.int32)

# Process initial queue: we need to apply R2/R3/R4 consistently.
# Reset: the cells already set via R1/R2 initial pass: we pushed onto q but haven't updated counters.
# Let's rebuild: use q as work items, for each process:
#  - update clue counters
#  - update segment counters
#  - if LIGHT: set all other cells in its row seg and col seg to NOT_LIGHT (R3)
#  - mark lit
#  - after a NOT_LIGHT set, check every unlit open cell in its row/col seg: if row_seg+col_seg unknown count == 1, that one becomes LIGHT (R4).
#    This is expensive naively. Instead, track per-segment unknown list.

# We need per-segment unknown cell list to identify last-remaining candidate.
# Use arrays: row_seg_unknown_list[sid] = set of c positions still UNKNOWN (for row segs)
# col_seg_unknown_list[sid] = set of r positions still UNKNOWN
# Use plain python sets or bitmaps? Python sets are fine but memory heavy for large segs; segs are small.

row_seg_unknowns = [None] * n_row_segs
for sid, (r, s, e) in enumerate(row_segs):
    row_seg_unknowns[sid] = set(range(s, e+1))
col_seg_unknowns = [None] * n_col_segs
for sid, (c, s, e) in enumerate(col_segs):
    col_seg_unknowns[sid] = set(range(s, e+1))

# "lit" tracker for must-be-lit cells. Use lit_by_row/lit_by_col arrays. A cell is lit iff (either is 1).

# For R4 must-be-lit: for each open cell, we want candidate count = (row_seg still has that cell as UNKNOWN or has any UNKNOWN) + (col_seg has any UNKNOWN).
# Actually R4 says: if cell X is not yet lit and must be lit, and its union of row_seg_unknowns + col_seg_unknowns has size 1 (considering cell X itself), that cell is LIGHT.
# But more strongly: if cell X is unlit and the row_seg has no LIGHT and the col_seg has no LIGHT and
#   set_row_unknown_in_X_seg ∪ set_col_unknown_in_X_seg = {y} for single y -> y is LIGHT.
# The candidates for lighting X are UNKNOWN cells in its segments (including X itself).
# Tracking per-cell is expensive. Alternative: when a NOT_LIGHT is set, for each other cell in both segments, check if its "candidate set" shrank to 1.

# Given scale, we must be careful. Let's just implement and watch.

# Helper: apply R4 check for a single cell.
def r4_check(r, c):
    if state[r, c] != 0:
        return
    if lit_by_row[r, c] or lit_by_col[r, c]:
        return
    rsid = row_seg_id[r, c]
    csid = col_seg_id[r, c]
    rs = row_seg_unknowns[rsid]
    cs = col_seg_unknowns[csid]
    # candidates: union of rs cols (with row r) and cs rows (with col c). But rs is cols, cs is rows.
    # cell (r, c) itself is in both if UNKNOWN. Union size = |rs| + |cs| - 1 (for cell (r,c) itself, if UNKNOWN).
    # But one is a set of cols, other is set of rows. cell (r,c) is represented as c in rs and r in cs.
    # Two entries from different sets represent different cells unless they refer to (r,c) itself.
    if c in rs and r in cs:
        total = len(rs) + len(cs) - 1
    else:
        total = len(rs) + len(cs)
    if total == 0:
        raise RuntimeError(f"Cell ({r},{c}) cannot be lit — contradiction")
    if total == 1:
        # pick the single candidate
        if len(rs) == 1:
            cc = next(iter(rs))
            set_state(r, cc, 1)
        else:
            rr = next(iter(cs))
            set_state(rr, c, 1)

# Process function for setting cells (consumer of q)
def process_cell(r, c):
    s = state[r, c]
    rsid = row_seg_id[r, c]
    csid = col_seg_id[r, c]
    # Remove from unknowns
    if c in row_seg_unknowns[rsid]:
        row_seg_unknowns[rsid].discard(c)
    if r in col_seg_unknowns[csid]:
        col_seg_unknowns[csid].discard(r)
    # Update clue counters
    for cidx in clue_of_cell.get((r, c), ()):
        clue_unknown_count[cidx] -= 1
        if s == 1:
            clue_light_count[cidx] += 1
    # If LIGHT: set all other open cells in row/col segs to NOT_LIGHT; mark lit.
    if s == 1:
        rseg = row_segs[rsid]
        _, rs_s, rs_e = rseg
        # mark lit
        lit_by_row[r, rs_s:rs_e+1] = 1
        # set others to NOT_LIGHT
        for cc in list(row_seg_unknowns[rsid]):
            if cc != c:
                set_state(r, cc, 2)
        cseg = col_segs[csid]
        _, cs_s, cs_e = cseg
        lit_by_col[cs_s:cs_e+1, c] = 1
        for rr in list(col_seg_unknowns[csid]):
            if rr != r:
                set_state(rr, c, 2)
    # Apply clue updates — after we decremented unknown / adjusted light for this cell's clues
    for cidx in clue_of_cell.get((r, c), ()):
        n = clue_value[cidx]
        lc = clue_light_count[cidx]
        uc = clue_unknown_count[cidx]
        if lc > n:
            raise RuntimeError(f"clue {cidx} at {clue_positions[cidx]}: too many lights ({lc} > {n})")
        if lc == n and uc > 0:
            # all remaining unknowns -> NOT_LIGHT
            for (rr, cc) in clue_neighbors[cidx]:
                if state[rr, cc] == 0:
                    set_state(rr, cc, 2)
        elif lc + uc == n:
            for (rr, cc) in clue_neighbors[cidx]:
                if state[rr, cc] == 0:
                    set_state(rr, cc, 1)
    # R4: for every cell in the row/col segs that's UNKNOWN and unlit, check candidate count.
    # Limit to cells in row seg and col seg (the cells whose candidate sets could have shrunk).
    _, rs_s, rs_e = row_segs[rsid]
    for cc in range(rs_s, rs_e+1):
        if state[r, cc] == 0:
            r4_check(r, cc)
    _, cs_s, cs_e = col_segs[csid]
    for rr in range(cs_s, cs_e+1):
        if state[rr, c] == 0:
            r4_check(rr, c)

print("Processing initial queue...")
processed = 0
while q:
    r, c = q.popleft()
    process_cell(r, c)
    processed += 1
    if processed % 500000 == 0:
        print(f"  processed {processed}, q={len(q)}")
print(f"Processed {processed} cells. Remaining unknown open cells: {int((state[open_mask]==0).sum())}")
print(f"  LIGHTs: {int((state==1).sum())}, NOT_LIGHTs: {int((state==2).sum())}")

# Check if all open cells are lit and all clues satisfied.
unlit = int((open_mask & (lit_by_row==0) & (lit_by_col==0) & (state!=1)).sum())
print(f"Unlit open cells: {unlit}")

# If there are remaining unknowns, we need a branching solver. For now report.
unknown_count = int(((state == 0) & open_mask).sum())
print(f"Remaining UNKNOWN: {unknown_count}")

# If fully determined, extract the key
if unknown_count == 0 and unlit == 0:
    bits = []
    for i in range(128):
        bits.append(1 if state[2, 22 + i*48] == 1 else 0)
    for i in range(128):
        bits.append(1 if state[23 + i*40, 1] == 1 else 0)
    key = bytes([int(''.join(map(str, bits[i:i+8]))[::-1], 2) for i in range(0, len(bits), 8)])
    print("key (hex):", key.hex())
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    with open("flag_enc.bin", "rb") as f:
        ct = f.read()
    iv, ct = ct[:16], ct[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    flag = unpad(cipher.decrypt(ct), 16)
    print("flag =", flag)
    with open("flag.txt", "wb") as f:
        f.write(flag)
else:
    print("Falling back to SAT for residual problem.")
    from pysat.solvers import Cadical153
    from pysat.card import CardEnc, EncType
    from pysat.formula import IDPool

    # Variable mapping: one SAT var per UNKNOWN open cell.
    vpool = IDPool()
    def var(r, c):
        return vpool.id((int(r), int(c)))

    unk_rc = np.argwhere((state == 0) & open_mask)
    print(f"unknown vars: {len(unk_rc)}")
    for (r, c) in unk_rc:
        var(r, c)

    solver = Cadical153()

    # Helper: literal for a cell state. If state==1 -> already True; state==2 -> already False.
    def lit_for(r, c):
        s = state[r, c]
        if s == 1:
            return True
        if s == 2:
            return False
        return var(r, c)

    # (A) Clue cardinality constraints: for each clue, the sum over its open neighbors of (is_LIGHT) == n.
    # Account for already-determined neighbors.
    print("Adding clue constraints...")
    for cidx in range(num_clues):
        n = clue_value[cidx]
        lits_unknown = []
        fixed_lights = 0
        for (rr, cc) in clue_neighbors[cidx]:
            l = lit_for(rr, cc)
            if l is True:
                fixed_lights += 1
            elif l is False:
                pass
            else:
                lits_unknown.append(l)
        target = n - fixed_lights
        if target < 0 or target > len(lits_unknown):
            raise RuntimeError(f"clue {cidx} contradicts")
        if target == 0:
            for l in lits_unknown:
                solver.add_clause([-l])
        elif target == len(lits_unknown):
            for l in lits_unknown:
                solver.add_clause([l])
        else:
            # sum == target
            cnf = CardEnc.equals(lits=lits_unknown, bound=target, encoding=EncType.seqcounter, vpool=vpool)
            for cl in cnf.clauses:
                solver.add_clause(cl)

    # (B) Row/col segment: at most one LIGHT per segment; and every open cell must have >=1 LIGHT in its segment union.
    print("Adding segment constraints...")
    # For segments with any LIGHT already, we skip "must-lit" clauses for cells in that seg.
    # For at-most-one: only among UNKNOWN vars in the seg.
    for sid, (r, s, e) in enumerate(row_segs):
        has_light = False
        unk_cs = []
        for cc in range(s, e+1):
            st = state[r, cc]
            if st == 1:
                has_light = True
                break
            if st == 0:
                unk_cs.append(cc)
        if has_light:
            # All other UNKNOWN in seg must be NOT_LIGHT — but SAT handles via process constraints.
            for cc in unk_cs:
                solver.add_clause([-var(r, cc)])
            continue
        # No LIGHT yet. At most one among unk_cs + no LIGHT among NOT_LIGHT cells (trivially none).
        if len(unk_cs) >= 2:
            cnf = CardEnc.atmost(lits=[var(r, cc) for cc in unk_cs], bound=1, encoding=EncType.seqcounter, vpool=vpool)
            for cl in cnf.clauses:
                solver.add_clause(cl)

    for sid, (c, s, e) in enumerate(col_segs):
        has_light = False
        unk_rs = []
        for rr in range(s, e+1):
            st = state[rr, c]
            if st == 1:
                has_light = True
                break
            if st == 0:
                unk_rs.append(rr)
        if has_light:
            for rr in unk_rs:
                solver.add_clause([-var(rr, c)])
            continue
        if len(unk_rs) >= 2:
            cnf = CardEnc.atmost(lits=[var(rr, c) for rr in unk_rs], bound=1, encoding=EncType.seqcounter, vpool=vpool)
            for cl in cnf.clauses:
                solver.add_clause(cl)

    # (C) Every open cell must be lit: OR of LIGHT-vars in its row seg and col seg.
    # If the cell is itself LIGHT it's lit (but we're iterating per cell; LIGHTs are already placed and lit_by_row/col set).
    print("Adding lit constraints...")
    lit_added = 0
    for (r, c) in np.argwhere(open_mask):
        r, c = int(r), int(c)
        if lit_by_row[r, c] or lit_by_col[r, c]:
            continue
        if state[r, c] == 1:
            continue
        rsid = row_seg_id[r, c]
        csid = col_seg_id[r, c]
        _, rs_s, rs_e = row_segs[rsid]
        _, cs_s, cs_e = col_segs[csid]
        lits = []
        any_true = False
        for cc in range(rs_s, rs_e+1):
            st = state[r, cc]
            if st == 1:
                any_true = True
                break
            if st == 0:
                lits.append(var(r, cc))
        if any_true:
            continue
        for rr in range(cs_s, cs_e+1):
            if rr == r:
                continue  # cell itself already added from row seg if it's unknown
            st = state[rr, c]
            if st == 1:
                any_true = True
                break
            if st == 0:
                lits.append(var(rr, c))
        if any_true:
            continue
        if not lits:
            raise RuntimeError(f"cell ({r},{c}) cannot be lit")
        solver.add_clause(lits)
        lit_added += 1
    print(f"lit clauses added: {lit_added}")

    print("Solving with CaDiCaL...")
    sat = solver.solve()
    print("SAT:", sat)
    if sat:
        model = set(l for l in solver.get_model() if l > 0)
        for (r, c) in unk_rc:
            r, c = int(r), int(c)
            v = vpool.id((r, c))
            state[r, c] = 1 if v in model else 2

        bits = []
        for i in range(128):
            bits.append(1 if state[2, 22 + i*48] == 1 else 0)
        for i in range(128):
            bits.append(1 if state[23 + i*40, 1] == 1 else 0)
        key = bytes([int(''.join(map(str, bits[i:i+8]))[::-1], 2) for i in range(0, len(bits), 8)])
        print("key (hex):", key.hex())
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
        with open("flag_enc.bin", "rb") as f:
            ct = f.read()
        iv, ct = ct[:16], ct[16:]
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        try:
            flag = unpad(cipher.decrypt(ct), 16)
            print("flag =", flag)
            with open("flag.txt", "wb") as f:
                f.write(flag)
        except Exception as ex:
            print("decrypt err:", ex)
