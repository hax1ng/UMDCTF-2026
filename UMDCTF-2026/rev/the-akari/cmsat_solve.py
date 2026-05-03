"""Parallel solve via CryptoMiniSat."""
import sys, time, pycryptosat

print("Loading CNF...", flush=True)
nvars = 0
clauses = []
with open("akari.cnf") as f:
    header = f.readline()
    parts = header.split()
    nvars = int(parts[2])
    nclauses = int(parts[3])
    print(f"vars={nvars} clauses={nclauses}", flush=True)
    for line in f:
        toks = line.split()
        if not toks: continue
        c = [int(t) for t in toks if t != '0']
        if c: clauses.append(c)
print(f"Loaded {len(clauses)} clauses", flush=True)

s = pycryptosat.Solver(threads=8, verbose=1)
print("Adding clauses...", flush=True)
t0 = time.time()
for i, c in enumerate(clauses):
    s.add_clause(c)
    if (i+1) % 1000000 == 0:
        print(f"  added {i+1} in {time.time()-t0:.1f}s", flush=True)
print(f"Added all in {time.time()-t0:.1f}s", flush=True)

print("Solving...", flush=True)
t0 = time.time()
sat, model = s.solve()
print(f"Done in {time.time()-t0:.1f}s. SAT={sat}", flush=True)
if sat:
    with open("cmsat_model.txt", "w") as f:
        for i, v in enumerate(model):
            if v is None: continue
            f.write(f"{i+1 if v else -(i+1)} ")
    print("Model written to cmsat_model.txt", flush=True)
