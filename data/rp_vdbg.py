from chain import range_proof as rp

pr = rp.prove(123456)
cps = [rp._deserialize(b) for b in pr.c_points]
e0 = rp._scalar(rp._h(b"AEGIS-RP-v1", pr.c_sum, b"".join(pr.c_points)))
e = e0
ok = True
for i in range(rp.BITS):
    Ci = cps[i]
    P0 = Ci
    P1 = rp._add(Ci, rp._mul((-(1 << i)) % rp.N, rp.G))
    s0, s1, ei0, ei1 = pr.proof[i]
    R0 = rp._add(rp._mul(s0, rp.H), rp._mul((-e) % rp.N, P0))
    e = rp._scalar(rp._h(e.to_bytes(32, "big"), rp._serialize(R0)))
    R1 = rp._add(rp._mul(s1, rp.H), rp._mul((-e) % rp.N, P1))
    e = rp._scalar(rp._h(e.to_bytes(32, "big"), rp._serialize(R1)))
print("final==e0", e == e0)
print("prover efinal==e0", pr.efinal == pr.e0, "verifier e0", e0 == pr.e0)
