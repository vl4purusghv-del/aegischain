import secrets
from chain import range_proof as rp

v = 123456
rs = [rp._scalar(secrets.token_bytes(32)) for _ in range(64)]
cps = [rp.commit((v >> i) & 1, rs[i]) for i in range(64)]
C = None
for p in cps:
    C = rp._add(C, p)
tot = sum(rs) % rp.N
print("manual C==commit(v,sum r):", C == rp.commit(v, tot))
print("deser roundtrip:", rp._deserialize(rp._serialize(C)) == C)
