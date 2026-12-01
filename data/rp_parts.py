import secrets
from chain import range_proof as rp
v = 123456
# G part
gsum = None
for i in range(64):
    b = (v >> i) & 1
    gsum = rp._add(gsum, rp._mul(b, rp.G))
print("G part equal:", gsum == rp._mul(v, rp.G))
rs = [rp._scalar(secrets.token_bytes(32)) for _ in range(64)]
hsum = None
for r in rs:
    hsum = rp._add(hsum, rp._mul(r, rp.H))
print("H part equal:", hsum == rp._mul(sum(rs) % rp.N, rp.H))
print("combined:", rp._add(gsum, hsum) == rp.commit(v, sum(rs) % rp.N))
