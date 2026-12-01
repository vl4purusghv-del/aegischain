import time
from chain import range_proof as rp

t = time.time()
pr = rp.prove(123456)
print("prove s", round(time.time() - t, 2))
t = time.time()
print("verify", rp.verify(pr), "s", round(time.time() - t, 2))
print("opens", rp._serialize(rp.commit(123456, pr.blinding)) == pr.c_sum)

pr1 = rp.prove(1)
print("verify1", rp.verify(pr1))

p3 = rp.prove(500)
s0, s1, e0, e1 = p3.proof[0]
p3.proof[0] = ((s0 + 1) % rp.N, s1, e0, e1)
print("tampered", rp.verify(p3))

p4 = rp.prove(500)
p4.c_sum = rp._serialize(rp.commit(999, p4.blinding))
print("wrongsum", rp.verify(p4))

# value 0 and max
for v in (0, 2**64 - 1):
    print("edge", v, rp.verify(rp.prove(v)))
