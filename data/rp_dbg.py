from chain import range_proof as rp

pr = rp.prove(123456)
cps = [rp._deserialize(b) for b in pr.c_points]
print("len cps", len(cps), "none?", sum(p is None for p in cps))
acc = None
for p in cps:
    acc = rp._add(acc, p)
print("acc==csum", rp._serialize(acc) == pr.c_sum)
print("acc==commit", acc == rp.commit(123456, pr.blinding))
print("serialize commit eq", rp._serialize(rp.commit(123456, pr.blinding)) == pr.c_sum)
print("csum len", len(pr.c_sum), pr.c_sum[:1], rp._serialize(acc)[:1])
