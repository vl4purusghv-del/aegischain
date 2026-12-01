from chain import range_proof as rp

def naive(k, pt):
    r = None
    a = pt
    while k:
        if k & 1:
            r = rp._add(r, a)
        a = rp._add(a, a)
        k >>= 1
    return r

for k in [0,1,2,3,5,7,12345,rp.N-1, 0xdeadbeef]:
    j = rp._mul(k, rp.G)
    n = naive(k, rp.G)
    print(k, j == n)

# distributivity: a*G + b*G == (a+b)*G
a, b = 123456, 98765
print("distrib", rp._add(rp._mul(a, rp.G), rp._mul(b, rp.G)) == rp._mul(a + b, rp.G))
