"""The curve, the hash and the pairing that this game needs, in plain Python.

You do not need to read this file to do the exercise. It holds the pairing-friendly curve
BLS12-381 with the byte formats of the BLS signature draft (public keys in G2, signatures in
G1), hashing to G1 as in RFC 9380, and the check of one pairing equation.

It is a slow teaching program for this classroom game only. It does not hide secret numbers
from timing attacks. Real programs should use a maintained, reviewed library.

A point is a pair (x, y), and None is the point at infinity, the zero of the group. For G1,
x and y are numbers mod P. For G2 they are Fp2 values, a + b*u with u*u = -1.
"""

import hashlib
from functools import lru_cache

P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001  # the number of points in each group
LOOP = 0xD201000000010000  # the curve parameter without its minus sign


# ---- numbers mod P, and Fp2 ----

class Fp2:
    """a + b*u, where u*u = -1."""

    __slots__ = ("a", "b")

    def __init__(self, a, b):
        self.a, self.b = a % P, b % P

    def __add__(self, other):
        return Fp2(self.a + other.a, self.b + other.b)

    def __sub__(self, other):
        return Fp2(self.a - other.a, self.b - other.b)

    def __neg__(self):
        return Fp2(-self.a, -self.b)

    def __mul__(self, other):
        if isinstance(other, int):
            return Fp2(self.a * other, self.b * other)
        return Fp2(self.a * other.a - self.b * other.b, self.a * other.b + self.b * other.a)

    def __mod__(self, _modulus):
        return self  # both parts are reduced already; this lets G1 and G2 share the code below

    def __eq__(self, other):
        return isinstance(other, Fp2) and (self.a, self.b) == (other.a, other.b)

    def __hash__(self):
        return hash((self.a, self.b))


def _invert(value):
    if isinstance(value, int):
        return pow(value, -1, P)
    size = pow(value.a * value.a + value.b * value.b, -1, P)
    return Fp2(value.a * size, -value.b * size)


def _sqrt(value):
    """A square root, or None. P is 3 mod 4, so one power is enough for numbers mod P."""
    if isinstance(value, int):
        root = pow(value, (P + 1) // 4, P)
        return root if root * root % P == value % P else None
    size = _sqrt(value.a * value.a + value.b * value.b)
    if size is None:
        return None
    for sign in (1, -1):
        a = _sqrt((value.a + sign * size) * pow(2, -1, P))
        if a:
            root = Fp2(a, value.b * pow(2 * a, -1, P))
        elif a == 0:
            root = Fp2(0, _sqrt(-value.a % P) or 0)
        else:
            continue
        if root * root == value:
            return root
    return None


def _is_larger(y):
    """Is y the larger of the two roots y and -y? Fp2 values compare b first, then a."""
    return (y if isinstance(y, int) else y.b or y.a) > (P - 1) // 2


# ---- points ----

G1 = (0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
      0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1)
G2 = (Fp2(0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
          0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E),
      Fp2(0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
          0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE))


def add(p, q, slope_too=False):
    """p + q. With slope_too, also the slope of the line through the points, for the pairing."""
    if p is None or q is None:
        return q if p is None else p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2:
        if y1 != y2:
            return None
        slope = x1 * x1 * 3 * _invert(y1 * 2) % P
    else:
        slope = (y2 - y1) * _invert((x2 - x1) % P) % P
    x = (slope * slope - x1 - x2) % P
    point = (x, (slope * (x1 - x) - y1) % P)
    return (point, slope) if slope_too else point


def negate(p):
    return None if p is None else (p[0], -p[1] % P)


def multiply(number, p):
    """number * p, by double and add."""
    result = None
    for bit in bin(number)[2:]:
        result = add(result, result)
        if bit == "1":
            result = add(result, p)
    return result


# ---- bytes ----

def encode(p, size):
    """The compressed form: 48 bytes for G1, 96 bytes for G2. The three top bits are flags."""
    if p is None:
        return b"\xc0" + bytes(size - 1)
    x, y = p
    parts = (x,) if size == 48 else (x.b, x.a)
    data = bytearray(b"".join(part.to_bytes(48, "big") for part in parts))
    data[0] |= 0xA0 if _is_larger(y) else 0x80
    return bytes(data)


@lru_cache(maxsize=512)
def decode(data):
    """Read 48 bytes (G1) or 96 bytes (G2). Refuse everything that is not a point of the group."""
    if len(data) not in (48, 96):
        raise ValueError("a point has 48 bytes (G1) or 96 bytes (G2)")
    compressed, infinity, larger = (data[0] >> 7) & 1, (data[0] >> 6) & 1, (data[0] >> 5) & 1
    parts = [int.from_bytes(part, "big") for part in (bytes([data[0] & 0x1F]) + data[1:48], data[48:])]
    if not compressed or (infinity and (larger or any(parts))):
        raise ValueError("the flag bits are wrong")
    if infinity:
        return None
    if max(parts) >= P:
        raise ValueError("a coordinate is not smaller than P")
    if len(data) == 48:
        x = parts[0]
        y = _sqrt((x**3 + 4) % P)
    else:
        x = Fp2(parts[1], parts[0])
        y = _sqrt(x * x * x + Fp2(4, 4))
    if y is None:
        raise ValueError("no point of the curve has this x")
    p = (x, y if _is_larger(y) == bool(larger) else -y % P)
    if multiply(R, p) is not None:
        raise ValueError("the point is on the curve but outside the group of R points")
    return p


# ---- hashing to G1: RFC 9380, suite BLS12381G1_XMD:SHA-256_SSWU_RO_ ----

def _expand(message, tag, size):
    """expand_message_xmd with SHA-256 (RFC 9380 section 5.3.1)."""
    tag += bytes([len(tag)])
    first = hashlib.sha256(bytes(64) + message + size.to_bytes(2, "big") + b"\x00" + tag).digest()
    block, out = hashlib.sha256(first + b"\x01" + tag).digest(), b""
    for number in range(2, size // 32 + 2):
        out += block
        mixed = bytes(a ^ b for a, b in zip(first, block))
        block = hashlib.sha256(mixed + bytes([number]) + tag).digest()
    return out


def _numbers(text):
    return [int(line, 16) for line in text.split()]


# A curve that is easy to hash to, and the map from it to BLS12-381 (RFC 9380 section 8.8.1
# and appendix E.2). Each list holds the coefficients of one polynomial, constant term first.
ISO_A = 0x144698A3B8E9433D693A02C96D4982B0EA985383EE66A8D8E8981AEFD881AC98936F8DA0E0F97F5CF428082D584C1D
ISO_B = 0x12E2908D11688030018B12E8753EEE3B2016C1F0F24F4070A0B9C14FCEF35EF55A23215A316CEAA5D1CC48E98E172BE0
ISO_Z = 11
X_NUM = _numbers("""
11a05f2b1e833340b809101dd99815856b303e88a2d7005ff2627b56cdb4e2c85610c2d5f2e62d6eaeac1662734649b7
17294ed3e943ab2f0588bab22147a81c7c17e75b2f6a8417f565e33c70d1e86b4838f2a6f318c356e834eef1b3cb83bb
d54005db97678ec1d1048c5d10a9a1bce032473295983e56878e501ec68e25c958c3e3d2a09729fe0179f9dac9edcb0
1778e7166fcc6db74e0609d307e55412d7f5e4656a8dbf25f1b33289f1b330835336e25ce3107193c5b388641d9b6861
e99726a3199f4436642b4b3e4118e5499db995a1257fb3f086eeb65982fac18985a286f301e77c451154ce9ac8895d9
1630c3250d7313ff01d1201bf7a74ab5db3cb17dd952799b9ed3ab9097e68f90a0870d2dcae73d19cd13c1c66f652983
d6ed6553fe44d296a3726c38ae652bfb11586264f0f8ce19008e218f9c86b2a8da25128c1052ecaddd7f225a139ed84
17b81e7701abdbe2e8743884d1117e53356de5ab275b4db1a682c62ef0f2753339b7c8f8c8f475af9ccb5618e3f0c88e
80d3cf1f9a78fc47b90b33563be990dc43b756ce79f5574a2c596c928c5d1de4fa295f296b74e956d71986a8497e317
169b1f8e1bcfa7c42e0c37515d138f22dd2ecb803a0c5c99676314baf4bb1b7fa3190b2edc0327797f241067be390c9e
10321da079ce07e272d8ec09d2565b0dfa7dccdde6787f96d50af36003b14866f69b771f8c285decca67df3f1605fb7b
6e08c248e260e70bd1e962381edee3d31d79d7e22c837bc23c0bf1bc24c6b68c24b1b80b64d391fa9c8ba2e8ba2d229
""")
X_DEN = _numbers("""
8ca8d548cff19ae18b2e62f4bd3fa6f01d5ef4ba35b48ba9c9588617fc8ac62b558d681be343df8993cf9fa40d21b1c
12561a5deb559c4348b4711298e536367041e8ca0cf0800c0126c2588c48bf5713daa8846cb026e9e5c8276ec82b3bff
b2962fe57a3225e8137e629bff2991f6f89416f5a718cd1fca64e00b11aceacd6a3d0967c94fedcfcc239ba5cb83e19
3425581a58ae2fec83aafef7c40eb545b08243f16b1655154cca8abc28d6fd04976d5243eecf5c4130de8938dc62cd8
13a8e162022914a80a6f1d5f43e7a07dffdfc759a12062bb8d6b44e833b306da9bd29ba81f35781d539d395b3532a21e
e7355f8e4e667b955390f7f0506c6e9395735e9ce9cad4d0a43bcef24b8982f7400d24bc4228f11c02df9a29f6304a5
772caacf16936190f3e0c63e0596721570f5799af53a1894e2e073062aede9cea73b3538f0de06cec2574496ee84a3a
14a7ac2a9d64a8b230b3f5b074cf01996e7f63c21bca68a81996e1cdf9822c580fa5b9489d11e2d311f7d99bbdcc5a5e
a10ecf6ada54f825e920b3dafc7a3cce07f8d1d7161366b74100da67f39883503826692abba43704776ec3a79a1d641
95fc13ab9e92ad4476d6e3eb3a56680f682b4ee96f7d03776df533978f31c1593174e4b4b7865002d6384d168ecdd0a
1
""")
Y_NUM = _numbers("""
90d97c81ba24ee0259d1f094980dcfa11ad138e48a869522b52af6c956543d3cd0c7aee9b3ba3c2be9845719707bb33
134996a104ee5811d51036d776fb46831223e96c254f383d0f906343eb67ad34d6c56711962fa8bfe097e75a2e41c696
cc786baa966e66f4a384c86a3b49942552e2d658a31ce2c344be4b91400da7d26d521628b00523b8dfe240c72de1f6
1f86376e8981c217898751ad8746757d42aa7b90eeb791c09e4a3ec03251cf9de405aba9ec61deca6355c77b0e5f4cb
8cc03fdefe0ff135caf4fe2a21529c4195536fbe3ce50b879833fd221351adc2ee7f8dc099040a841b6daecf2e8fedb
16603fca40634b6a2211e11db8f0a6a074a7d0d4afadb7bd76505c3d3ad5544e203f6326c95a807299b23ab13633a5f0
4ab0b9bcfac1bbcb2c977d027796b3ce75bb8ca2be184cb5231413c4d634f3747a87ac2460f415ec961f8855fe9d6f2
987c8d5333ab86fde9926bd2ca6c674170a05bfe3bdd81ffd038da6c26c842642f64550fedfe935a15e4ca31870fb29
9fc4018bd96684be88c9e221e4da1bb8f3abd16679dc26c1e8b6e6a1f20cabe69d65201c78607a360370e577bdba587
e1bba7a1186bdb5223abde7ada14a23c42a0ca7915af6fe06985e7ed1e4d43b9b3f7055dd4eba6f2bafaaebca731c30
19713e47937cd1be0dfd0b8f1d43fb93cd2fcbcb6caf493fd1183e416389e61031bf3a5cce3fbafce813711ad011c132
18b46a908f36f6deb918c143fed2edcc523559b8aaf0c2462e6bfe7f911f643249d9cdf41b44d606ce07c8a4d0074d8e
b182cac101b9399d155096004f53f447aa7b12a3426b08ec02710e807b4633f06c851c1919211f20d4c04f00b971ef8
245a394ad1eca9b72fc00ae7be315dc757b3b080d4c158013e6632d3c40659cc6cf90ad1c232a6442d9d3f5db980133
5c129645e44cf1102a159f748c4a3fc5e673d81d7e86568d9ab0f5d396a7ce46ba1049b6579afb7866b1e715475224b
15e6be4e990f03ce4ea50b3b42df2eb5cb181d8f84965a3957add4fa95af01b2b665027efec01c7704b456be69c8b604
""")
Y_DEN = _numbers("""
16112c4c3a9c98b252181140fad0eae9601a6de578980be6eec3232b5be72e7a07f3688ef60c206d01479253b03663c1
1962d75c2381201e1a0cbd6c43c348b885c84ff731c4d59ca4a10356f453e01f78a4260763529e3532f6102c2e49a03d
58df3306640da276faaae7d6e8eb15778c4855551ae7f310c35a5dd279cd2eca6757cd636f96f891e2538b53dbf67f2
16b7d288798e5395f20d23bf89edb4d1d115c5dbddbcd30e123da489e726af41727364f2c28297ada8d26d98445f5416
be0e079545f43e4b00cc912f8228ddcc6d19c9f0f69bbb0542eda0fc9dec916a20b15dc0fd2ededda39142311a5001d
8d9e5297186db2d9fb266eaac783182b70152c65550d881c5ecd87b6f0f5a6449f38db9dfa9cce202c6477faaf9b7ac
166007c08a99db2fc3ba8734ace9824b5eecfdfa8d0cf8ef5dd365bc400a0051d5fa9c01a58b1fb93d1a1399126a775c
16a3ef08be3ea7ea03bcddfabba6ff6ee5a4375efa1f4fd7feb34fd206357132b920f5b00801dee460ee415a15812ed9
1866c8ed336c61231a1be54fd1d74cc4f9fb0ce4c6af5920abc5750c4bf39b4852cfe2f7bb9248836b233d9d55535d4a
167a55cda70a6e1cea820597d94a84903216f763e13d87bb5308592e7ea7d4fbc7385ea3d529b35e346ef48bb8913f55
4d2f259eea405bd48f010a01ad2911d9c6dd039bb61a6290e591b36e636a5c871a5c29f4f83060400f8b49cba8f6aa8
accbb67481d033ff5852c1e48c50c477f94ff8aefce42d28c0f9a88cea7913516f968986f7ebbea9684b529e2561092
ad6b9514c767fe3c3613144b45f1496543346d98adf02267d5ceef9a00d9b8693000763e3b90ac11e99b138573345cc
2660400eb2e4f3b628bdd0d53cd76f2bf565b94e72927c1cb748df27942480e420517bd8714cc80d1fadc1326ed06f7
e0fa1d816ddc03e6b24255e0d7819c171c40f65e273b853324efcd6356caa205ca2f570f13497804415473a1d634b8f
1
""")


def _polynomial(coefficients, x):
    value = 0
    for coefficient in reversed(coefficients):
        value = (value * x + coefficient) % P
    return value


def _map_to_curve(u):
    """The simplified SWU map (RFC 9380 section 6.6.2), then the map to BLS12-381."""
    z = ISO_Z * u * u % P
    t = (z * z + z) % P
    x = -ISO_B * _invert(ISO_A) * (1 + _invert(t)) % P if t else ISO_B * _invert(ISO_Z * ISO_A % P) % P
    y = _sqrt((x**3 + ISO_A * x + ISO_B) % P)
    if y is None:
        x = z * x % P
        y = _sqrt((x**3 + ISO_A * x + ISO_B) % P)
    if y % 2 != u % 2:
        y = P - y
    return (_polynomial(X_NUM, x) * _invert(_polynomial(X_DEN, x)) % P,
            y * _polynomial(Y_NUM, x) * _invert(_polynomial(Y_DEN, x)) % P)


def hash_to_g1(message, tag):
    """The point H(message) in G1. The tag (domain) keeps different uses of the hash apart."""
    data = _expand(message, tag, 128)
    first, second = (_map_to_curve(int.from_bytes(part, "big") % P) for part in (data[:64], data[64:]))
    return multiply(LOOP + 1, add(first, second))


# ---- the pairing ----
#
# The pairing takes values in Fp12. Here a value is a list of 12 numbers, the coefficients of
# 1, w, w^2, ..., w^11, where w^12 = 2*w^6 - 2. The u of Fp2 is w^6 - 1.

def _multiply12(f, g):
    """Multiply two values. Packing the 12 numbers into one long number is fast in Python."""
    packed = [int.from_bytes(b"".join(c.to_bytes(96, "little") for c in value), "little") for value in (f, g)]
    data = (packed[0] * packed[1]).to_bytes(24 * 96, "little")
    c = [int.from_bytes(data[start:start + 96], "little") for start in range(0, 23 * 96, 96)]
    for i in range(22, 11, -1):  # w^12 = 2*w^6 - 2
        c[i - 6] += 2 * c[i]
        c[i - 12] -= 2 * c[i]
    return [value % P for value in c[:12]]


def _power12(f, exponent):
    """f to a power, four bits at a time."""
    table = [[1] + [0] * 11]
    for _ in range(15):
        table.append(_multiply12(table[-1], f))
    result = table[0]
    for digit in f"{exponent:x}":
        for _ in range(4):
            result = _multiply12(result, result)
        if digit != "0":
            result = _multiply12(result, table[int(digit, 16)])
    return result


def _line(slope, t, p):
    """The line through t (in G2) with this slope, evaluated at p (in G1)."""
    constant, square = slope * t[0] - t[1], slope * -p[0]
    value = [0] * 12
    value[0], value[6] = (constant.a - constant.b) % P, constant.b
    value[2], value[8] = (square.a - square.b) % P, square.b
    value[3] = p[1]
    return value


def pairing_product_is_one(pairs):
    """Is e(P1, Q1) * e(P2, Q2) * ... = 1? Each P is in G1, each Q in G2, none is infinity."""
    f = [1] + [0] * 11
    points = [q for _, q in pairs]
    for bit in bin(LOOP)[3:]:  # Miller's algorithm, all pairs together
        f = _multiply12(f, f)
        for i, (p, q) in enumerate(pairs):
            for other in (points[i], q) if bit == "1" else (points[i],):
                old = points[i]
                points[i], slope = add(old, other, slope_too=True)
                f = _multiply12(f, _line(slope, old, p))
    # The product is 1 when f to the power (P^12 - 1)/R is 1. With g = f^((P^6 + 1)/R) that
    # says g^(P^6 - 1) = 1. Raising to P^6 only changes the sign of w, so it holds exactly
    # when g has no odd power of w. The minus sign of the curve parameter changes nothing here.
    # P^6 + 1 = (P^2 + 1)(P^4 - P^2 + 1), and raising to P^2 only multiplies w by a constant.
    constant = pow(2, (P - 1) // 6, P)
    raised = [value * pow(constant, i, P) % P for i, value in enumerate(f)]
    g = _power12(_multiply12(raised, f), (P**4 - P**2 + 1) // R)
    return not any(g[1::2])


def verify(public_key, hashed, signature):
    """One BLS signature check: e(signature, G2) = e(hashed, public key).

    The point at infinity is refused everywhere, as in the library of the page."""
    if public_key is None or hashed is None or signature is None:
        return False
    return pairing_product_is_one([(negate(signature), G2), (hashed, public_key)])
