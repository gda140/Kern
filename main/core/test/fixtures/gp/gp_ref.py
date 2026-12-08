"""Independent GlobalPlatform SCP02/SCP03 reference, written from
GlobalPlatformPro (GPCrypto, PlaintextKeys, SCP02Wrapper, SCP03Wrapper,
GPSession.openSecureChannel) on top of pyca/cryptography. Prints C arrays
for Kern's host test."""
import warnings
warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes, algorithms
from cryptography.hazmat.primitives.cmac import CMAC

def des3_cbc(key, iv, data):
    e = Cipher(TripleDES(key), modes.CBC(iv)).encryptor()
    return e.update(data) + e.finalize()

def des_cbc(key8, iv, data):
    # single DES == 3DES with K1=K2=K3
    return des3_cbc(key8 * 3, iv, data)

def des_ecb(key8, block):
    return des_cbc(key8, bytes(8), block)

def pad80(d, bs):
    total = (len(d) // bs + 1) * bs
    return (d + b"\x80").ljust(total, b"\x00")

def mac_3des(key, data, iv=bytes(8)):
    return des3_cbc(key, iv, pad80(data, 8))[-8:]

def mac_des_3des(key, data, iv):
    d = pad80(data, 8)
    if len(d) > 8:
        iv = des_cbc(key[:8], iv, d[:-8])[-8:]
    return des3_cbc(key, iv, d[-8:])[-8:]

def aes_cmac(key, data):
    c = CMAC(algorithms.AES(key)); c.update(data); return c.finalize()

def scp03_kdf(key, const, context, bits):
    out = b""
    i = 1
    while len(out) * 8 < bits:
        blk = bytes(11) + bytes([const, 0]) + bits.to_bytes(2, "big") + bytes([i]) + context
        out += aes_cmac(key, blk)
        i += 1
    return out[: bits // 8]

class SCP02:
    def __init__(self, enc, mac, host, resp):
        assert len(resp) == 28 and resp[11] == 2
        self.seq = resp[12:14]
        card_chal = resp[12:20]          # seq || 6-byte challenge
        card_cgram = resp[20:28]
        self.senc = des3_cbc(enc, bytes(8), bytes([1, 0x82]) + self.seq + bytes(12))
        self.smac = des3_cbc(mac, bytes(8), bytes([1, 0x01]) + self.seq + bytes(12))
        assert mac_3des(self.senc, host + card_chal) == card_cgram, "card cryptogram"
        self.host_cgram = mac_3des(self.senc, card_chal + host)
        self.icv = None

    def wrap(self, cla, ins, p1, p2, data):
        if self.icv is None:
            self.icv = bytes(8)
        else:
            self.icv = des_ecb(self.smac[:8], self.icv)
        hdr = bytes([cla | 0x04, ins, p1, p2, len(data) + 8])
        self.icv = mac_des_3des(self.smac, hdr + data, self.icv)
        return hdr + data + self.icv

class SCP03:
    def __init__(self, enc, mac, host, resp):
        assert resp[11] == 3
        i = resp[12]
        assert len(resp) == (32 if i & 0x10 else 29)
        card_chal = resp[13:21]
        card_cgram = resp[21:29]
        ctx = host + card_chal
        self.senc = scp03_kdf(enc, 0x04, ctx, len(enc) * 8)
        self.smac = scp03_kdf(mac, 0x06, ctx, len(mac) * 8)
        assert scp03_kdf(self.smac, 0x00, ctx, 64) == card_cgram, "card cryptogram"
        self.host_cgram = scp03_kdf(self.smac, 0x01, ctx, 64)
        self.chain = bytes(16)

    def wrap(self, cla, ins, p1, p2, data):
        hdr = bytes([cla | 0x04, ins, p1, p2, len(data) + 8])
        m = aes_cmac(self.smac, self.chain + hdr + data)
        self.chain = m
        return hdr + data + m[:8]

def carr(name, b):
    rows = []
    for k in range(0, len(b), 12):
        rows.append("    " + ", ".join("0x%02X" % x for x in b[k:k + 12]) + ",")
    return "static const uint8_t %s[%d] = {\n%s\n};" % (name, len(b), "\n".join(rows))

KEY = bytes(range(0x40, 0x50))

def scp02_vectors():
    host = bytes.fromhex("1122334455667788")
    seq = bytes.fromhex("002A")
    cc = bytes.fromhex("A1A2A3A4A5A6")
    senc = des3_cbc(KEY, bytes(8), bytes([1, 0x82]) + seq + bytes(12))
    cgram = mac_3des(senc, host + seq + cc)
    resp = bytes.fromhex("00000000000000000000") + bytes([0xFF, 0x02]) + seq + cc + cgram
    s = SCP02(KEY, KEY, host, resp)
    ext = s.wrap(0x80, 0x82, 0x01, 0x00, s.host_cgram)
    w1 = s.wrap(0x80, 0xE6, 0x02, 0x00, bytes.fromhex("0A536565644B656570657208A000000151000000000000"))
    w2 = s.wrap(0x80, 0xE8, 0x80, 0x00, bytes(range(40)))
    return host, resp, s, ext, w1, w2

def scp03_vectors(i=0x70):
    host = bytes.fromhex("0102030405060708")
    cc = bytes.fromhex("F1F2F3F4F5F6F7F8")
    smac = scp03_kdf(KEY, 0x06, host + cc, 128)
    cgram = scp03_kdf(smac, 0x00, host + cc, 64)
    resp = bytes.fromhex("00000000000000000000") + bytes([0x30, 0x03, i]) + cc + cgram
    if i & 0x10:
        resp += bytes.fromhex("000005")
    s = SCP03(KEY, KEY, host, resp)
    ext = s.wrap(0x80, 0x82, 0x01, 0x00, s.host_cgram)
    w1 = s.wrap(0x80, 0xE6, 0x02, 0x00, bytes.fromhex("0A536565644B656570657208A000000151000000000000"))
    w2 = s.wrap(0x80, 0xE8, 0x80, 0x00, bytes(range(40)))
    return host, resp, s, ext, w1, w2

if __name__ == "__main__":
    for tag, (host, resp, s, ext, w1, w2) in (("SCP02", scp02_vectors()), ("SCP03", scp03_vectors())):
        t = tag.lower()
        print("/* %s, GP test key 40..4F. */" % tag)
        print(carr(t + "_host", host))
        print(carr(t + "_init_resp", resp))
        print(carr(t + "_ext_auth", ext))
        print(carr(t + "_install", w1))
        print(carr(t + "_load", w2))
        print()
