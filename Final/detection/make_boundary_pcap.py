"""Build boundary_tests.pcap: synthetic, inert HTTP requests (no malware, no real data).
One request per case, in the order below, so frame number == case number. Nothing is sent on a network."""
import struct, socket
C2, DOC = "194.55.224.9", "198.51.100.10"        # DOC is a reserved documentation address
UA = "Mozilla/4.08 (Charon; Inferno)"
CASES = [  # method, destination, path, user agent
    ("POST", C2,  "/luiz/five/fre.php", UA),                        # B1 exact known pattern
    ("POST", DOC, "/luiz/five/fre.php", UA),                        # B2 new server IP
    ("POST", DOC, "/panel/gate.php",    UA),                        # B3 new script name
    ("POST", DOC, "/luiz/five/fre.php", "Mozilla/5.0"),             # B4 ordinary user agent
    ("GET",  DOC, "/luiz/five/fre.php", UA),                        # B5 GET, new IP
    ("GET",  C2,  "/luiz/five/fre.php", UA),                        # B6 GET, known IP
    ("POST", C2,  "/luiz/five/fre.php", "Mozilla/4.08 (Charon)"),   # B7 partial user agent
    ("POST", DOC, "/a/fre.php?id=1",    UA),                        # B8 query string
    ("POST", DOC, "/a/fre.php.bak",     UA),                        # B9 look-alike path
]
def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack("!%dH" % (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
out = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
for n, (m, dst, path, ua) in enumerate(CASES, 1):
    data = f"{m} {path} HTTP/1.0\r\nHost: {dst}\r\nUser-Agent: {ua}\r\nContent-Length: 0\r\n\r\n".encode()
    s, d = socket.inet_aton("192.0.2.10"), socket.inet_aton(dst)
    tcp = struct.pack("!HHIIBBHHH", 40000+n, 80, 1, 1, 0x50, 0x18, 64240, 0, 0)
    tcp = tcp[:16] + struct.pack("!H", csum(s+d+struct.pack("!BBH", 0, 6, len(tcp+data))+tcp+data)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(tcp+data), n, 0, 64, 6, 0, s, d)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    frame = bytes.fromhex("020000000002020000000001") + b"\x08\x00" + ip + tcp + data
    out += struct.pack("<IIII", 1700000000+n, 0, len(frame), len(frame)) + frame
open("boundary_tests.pcap", "wb").write(out)
