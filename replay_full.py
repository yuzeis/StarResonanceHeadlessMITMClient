"""完整 Gateway→World 重放测试"""
import socket, struct, time, threading

gw_path = r"D:\StarResonanceResearch\pcap_analysis\StarresonanceLogin\tcp_reassembled\5003_192.168.0.100_23784_to_153.37.103.47_5003_c2s_reassembled.bin"
w_path = r"D:\StarResonanceResearch\pcap_analysis\StarresonanceLogin\tcp_reassembled\10203_192.168.0.100_23839_to_153.37.103.47_10203_c2s_reassembled.bin"

with open(gw_path, 'rb') as f:
    gw_data = f.read()
with open(w_path, 'rb') as f:
    wdata = f.read()

def parse_frames(d):
    frames = []
    pos = 0
    while pos + 6 <= len(d):
        total = struct.unpack(">I", d[pos:pos+4])[0]
        if total < 6 or pos + total > len(d):
            break
        frames.append(d[pos:pos+total])
        pos += total
    return frames

gw_frames = parse_frames(gw_data)
w_frames = parse_frames(wdata)

def rvi(d, p):
    v = 0
    s = 0
    while p < len(d):
        b = d[p]
        v |= (b & 0x7F) << s
        p += 1
        s += 7
        if b < 0x80:
            return v, p
    return None, p

def recv_all(sock, timeout=2.0):
    buf = bytearray()
    sock.settimeout(timeout)
    while True:
        try:
            c = sock.recv(65536)
            if not c:
                break
            buf.extend(c)
        except socket.timeout:
            break
        except (ConnectionResetError, BrokenPipeError):
            break
    return buf

# Phase 1: Gateway
gw = socket.create_connection(("153.37.103.47", 5003), timeout=10)
for f in gw_frames:
    gw.sendall(f)
    time.sleep(0.02)
time.sleep(3)

buf = recv_all(gw, 2.0)

# Extract World session
wi = {}
pos = 0
while pos + 6 <= len(buf):
    total = struct.unpack(">I", buf[pos:pos+4])[0]
    ftype = struct.unpack(">H", buf[pos+4:pos+6])[0]
    if total < 6 or pos + total > len(buf):
        break
    body = buf[pos+6:pos+total]
    if ftype == 2 and len(body) >= 16:
        sid = struct.unpack(">I", body[4:8])[0]
        if sid == 0x04A84519:
            pb = body[16:]
            pp = 0
            while pp < len(pb):
                tag, pp2 = rvi(pb, pp)
                if tag is None:
                    break
                fn = tag >> 3
                wt = tag & 7
                pp = pp2
                if wt == 2:
                    sz, pp = rvi(pb, pp)
                    if sz is None:
                        break
                    cc = pb[pp:pp+sz]
                    pp += sz
                    if fn == 1:
                        ap = 0
                        while ap < len(cc):
                            atag, ap2 = rvi(cc, ap)
                            if atag is None:
                                break
                            afn = atag >> 3
                            awt = atag & 7
                            ap = ap2
                            if awt == 2:
                                asz, ap = rvi(cc, ap)
                                if asz is None:
                                    break
                                ac = cc[ap:ap+asz]
                                ap += asz
                                try:
                                    s = ac.decode('utf-8', errors='replace')
                                    if afn == 1:
                                        wi["accountId"] = s
                                    elif afn == 2:
                                        wi["sessionToken"] = s
                                    elif afn == 3:
                                        wi["worldHost"] = s
                                except:
                                    pass
                            elif awt == 0:
                                av, ap = rvi(cc, ap)
                                if afn == 4:
                                    wi["worldPort"] = av
                            else:
                                break
                else:
                    break
    pos += total

print(f"Session: {wi.get('sessionToken','?')[:20]}... port={wi.get('worldPort')}")

if not wi.get("sessionToken"):
    print("FAIL")
    gw.close()
    exit(1)

# Keep GW alive
def keep_gw():
    try:
        while True:
            time.sleep(3)
            gw.sendall(struct.pack(">IH", 6, 4))
    except:
        pass

threading.Thread(target=keep_gw, daemon=True).start()

# Phase 2: World
def pb_varint(v):
    r = bytearray()
    while v > 0x7f:
        r.append((v & 0x7F) | 0x80)
        v >>= 7
    r.append(v & 0x7F)
    return bytes(r) if r else b'\x00'

def pb_str(fn, s):
    b = s if isinstance(s, bytes) else s.encode()
    return bytes([(fn << 3) | 2]) + pb_varint(len(b)) + b

w = socket.create_connection(("153.37.103.47", wi["worldPort"]), timeout=10)

# Build ConnectWorld with fresh token (20-byte header)
inner = (
    pb_str(1, wi["accountId"]) +
    pb_str(2, wi["sessionToken"]) +
    pb_str(3, "1.2.41038.0") +
    pb_str(4, "0.0.41038.0") +
    bytes([0x48, 0x05])
)
connect_pb = bytes([0x0a]) + pb_varint(len(inner)) + inner
svc = struct.pack(">IIIII", 0, 0x0626AD66, 0, 1, 0x1002) + connect_pb
iframe = struct.pack(">IH", 6 + len(svc), 1) + svc
wframe = struct.pack(">I", 1) + iframe
outer = struct.pack(">IH", 6 + len(wframe), 5) + wframe

print(f"ConnectWorld: {len(outer)}B")
w.sendall(outer)
time.sleep(0.15)

# Send World frames 1-30 from pcap
for i in range(1, min(30, len(w_frames))):
    w.sendall(w_frames[i])
    time.sleep(0.03)

time.sleep(3)
wbuf = recv_all(w, 2.0)
print(f"Response: {len(wbuf)}B")

pos = 0
svc_count = 0
while pos + 6 <= len(wbuf):
    total = struct.unpack(">I", wbuf[pos:pos+4])[0]
    ftype = struct.unpack(">H", wbuf[pos+4:pos+6])[0]
    if total < 6 or pos + total > len(wbuf):
        break
    body = wbuf[pos+6:pos+total]
    if ftype in (5, 6):
        oseq = struct.unpack(">I", body[0:4])[0]
        ipos = 4
        while ipos + 6 <= len(body):
            ilen = struct.unpack(">I", body[ipos:ipos+4])[0]
            if ilen < 6 or ipos + ilen > len(body):
                break
            ibody = body[ipos+6:ipos+ilen]
            if len(ibody) >= 16:
                sid = struct.unpack(">I", ibody[4:8])[0]
                m3 = struct.unpack(">I", ibody[12:16])[0]
                n = {0x63335342: "WorldNtf", 0x0626AD66: "WorldProxy"}.get(sid, "")
                if n:
                    svc_count += 1
                    pb = ibody[16:]
                    print(f"  {n}/0x{m3:04X} (seq={oseq}) pb={len(pb)}B")
            ipos += ilen
    elif ftype == 3:
        u0, u1, u2 = struct.unpack(">III", body[:12])
        print(f"  ServerCtl3({u0},{u1},{u2})")
    pos += total

print(f"\nService frames: {svc_count}")
w.close()
gw.close()
