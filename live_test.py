r"""
真实服务器连接测试 v2 — 完整初始握手

用法:
  python headless_lab\live_test.py
"""

import socket, struct, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from frame_codec import (
    ServiceFrame, WorldFrame, GatewayFrame, OuterFrame,
    SVC_WORLD_PROXY, SVC_WORLD_NTF, SVC_GRPC_CHARACTOR, SVC_ANTI_CHEATING,
    FRAME_TYPE_GATEWAY_CTRL, FRAME_TYPE_WORLD_C2S, FRAME_TYPE_WORLD_S2C,
    FRAME_TYPE_KEEPALIVE, FRAME_TYPE_HELLO, FRAME_TYPE_SERVER_CTL_2,
    FRAME_TYPE_SERVER_CTL_3, FRAME_TYPE_ACK, FRAME_TYPE_NAMES,
    SERVICE_NAMES, PROXY_SERVICES,
    build_world_request, build_gateway_request, build_keepalive,
    build_ace_report, decode_stream,
    encode_varint_field, encode_length_delimited,
)

GATEWAY_HOST = "153.37.103.47"
GATEWAY_PORT = 5003
WORLD_HOST = "153.37.103.47"
WORLD_PORT = 10203


def recv_all_frames(sock, timeout=1.0):
    frames = []
    buf = bytearray()
    sock.settimeout(timeout)
    try:
        while True:
            try:
                chunk = sock.recv(8192)
            except socket.timeout:
                break
            if not chunk:
                break
            buf.extend(chunk)
    except (ConnectionResetError, BrokenPipeError, OSError):
        pass
    pos = 0
    while pos + 6 <= len(buf):
        total = struct.unpack(">I", buf[pos:pos+4])[0]
        ftype = struct.unpack(">H", buf[pos+4:pos+6])[0]
        if total < 6 or pos + total > len(buf):
            break
        raw = bytes(buf[pos:pos+total])
        pos += total
        try:
            of, _ = OuterFrame.decode(raw)
            frames.append(of)
        except ValueError:
            pass
    return frames


def describe_frame(frame: OuterFrame, source: str):
    tname = frame.type_name
    body = frame.body
    print(f"  [{source}] {tname} len={frame.total_length} body={len(body)}B")

    if frame.frame_type in (FRAME_TYPE_GATEWAY_CTRL,):
        try:
            gf = GatewayFrame.decode_body(body)
            for sf in gf.service_frames:
                print(f"    {sf.describe()}")
        except ValueError:
            print(f"    raw[0:32]={body[:32].hex()}")

    elif frame.frame_type in (FRAME_TYPE_WORLD_C2S, FRAME_TYPE_WORLD_S2C):
        try:
            wf = WorldFrame.decode_body(body)
            print(f"    seq={wf.outer_seq}, {len(wf.service_frames)} svc")
            for sf in wf.service_frames:
                print(f"      {sf.describe()}")
        except ValueError:
            print(f"    raw[0:32]={body[:32].hex()}")

    elif frame.frame_type == FRAME_TYPE_HELLO:
        print(f"    raw[0:64]={body[:64].hex()}")

    elif frame.frame_type == FRAME_TYPE_SERVER_CTL_2:
        print(f"    body={body.hex()}")

    elif frame.frame_type == FRAME_TYPE_SERVER_CTL_3:
        print(f"    raw[0:64]={body[:64].hex()}")


def main():
    print("=" * 60)
    print("Live Server Connection Test v2")
    print(f"Gateway: {GATEWAY_HOST}:{GATEWAY_PORT}")
    print(f"World:   {WORLD_HOST}:{WORLD_PORT}")
    print("=" * 60)

    # ── Phase 1: Gateway ──
    print("\n── Phase 1: Gateway Handshake ──")
    gw = None
    try:
        gw = socket.create_connection((GATEWAY_HOST, GATEWAY_PORT), timeout=10)
        print(f"[OK] TCP connected to Gateway")

        # 等待服务器问候 (0x8003 Hello/KeyExchange)
        print("  Waiting for server greeting...")
        time.sleep(0.5)
        frames = recv_all_frames(gw, timeout=2.0)
        if frames:
            print(f"  Server greeting ({len(frames)} frame(s)):")
            for f in frames:
                describe_frame(f, "GW")

        # 发送 Login 探测
        print("\n  Sending Login probe...")
        gw.sendall(build_gateway_request(SVC_GRPC_CHARACTOR, 1, b"", method_id_2=0x01))
        time.sleep(0.3)

        # 发送 keepalive
        gw.sendall(build_keepalive())
        time.sleep(0.1)

        # 发送 AntiCheatingReporter (小 payload)
        print("  Sending ACE report...")
        ace1 = bytes.fromhex("0a00")  # 空 protobuf 字段
        gw.sendall(build_ace_report(2, ace1))
        time.sleep(0.1)

        # 再发一个 ACE report
        ace2_data = (
            encode_varint_field(1, 5)
            + encode_varint_field(2, 2)
            + encode_length_delimited(10, b"1234567890")
        )
        gw.sendall(build_ace_report(3, ace2_data))
        time.sleep(0.5)

        # 检查响应
        frames = recv_all_frames(gw, timeout=2.0)
        if frames:
            print(f"\n  Server response ({len(frames)} frame(s)):")
            for f in frames:
                describe_frame(f, "GW")
        else:
            print("  No response after Login+ACE")

        # 尝试 SelectChar
        print("\n  Sending SelectChar probe...")
        gw.sendall(build_gateway_request(SVC_GRPC_CHARACTOR, 3, b"", method_id_2=0x03))
        time.sleep(0.5)
        frames = recv_all_frames(gw, timeout=2.0)
        if frames:
            print(f"  Server response ({len(frames)} frame(s)):")
            for f in frames:
                describe_frame(f, "GW")

    except socket.timeout:
        print("[FAIL] Gateway connection timed out")
    except ConnectionRefusedError:
        print("[FAIL] Gateway connection refused")
    except OSError as e:
        print(f"[FAIL] Gateway error: {e}")
    finally:
        if gw:
            gw.close()

    # ── Phase 2: World ──
    print("\n── Phase 2: World Connect ──")
    world = None
    try:
        world = socket.create_connection((WORLD_HOST, WORLD_PORT), timeout=10)
        print(f"[OK] TCP connected to World")

        time.sleep(1.0)
        frames = recv_all_frames(world, timeout=1.0)
        if frames:
            print(f"  Server greeting ({len(frames)} frame(s)):")
            for f in frames:
                describe_frame(f, "WORLD")

        # ReqServerTime
        print("\n  Sending ReqServerTime...")
        now_ms = int(time.time() * 1000)
        world.sendall(build_world_request(
            SVC_WORLD_PROXY, 0x05,
            encode_varint_field(1, now_ms), outer_seq=1
        ))
        time.sleep(0.5)
        frames = recv_all_frames(world, timeout=2.0)
        if frames:
            print(f"  Server response ({len(frames)} frame(s)):")
            for f in frames:
                describe_frame(f, "WORLD")
        else:
            print("  No response (not authenticated)")

    except socket.timeout:
        print("[FAIL] World connection timed out")
    except ConnectionRefusedError:
        print("[FAIL] World connection refused")
    except OSError as e:
        print(f"[FAIL] World error: {e}")
    finally:
        if world:
            world.close()

    print(f"\n{'=' * 60}")
    print("Test complete.")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
