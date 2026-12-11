"""
Apre lo SmartLock-28BC sfruttando la chiave statica XOR ricavata dalla cattura BLE
(capture-5.pcap). 
"""
import socket
import struct
import zlib
import re
import sys
import os

# --- chiave e costanti ricavate dall'analisi di capture-5.pcap -------------
KEY = bytes.fromhex("9913e687207099db1981ee")   # 11 byte, XOR fisso
COMMAND_HANDLE = 0x002d                          # handle della characteristic "Command"
UNLOCK_OPCODE = 0x01                        
LISTEN_PORT = 9101

STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".lock_counter.state")
INITIAL_COUNTER = 1000 


def load_counter():
    try:
        with open(STATE_FILE) as f:
            return int(f.read().strip())
    except (FileNotFoundError, ValueError):
        return INITIAL_COUNTER


def save_counter(value):
    with open(STATE_FILE, 'w') as f:
        f.write(str(value))


def build_frame(opcode: int, counter: int, challenge: bytes, key: bytes = KEY) -> bytes:
    """Costruisce il frame di 11 byte: CRC-32 in chiaro, poi XOR con la chiave fissa."""
    assert len(challenge) == 4
    plaintext = bytes([opcode]) + struct.pack('<H', counter) + challenge
    crc = zlib.crc32(plaintext) & 0xffffffff
    plaintext += struct.pack('<I', crc)
    return bytes(b ^ k for b, k in zip(plaintext, key))


def decode_frame(frame: bytes, key: bytes = KEY):
    pt = bytes(b ^ k for b, k in zip(frame, key))
    opcode = pt[0]
    counter = struct.unpack('<H', pt[1:3])[0]
    challenge = pt[3:7]
    crc = struct.unpack('<I', pt[7:11])[0]
    crc_ok = crc == (zlib.crc32(pt[:7]) & 0xffffffff)
    return opcode, counter, challenge, crc_ok


NOTIFY_RE = re.compile(r"NOTIFY\s+0x([0-9a-fA-F]+)\s+([0-9a-fA-F]{8})")


def handle_connection(conn: socket.socket, addr):
    data = b""
    conn.settimeout(10)
    try:
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        line = data.decode(errors='replace').strip()
        print(f"[{addr}] ricevuto: {line!r}")
        m = NOTIFY_RE.search(line)
        if not m:
            print(f"[{addr}] riga inattesa, chiudo.")
            return

        challenge_handle = int(m.group(1), 16)
        challenge = bytes.fromhex(m.group(2))

        counter = load_counter() + 1
        save_counter(counter) 

        frame = build_frame(UNLOCK_OPCODE, counter, challenge)
        out = f"WRITE 0x{COMMAND_HANDLE:04x} {frame.hex()}\r\n\r\n"
        print(f"[{addr}] invio: counter={counter} challenge={challenge.hex()} -> {out.strip()!r}")
        conn.sendall(out.encode())

        conn.settimeout(3)
        try:
            resp = conn.recv(4096)
            if resp:
                print(f"[{addr}] risposta: {resp.decode(errors='replace').strip()!r}")
        except socket.timeout:
            pass
    finally:
        conn.close()


def serve():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN_PORT))
    srv.listen(5)
    print(f"In ascolto su 0.0.0.0:{LISTEN_PORT} ...")
    try:
        while True:
            conn, addr = srv.accept()
            handle_connection(conn, addr)
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()


def selftest():
    """Simula un lock finto in locale per validare tutto il round-trip, senza rete reale."""
    import threading, time, os as _os

    if _os.path.exists(STATE_FILE):
        _os.remove(STATE_FILE)

    def fake_lock(n_connections=2):
        for i in range(n_connections):
            time.sleep(0.3)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect(("127.0.0.1", LISTEN_PORT))
            challenge = os.urandom(4)
            msg = f"NOTIFY 0x002a {challenge.hex()}\r\n\r\n"
            s.sendall(msg.encode())
            print(f"[fake-lock #{i}] -> {msg.strip()!r}")
            resp = s.recv(4096).decode().strip()
            print(f"[fake-lock #{i}] <- {resp!r}")
            m = re.search(r"WRITE 0x([0-9a-fA-F]+) ([0-9a-fA-F]{22})", resp)
            assert m, "risposta malformata"
            frame = bytes.fromhex(m.group(2))
            opcode, counter, got_challenge, crc_ok = decode_frame(frame)
            assert got_challenge == challenge, "la challenge nel frame non corrisponde"
            assert crc_ok, "CRC non valido"
            assert opcode == UNLOCK_OPCODE, "opcode inatteso"
            print(f"[fake-lock #{i}] frame valido: opcode={opcode:#04x} counter={counter} crc_ok={crc_ok}")
            status_frame = build_frame(0x00, counter, challenge)
            s.sendall(f"NOTIFY 0x002f {status_frame.hex()}\r\n\r\n".encode())
            s.close()

    t = threading.Thread(target=fake_lock, daemon=True)
    t.start()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN_PORT))
    srv.listen(5)
    print(f"[selftest] in ascolto su :{LISTEN_PORT}")
    for _ in range(2):
        conn, addr = srv.accept()
        handle_connection(conn, addr)
    srv.close()
    t.join()
    print("[selftest] OK: entrambe le connessioni hanno prodotto un frame valido con counter crescente.")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        serve()
