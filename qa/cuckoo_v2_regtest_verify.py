#!/usr/bin/env python3
"""
End-to-end live regtest + cross-implementation verification for Thought Core v0.18.5 Cuckoo v2:
  1. Verifies production gs=29 (EDGEBITS=28) solutions produced by jtminer's native Tromp mean.hpp
     library (libthought_cuckoo.so) against Thought Core's exact strict-v2 verification rules.
  2. Launches an isolated thoughtd -regtest -cuckoov2height=5 node.
  3. Verifies pre-fork GBT (cuckoo_version=1, graphsize=24) vs fork-height GBT
     (cuckoo_version=2, graphsize=20, bits=2100ffff).
  4. Mines real Cuckoo v2 blocks via getblocktemplate -> libthought_cuckoo.so -> submitblock,
     confirming full node acceptance, difficulty == 1.0, and rejection of tampered/over-bound proofs.
  5. Verifies built-in regtest generate RPC produces valid Cuckoo v2 blocks post-fork.
"""

import ctypes
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def encode_scriptnum(n: int) -> bytes:
    if n == 0:
        return b""
    out = bytearray()
    neg = n < 0
    val = -n if neg else n
    while val:
        out.append(val & 0xFF)
        val >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def compact_to_target(bits_hex: str) -> int:
    n_compact = int(bits_hex, 16)
    n_size = n_compact >> 24
    n_word = n_compact & 0x007FFFFF
    if n_size <= 3:
        return n_word >> (8 * (3 - n_size))
    return n_word << (8 * (n_size - 3))


def build_coinbase_tx(height: int, value: int, script_pubkey: bytes, extra_nonce: int = 0) -> bytes:
    # Minimal legacy v1 coinbase tx (BIP34 height push + extra_nonce)
    h_bytes = encode_scriptnum(height)
    en_bytes = struct.pack("<I", extra_nonce)
    script_sig = bytes([len(h_bytes)]) + h_bytes + bytes([len(en_bytes)]) + en_bytes
    tx = bytearray()
    tx += struct.pack("<i", 1)  # nVersion
    tx += encode_varint(1)      # 1 input
    tx += b"\x00" * 32          # prevout hash
    tx += struct.pack("<I", 0xFFFFFFFF)
    tx += encode_varint(len(script_sig)) + script_sig
    tx += struct.pack("<I", 0xFFFFFFFF)  # sequence
    tx += encode_varint(1)      # 1 output
    tx += struct.pack("<q", value)
    tx += encode_varint(len(script_pubkey)) + script_pubkey
    tx += struct.pack("<I", 0)  # locktime
    return bytes(tx)


def merkle_root(tx_hashes: list) -> bytes:
    hashes = list(tx_hashes)
    while len(hashes) > 1:
        if len(hashes) % 2 == 1:
            hashes.append(hashes[-1])
        nxt = []
        for i in range(0, len(hashes), 2):
            nxt.append(sha256d(hashes[i] + hashes[i + 1]))
        hashes = nxt
    return hashes[0]


def load_native_lib(lib_path: str):
    lib = ctypes.CDLL(lib_path)
    lib.thought_cuckoo_create.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    lib.thought_cuckoo_create.restype = ctypes.c_void_p
    lib.thought_cuckoo_destroy.argtypes = [ctypes.c_void_p]
    lib.thought_cuckoo_destroy.restype = None
    lib.thought_cuckoo_solve.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_uint32,
    ]
    lib.thought_cuckoo_solve.restype = ctypes.c_int
    lib.thought_cuckoo_verify.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_int,
    ]
    lib.thought_cuckoo_verify.restype = ctypes.c_int
    return lib


class Node:
    def __init__(self, bin_dir: str, datadir: str, port: int, rpcport: int, extra_args=None):
        self.thoughtd = os.path.join(bin_dir, "thoughtd")
        self.cli = os.path.join(bin_dir, "thought-cli")
        self.datadir = datadir
        self.port = port
        self.rpcport = rpcport
        self.extra_args = extra_args or []
        self.proc = None

    def start(self):
        os.makedirs(self.datadir, exist_ok=True)
        cmd = [
            self.thoughtd,
            "-regtest",
            f"-datadir={self.datadir}",
            f"-port={self.port}",
            f"-rpcport={self.rpcport}",
            "-rpcuser=u",
            "-rpcpassword=p",
            "-server=1",
            "-listen=1",
            "-daemon=0",
            "-debug=pow",
        ] + self.extra_args
        self.logf = open(os.path.join(self.datadir, "stdout.log"), "w")
        self.proc = subprocess.Popen(cmd, stdout=self.logf, stderr=subprocess.STDOUT)
        for _ in range(60):
            try:
                self.rpc("getblockcount")
                return
            except Exception:
                time.sleep(0.25)
        raise RuntimeError("thoughtd failed to start")

    def rpc(self, *args):
        cmd = [
            self.cli,
            "-regtest",
            f"-datadir={self.datadir}",
            f"-rpcport={self.rpcport}",
            "-rpcuser=u",
            "-rpcpassword=p",
        ] + [str(a) for a in args]
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT).decode().strip()
        try:
            return json.loads(out)
        except Exception:
            return out

    def stop(self):
        if self.proc is not None:
            try:
                self.rpc("stop")
            except Exception:
                pass
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
        if hasattr(self, "logf"):
            self.logf.close()


def mine_block_via_native(node: Node, lib, ctx, graph_size: int, script_pubkey: bytes):
    gbt = node.rpc("getblocktemplate")
    assert gbt["cuckoo_version"] == 2, f"Expected cuckoo_version=2, got {gbt}"
    assert gbt["graphsize"] == graph_size, f"Expected graphsize={graph_size}, got {gbt}"

    height = gbt["height"]
    version = gbt["version"]
    prev_hash_le = bytes.fromhex(gbt["previousblockhash"])[::-1]
    curtime = gbt["curtime"]
    bits_hex = gbt["bits"]
    bits_int = int(bits_hex, 16)
    target = compact_to_target(bits_hex)

    cb_tx = build_coinbase_tx(height, gbt["coinbasevalue"], script_pubkey, extra_nonce=height)
    tx_raws = [cb_tx] + [bytes.fromhex(t["data"]) for t in gbt["transactions"]]
    tx_hashes = [sha256d(t) for t in tx_raws]
    mroot = merkle_root(tx_hashes)

    sol_buf = (ctypes.c_uint32 * (4 * 42))()
    edgemask = (1 << (graph_size - 1)) - 1

    for nonce in range(0, 10000):
        header80 = struct.pack(
            "<i32s32sIII",
            version,
            prev_hash_le,
            mroot,
            curtime,
            bits_int,
            nonce,
        )
        assert len(header80) == 80
        key = sha256(header80)
        nsols = lib.thought_cuckoo_solve(ctx, key, sol_buf, 4)
        for s in range(nsols):
            sol = [sol_buf[s * 42 + i] for i in range(42)]
            assert all(e <= edgemask for e in sol), "Nonce exceeded edgemask!"
            assert all(sol[i] > sol[i - 1] for i in range(1, 42)), "Nonces not strictly ascending!"

            proof_bytes = b"".join(struct.pack("<I", e) for e in sol)
            cycle_hash = sha256d(proof_bytes)
            hash_int = int.from_bytes(cycle_hash, "little")
            if hash_int <= target:
                block_bytes = header80 + proof_bytes + encode_varint(len(tx_raws)) + b"".join(tx_raws)
                res = node.rpc("submitblock", block_bytes.hex())
                assert res == "" or res is None, f"submitblock rejected valid block: {res}"
                return height, nonce, sol, block_bytes, header80, proof_bytes, tx_raws

    raise RuntimeError("Failed to find Cuckoo v2 block within 10000 nonces")


def main():
    if len(sys.argv) < 3:
        print("Usage: cuckoo_v2_regtest_verify.py <thought_src_dir> <libthought_cuckoo.so>")
        sys.exit(2)

    bin_dir = sys.argv[1]
    lib_path = sys.argv[2]
    lib = load_native_lib(lib_path)

    # --- Stage 1: Production gs=29 (EDGEBITS=28) mean.hpp solver verification ---
    print("[1/5] Testing production gs=29 (EDGEBITS=28) mean.hpp AVX2 solver in libthought_cuckoo.so...")
    ctx29 = lib.thought_cuckoo_create(29, 8)
    assert ctx29, "Failed to create gs=29 solver context"
    sol_buf = (ctypes.c_uint32 * (4 * 42))()
    found29 = 0
    edgemask29 = (1 << 28) - 1
    t0 = time.time()
    tried = 0
    for nonce in range(0, 200):
        tried += 1
        hdr = b"THOUGHT_CUCKOO_V2_PROD_VECTOR_GS29_".ljust(76, b"\x00") + struct.pack("<I", nonce)
        key = sha256(hdr)
        nsols = lib.thought_cuckoo_solve(ctx29, key, sol_buf, 4)
        for s in range(nsols):
            arr = (ctypes.c_uint32 * 42)(*[sol_buf[s * 42 + i] for i in range(42)])
            rc = lib.thought_cuckoo_verify(arr, key, 29, 1)
            assert rc == 0, f"gs=29 strict verify failed: rc={rc}"
            assert all(arr[i] <= edgemask29 for i in range(42))
            found29 += 1
            print(f"      Found & verified gs=29 42-cycle at nonce={nonce} (sol[0]={arr[0]}, sol[41]={arr[41]})")
        if found29 >= 2:
            break
    elapsed29 = time.time() - t0
    lib.thought_cuckoo_destroy(ctx29)
    assert found29 >= 1, "Expected at least 1 gs=29 42-cycle within 200 nonces"
    print(f"      PASS: {found29} gs=29 solutions in {tried} graphs ({elapsed29/tried:.2f}s/graph)")

    # --- Stages 2-5: Live thoughtd -regtest -cuckoov2height=5 ---
    tmp = tempfile.mkdtemp(prefix="tht_cuckoov2_regtest_")
    node = Node(bin_dir, tmp, port=29618, rpcport=29617, extra_args=["-cuckoov2height=5"])
    ctx20 = lib.thought_cuckoo_create(20, 4)
    assert ctx20, "Failed to create gs=20 solver context"
    try:
        node.start()
        print("[2/5] Mining pre-fork blocks 1..4 and checking pre-fork vs fork-height GBT...")
        node.rpc("generate", 3)
        gbt_pre = node.rpc("getblocktemplate")
        assert gbt_pre["height"] == 4
        assert gbt_pre["cuckoo_version"] == 1 and gbt_pre["graphsize"] == 24, f"Unexpected pre-fork GBT: {gbt_pre}"

        node.rpc("generate", 1)
        gbt_fork = node.rpc("getblocktemplate")
        assert gbt_fork["height"] == 5
        assert gbt_fork["cuckoo_version"] == 2 and gbt_fork["graphsize"] == 20, f"Unexpected fork GBT: {gbt_fork}"
        assert gbt_fork["bits"] == "2100ffff", f"Expected hard-reset bits=2100ffff, got {gbt_fork['bits']}"
        print(f"      PASS: height=4 -> v1/gs=24; height=5 -> v2/gs=20/bits=2100ffff")

        print("[3/5] Mining 3 live Cuckoo v2 blocks (5, 6, 7) via libthought_cuckoo.so -> submitblock...")
        script_pubkey = b"\x51"  # OP_TRUE
        last_block_info = None
        for expected_h in (5, 6, 7):
            h, nonce, sol, blk_bytes, hdr80, prf_bytes, tx_raws = mine_block_via_native(
                node, lib, ctx20, 20, script_pubkey
            )
            assert h == expected_h
            assert node.rpc("getblockcount") == expected_h
            bhash = node.rpc("getbestblockhash")
            binfo = node.rpc("getblock", bhash)
            assert binfo["bits"] == "2100ffff", f"Unexpected bits: {binfo['bits']}"
            assert abs(binfo["difficulty"] - 1.0) < 1e-9, f"Expected diff=1.0, got {binfo['difficulty']}"
            print(f"      Accepted Cuckoo v2 block height={h} nonce={nonce} bits={binfo['bits']} diff={binfo['difficulty']}")
            last_block_info = (hdr80, prf_bytes, tx_raws)

        print("[4/5] Verifying thoughtd rejects tampered Cuckoo v2 block with nonce > edgemask...")
        # Attempt to submit a block at height 8 with a corrupted nonce > edgemask
        gbt8 = node.rpc("getblocktemplate")
        cb8 = build_coinbase_tx(gbt8["height"], gbt8["coinbasevalue"], script_pubkey, extra_nonce=999)
        mroot8 = merkle_root([sha256d(cb8)])
        bad_hdr80 = struct.pack(
            "<i32s32sIII",
            gbt8["version"],
            bytes.fromhex(gbt8["previousblockhash"])[::-1],
            mroot8,
            gbt8["curtime"],
            int(gbt8["bits"], 16),
            0,
        )
        # Put invalid nonce >= 2^19 in last slot
        bad_sol = list(range(41)) + [(1 << 19) + 7]
        bad_prf = b"".join(struct.pack("<I", e) for e in bad_sol)
        bad_blk = bad_hdr80 + bad_prf + encode_varint(1) + cb8
        rej = node.rpc("submitblock", bad_blk.hex())
        assert rej not in ("", None), f"Expected rejection of bad Cuckoo v2 block, got: {rej}"
        assert node.rpc("getblockcount") == 7
        print(f"      PASS: tampered over-bound block rejected ({rej})")

        print("[5/5] Verifying built-in regtest `generate 2` produces accepted Cuckoo v2 blocks (8, 9)...")
        hashes = node.rpc("generate", 2)
        assert len(hashes) == 2
        assert node.rpc("getblockcount") == 9
        b9 = node.rpc("getblock", hashes[-1])
        assert b9["bits"] == "2100ffff" and abs(b9["difficulty"] - 1.0) < 1e-9
        print(f"      PASS: generate mined heights 8..9 (tip={hashes[-1][:16]}..., diff={b9['difficulty']})")
        print("\nALL 5/5 CUCKOO V2 END-TO-END STAGES PASSED!")
    finally:
        lib.thought_cuckoo_destroy(ctx20)
        node.stop()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
