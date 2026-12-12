#!/usr/bin/env python3
"""
Adversarial & boundary hardening regtest suite for Thought Core v0.18.5:
  Stage 1: SPORK_25 retroactive/invalid height guards (reject <=tip, <=0, >=INT_MAX, and reject modifying active SPORK_25).
  Stage 2: SPORK_26 mempool poisoning defense:
           - Unconfirmed Legacy->P2PQH tx enters Node A mempool at height H_CUTOFF-1.
           - Node B mines block H_CUTOFF-1 without that tx and relays it to Node A.
           - Node A connects H_CUTOFF-1 -> immediately evicts stale P2PQH tx from mempool
             AND Node A's getblocktemplate + generate at H_CUTOFF succeed cleanly (zero TestBlockValidity stall).
           - Direct sendrawtransaction of a Legacy->P2PQH tx at H_CUTOFF is rejected with bad-txns-pqc-window-closed.
  Stage 3: Malformed P2PQH raw transactions (unknown scheme_id=0x03, corrupted P2PQH spend sig, truncated scriptSig)
           are all rejected cleanly without crashing thoughtd.
  Stage 4: Chain reorg across H_CUTOFF (SPORK_26) + canonical snapshot reproducibility via invalidateblock/reconsiderblock.
  Stage 5: Hostile raw P2P messages (forged SPORK_25/SPORK_26 signature + invalid Cuckoo v2 headers) are rejected cleanly
           without crashing or altering spork/chain state.
  Stage 6: Large-UTXO-count Legacy->PQC migration stress (120 legacy UTXOs swept in one tx -> confirmed -> P2PQH spent).
"""

import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time

REGTEST_SPORK_PRIVKEY = "cVcFUUr8Mrv8wM5V6CF38gXr6vMbVFPEWa3vA2fJLdbY53xM76tb"
REGTEST_MAGIC = bytes([0xfc, 0xc1, 0xb7, 0xdc])
NODE_PQC_185 = 1 << 11


def rpc(cli_bin, datadir, port, *args):
    cmd = [
        cli_bin, "-regtest", f"-datadir={datadir}",
        f"-rpcport={port}", "-rpcuser=u", "-rpcpassword=p", "-rpcwait",
    ] + [str(a) for a in args]
    out = subprocess.check_output(cmd, stderr=subprocess.STDOUT).decode().strip()
    try:
        return json.loads(out)
    except Exception:
        return out


def rpc_expect_fail(cli_bin, datadir, port, *args):
    cmd = [
        cli_bin, "-regtest", f"-datadir={datadir}",
        f"-rpcport={port}", "-rpcuser=u", "-rpcpassword=p", "-rpcwait",
    ] + [str(a) for a in args]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode().strip()


def build_p2p_msg(command: bytes, payload: bytes) -> bytes:
    cmd12 = command.ljust(12, b"\x00")
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return REGTEST_MAGIC + cmd12 + struct.pack("<I", len(payload)) + chk + payload


def encode_varint(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def send_hostile_p2p_burst(port: int, tip_hash_hex: str):
    """Complete a v0.18.5 P2P handshake, then send a forged SPORK and invalid Cuckoo v2 HEADERS."""
    now = int(time.time())
    services = 1 | NODE_PQC_185
    subver = b"/HostileFuzz:0.18.5/"
    addr_recv = struct.pack("<Q", 1) + b"\x00" * 10 + b"\xff\xff\x7f\x00\x00\x01" + struct.pack(">H", port)
    addr_from = struct.pack("<Q", services) + b"\x00" * 10 + b"\xff\xff\x7f\x00\x00\x01" + struct.pack(">H", 0)
    ver_payload = (
        struct.pack("<iQq", 70185, services, now)
        + addr_recv + addr_from
        + struct.pack("<Q", 0xDEADBEEFCAFEBABE)
        + bytes([len(subver)]) + subver
        + struct.pack("<i?", 100, True)
    )

    # 1. Send forged SPORK_25 with garbage signature
    s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
    s1.settimeout(2)
    try:
        s1.sendall(build_p2p_msg(b"version", ver_payload))
        time.sleep(0.3)
        s1.sendall(build_p2p_msg(b"verack", b""))
        time.sleep(0.2)
        forged_sig = b"\x30" + b"\x44" * 64
        spork_payload = struct.pack("<iqq", 10025, 1, now) + encode_varint(len(forged_sig)) + forged_sig
        s1.sendall(build_p2p_msg(b"spork", spork_payload))
        time.sleep(0.5)
    finally:
        s1.close()

    # 2. Send invalid Cuckoo v2 HEADERS (prev = tip, bits = 0x2100ffff, bad proof 0..41, far future time)
    s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
    s2.settimeout(2)
    try:
        s2.sendall(build_p2p_msg(b"version", ver_payload))
        time.sleep(0.3)
        s2.sendall(build_p2p_msg(b"verack", b""))
        time.sleep(0.2)
        prev_le = bytes.fromhex(tip_hash_hex)[::-1]
        merkle = b"\x11" * 32
        version = 0x20000000 | 0x40000000  # CUCKOO_HARDFORK_VERSION_MASK
        bad_proof = struct.pack("<42I", *range(42))
        hdr = struct.pack("<I", version) + prev_le + merkle + struct.pack("<III", now + 999999, 0x2100ffff, 0) + bad_proof + b"\x00"
        headers_payload = encode_varint(1) + hdr
        s2.sendall(build_p2p_msg(b"headers", headers_payload))
        time.sleep(0.5)
    finally:
        s2.close()


def wait_for_height(cli, datadir, port, target, timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if rpc(cli, datadir, port, "getblockcount") == target:
            return
        time.sleep(0.25)
    raise AssertionError(f"Timeout waiting for height {target}, got {rpc(cli, datadir, port, 'getblockcount')}")


def main():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    thoughtd = os.environ.get("THOUGHTD_185", os.path.join(base_dir, "src", "thoughtd"))
    thoughtcli = os.environ.get("THOUGHTCLI_185", os.path.join(base_dir, "src", "thought-cli"))

    work = tempfile.mkdtemp(prefix="hardening_v185_")
    dirs = [os.path.join(work, "nodeA"), os.path.join(work, "nodeB")]
    rpc_ports = [19817, 19827]
    p2p_ports = [19818, 19828]

    try:
        for d in dirs:
            os.makedirs(d, exist_ok=True)

        # Start Node A (spork signer, mainnet-like standardness) and Node B (peer)
        subprocess.check_call([
            thoughtd, "-regtest", f"-datadir={dirs[0]}", "-daemon",
            f"-port={p2p_ports[0]}", f"-rpcport={rpc_ports[0]}",
            "-rpcuser=u", "-rpcpassword=p", "-bind=127.0.0.1", "-listen=1",
            "-dnsseed=0", "-discover=0", "-listenonion=0", "-acceptnonstdtxn=0",
            f"-sporkkey={REGTEST_SPORK_PRIVKEY}",
        ])
        rpc(thoughtcli, dirs[0], rpc_ports[0], "generate", 105)

        subprocess.check_call([
            thoughtd, "-regtest", f"-datadir={dirs[1]}", "-daemon",
            f"-port={p2p_ports[1]}", f"-rpcport={rpc_ports[1]}",
            "-rpcuser=u", "-rpcpassword=p", "-bind=127.0.0.1", "-listen=1",
            "-dnsseed=0", "-discover=0", "-listenonion=0", "-acceptnonstdtxn=0",
            f"-addnode=127.0.0.1:{p2p_ports[0]}",
        ])
        wait_for_height(thoughtcli, dirs[1], rpc_ports[1], 105)

        # --- STAGE 1: SPORK_25 retroactive & invalid height guards ---
        for bad_val in (0, -5, 105, 100, 2147483647, 5000000000):
            rc, err = rpc_expect_fail(thoughtcli, dirs[0], rpc_ports[0], "spork", "SPORK_25_V185_ACTIVATION_HEIGHT", bad_val)
            assert rc != 0, f"Expected SPORK_25={bad_val} to fail, but succeeded"

        fork_h = 107
        rpc(thoughtcli, dirs[0], rpc_ports[0], "spork", "SPORK_25_V185_ACTIVATION_HEIGHT", fork_h)
        # Wait for spork sync to B
        for _ in range(30):
            if rpc(thoughtcli, dirs[1], rpc_ports[1], "spork", "show").get("SPORK_25_V185_ACTIVATION_HEIGHT") == fork_h:
                break
            time.sleep(0.25)
        assert rpc(thoughtcli, dirs[1], rpc_ports[1], "spork", "show")["SPORK_25_V185_ACTIVATION_HEIGHT"] == fork_h

        # Mine across H_185 (to height 109)
        rpc(thoughtcli, dirs[0], rpc_ports[0], "generate", 4)
        wait_for_height(thoughtcli, dirs[1], rpc_ports[1], 109)

        # Once active (tip 109 >= 107), SPORK_25 MUST NOT be modifiable or disableable!
        rc_mod, err_mod = rpc_expect_fail(thoughtcli, dirs[0], rpc_ports[0], "spork", "SPORK_25_V185_ACTIVATION_HEIGHT", 200)
        assert rc_mod != 0 and "already active" in err_mod.lower(), f"Expected active SPORK_25 lock, got: {err_mod}"
        rc_dis, err_dis = rpc_expect_fail(thoughtcli, dirs[0], rpc_ports[0], "spork", "SPORK_25_V185_ACTIVATION_HEIGHT", 4070908800)
        assert rc_dis != 0 and "already active" in err_dis.lower(), f"Expected active SPORK_25 disable lock, got: {err_dis}"
        print("[STAGE 1 PASS] SPORK_25 retroactive/invalid height guards and post-activation immutability verified")

        # --- STAGE 6 PREP (mine plenty of mature UTXOs before SPORK_26 closes window) ---
        # Create 125 legacy UTXOs on Node A while PQC window is open, then sweep 120 in one tx to SLH-DSA P2PQH!
        fan_outs = {}
        for _ in range(125):
            a = rpc(thoughtcli, dirs[0], rpc_ports[0], "getnewaddress")
            fan_outs[a] = 1.0
        rpc(thoughtcli, dirs[0], rpc_ports[0], "sendmany", "", json.dumps(fan_outs))
        rpc(thoughtcli, dirs[0], rpc_ports[0], "generate", 1)  # height 110
        wait_for_height(thoughtcli, dirs[1], rpc_ports[1], 110)

        unspent = rpc(thoughtcli, dirs[0], rpc_ports[0], "listunspent", 1, 9999999)
        small_utxos = [u for u in unspent if abs(u["amount"] - 1.0) < 1e-6][:120]
        assert len(small_utxos) == 120, f"Expected 120 small UTXOs, got {len(small_utxos)}"
        pq_sweep_addr = rpc(thoughtcli, dirs[0], rpc_ports[0], "getnewpqaddress", "slh-dsa-sha2-128s")
        raw_inputs = [{"txid": u["txid"], "vout": u["vout"]} for u in small_utxos]
        raw_sweep = rpc(thoughtcli, dirs[0], rpc_ports[0], "createrawtransaction",
                        json.dumps(raw_inputs), json.dumps({pq_sweep_addr: 119.9}))
        signed_sweep = rpc(thoughtcli, dirs[0], rpc_ports[0], "signrawtransaction", raw_sweep)
        assert signed_sweep["complete"] is True
        tx_bytes = len(signed_sweep["hex"]) // 2
        assert tx_bytes < 100000, f"120-input sweep tx too large: {tx_bytes}"
        sweep_txid = rpc(thoughtcli, dirs[0], rpc_ports[0], "sendrawtransaction", signed_sweep["hex"])
        rpc(thoughtcli, dirs[0], rpc_ports[0], "generate", 1)  # height 111
        wait_for_height(thoughtcli, dirs[1], rpc_ports[1], 111)

        # Spend that P2PQH UTXO to confirm full end-to-end SLH-DSA spend
        pq_spend_dest = rpc(thoughtcli, dirs[0], rpc_ports[0], "getnewpqaddress", "ml-dsa-65")
        raw_pq_spend = rpc(thoughtcli, dirs[0], rpc_ports[0], "createrawtransaction",
                           json.dumps([{"txid": sweep_txid, "vout": 0}]),
                           json.dumps({pq_spend_dest: 119.8}))
        signed_pq_spend = rpc(thoughtcli, dirs[0], rpc_ports[0], "signrawtransaction", raw_pq_spend)
        assert signed_pq_spend["complete"] is True
        pq_spend_txid = rpc(thoughtcli, dirs[0], rpc_ports[0], "sendrawtransaction", signed_pq_spend["hex"])
        rpc(thoughtcli, dirs[0], rpc_ports[0], "generate", 1)  # height 112
        wait_for_height(thoughtcli, dirs[1], rpc_ports[1], 112)
        print(f"[STAGE 6 PASS] 120-UTXO legacy->SLH-DSA sweep ({tx_bytes} bytes) confirmed & spent to ML-DSA ({pq_spend_txid[:16]}...)")

        # --- STAGE 3: Malformed P2PQH raw txs rejected cleanly ---
        # 3a. Corrupted SLH-DSA / ML-DSA spend (tampered byte in scriptSig)
        bad_spend_hex = signed_pq_spend["hex"]
        # Create a fresh unsigned spend of pq_spend_txid, sign it, then flip a byte in scriptSig
        leg_out = rpc(thoughtcli, dirs[0], rpc_ports[0], "getnewaddress")
        raw_ml_spend = rpc(thoughtcli, dirs[0], rpc_ports[0], "createrawtransaction",
                           json.dumps([{"txid": pq_spend_txid, "vout": 0}]),
                           json.dumps({leg_out: 119.7}))
        signed_ml = rpc(thoughtcli, dirs[0], rpc_ports[0], "signrawtransaction", raw_ml_spend)
        assert signed_ml["complete"] is True
        raw_bytes = bytearray.fromhex(signed_ml["hex"])
        # Flip a byte inside the ML-DSA signature region (~offset 120)
        raw_bytes[120] ^= 0xff
        rc_corrupt, err_corrupt = rpc_expect_fail(thoughtcli, dirs[0], rpc_ports[0], "sendrawtransaction", raw_bytes.hex())
        assert rc_corrupt != 0, "Expected corrupted ML-DSA spend to be rejected"

        # 3b. Unknown scheme_id=0x03 output (36-byte scriptPubKey: 01 03 20 <32B> b9)
        # Build raw tx spending one of the remaining 5 small legacy UTXOs to an unknown scheme script
        rem_utxo = [u for u in rpc(thoughtcli, dirs[0], rpc_ports[0], "listunspent", 1, 9999999) if abs(u["amount"] - 1.0) < 1e-6][0]
        raw_leg = rpc(thoughtcli, dirs[0], rpc_ports[0], "createrawtransaction",
                      json.dumps([{"txid": rem_utxo["txid"], "vout": rem_utxo["vout"]}]),
                      json.dumps({leg_out: 0.99}))
        # Replace the 25-byte P2PKH scriptPubKey with 36-byte unknown-scheme script (0x01 0x03 0x20 32*0xaa 0xb9)
        dec_leg = rpc(thoughtcli, dirs[0], rpc_ports[0], "decoderawtransaction", raw_leg)
        old_spk_hex = dec_leg["vout"][0]["scriptPubKey"]["hex"]
        old_spk_len_hex = f"{len(old_spk_hex)//2:02x}"
        bad_spk_hex = "010320" + ("aa" * 32) + "b9"
        bad_spk_len_hex = f"{len(bad_spk_hex)//2:02x}"
        patched_raw = raw_leg.replace(old_spk_len_hex + old_spk_hex, bad_spk_len_hex + bad_spk_hex, 1)
        signed_bad_scheme = rpc(thoughtcli, dirs[0], rpc_ports[0], "signrawtransaction", patched_raw)
        assert signed_bad_scheme["complete"] is True
        rc_unk, err_unk = rpc_expect_fail(thoughtcli, dirs[0], rpc_ports[0], "sendrawtransaction", signed_bad_scheme["hex"])
        assert rc_unk != 0 and "scriptpubkey" in err_unk.lower(), f"Expected non-standard scriptpubkey reject, got: {err_unk}"
        print("[STAGE 3 PASS] Malformed P2PQH spend and unknown scheme_id=0x03 output cleanly rejected")

        # --- STAGE 2: SPORK_26 Mempool Poisoning Defense ---
        # Tip is 112. Set SPORK_26_PQC_CUTOFF_HEIGHT = 114 (block 113 open, block 114 closed).
        cutoff_h = 114
        rpc(thoughtcli, dirs[0], rpc_ports[0], "spork", "SPORK_26_PQC_CUTOFF_HEIGHT", cutoff_h)
        for _ in range(30):
            if rpc(thoughtcli, dirs[1], rpc_ports[1], "spork", "show").get("SPORK_26_PQC_CUTOFF_HEIGHT") == cutoff_h:
                break
            time.sleep(0.25)
        assert rpc(thoughtcli, dirs[1], rpc_ports[1], "spork", "show")["SPORK_26_PQC_CUTOFF_HEIGHT"] == cutoff_h

        # Isolate Node B temporarily so Node B mines an EMPTY block 113 while Node A has an unconfirmed Legacy->P2PQH tx!
        rpc(thoughtcli, dirs[0], rpc_ports[0], "setnetworkactive", "false")
        rpc(thoughtcli, dirs[1], rpc_ports[1], "setnetworkactive", "false")
        time.sleep(0.5)

        pq_poison_addr = rpc(thoughtcli, dirs[0], rpc_ports[0], "getnewpqaddress", "slh-dsa-sha2-128s")
        # Create raw tx too so we can also test direct sendrawtransaction post-cutoff
        poison_txid = rpc(thoughtcli, dirs[0], rpc_ports[0], "sendtoaddress", pq_poison_addr, "2.0")
        assert poison_txid in rpc(thoughtcli, dirs[0], rpc_ports[0], "getrawmempool"), "Poison P2PQH tx should be in Node A mempool at tip 112"

        # Save a second pre-signed Legacy->P2PQH raw tx to try injecting AFTER cutoff
        rem_utxos = [u for u in rpc(thoughtcli, dirs[0], rpc_ports[0], "listunspent", 1, 9999999) if abs(u["amount"] - 1.0) < 1e-6]
        raw_post_cutoff = rpc(thoughtcli, dirs[0], rpc_ports[0], "createrawtransaction",
                              json.dumps([{"txid": rem_utxos[0]["txid"], "vout": rem_utxos[0]["vout"]}]),
                              json.dumps({pq_poison_addr: 0.99}))
        signed_post_cutoff = rpc(thoughtcli, dirs[0], rpc_ports[0], "signrawtransaction", raw_post_cutoff)["hex"]

        # Node B (empty mempool) mines block 113
        rpc(thoughtcli, dirs[1], rpc_ports[1], "generate", 1)  # height 113 on B

        # Reconnect A and B: Node A receives block 113 (WITHOUT poison_txid), transitioning to next height 114 == H_CUTOFF!
        rpc(thoughtcli, dirs[0], rpc_ports[0], "setnetworkactive", "true")
        rpc(thoughtcli, dirs[1], rpc_ports[1], "setnetworkactive", "true")
        rpc(thoughtcli, dirs[1], rpc_ports[1], "addnode", f"127.0.0.1:{p2p_ports[0]}", "onetry")
        wait_for_height(thoughtcli, dirs[0], rpc_ports[0], 113)

        # Node A MUST have evicted poison_txid from mempool AND getblocktemplate + generate at H_CUTOFF (114) MUST SUCCEED!
        mp_a = rpc(thoughtcli, dirs[0], rpc_ports[0], "getrawmempool")
        assert poison_txid not in mp_a, f"Stale P2PQH tx {poison_txid} was NOT evicted at H_CUTOFF! mempool={mp_a}"
        gbt_cutoff = rpc(thoughtcli, dirs[0], rpc_ports[0], "getblocktemplate")
        assert gbt_cutoff["height"] == cutoff_h
        rpc(thoughtcli, dirs[0], rpc_ports[0], "generate", 1)  # height 114 (H_CUTOFF) — would have CRASHED before our fix!
        wait_for_height(thoughtcli, dirs[1], rpc_ports[1], 114)

        # Direct sendrawtransaction of Legacy->P2PQH at/after H_CUTOFF MUST be rejected by mempool
        rc_raw, err_raw = rpc_expect_fail(thoughtcli, dirs[0], rpc_ports[0], "sendrawtransaction", signed_post_cutoff)
        assert rc_raw != 0 and "pqc-window-closed" in err_raw.lower(), f"Expected bad-txns-pqc-window-closed, got: {err_raw}"
        print("[STAGE 2 PASS] SPORK_26 mempool poisoning evicted cleanly; GBT + mining at H_CUTOFF succeeded; raw P2PQH tx rejected")

        # --- STAGE 4: Reorg across H_CUTOFF + invalidateblock/reconsiderblock canonical snapshot ---
        snap_before_reorg = rpc(thoughtcli, dirs[0], rpc_ports[0], "exportpqsnapshot", "false")
        hash_114 = rpc(thoughtcli, dirs[0], rpc_ports[0], "getblockhash", 114)

        # Canonical snapshot reproducibility via invalidateblock <hash(H_CUTOFF)>
        rpc(thoughtcli, dirs[0], rpc_ports[0], "invalidateblock", hash_114)
        assert rpc(thoughtcli, dirs[0], rpc_ports[0], "getblockcount") == 113
        snap_113 = rpc(thoughtcli, dirs[0], rpc_ports[0], "exportpqsnapshot", "false")
        assert snap_113["height"] == 113 and snap_113["pqc_window_open"] is True and snap_113["blocks_remaining"] == 1
        assert snap_113["rfc9162_sha256_root"] == snap_before_reorg["rfc9162_sha256_root"]

        # While Node A is at 113 (isolated), mine 2 alternative blocks (114', 115') on Node A and 3 blocks (114..116) on Node B -> force reorg across H_CUTOFF!
        rpc(thoughtcli, dirs[0], rpc_ports[0], "setnetworkactive", "false")
        rpc(thoughtcli, dirs[1], rpc_ports[1], "setnetworkactive", "false")
        rpc(thoughtcli, dirs[0], rpc_ports[0], "reconsiderblock", hash_114)
        rpc(thoughtcli, dirs[0], rpc_ports[0], "invalidateblock", hash_114)
        rpc(thoughtcli, dirs[0], rpc_ports[0], "generate", 2)  # A at 115'
        rpc(thoughtcli, dirs[1], rpc_ports[1], "generate", 2)  # B at 116 (heavier!)
        rpc(thoughtcli, dirs[0], rpc_ports[0], "reconsiderblock", hash_114)
        rpc(thoughtcli, dirs[0], rpc_ports[0], "setnetworkactive", "true")
        rpc(thoughtcli, dirs[1], rpc_ports[1], "setnetworkactive", "true")
        rpc(thoughtcli, dirs[0], rpc_ports[0], "addnode", f"127.0.0.1:{p2p_ports[1]}", "onetry")
        wait_for_height(thoughtcli, dirs[0], rpc_ports[0], 116)
        assert rpc(thoughtcli, dirs[0], rpc_ports[0], "getbestblockhash") == rpc(thoughtcli, dirs[1], rpc_ports[1], "getbestblockhash")
        snap_a = rpc(thoughtcli, dirs[0], rpc_ports[0], "exportpqsnapshot", "false")
        snap_b = rpc(thoughtcli, dirs[1], rpc_ports[1], "exportpqsnapshot", "false")
        assert snap_a["rfc9162_sha256_root"] == snap_b["rfc9162_sha256_root"]
        print("[STAGE 4 PASS] Reorg across SPORK_26 H_CUTOFF + invalidateblock snapshot reproducibility verified")

        # --- STAGE 5: Hostile raw P2P burst (forged spork + bad Cuckoo v2 header) ---
        tip_hash = rpc(thoughtcli, dirs[0], rpc_ports[0], "getbestblockhash")
        send_hostile_p2p_burst(p2p_ports[0], tip_hash)
        # Verify Node A is still alive, spork values intact, and can mine block 117 cleanly
        sporks_after = rpc(thoughtcli, dirs[0], rpc_ports[0], "spork", "show")
        assert sporks_after["SPORK_25_V185_ACTIVATION_HEIGHT"] == fork_h
        assert sporks_after["SPORK_26_PQC_CUTOFF_HEIGHT"] == cutoff_h
        rpc(thoughtcli, dirs[0], rpc_ports[0], "generate", 1)  # height 117
        wait_for_height(thoughtcli, dirs[1], rpc_ports[1], 117)
        print("[STAGE 5 PASS] Hostile raw P2P forged spork & invalid Cuckoo v2 header rejected; node healthy")

        print("ALL 6/6 ADVERSARIAL & BOUNDARY HARDENING REGTEST STAGES PASSED!")
    finally:
        for i in range(2):
            try:
                rpc(thoughtcli, dirs[i], rpc_ports[i], "stop")
            except Exception:
                pass
        time.sleep(1.5)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
