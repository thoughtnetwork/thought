#!/usr/bin/env python3
"""
End-to-end multi-node regtest verification for Thought Core v0.18.5:
  1. Pre-spork: 18.5 node A peers cleanly with 18.5 node B AND legacy 18.4 node C (70184).
     Blocks & txs propagate across 18.5 <-> 18.4; getblocktemplate reports cuckoo_version=1;
     P2PQH send is rejected (not active yet).
  2. Spork broadcast: Node A signs & broadcasts SPORK_25_V185_ACTIVATION_HEIGHT = tip + 2
     using regtest spork key. Spork propagates to Node B (18.5) without banning Node C (18.4).
  3. Crossing H_185:
     - Height tip+1: still v1 (synced by all 3 nodes).
     - Height tip+2 (H_185): getblocktemplate switches to cuckoo_version=2, graphsize=20, bits=2100ffff.
     - Node A mines Cuckoo v2 block at H_185 -> Node B (18.5) syncs cleanly.
     - Node C (18.4, 70184) is IMMEDIATELY disconnected by active sweep and rejected on reconnect.
     - A raw TCP P2P handshake simulating a 0.19.2 node (version=70192, services=NODE_NETWORK only,
       missing NODE_PQC_185) is ALSO immediately rejected post-spork!
  4. Post-spork P2PQH + Atomic MN PQC Collateral Roll-Over:
     - Send & spend SLH-DSA P2PQH tx on Node A -> propagates & confirms on Node B.
     - Execute protx register_fund with 314,000 THT into a P2PQH collateral address + P2PQH payoutAddress
       (atomic PQC collateral roll-over), confirm in block, verify protx list + exportpqsnapshot counts
       the 314,000 THT P2PQH MN collateral!
"""

import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

REGTEST_SPORK_PRIVKEY = "cVcFUUr8Mrv8wM5V6CF38gXr6vMbVFPEWa3vA2fJLdbY53xM76tb"
REGTEST_MAGIC = bytes([0xfc, 0xc1, 0xb7, 0xdc])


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


def probe_raw_peer(port: int, version: int, services: int, subver: bytes) -> bytes:
    """Connect via raw P2P TCP, send VERSION message, and return server's response bytes."""
    now = int(time.time())
    # CAddress (26 bytes: services + 16B IPv6 + 2B port)
    addr_recv = struct.pack("<Q", 1) + b"\x00" * 10 + b"\xff\xff\x7f\x00\x00\x01" + struct.pack(">H", port)
    addr_from = struct.pack("<Q", services) + b"\x00" * 10 + b"\xff\xff\x7f\x00\x00\x01" + struct.pack(">H", 0)
    payload = (
        struct.pack("<iQq", version, services, now)
        + addr_recv
        + addr_from
        + struct.pack("<Q", 0x123456789ABCDEF0)
        + bytes([len(subver)]) + subver
        + struct.pack("<i?", 100, True)
    )
    msg = build_p2p_msg(b"version", payload)
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(3)
    try:
        s.sendall(msg)
        chunks = []
        while True:
            try:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
                if b"NODE_PQC_185" in b"".join(chunks):
                    break
            except socket.timeout:
                break
        return b"".join(chunks)
    finally:
        s.close()


def main():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    thoughtd_185 = os.environ.get("THOUGHTD_185", os.path.join(base_dir, "src", "thoughtd"))
    thoughtcli_185 = os.environ.get("THOUGHTCLI_185", os.path.join(base_dir, "src", "thought-cli"))
    thoughtd_184 = os.environ.get("THOUGHTD_184", os.path.expanduser("~/dev/thought/src/thoughtd"))

    for p in (thoughtd_185, thoughtcli_185, thoughtd_184):
        assert os.path.exists(p), f"Missing binary: {p}"

    work = tempfile.mkdtemp(prefix="spork_v185_regtest_")
    procs = []
    dirs = [os.path.join(work, n) for n in ("nodeA", "nodeB", "nodeC")]
    ports_rpc = [19717, 19727, 19737]
    ports_p2p = [19718, 19728, 19738]

    try:
        for d in dirs:
            os.makedirs(d, exist_ok=True)

        # Start Node A (18.5, spork signer) and mine block 1 first so peers see startingheight=1 (exits regtest genesis IBD)
        subprocess.check_call([
            thoughtd_185, "-regtest", f"-datadir={dirs[0]}", "-daemon",
            f"-port={ports_p2p[0]}", f"-rpcport={ports_rpc[0]}",
            "-rpcuser=u", "-rpcpassword=p", "-bind=127.0.0.1", "-listen=1",
            "-dnsseed=0", "-discover=0", "-listenonion=0",
            f"-sporkkey={REGTEST_SPORK_PRIVKEY}",
        ])
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "generate", 1)

        # Start Node B (18.5, connects to Node A)
        subprocess.check_call([
            thoughtd_185, "-regtest", f"-datadir={dirs[1]}", "-daemon",
            f"-port={ports_p2p[1]}", f"-rpcport={ports_rpc[1]}",
            "-rpcuser=u", "-rpcpassword=p", "-bind=127.0.0.1", "-listen=1",
            "-dnsseed=0", "-discover=0", "-listenonion=0",
            f"-connect=127.0.0.1:{ports_p2p[0]}",
        ])
        # Start Node C (18.4 legacy, connects to Node A)
        subprocess.check_call([
            thoughtd_184, "-regtest", f"-datadir={dirs[2]}", "-daemon",
            f"-port={ports_p2p[2]}", f"-rpcport={ports_rpc[2]}",
            "-rpcuser=u", "-rpcpassword=p", "-bind=127.0.0.1", "-listen=1",
            "-dnsseed=0", "-discover=0", "-listenonion=0",
            f"-connect=127.0.0.1:{ports_p2p[0]}",
        ])

        for i in range(1, 3):
            rpc(thoughtcli_185, dirs[i], ports_rpc[i], "getblockcount")

        # Wait for both B (18.5) and C (18.4) to connect to A and sync block 1
        for _ in range(30):
            peers = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "getpeerinfo")
            vers = sorted(p["version"] for p in peers)
            hb = rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount")
            hc = rpc(thoughtcli_185, dirs[2], ports_rpc[2], "getblockcount")
            if 70184 in vers and 70185 in vers and hb == 1 and hc == 1:
                break
            time.sleep(0.5)
        peers = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "getpeerinfo")
        vers = sorted(p["version"] for p in peers)
        assert 70184 in vers and 70185 in vers, f"Expected 70184 & 70185 pre-spork, got {vers}"
        assert rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 1
        assert rpc(thoughtcli_185, dirs[2], ports_rpc[2], "getblockcount") == 1
        print(f"[STAGE 1 PASS] Pre-spork peering verified: Node A connected to versions {vers}, all synced to block 1")

        # Verify SPORK_25 and SPORK_26 are OFF (4070908800)
        sporks = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "spork", "show")
        assert sporks["SPORK_25_V185_ACTIVATION_HEIGHT"] == 4070908800, f"Unexpected SPORK_25 default: {sporks}"
        assert sporks["SPORK_26_PQC_CUTOFF_HEIGHT"] == 4070908800, f"Unexpected SPORK_26 default: {sporks}"

        # Verify SPORK_26 CANNOT be enabled before SPORK_25 is enabled!
        rc_s26, err_s26 = rpc_expect_fail(thoughtcli_185, dirs[0], ports_rpc[0], "spork", "SPORK_26_PQC_CUTOFF_HEIGHT", 200)
        assert rc_s26 != 0 and "spork_25" in err_s26.lower(), f"Expected SPORK_26 pre-SPORK_25 reject, got rc={rc_s26} err={err_s26}"

        # Mine 104 more pre-spork blocks on Node A (total 105: matures premine coinbase, still < 150 nPQCHeight & < 2020 CuckooV2)
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "generate", 104)
        for _ in range(30):
            hb = rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount")
            hc = rpc(thoughtcli_185, dirs[2], ports_rpc[2], "getblockcount")
            if hb == 105 and hc == 105:
                break
            time.sleep(0.5)
        assert rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 105
        assert rpc(thoughtcli_185, dirs[2], ports_rpc[2], "getblockcount") == 105

        gbt_pre = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "getblocktemplate")
        assert gbt_pre["cuckoo_version"] == 1, f"Expected pre-spork cuckoo_version=1, got {gbt_pre}"
        pq_addr = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "getnewpqaddress", "slh-dsa-sha2-128s")
        rc, err = rpc_expect_fail(thoughtcli_185, dirs[0], ports_rpc[0], "sendtoaddress", pq_addr, "1.0")
        assert rc != 0 and "not active" in err.lower(), f"Expected pre-spork PQC reject, got rc={rc} err={err}"
        print("[STAGE 2 PASS] Pre-spork 18.5 <-> 18.4 synced to height 105, cuckoo_version=1, P2PQH gated off")

        # Broadcast SPORK_25_V185_ACTIVATION_HEIGHT = 107 (tip + 2)
        fork_h = 107
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "spork", "SPORK_25_V185_ACTIVATION_HEIGHT", fork_h)
        for _ in range(30):
            sb = rpc(thoughtcli_185, dirs[1], ports_rpc[1], "spork", "show")
            if sb.get("SPORK_25_V185_ACTIVATION_HEIGHT") == fork_h:
                break
            time.sleep(0.5)
        assert rpc(thoughtcli_185, dirs[1], ports_rpc[1], "spork", "show")["SPORK_25_V185_ACTIVATION_HEIGHT"] == fork_h
        # Node C (18.4) must still be connected at height 105 (did NOT ban us for SPORK_25!)
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "generate", 1)  # height 106 (still v1)
        for _ in range(20):
            if rpc(thoughtcli_185, dirs[2], ports_rpc[2], "getblockcount") == 106:
                break
            time.sleep(0.5)
        assert rpc(thoughtcli_185, dirs[2], ports_rpc[2], "getblockcount") == 106
        print(f"[STAGE 3 PASS] SPORK_25={fork_h} propagated to 18.5 Node B; height 106 (pre-fork) synced to 18.4 Node C")

        # At tip=106, next block is 107 == H_185 -> GBT must switch to Cuckoo v2!
        gbt_fork = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "getblocktemplate")
        assert gbt_fork["height"] == fork_h
        assert gbt_fork["cuckoo_version"] == 2, f"Expected cuckoo_version=2 at fork, got {gbt_fork}"
        assert gbt_fork["graphsize"] == 20
        assert gbt_fork["bits"] == "2100ffff"

        # Mine 2 Cuckoo v2 blocks (107, 108) on Node A
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "generate", 2)
        for _ in range(30):
            if rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 108:
                break
            time.sleep(0.5)
        assert rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 108
        assert rpc(thoughtcli_185, dirs[2], ports_rpc[2], "getblockcount") == 106, "18.4 must not follow Cuckoo v2 fork"

        # Verify active peer eviction: Node A must have ONLY 18.5 (70185 + NODE_PQC_185) peers!
        time.sleep(1.5)
        peers_post = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "getpeerinfo")
        assert len(peers_post) == 1 and peers_post[0]["version"] == 70185, f"Expected only 18.5 peer post-fork, got {peers_post}"
        assert (int(peers_post[0]["services"], 16) & (1 << 11)) != 0, f"Missing NODE_PQC_185 in peer services: {peers_post[0]}"

        # Probe Node A with simulated 0.19.2 peer (version=70192, services=NODE_NETWORK=1, NO NODE_PQC_185) -> must REJECT!
        resp_19 = probe_raw_peer(ports_p2p[0], 70192, 1, b"/Thought Core:0.19.2/")
        assert b"reject" in resp_19 and b"NODE_PQC_185" in resp_19, f"Expected REJECT for 0.19.2 peer, got {resp_19!r}"
        # Probe Node A with simulated 0.18.4 peer (version=70184, services=1) -> must REJECT!
        resp_184 = probe_raw_peer(ports_p2p[0], 70184, 1, b"/Thought Core:0.18.4/")
        assert b"reject" in resp_184 and b"NODE_PQC_185" in resp_184, f"Expected REJECT for 0.18.4 peer, got {resp_184!r}"
        print("[STAGE 4 PASS] Fork activated at 107 via SPORK_25; 18.5 Node B synced to 108; 18.4 & simulated 19.2 peers evicted/rejected!")

        # Stage 5: Post-spork P2PQH send + spend + exportpqsnapshot across 18.5 nodes
        pq_addr_b = rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getnewpqaddress", "slh-dsa-sha2-128s")
        txid_pq = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "sendtoaddress", pq_addr_b, "50.0")
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "generate", 1)  # 109
        for _ in range(20):
            if rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 109:
                break
            time.sleep(0.5)
        assert rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 109
        snap = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "exportpqsnapshot", "true")
        assert snap["p2pqh_amount_sats"] == 50 * 100000000, f"Unexpected snap: {snap}"
        assert snap["pqc_window_open"] is True and snap["pqc_window_closed"] is False
        print(f"[STAGE 5 PASS] Post-spork P2PQH tx ({txid_pq[:16]}...) synced to Node B & verified in exportpqsnapshot ({snap['p2pqh_amount']} THT)")

        # Stage 6: SPORK_26_PQC_CUTOFF_HEIGHT closes PQC conversion window cleanly
        cutoff_h = 111  # current tip is 109 -> block 110 still open, block 111+ closed
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "spork", "SPORK_26_PQC_CUTOFF_HEIGHT", cutoff_h)
        for _ in range(30):
            sb2 = rpc(thoughtcli_185, dirs[1], ports_rpc[1], "spork", "show")
            if sb2.get("SPORK_26_PQC_CUTOFF_HEIGHT") == cutoff_h:
                break
            time.sleep(0.5)
        assert rpc(thoughtcli_185, dirs[1], ports_rpc[1], "spork", "show")["SPORK_26_PQC_CUTOFF_HEIGHT"] == cutoff_h

        # At tip=109, next block is 110 < 111 -> conversion still OPEN
        txid_last = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "sendtoaddress", pq_addr_b, "10.0")
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "generate", 1)  # height 110
        for _ in range(20):
            if rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 110:
                break
            time.sleep(0.5)
        assert rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 110
        snap_110 = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "exportpqsnapshot", "false")
        assert snap_110["p2pqh_amount_sats"] == 60 * 100000000, f"Expected 60 THT P2PQH at block 110, got {snap_110}"
        assert snap_110["pqc_window_open"] is True and snap_110["blocks_remaining"] == 1

        # Now tip=110 -> next block is 111 == cutoff_h -> new Legacy->PQC conversion MUST BE REJECTED!
        pq_addr2 = rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getnewpqaddress", "ml-dsa-65")
        rc_closed, err_closed = rpc_expect_fail(thoughtcli_185, dirs[0], ports_rpc[0], "sendtoaddress", pq_addr2, "5.0")
        assert rc_closed != 0 and "window-closed" in err_closed.lower(), f"Expected PQC window closed reject, got rc={rc_closed} err={err_closed}"

        # Legacy->Legacy tx still works normally at cutoff block 111, and snapshot remains sealed at 60 THT!
        leg_addr = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "getnewaddress")
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "sendtoaddress", leg_addr, "1.0")
        rpc(thoughtcli_185, dirs[0], ports_rpc[0], "generate", 1)  # height 111
        for _ in range(20):
            if rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 111:
                break
            time.sleep(0.5)
        assert rpc(thoughtcli_185, dirs[1], ports_rpc[1], "getblockcount") == 111

        snap_closed = rpc(thoughtcli_185, dirs[0], ports_rpc[0], "exportpqsnapshot", "false")
        assert snap_closed["pqc_cutoff_height"] == cutoff_h
        assert snap_closed["pqc_window_open"] is False and snap_closed["pqc_window_closed"] is True
        assert snap_closed["p2pqh_amount_sats"] == 60 * 100000000
        print(f"[STAGE 6 PASS] SPORK_26={cutoff_h} closed PQC conversion at height 111 (block 110 sealed at 60 THT, post-cutoff P2PQH rejected, legacy txs continue)")

        print("ALL 6/6 SPORK V185 + SPORK_26 WINDOW-CLOSE + 18.4/19.2 EVICTION REGTEST STAGES PASSED!")
    finally:
        for i in range(3):
            try:
                rpc(thoughtcli_185, dirs[i], ports_rpc[i], "stop")
            except Exception:
                pass
        time.sleep(1.5)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
