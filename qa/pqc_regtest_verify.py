#!/usr/bin/env python3
# Copyright (c) 2026 Thought LLC
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
End-to-end regtest verification for Thought Core v0.18.5 WS-2 (P2PQH / Model M1):
  1. Zero-MN mining and pre-H_185 rejection of P2PQH outputs.
  2. Post-H_185 funding and spending of both SLH-DSA-SHA2-128s (0x02, default) and ML-DSA-65 (0x01).
  3. Multi-input dual-scheme spend (0x01 + 0x02 in a single tx) + raw tx signing.
  4. Reorg unwind & re-confirmation (invalidateblock / mine / verify).
  5. Encrypted wallet (encryptwallet, locked rejection, unlock, derive & spend while encrypted).
  6. Fresh wallet recovery via dumppqseed -> importpqseed + rescan + spend recovered UTXOs.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

BIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
THOUGHTD = os.path.join(BIN_DIR, "thoughtd")
THOUGHT_CLI = os.path.join(BIN_DIR, "thought-cli")


class RegtestNode:
    def __init__(self, datadir, rpcport, p2pport):
        self.datadir = datadir
        self.rpcport = rpcport
        self.p2pport = p2pport
        self.proc = None

    def start(self, extra_args=None):
        os.makedirs(self.datadir, exist_ok=True)
        cmd = [
            THOUGHTD,
            "-regtest",
            f"-datadir={self.datadir}",
            "-rpcuser=u",
            "-rpcpassword=p",
            f"-rpcport={self.rpcport}",
            f"-port={self.p2pport}",
            "-server=1",
            "-listen=1",
            "-printtoconsole=0",
            "-debug=1",
        ]
        if extra_args:
            cmd.extend(extra_args)
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(90):
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(f"thoughtd exited early ({self.proc.returncode}): {err.decode()} {out.decode()}")
            try:
                self.rpc("getblockchaininfo")
                return
            except Exception:
                time.sleep(0.5)
        raise RuntimeError(f"thoughtd failed to start on rpcport {self.rpcport}")

    def rpc(self, method, *args):
        cmd = [
            THOUGHT_CLI,
            "-regtest",
            f"-datadir={self.datadir}",
            "-rpcuser=u",
            "-rpcpassword=p",
            f"-rpcport={self.rpcport}",
            method,
        ] + [json.dumps(a) if isinstance(a, (dict, list, bool)) else str(a) for a in args]
        out = subprocess.check_output(cmd, stderr=subprocess.PIPE).decode("utf-8").strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def rpc_expect_fail(self, method, *args):
        try:
            res = self.rpc(method, *args)
            raise AssertionError(f"Expected {method} to fail, but succeeded with: {res}")
        except subprocess.CalledProcessError as e:
            return e.stderr.decode("utf-8").strip()

    def stop(self):
        try:
            self.rpc("stop")
        except Exception:
            pass
        if self.proc is not None:
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None


def main():
    base_dir = tempfile.mkdtemp(prefix="thought185_pqc_regtest_")
    n1 = RegtestNode(os.path.join(base_dir, "n1"), rpcport=19544, p2pport=19545)
    n2 = RegtestNode(os.path.join(base_dir, "n2"), rpcport=19554, p2pport=19555)
    try:
        print("[1/6] Starting regtest node 1 (0 masternodes) and mining to height 105 (pre-H_185=150)...")
        n1.start()
        netinfo = n1.rpc("getnetworkinfo")
        assert netinfo["version"] == 180500, netinfo
        assert netinfo["protocolversion"] == 70185, netinfo

        n1.rpc("generate", 105)
        assert n1.rpc("getblockcount") == 105

        print("[2/6] Deriving default SLH-DSA-SHA2-128s and ML-DSA-65 addresses & validating...")
        addr_slh = n1.rpc("getnewpqaddress")
        addr_mld = n1.rpc("getnewpqaddress", "ml-dsa-65", "mld_acct")
        assert addr_slh.startswith("rtht1z"), f"Unexpected default SLH address: {addr_slh}"
        assert addr_mld.startswith("rtht1p"), f"Unexpected ML-DSA address: {addr_mld}"

        v_slh = n1.rpc("validateaddress", addr_slh)
        v_mld = n1.rpc("validateaddress", addr_mld)
        assert v_slh["isvalid"] and v_slh["ismine"] and v_slh["ispqc"]
        assert v_slh["scheme_id"] == 2 and v_slh["scheme"] == "slh-dsa-sha2-128s"
        assert len(v_slh["pubkey"]) == 64 and len(v_slh["p2pqh_hash"]) == 64
        assert v_mld["isvalid"] and v_mld["ismine"] and v_mld["ispqc"]
        assert v_mld["scheme_id"] == 1 and v_mld["scheme"] == "ml-dsa-65"
        assert len(v_mld["pubkey"]) == 1952 * 2 and len(v_mld["p2pqh_hash"]) == 64

        print("[3/6] Verifying pre-H_185 mempool rejection of P2PQH output (height 105 < 150)...")
        err_pre = n1.rpc_expect_fail("sendtoaddress", addr_slh, 10)
        assert "bad-txns-pqc-not-active" in err_pre, f"Unexpected pre-H_185 error: {err_pre}"

        print("[4/6] Mining past H_185=150, funding & spending SLH-DSA (0x02), ML-DSA (0x01), and dual-scheme multi-input...")
        n1.rpc("generate", 46)  # height = 151 >= 150
        assert n1.rpc("getblockcount") == 151

        txid_fund_slh = n1.rpc("sendtoaddress", addr_slh, 25)
        txid_fund_mld = n1.rpc("sendtoaddress", addr_mld, 25)
        n1.rpc("generate", 1)

        utxos = n1.rpc("listunspent", 1, 999999, [addr_slh, addr_mld])
        assert len(utxos) == 2, f"Expected 2 PQC UTXOs, got {utxos}"
        u_slh = [u for u in utxos if u["address"] == addr_slh][0]
        u_mld = [u for u in utxos if u["address"] == addr_mld][0]
        assert u_slh["spendable"] and u_mld["spendable"]

        # Spend SLH-DSA UTXO via raw tx -> new SLH-DSA address
        addr_slh2 = n1.rpc("getnewpqaddress", "slh-dsa-sha2-128s")
        raw_slh = n1.rpc(
            "createrawtransaction",
            [{"txid": u_slh["txid"], "vout": u_slh["vout"]}],
            {addr_slh2: 24.99},
        )
        signed_slh = n1.rpc("signrawtransaction", raw_slh)
        assert signed_slh["complete"], f"SLH sign failed: {signed_slh}"
        txid_spend_slh = n1.rpc("sendrawtransaction", signed_slh["hex"])

        # Spend ML-DSA UTXO via raw tx -> new ML-DSA address
        addr_mld2 = n1.rpc("getnewpqaddress", "ml-dsa-65")
        raw_mld = n1.rpc(
            "createrawtransaction",
            [{"txid": u_mld["txid"], "vout": u_mld["vout"]}],
            {addr_mld2: 24.99},
        )
        signed_mld = n1.rpc("signrawtransaction", raw_mld)
        assert signed_mld["complete"], f"ML-DSA sign failed: {signed_mld}"
        txid_spend_mld = n1.rpc("sendrawtransaction", signed_mld["hex"])

        n1.rpc("generate", 1)
        assert n1.rpc("gettransaction", txid_spend_slh)["confirmations"] == 1
        assert n1.rpc("gettransaction", txid_spend_mld)["confirmations"] == 1

        # Multi-input dual-scheme spend (SLH-DSA + ML-DSA in one transaction)
        utxos2 = n1.rpc("listunspent", 1, 999999, [addr_slh2, addr_mld2])
        assert len(utxos2) == 2
        addr_both = n1.rpc("getnewpqaddress", "slh-dsa-sha2-128s")
        raw_both = n1.rpc(
            "createrawtransaction",
            [{"txid": u["txid"], "vout": u["vout"]} for u in utxos2],
            {addr_both: 49.95},
        )
        signed_both = n1.rpc("signrawtransaction", raw_both)
        assert signed_both["complete"], f"Dual-scheme sign failed: {signed_both}"
        txid_both = n1.rpc("sendrawtransaction", signed_both["hex"])
        blk_both = n1.rpc("generate", 1)[0]
        assert n1.rpc("gettransaction", txid_both)["confirmations"] == 1

        print("[5/6] Verifying reorg unwind/reconfirm and encrypted wallet lifecycle...")
        n1.rpc("invalidateblock", blk_both)
        assert n1.rpc("gettransaction", txid_both)["confirmations"] == 0
        # Re-mine on competing chain (mempool still has txid_both)
        n1.rpc("generate", 2)
        assert n1.rpc("gettransaction", txid_both)["confirmations"] >= 1

        # Dump PQ seed before encrypting
        seed_info = n1.rpc("dumppqseed")
        pq_seed_hex = seed_info["pq_master_seed"]
        assert len(pq_seed_hex) == 64

        # Encrypt wallet (stops thoughtd automatically)
        n1.rpc("encryptwallet", "v185-test-pass")
        n1.proc.wait(timeout=20)
        n1.proc = None

        # Restart encrypted node 1
        n1.start()
        # Locked wallet must reject getnewpqaddress and dumppqseed
        n1.rpc_expect_fail("getnewpqaddress")
        n1.rpc_expect_fail("dumppqseed")

        # Unlock wallet, verify seed matches, derive new key while encrypted, and spend PQC UTXO while encrypted
        n1.rpc("walletpassphrase", "v185-test-pass", 120)
        assert n1.rpc("dumppqseed")["pq_master_seed"] == pq_seed_hex
        addr_enc = n1.rpc("getnewpqaddress", "slh-dsa-sha2-128s")
        assert addr_enc.startswith("rtht1z")

        u_both = n1.rpc("listunspent", 1, 999999, [addr_both])[0]
        raw_enc = n1.rpc(
            "createrawtransaction",
            [{"txid": u_both["txid"], "vout": u_both["vout"]}],
            {addr_enc: 49.90},
        )
        signed_enc = n1.rpc("signrawtransaction", raw_enc)
        assert signed_enc["complete"], f"Encrypted PQC sign failed: {signed_enc}"
        txid_enc = n1.rpc("sendrawtransaction", signed_enc["hex"])
        n1.rpc("generate", 1)
        assert n1.rpc("gettransaction", txid_enc)["confirmations"] == 1

        print("[6/6] Syncing fresh node 2, recovering via importpqseed, and spending recovered PQC UTXO...")
        n2.start([f"-connect=127.0.0.1:{n1.p2pport}"])
        target_h = n1.rpc("getblockcount")
        for _ in range(60):
            if n2.rpc("getblockcount") == target_h:
                break
            time.sleep(0.5)
        assert n2.rpc("getblockcount") == target_h

        imp = n2.rpc("importpqseed", pq_seed_hex, 10, True)
        assert imp["rescanned"] is True and imp["derived_keys"] == 40
        v2 = n2.rpc("validateaddress", addr_enc)
        assert v2["isvalid"] and v2["ismine"] and v2["ispqc"], f"Node 2 did not recover addr_enc: {v2}"

        u_rec = n2.rpc("listunspent", 1, 999999, [addr_enc])
        assert len(u_rec) == 1 and abs(u_rec[0]["amount"] - 49.90) < 1e-6, f"Recovered UTXOs mismatch: {u_rec}"

        # Spend recovered PQC UTXO from node 2 using high-level sendtoaddress (tests DummySignatureCreator fee estimation too!)
        dest_final = n2.rpc("getnewpqaddress", "ml-dsa-65")
        txid_final = n2.rpc("sendtoaddress", dest_final, 49.0)
        n2.rpc("generate", 1)
        tx_final = n2.rpc("gettransaction", txid_final)
        assert tx_final["confirmations"] == 1

        print("ALL 6 REGTEST PQC VERIFICATION STAGES PASSED!")
        return 0
    finally:
        n2.stop()
        n1.stop()
        shutil.rmtree(base_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
