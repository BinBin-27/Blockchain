#!/usr/bin/env python3
# Blockchain v2 - ECDSA-signed transactions + push-broadcast.
from __future__ import annotations

import argparse
import hashlib
import json
from multiprocessing import get_context
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set

from ecdsa import BadSignatureError, SECP256k1, SigningKey, VerifyingKey
from flask import Flask, jsonify, request
import requests

DIFFICULTY_DEFAULT = 4


# ---------- Helpers: canonical JSON & address ----------
def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def addr_from_pubkey_hex(pubhex: str) -> str:
    pb = bytes.fromhex(pubhex)
    return "addr_" + hashlib.sha256(pb).hexdigest()[:16]


def tx_message(sender: str, recipient: str, amount: int) -> bytes:
    return canonical_json(
        {"sender": sender, "recipient": recipient, "amount": int(amount)}
    )


# ---------- Proof-of-Work (level modul agar bisa di-pickle oleh spawn) ----------
def _is_valid_nonce(base: bytes, nonce: int, difficulty: int) -> bool:
    guess = base + str(nonce).encode()
    return hashlib.sha256(guess).hexdigest().startswith("0" * difficulty)


def _pow_worker(base: bytes, difficulty: int, start: int, step: int, stop, q) -> None:
    n = start
    while not stop.is_set():
        if _is_valid_nonce(base, n, difficulty):
            q.put(n)
            return
        n += step


# ---------- Data ----------
@dataclass
class Transaction:
    sender: str
    recipient: str
    amount: int
    pubkey: Optional[str] = None     # hex (None untuk coinbase)
    signature: Optional[str] = None  # hex (None untuk coinbase)

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": int(self.amount),
        }
        if self.pubkey:
            d["pubkey"] = self.pubkey
        if self.signature:
            d["signature"] = self.signature
        return d


# ---------- Blockchain ----------
class Blockchain:
    def __init__(
        self,
        node_id: str,
        difficulty: int = DIFFICULTY_DEFAULT,
        workers: Optional[int] = None,
        push_enabled: bool = True,
    ):
        self.current_transactions: List[Transaction] = []
        self.chain: List[Dict[str, Any]] = []
        self.nodes: Set[str] = set()
        self.node_id = node_id
        self.difficulty = int(difficulty)
        self.workers = int(workers) if workers else os.cpu_count() or 1
        self.push_enabled = push_enabled

        # tx_id (sha256 dari tx JSON kanonik)
        self.seen_tx: Set[str] = set()
        self.seen_blocks: Set[str] = set()  # block hash

        # wallet (opsional; untuk signing lokal demo)
        self.wallet_priv: Optional[str] = None  # hex
        self.wallet_pub: Optional[str] = None   # hex
        self.wallet_addr: Optional[str] = None

        # Genesis block (uniform)
        self.new_block(
            proof=100,
            previous_hash="1",
            forced_timestamp=0.0,
            miner="genesis",
        )

    # ----- Hashing & PoW -----
    @staticmethod
    def hash_block(block: Dict[str, Any]) -> str:
        block_copy = dict(block)
        block_copy.pop("hash", None)
        return hashlib.sha256(canonical_json(block_copy)).hexdigest()

    @property
    def last_block(self) -> Dict[str, Any]:
        return self.chain[-1]

    def build_block_header(
        self,
        index: int,
        timestamp: float,
        transactions: List[Transaction],
        previous_hash: str,
        miner: str,
    ) -> Dict[str, Any]:
        return {
            "index": index,
            "timestamp": timestamp,
            "transactions": [t.to_dict() for t in transactions],
            "previous_hash": previous_hash,
            "miner": miner,
        }

    def proof_of_work(self, header: Dict[str, Any]) -> int:
        base = canonical_json(header)
        workers = max(1, self.workers)

        if workers == 1:
            nonce = 0
            while not _is_valid_nonce(base, nonce, self.difficulty):
                nonce += 1
            return nonce

        # "spawn" butuh target Process yang bisa di-pickle -> fungsi level-modul,
        # dan Event/Queue dikirim lewat args (bukan closure).
        ctx = get_context("spawn")
        stop = ctx.Event()
        q = ctx.Queue()
        procs = [
            ctx.Process(
                target=_pow_worker,
                args=(base, self.difficulty, i, workers, stop, q),
                daemon=True,
            )
            for i in range(workers)
        ]
        for p in procs:
            p.start()
        try:
            found = q.get()
        finally:
            stop.set()
            for p in procs:
                p.join(timeout=1)
                if p.is_alive():
                    p.terminate()
        return found

    # ----- Nodes & Wallet -----
    def register_node(self, address: str):
        address = address.strip().rstrip("/")
        if not address.startswith("http://") and not address.startswith("https://"):
            address = "http://" + address
        self.nodes.add(address)

    def wallet_new(self) -> Dict[str, str]:
        sk = SigningKey.generate(curve=SECP256k1)
        vk = sk.get_verifying_key()
        priv_hex = sk.to_string().hex()
        pub_hex = vk.to_string().hex()  # 64-byte uncompressed (x||y)
        addr = addr_from_pubkey_hex(pub_hex)
        self.wallet_priv, self.wallet_pub, self.wallet_addr = priv_hex, pub_hex, addr
        return {"private": priv_hex, "public": pub_hex, "address": addr}

    def wallet_sign(
        self, sender_addr: str, recipient: str, amount: int
    ) -> Dict[str, str]:
        assert self.wallet_priv and self.wallet_pub, "Wallet belum dibuat"
        if sender_addr != self.wallet_addr:
            raise ValueError("Alamat pengirim tidak cocok dengan wallet node ini")
        sk = SigningKey.from_string(bytes.fromhex(self.wallet_priv), curve=SECP256k1)
        sig = sk.sign(
            tx_message(sender_addr, recipient, amount), hashfunc=hashlib.sha256
        ).hex()
        return {"pubkey": self.wallet_pub, "signature": sig}

    # ----- Transactions -----
    def new_transaction(self, tx: Transaction) -> str:
        """Append a validated transaction into mempool; return tx_id."""
        tx_json = tx.to_dict()
        tx_id = hashlib.sha256(canonical_json(tx_json)).hexdigest()
        self.current_transactions.append(tx)
        self.seen_tx.add(tx_id)
        return tx_id

    def validate_transaction(self, txd: Dict[str, Any]) -> bool:
        sender = txd.get("sender")
        recipient = txd.get("recipient")
        amount = txd.get("amount")

        if sender == "0":
            # coinbase
            return True

        pubhex = txd.get("pubkey")
        sighex = txd.get("signature")
        if not (pubhex and sighex and isinstance(amount, int)):
            return False

        # check address matches pubkey
        if sender != addr_from_pubkey_hex(pubhex):
            return False

        # verify signature
        try:
            vk = VerifyingKey.from_string(bytes.fromhex(pubhex), curve=SECP256k1)
            vk.verify(
                bytes.fromhex(sighex),
                tx_message(sender, recipient, amount),
                hashfunc=hashlib.sha256,
            )
        except (BadSignatureError, Exception):
            return False

        return True

    # ----- Blocks -----
    def new_block(
        self,
        proof: int,
        previous_hash: Optional[str] = None,
        forced_timestamp: Optional[float] = None,
        miner: Optional[str] = None,
    ) -> Dict[str, Any]:
        block = {
            "index": len(self.chain) + 1,
            "timestamp": (
                forced_timestamp if forced_timestamp is not None else time.time()
            ),
            "transactions": [t.to_dict() for t in self.current_transactions],
            "proof": proof,
            "previous_hash": (
                previous_hash
                or (self.hash_block(self.chain[-1]) if self.chain else "1")
            ),
            "miner": miner or self.node_id,
        }
        self.current_transactions = []
        block["hash"] = self.hash_block(block)
        self.chain.append(block)
        self.seen_blocks.add(block["hash"])
        return block

    def _valid_proof(self, header: Dict[str, Any], nonce: int) -> bool:
        base = canonical_json(header)
        guess = base + str(nonce).encode()
        return hashlib.sha256(guess).hexdigest().startswith("0" * self.difficulty)

    def valid_chain(self, chain: List[Dict[str, Any]]) -> bool:
        if not chain:
            return False

        # genesis check
        first = chain[0]
        if not (
            first.get("index") == 1
            and first.get("previous_hash") == "1"
            and first.get("proof") == 100
        ):
            return False

        # iterate
        for i in range(1, len(chain)):
            prev, curr = chain[i - 1], chain[i]
            if curr.get("previous_hash") != self.hash_block(prev):
                return False

            header = {
                k: curr[k]
                for k in (
                    "index",
                    "timestamp",
                    "transactions",
                    "previous_hash",
                    "miner",
                )
            }
            if not self._valid_proof(header, curr["proof"]):
                return False

            # verify each tx (skip coinbase)
            for txd in curr.get("transactions", []):
                if txd.get("sender") == "0":
                    continue
                if not self.validate_transaction(txd):
                    return False

        return True

    def resolve_conflicts(self) -> Dict[str, Any]:
        neighbours = list(self.nodes)
        max_length = len(self.chain)
        new_chain = None

        for node in neighbours:
            try:
                r = requests.get(f"{node}/chain", timeout=3)
                if r.status_code != 200:
                    continue
                data = r.json()
                length, chain = data.get("length"), data.get("chain")
                if length and chain and length > max_length and self.valid_chain(chain):
                    max_length = length
                    new_chain = chain
            except requests.RequestException:
                continue

        replaced = False
        if new_chain:
            self.chain = new_chain
            self.seen_blocks = {b.get("hash") for b in self.chain if "hash" in b}
            replaced = True

        return {"replaced": replaced, "length": len(self.chain)}

    # ----- Broadcast -----
    def broadcast_tx(self, txd: Dict[str, Any]):
        if not self.push_enabled:
            return
        tx_id = hashlib.sha256(canonical_json(txd)).hexdigest()
        for peer in list(self.nodes):
            try:
                requests.post(
                    f"{peer}/tx/ingest",
                    json={"tx": txd, "tx_id": tx_id, "origin": self.node_id},
                    timeout=2,
                )
            except requests.RequestException:
                pass

    def broadcast_block(self, block: Dict[str, Any]):
        if not self.push_enabled:
            return
        for peer in list(self.nodes):
            try:
                requests.post(
                    f"{peer}/blocks/accept",
                    json={"block": block, "origin": self.node_id},
                    timeout=3,
                )
            except requests.RequestException:
                pass


# ---------- Flask App ----------
def create_app(node: Blockchain) -> Flask:
    app = Flask(__name__)

    @app.route("/ping", methods=["GET"])
    def ping():
        return jsonify(
            {
                "node_id": node.node_id,
                "peers": list(node.nodes),
                "length": len(node.chain),
                "push_enabled": node.push_enabled,
            }
        )

    # ---- Wallet (demo; jangan dipakai produksi) ----
    @app.route("/wallet/new", methods=["POST"])
    def wallet_new():
        return jsonify(node.wallet_new()), 201

    @app.route("/wallet/sign", methods=["POST"])
    def wallet_sign():
        values = request.get_json(force=True, silent=True) or {}
        sender = values.get("sender")
        recipient = values.get("recipient")
        amount = int(values.get("amount", 0))
        try:
            sig = node.wallet_sign(
                sender_addr=sender, recipient=recipient, amount=amount
            )
            return (
                jsonify(
                    {
                        "sender": sender,
                        "recipient": recipient,
                        "amount": amount,
                        **sig,
                    }
                ),
                200,
            )
        except Exception as e:
            return jsonify({"error": str(e)}), 400

    # ---- Peer management ----
    @app.route("/nodes/register", methods=["POST"])
    def register_nodes():
        values = request.get_json(force=True, silent=True) or {}
        nodes = values.get("nodes")
        if nodes is None or not isinstance(nodes, list):
            return (
                jsonify(
                    {
                        "error": "Please supply JSON key 'nodes': "
                        "[\"http://<host>:<port>\", ...]"
                    }
                ),
                400,
            )
        for addr in nodes:
            node.register_node(addr)
        return (
            jsonify(
                {
                    "message": "New nodes have been added",
                    "total_nodes": list(node.nodes),
                }
            ),
            201,
        )

    @app.route("/nodes/resolve", methods=["GET"])
    def consensus():
        result = node.resolve_conflicts()
        msg = (
            "Our chain was replaced"
            if result["replaced"]
            else "Our chain is authoritative"
        )
        return (
            jsonify(
                {"message": msg, "length": result["length"], "chain": node.chain}
            ),
            200,
        )

    # ---- Transactions ----
    @app.route("/transactions/new", methods=["POST"])
    def new_transaction():
        txd = request.get_json(force=True, silent=True) or {}
        if txd.get("sender") == "0" or not node.validate_transaction(txd):
            return jsonify({"error": "Invalid or unsigned transaction"}), 400
        tx = Transaction(
            **{
                k: txd[k]
                for k in ("sender", "recipient", "amount", "pubkey", "signature")
            }
        )
        tx_id = node.new_transaction(tx)
        node.broadcast_tx(txd)
        return jsonify({"message": "Transaction accepted", "tx_id": tx_id}), 201

    @app.route("/transactions/new_signed", methods=["POST"])
    def new_transaction_signed():
        """Convenience: sign using local wallet (demo) then accept + broadcast."""
        values = request.get_json(force=True, silent=True) or {}
        recipient = values.get("recipient")
        amount = int(values.get("amount", 0))
        if not (node.wallet_addr and node.wallet_pub and node.wallet_priv):
            return (
                jsonify({"error": "Wallet belum dibuat di node ini (/wallet/new)"}),
                400,
            )
        signed = node.wallet_sign(
            sender_addr=node.wallet_addr, recipient=recipient, amount=amount
        )
        txd = {
            "sender": node.wallet_addr,
            "recipient": recipient,
            "amount": amount,
            "pubkey": signed["pubkey"],
            "signature": signed["signature"],
        }
        if not node.validate_transaction(txd):
            return jsonify({"error": "Signing failed"}), 400
        tx = Transaction(**txd)
        tx_id = node.new_transaction(tx)
        node.broadcast_tx(txd)
        return (
            jsonify(
                {
                    "message": "Transaction created & accepted",
                    "tx_id": tx_id,
                    "tx": txd,
                }
            ),
            201,
        )

    @app.route("/tx/ingest", methods=["POST"])
    def tx_ingest():
        """Peer receives pushed tx; validate + mempool + optional re-broadcast with dedup."""
        payload = request.get_json(force=True, silent=True) or {}
        txd = payload.get("tx") or {}
        tx_id = (
            payload.get("tx_id")
            or hashlib.sha256(canonical_json(txd)).hexdigest()
        )
        if tx_id in node.seen_tx:
            return jsonify({"status": "duplicate"}), 200
        if txd.get("sender") == "0" or not node.validate_transaction(txd):
            return jsonify({"error": "Invalid tx"}), 400
        node.new_transaction(Transaction(**txd))
        # Re-broadcast
        node.broadcast_tx(txd)
        return jsonify({"status": "accepted", "tx_id": tx_id}), 201

    # ---- Mining & blocks ----
    @app.route("/mine", methods=["GET"])
    def mine():
        # coinbase
        coinbase = Transaction(sender="0", recipient=node.node_id, amount=1)
        txs = list(node.current_transactions) + [coinbase]
        last_hash = node.hash_block(node.last_block)
        timestamp = time.time()
        header = node.build_block_header(
            index=node.last_block["index"] + 1,
            timestamp=timestamp,
            transactions=txs,
            previous_hash=last_hash,
            miner=node.node_id,
        )
        start = time.time()
        proof = node.proof_of_work(header)
        duration = time.time() - start
        node.current_transactions = txs
        block = node.new_block(
            proof=proof,
            previous_hash=last_hash,
            forced_timestamp=timestamp,
            miner=node.node_id,
        )
        # push broadcast to peers
        node.broadcast_block(block)
        return (
            jsonify(
                {
                    "message": "New Block Forged",
                    "index": block["index"],
                    "hash": block["hash"],
                    "difficulty": node.difficulty,
                    "workers": node.workers,
                    "mine_time_sec": round(duration, 3),
                    "broadcasted_to": len(node.nodes),
                }
            ),
            200,
        )

    @app.route("/blocks/accept", methods=["POST"])
    def blocks_accept():
        payload = request.get_json(force=True, silent=True) or {}
        block = payload.get("block")
        if not isinstance(block, dict):
            return jsonify({"error": "No block provided"}), 400

        bh = block.get("hash")
        if bh in node.seen_blocks:
            return jsonify({"status": "duplicate"}), 200

        # quick checks
        expected_prev = node.hash_block(node.last_block)
        if (
            block.get("previous_hash") != expected_prev
            or block.get("index") != node.last_block["index"] + 1
        ):
            # Try resolve (missing blocks / divergence)
            node.resolve_conflicts()
            # If still not attachable, ignore
            return jsonify({"status": "queued/resolve"}), 202

        # validate PoW & txs
        header = {
            k: block[k]
            for k in (
                "index",
                "timestamp",
                "transactions",
                "previous_hash",
                "miner",
            )
        }
        if not node._valid_proof(header, block.get("proof", -1)):
            return jsonify({"error": "Invalid proof"}), 400

        for txd in block.get("transactions", []):
            if txd.get("sender") == "0":
                continue
            if not node.validate_transaction(txd):
                return jsonify({"error": "Invalid tx inside block"}), 400

        # append
        node.current_transactions = []  # clear local mempool (simple approach)
        node.seen_blocks.add(bh)
        node.chain.append(block)
        # re-broadcast further
        node.broadcast_block(block)
        return jsonify({"status": "accepted", "index": block["index"]}), 201

    @app.route("/chain", methods=["GET"])
    def full_chain():
        return jsonify({"chain": node.chain, "length": len(node.chain)}), 200

    return app


def main():
    p = argparse.ArgumentParser(
        description="Blockchain v2 (ECDSA + push-broadcast)"
    )
    p.add_argument("--id", required=True, help="Node identifier, e.g., pi1")
    p.add_argument("--port", type=int, default=5000, help="Listening port")
    p.add_argument(
        "--difficulty", type=int, default=DIFFICULTY_DEFAULT, help="Leading zeros"
    )
    p.add_argument(
        "--workers",
        type=int,
        default=0,
        help="Mining worker processes (0=auto cpu_count)",
    )
    p.add_argument(
        "--no-push",
        action="store_true",
        help="Disable push-broadcast (use pull-only resolve)",
    )
    args = p.parse_args()

    workers = None if args.workers in (None, 0) else args.workers
    node = Blockchain(
        node_id=args.id,
        difficulty=args.difficulty,
        workers=workers,
        push_enabled=not args.no_push,
    )
    app = create_app(node)
    app.run(host="0.0.0.0", port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()