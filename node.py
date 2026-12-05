#!/usr/bin/env python3
"""Simple Parallel-Ready Blockchain Node (for Raspberry Pi Lab).

Educational use only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass
from multiprocessing import get_context
from queue import Empty
from typing import Any, Dict, List, Optional, Set

import requests
from flask import Flask, jsonify, request


DIFFICULTY_DEFAULT = 4


@dataclass
class Transaction:
    sender: str
    recipient: str
    amount: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _mining_worker(
    base: bytes,
    difficulty: int,
    start: int,
    step: int,
    stop_event: Any,
    result_queue: Any,
) -> None:
    """Search nonce values assigned to this worker."""
    target_prefix = "0" * difficulty
    nonce = start

    while not stop_event.is_set():
        guess = base + str(nonce).encode()
        if hashlib.sha256(guess).hexdigest().startswith(target_prefix):
            result_queue.put(nonce)
            stop_event.set()
            return
        nonce += step


class Blockchain:
    def __init__(
        self,
        node_id: str,
        difficulty: int = DIFFICULTY_DEFAULT,
        workers: Optional[int] = None,
    ) -> None:
        self.current_transactions: List[Transaction] = []
        self.chain: List[Dict[str, Any]] = []
        self.nodes: Set[str] = set()
        self.node_id = node_id
        self.difficulty = int(difficulty)
        self.workers = max(1, int(workers or (os.cpu_count() or 1)))

        # Fixed genesis block so every node starts with the same block.
        self.new_block(
            proof=100,
            previous_hash="1",
            forced_timestamp=0.0,
            miner="genesis",
        )

    @staticmethod
    def hash_block(block: Dict[str, Any]) -> str:
        block_copy = dict(block)
        block_copy.pop("hash", None)
        encoded = json.dumps(
            block_copy,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        return hashlib.sha256(encoded).hexdigest()

    @property
    def last_block(self) -> Dict[str, Any]:
        return self.chain[-1]

    def register_node(self, address: str) -> None:
        address = address.strip().rstrip("/")
        if not address.startswith(("http://", "https://")):
            address = "http://" + address
        self.nodes.add(address)

    def new_transaction(
        self,
        sender: str,
        recipient: str,
        amount: int,
    ) -> int:
        transaction = Transaction(
            sender=sender,
            recipient=recipient,
            amount=int(amount),
        )
        self.current_transactions.append(transaction)
        return self.last_block["index"] + 1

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
            "transactions": [tx.to_dict() for tx in transactions],
            "previous_hash": previous_hash,
            "miner": miner,
        }

    def proof_of_work(self, header: Dict[str, Any]) -> int:
        base = json.dumps(
            header,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()

        worker_count = max(1, self.workers)
        target_prefix = "0" * self.difficulty

        if worker_count == 1:
            nonce = 0
            while True:
                guess = base + str(nonce).encode()
                if hashlib.sha256(guess).hexdigest().startswith(target_prefix):
                    return nonce
                nonce += 1

        # The worker function is defined at module level so it can be
        # pickled by multiprocessing when using the "spawn" start method.
        context = get_context("spawn")
        stop_event = context.Event()
        result_queue = context.Queue()

        processes = [
            context.Process(
                target=_mining_worker,
                args=(
                    base,
                    self.difficulty,
                    worker_id,
                    worker_count,
                    stop_event,
                    result_queue,
                ),
            )
            for worker_id in range(worker_count)
        ]

        try:
            for process in processes:
                process.start()

            try:
                return result_queue.get()
            except (EOFError, OSError) as exc:
                raise RuntimeError("Mining workers stopped unexpectedly") from exc
        finally:
            stop_event.set()

            for process in processes:
                if process.is_alive():
                    process.join(timeout=0.2)
                if process.is_alive():
                    process.terminate()
                    process.join()

            result_queue.close()
            result_queue.join_thread()

    def new_block(
        self,
        proof: int,
        previous_hash: Optional[str] = None,
        forced_timestamp: Optional[float] = None,
        miner: Optional[str] = None,
    ) -> Dict[str, Any]:
        if previous_hash is None:
            previous_hash = self.hash_block(self.chain[-1]) if self.chain else "1"

        block = {
            "index": len(self.chain) + 1,
            "timestamp": (
                forced_timestamp if forced_timestamp is not None else time.time()
            ),
            "transactions": [
                transaction.to_dict()
                for transaction in self.current_transactions
            ],
            "proof": proof,
            "previous_hash": previous_hash,
            "miner": miner or self.node_id,
        }

        block["hash"] = self.hash_block(block)
        self.chain.append(block)
        self.current_transactions = []
        return block

    def _valid_proof(
        self,
        header: Dict[str, Any],
        nonce: int,
    ) -> bool:
        base = json.dumps(
            header,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        guess = base + str(nonce).encode()
        return hashlib.sha256(guess).hexdigest().startswith(
            "0" * self.difficulty
        )

    def valid_chain(self, chain: List[Dict[str, Any]]) -> bool:
        if not chain:
            return False

        genesis = chain[0]
        if not (
            genesis.get("index") == 1
            and genesis.get("previous_hash") == "1"
            and genesis.get("proof") == 100
            and genesis.get("timestamp") == 0.0
            and genesis.get("miner") == "genesis"
            and genesis.get("transactions") == []
            and genesis.get("hash") == self.hash_block(genesis)
        ):
            return False

        for index in range(1, len(chain)):
            previous_block = chain[index - 1]
            current_block = chain[index]

            if current_block.get("index") != index + 1:
                return False

            if current_block.get("previous_hash") != self.hash_block(
                previous_block
            ):
                return False

            if current_block.get("hash") != self.hash_block(current_block):
                return False

            header = {
                "index": current_block["index"],
                "timestamp": current_block["timestamp"],
                "transactions": current_block["transactions"],
                "previous_hash": current_block["previous_hash"],
                "miner": current_block.get("miner", ""),
            }

            if not self._valid_proof(header, current_block["proof"]):
                return False

        return True

    def resolve_conflicts(self) -> Dict[str, Any]:
        neighbours = list(self.nodes)
        max_length = len(self.chain)
        new_chain = None

        for neighbour in neighbours:
            try:
                response = requests.get(
                    f"{neighbour}/chain",
                    timeout=3,
                )
                if response.status_code != 200:
                    continue

                data = response.json()
                length = data.get("length")
                chain = data.get("chain")

                if (
                    isinstance(length, int)
                    and isinstance(chain, list)
                    and length == len(chain)
                    and length > max_length
                    and self.valid_chain(chain)
                ):
                    max_length = length
                    new_chain = chain

            except (requests.RequestException, ValueError):
                continue

        replaced = new_chain is not None
        if replaced:
            self.chain = new_chain

        return {
            "replaced": replaced,
            "length": len(self.chain),
        }


def create_app(node: Blockchain) -> Flask:
    app = Flask(__name__)

    @app.route("/ping", methods=["GET"])
    def ping():
        return jsonify(
            {
                "node_id": node.node_id,
                "peers": list(node.nodes),
                "length": len(node.chain),
            }
        )

    @app.route("/transactions/new", methods=["POST"])
    def new_transaction():
        values = request.get_json(force=True, silent=True) or {}
        required = ["sender", "recipient", "amount"]

        if not all(key in values for key in required):
            return jsonify({"error": "Missing values"}), 400

        try:
            amount = int(values["amount"])
        except (TypeError, ValueError):
            return jsonify({"error": "'amount' must be an integer"}), 400

        index = node.new_transaction(
            values["sender"],
            values["recipient"],
            amount,
        )
        return jsonify(
            {"message": f"Transaction will be added to Block {index}"}
        ), 201

    @app.route("/mine", methods=["GET"])
    def mine():
        node.current_transactions.append(
            Transaction(sender="0", recipient=node.node_id, amount=1)
        )

        last_hash = node.hash_block(node.last_block)
        timestamp = time.time()

        header = node.build_block_header(
            index=node.last_block["index"] + 1,
            timestamp=timestamp,
            transactions=node.current_transactions,
            previous_hash=last_hash,
            miner=node.node_id,
        )

        start_time = time.time()
        proof = node.proof_of_work(header)
        duration = time.time() - start_time

        block = node.new_block(
            proof=proof,
            previous_hash=last_hash,
            forced_timestamp=timestamp,
            miner=node.node_id,
        )

        for peer in list(node.nodes):
            try:
                requests.get(
                    f"{peer}/nodes/resolve",
                    timeout=2,
                )
            except requests.RequestException:
                continue

        response = {
            "message": "New Block Forged",
            "index": block["index"],
            "transactions": block["transactions"],
            "proof": block["proof"],
            "previous_hash": block["previous_hash"],
            "hash": block["hash"],
            "miner": block["miner"],
            "difficulty": node.difficulty,
            "workers": node.workers,
            "mine_time_sec": round(duration, 3),
        }
        return jsonify(response), 200

    @app.route("/chain", methods=["GET"])
    def full_chain():
        return jsonify(
            {
                "chain": node.chain,
                "length": len(node.chain),
            }
        ), 200

    @app.route("/nodes/register", methods=["POST"])
    def register_nodes():
        values = request.get_json(force=True, silent=True) or {}
        nodes = values.get("nodes")

        if not isinstance(nodes, list):
            return jsonify(
                {
                    "error": (
                        "Please supply JSON with key 'nodes': "
                        '["http://<host>:<port>", ...]'
                    )
                }
            ), 400

        for address in nodes:
            if isinstance(address, str) and address.strip():
                node.register_node(address)

        return jsonify(
            {
                "message": "New nodes have been added",
                "total_nodes": list(node.nodes),
            }
        ), 201

    @app.route("/nodes/resolve", methods=["GET"])
    def consensus():
        result = node.resolve_conflicts()
        message = (
            "Our chain was replaced"
            if result["replaced"]
            else "Our chain is authoritative"
        )
        return jsonify(
            {
                "message": message,
                "length": result["length"],
                "chain": node.chain,
            }
        ), 200

    return app


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Simple Blockchain Node for Raspberry Pi Lab"
    )
    parser.add_argument(
        "--id",
        required=True,
        help="Node identifier, e.g. pi1",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5000,
        help="Listening port",
    )
    parser.add_argument(
        "--difficulty",
        type=int,
        default=DIFFICULTY_DEFAULT,
        help="Number of leading zeros",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=0,
        help="Number of mining worker processes (0 = automatic CPU count)",
    )

    args = parser.parse_args()

    if args.difficulty < 0:
        parser.error("--difficulty must be zero or greater")
    if args.workers < 0:
        parser.error("--workers must be zero or greater")

    workers = None if args.workers == 0 else args.workers

    node = Blockchain(
        node_id=args.id,
        difficulty=args.difficulty,
        workers=workers,
    )
    app = create_app(node)

    app.run(
        host="0.0.0.0",
        port=args.port,
        debug=False,
        use_reloader=False,
    )


if __name__ == "__main__":
    main()
