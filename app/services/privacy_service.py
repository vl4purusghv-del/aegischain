"""AegisChain — сервис приватных платежей (stealth + shielded pool)."""

from __future__ import annotations

import os
import threading

from chain.privacy import Note, ShieldedPool, StealthKeypair, make_stealth_output
from chain import range_proof


class PrivacyService:
    def __init__(self):
        self._lock = threading.RLock()
        self.pool = ShieldedPool.create()
        self.stealth: dict[str, StealthKeypair] = {}
        self.notes: dict[str, list[dict]] = {}   # sid -> [{index, note}]
        self.owner: dict[str, int] = {}

    def new_stealth(self, owner_id: int) -> dict:
        with self._lock:
            kp = StealthKeypair.generate()
            sid = kp.scan_public()[:24]
            self.stealth[sid] = kp
            self.owner[sid] = owner_id
            self.notes.setdefault(sid, [])
            return {"stealth_id": sid, "scan_pub": kp.scan_public()}

    def _check_owner(self, stealth_id: str, owner_id: int):
        kp = self.stealth.get(stealth_id)
        if kp is None:
            raise ValueError("unknown stealth_id")
        if self.owner.get(stealth_id) != owner_id:
            raise PermissionError("stealth_id belongs to another user")
        return kp

    def deposit(self, stealth_id: str, amount: int, owner_id: int) -> dict:
        with self._lock:
            kp = self._check_owner(stealth_id, owner_id)
            eph_pub, tag = make_stealth_output(kp.pub)
            note = Note(amount=amount, tag=tag, salt=os.urandom(16),
                        owner_secret=kp.secret())
            idx = self.pool.deposit(note)
            self.notes[stealth_id].append({"index": idx, "note": note})
            return {
                "commitment": note.commitment().hex(),
                "index": idx,
                "ephemeral_pub": eph_pub.hex(),
            }

    def list_notes(self, stealth_id: str, owner_id: int) -> list[dict]:
        self._check_owner(stealth_id, owner_id)
        return [
            {"index": r["index"], "amount": r["note"].amount,
             "commitment": r["note"].commitment().hex(),
             "nullifier": r["note"].nullifier().hex()}
            for r in self.notes.get(stealth_id, [])
        ]

    def spend(self, stealth_id: str, index: int, owner_id: int) -> dict:
        with self._lock:
            self._check_owner(stealth_id, owner_id)
            rec = next((n for n in self.notes.get(stealth_id, []) if n["index"] == index), None)
            if rec is None:
                raise ValueError("note not found")
            note: Note = rec["note"]
            root = self.pool.root()
            proof = self.pool.proof_for(index)
            amount = self.pool.spend(note, index, root, proof)
            return {"amount": amount, "nullifier": note.nullifier().hex(), "root": root.hex()}

    def pool_info(self) -> dict:
        with self._lock:
            return {
                "notes": len(self.pool.leaves),
                "nullifiers": len(self.pool.nullifiers),
                "roots": len(self.pool.roots),
                "root": self.pool.root().hex(),
            }

    # ---------------- конфиденциальные суммы ----------------

    def conf_commit(self, amount: int) -> dict:
        """Commitment + range proof для скрытой суммы."""
        with self._lock:
            proof = range_proof.prove(amount)
            return {
                "commitment": proof.c_sum.hex(),
                "proof": range_proof.proof_to_dict(proof),
            }

    def conf_verify(self, payload: dict) -> dict:
        with self._lock:
            proof = range_proof.proof_from_dict(payload["proof"])
            ok = range_proof.verify(proof) and proof.c_sum.hex() == payload["commitment"]
            return {"valid": ok}

    def conf_commit_batch(self, amounts: list[int]) -> list[dict]:
        return [self.conf_commit(a) for a in amounts]

    def conf_verify_batch(self, items: list[dict]) -> dict:
        results = [self.conf_verify(i) for i in items]
        return {"valid": all(r["valid"] for r in results), "results": results}


_service: PrivacyService | None = None


def get_privacy_service() -> PrivacyService:
    global _service
    if _service is None:
        _service = PrivacyService()
    return _service
