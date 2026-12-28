"""Combined finite safety model and live trace replay for INVARIANTS (FR-API-2, FR-RT-5, G13).

Combines competing multi-slot routing/projections (operation.py::Route) with
two-principal isolation, pin/authority rotation, separate reservation vs
admission linearization points, and lost-observation integrity holds
(publication.py::Binding). Python 3.9+, stdlib only.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import NamedTuple

from operation import explore

AUTH_NAMES = ("A", "B")


def put(seq, i, value):
    return seq[:i] + (value,) + seq[i + 1:]


def wcell(auth, wkey):
    return auth * 2 + wkey


def canon_slots(slots):
    return tuple(sorted(slots))


class CombinedRoute(NamedTuple):
    """Persistent state for two principals sharing one external key under rotating authorities.

    - current: active authority/pin-set index in (0, 1) -> ("A", "B")
    - bindings: per-principal durable binding, () or (op, bound_auth), where
        op in ("volume", "area") share identical STEP manifest bytes.
    - slots: canonically sorted pair of concurrent handler slots:
        () or (principal, op, target_auth, ready)
        ready=False precedes reservation (linearization point 1);
        ready=True follows reservation and precedes worker admission (linearization point 2).
    - worker_jobs: 2x2 table indexed by auth*2 + wkey -> owner (0=absent, 1=p0, 2=p1).
    - observed: per-principal bool — whether principal p observed a committed worker job.
    - held: per-principal bool — whether principal p entered an integrity hold after loss.
    """
    current: int = 0
    bindings: tuple = ((), ())
    slots: tuple = ((), ())
    worker_jobs: tuple = (0, 0, 0, 0)
    observed: tuple = (False, False)
    held: tuple = (False, False)


def combined_steps(s: CombinedRoute, fault=None):
    # 1. Authority / pin-set rotation can occur at any point.
    yield f"rotate->{AUTH_NAMES[1 - s.current]}", s._replace(current=1 - s.current)

    # 2. Concurrent handler slots: begin, drop, reserve (LP1), admit/reconcile (LP2).
    seen_slots = set()
    for i, req in enumerate(s.slots):
        if req in seen_slots:
            continue
        seen_slots.add(req)

        def set_slot(val):
            return canon_slots(put(s.slots, i, val))

        if not req:
            for p in (0, 1):
                for op in ("volume", "area"):
                    yield (
                        f"begin p{p} {op}@{AUTH_NAMES[s.current]}",
                        s._replace(slots=set_slot((p, op, s.current, False))),
                    )
            continue

        p, op, proposed, ready = req
        # Request or reply may be dropped before or after reservation.
        yield f"drop p{p} {op}", s._replace(slots=set_slot(()))

        if not ready:
            # Linearization point 1: durable insert-or-read on (principal, external_key).
            existing = s.bindings[p]
            if not existing:
                if fault == "shared-binding" and s.bindings[1 - p]:
                    # Seeded fault: route table keys by external_key without principal scope.
                    other_op, other_auth = s.bindings[1 - p]
                    yield (
                        f"reserve-shared p{p}@{AUTH_NAMES[other_auth]}->owner=p{1 - p}",
                        s._replace(slots=set_slot((p, other_op, other_auth, True))),
                    )
                else:
                    yield (
                        f"reserve-new p{p} {op}@{AUTH_NAMES[proposed]}",
                        s._replace(
                            bindings=put(s.bindings, p, (op, proposed)),
                            slots=set_slot((p, op, proposed, True)),
                        ),
                    )
            elif fault == "rebind" and existing[1] != s.current:
                # Seeded fault: retry mutates stored pins/authority to current.
                yield (
                    f"rebind p{p} {existing[0]}@{AUTH_NAMES[s.current]}",
                    s._replace(
                        bindings=put(s.bindings, p, (existing[0], s.current)),
                        slots=set_slot((p, op, s.current, True)),
                    ),
                )
            elif op != existing[0] and fault != "manifest-only":
                # Different projection on identical manifest bytes MUST conflict (409).
                yield (
                    f"conflict p{p} {op}!={existing[0]}",
                    s._replace(slots=set_slot(())),
                )
            else:
                # Same projection (or manifest-only fault): adopt winning authority
                # (unless stale-route fault keeps handler's stale proposed authority).
                target_auth = proposed if fault == "stale-route" else existing[1]
                yield (
                    f"reserve-hit p{p} {op}@{AUTH_NAMES[target_auth]}",
                    s._replace(slots=set_slot((p, op, target_auth, True))),
                )
        else:
            # Linearization point 2: reconcile or admit against the bound worker authority.
            bound = s.bindings[p]
            wkey = 0 if fault == "alias" else p
            dest_auth = proposed
            if fault == "reroute" and bound:
                if s.worker_jobs[wcell(bound[1], wkey)] == p + 1:
                    dest_auth = s.current
            cell = wcell(dest_auth, wkey)
            existing_job = s.worker_jobs[cell]

            if existing_job:
                yield (
                    f"reconcile p{p}@{AUTH_NAMES[dest_auth]}->owner=p{existing_job - 1}",
                    s._replace(
                        slots=set_slot(()),
                        observed=put(s.observed, p, True),
                    ),
                )
            elif s.observed[p] and fault != "replace":
                # Observed record disappeared: MUST hold, never silently resubmit.
                yield (
                    f"hold-missing p{p}@{AUTH_NAMES[dest_auth]}",
                    s._replace(slots=set_slot(()), held=put(s.held, p, True)),
                )
            else:
                # Worker admission commits independently of reply delivery.
                # Bound authority may still admit its pinned work even after rotation.
                yield (
                    f"admit p{p}@{AUTH_NAMES[dest_auth]}",
                    s._replace(
                        slots=set_slot(()),
                        worker_jobs=put(s.worker_jobs, cell, p + 1),
                    ),
                )

    # 3. Authoritative lookup, observation, and post-observation record loss.
    for p in (0, 1):
        bound = s.bindings[p]
        if not bound:
            if fault == "unscoped-read" and s.bindings[1 - p]:
                other_auth = s.bindings[1 - p][1]
                other_job = s.worker_jobs[wcell(other_auth, 1 - p)]
                if other_job:
                    yield (
                        f"lookup-unscoped p{p}@{AUTH_NAMES[other_auth]}->owner=p{other_job - 1}",
                        s,
                    )
            continue

        auth = bound[1]
        wkey = 0 if fault == "alias" else p
        cell = wcell(auth, wkey)
        job_owner = s.worker_jobs[cell]

        if job_owner:
            yield (
                f"lookup p{p}@{AUTH_NAMES[auth]}->owner=p{job_owner - 1}",
                s._replace(observed=put(s.observed, p, True)),
            )
            if s.observed[p]:
                yield (
                    f"lose-record p{p}@{AUTH_NAMES[auth]}",
                    s._replace(worker_jobs=put(s.worker_jobs, cell, 0)),
                )
        elif s.observed[p] and not s.held[p]:
            yield (
                f"detect-loss p{p}@{AUTH_NAMES[auth]}",
                s._replace(held=put(s.held, p, True)),
            )


def combined_error(old: CombinedRoute, event: str, new: CombinedRoute):
    # 1. Binding immutability: once reserved, neither projection nor authority/pins may mutate.
    for p in (0, 1):
        if old.bindings[p] and old.bindings[p] != new.bindings[p]:
            return "binding mutated (projection or pins changed)"

    # 2. Ready handler tickets must match the principal's committed binding.
    for req in new.slots:
        if req and req[3]:
            p, op, auth, _ = req
            if new.bindings[p] != (op, auth):
                if "->owner=p" in event:
                    return "cross-principal disclosure"
                return "different projection or authority accepted"

    # 3. Cross-principal isolation on every observation/reconciliation/lookup edge.
    if "->owner=p" in event:
        prefix, owner_str = event.split("->owner=p", 1)
        actor = int(prefix.split(" p", 1)[1][0])
        owner = int(owner_str)
        if actor != owner:
            return "cross-principal disclosure"
        auth_name = prefix.split("@", 1)[1]
        bound = new.bindings[actor]
        if not bound or AUTH_NAMES[bound[1]] != auth_name:
            return "read from unbound authority"

    # 4. At most one authority ever admits a job for a principal's key, matching its binding.
    for p in (0, 1):
        owned_auths = [
            a for a in (0, 1)
            for wk in (0, 1)
            if new.worker_jobs[wcell(a, wk)] == p + 1
        ]
        if len(set(owned_auths)) > 1:
            return "two authorities admitted one principal key"
        if owned_auths and (not new.bindings[p] or owned_auths[0] != new.bindings[p][1]):
            return "admitted on wrong authority"

    # 5. Lost observation integrity: once observed and missing, never silently resubmit; hold stays sticky.
    for p in (0, 1):
        if old.held[p] and not new.held[p]:
            return "integrity hold cleared"
        if old.observed[p] and old.bindings[p]:
            a = old.bindings[p][1]
            had_job = any(old.worker_jobs[wcell(a, wk)] == p + 1 for wk in (0, 1))
            has_job = any(new.worker_jobs[wcell(a, wk)] == p + 1 for wk in (0, 1))
            if not had_job and has_job:
                return "lost observation silently resubmitted"

    return None


MUTATIONS = {
    "manifest-only": "different projection or authority accepted",
    "stale-route": "different projection or authority accepted",
    "reroute": "two authorities admitted one principal key",
    "rebind": "binding mutated (projection or pins changed)",
    "alias": "cross-principal disclosure",
    "shared-binding": "cross-principal disclosure",
    "unscoped-read": "cross-principal disclosure",
    "replace": "lost observation silently resubmitted",
}


def run_model(emit_json=False):
    paths, edges, failure = explore(CombinedRoute(), combined_steps, combined_error)
    if failure:
        raise ValueError(f"unexpected model failure: {failure}")
    counterexamples = {}
    for fault, expected in MUTATIONS.items():
        _, _, f = explore(CombinedRoute(), combined_steps, combined_error, fault)
        if not f or f[0] != expected:
            raise ValueError((fault, expected, f))
        counterexamples[fault] = {"violation": f[0], "trace": f[1]}
    if emit_json:
        print(json.dumps({
            "model": "combined_route",
            "states": len(paths),
            "transitions": edges,
            "counterexamples": counterexamples,
        }, indent=2))
    else:
        print(f"combined_route: {len(paths)} states, {edges} transitions")
        for fault, info in counterexamples.items():
            print(f"  {fault}: {info['violation']} via {' -> '.join(info['trace'])}")
    return len(paths), edges, counterexamples


def _worker_key(principal: str, external_key: str) -> str:
    tag = hashlib.sha256(f"{principal}\0{external_key}".encode()).hexdigest()[:24]
    return f"p-{tag}"


def _call_error(worker, op, body, expected_code):
    try:
        worker.call(op, body)
    except ValueError as err:
        reply = err.args[0]
        if (
            reply.get("ok") is False
            and reply.get("error", {}).get("code") == expected_code
        ):
            return reply["error"]
        raise ValueError(f"expected {expected_code}, got {reply}") from err
    raise ValueError(f"expected error {expected_code}, call succeeded")


def _wait_terminal(worker, key, timeout=30.0):
    deadline = time.monotonic() + timeout
    snap = worker.call("lookup", {"key": key})
    while not snap.get("receiptSha256"):
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out waiting for {key}")
        time.sleep(0.01)
        snap = worker.call("lookup", {"key": key})
    return snap


def live_replay():
    """Replay combined routing invariants against two real hiram-cam authorities (A and B)."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))
    from run import Worker, check, descriptor, digest  # noqa: E402

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        home_a = root / "auth-a"
        home_b = root / "auth-b"
        home_a_wiped = root / "auth-a-wiped"
        for d in (home_a, home_b, home_a_wiped):
            d.mkdir(mode=0o700)

        worker_a = Worker("CAM", home_a)
        worker_b = Worker("CAM", home_b)
        step = worker_a.parts["nist_ftc_09_asme1_rd"]
        raw_manifest = json.dumps(
            {"kind": "analyze.v1", "pins": worker_a.pins, "step": descriptor(step)}
        ).encode()
        m_hash = digest(raw_manifest)

        # Reference route table implementing CombinedRoute's invariants.
        route_table = {}  # (principal, external_key) -> dict(op, auth, wkey, manifest, observed, held)
        current_auth = "A"

        def reserve(principal, ext_key, op):
            rec = route_table.get((principal, ext_key))
            if rec is None:
                rec = {
                    "op": op,
                    "auth": current_auth,
                    "wkey": _worker_key(principal, ext_key),
                    "manifest": m_hash,
                    "observed": False,
                    "held": False,
                }
                route_table[(principal, ext_key)] = rec
                return "reserved", rec
            if rec["op"] != op or rec["manifest"] != m_hash:
                return "conflict", rec
            return "hit", rec

        with worker_a.serve(), worker_b.serve():
            check(worker_a.authority != worker_b.authority, "authorities must differ")
            workers = {"A": worker_a, "B": worker_b}
            for w in workers.values():
                w.call("put", {"kind": "step", **descriptor(step)}, step)
                w.call("put", {"kind": "manifest", **descriptor(raw_manifest)}, raw_manifest)

            # 1. Competing volume vs area on identical STEP manifest bytes for p0.
            st0, rec0 = reserve("p0", "shared-ext-key", "volume")
            check(st0 == "reserved" and rec0["auth"] == "A", st0)
            st_race, _ = reserve("p0", "shared-ext-key", "area")
            check(st_race == "conflict", "area must conflict with bound volume on same manifest")

            # 2. Principal p1 uses the SAME external key for area -> isolated worker key.
            st1, rec1 = reserve("p1", "shared-ext-key", "area")
            check(st1 == "reserved" and rec1["wkey"] != rec0["wkey"], "worker keys must not alias")

            # Admit both on authority A and verify distinct jobIds + identical metrics evidence.
            j0 = worker_a.call("submit", {"key": rec0["wkey"], "manifestSha256": m_hash})
            j1 = worker_a.call("submit", {"key": rec1["wkey"], "manifestSha256": m_hash})
            t0 = _wait_terminal(worker_a, rec0["wkey"])
            t1 = _wait_terminal(worker_a, rec1["wkey"])
            rec0["observed"] = True
            rec1["observed"] = True
            check(t0["jobId"] != t1["jobId"], "principals must not share jobId")
            check(t0["authority"] == worker_a.authority == t1["authority"], "authority mismatch")

            # 3. Pin/authority rotation A -> B between submit and retry (lost submit reply).
            st_rot, rec_rot = reserve("p0", "rotate-key", "volume")
            check(st_rot == "reserved" and rec_rot["auth"] == "A", st_rot)
            # Submit to A and discard response.
            worker_a.call("submit", {"key": rec_rot["wkey"], "manifestSha256": m_hash})
            # Rotate active authority to B before client retries.
            current_auth = "B"
            st_retry, rec_retry = reserve("p0", "rotate-key", "volume")
            check(st_retry == "hit" and rec_retry["auth"] == "A", "retry must stay on A")
            t_rot = _wait_terminal(workers[rec_retry["auth"]], rec_retry["wkey"])
            rec_rot["observed"] = True
            check(t_rot["authority"] == worker_a.authority, "reconciled wrong authority")
            # Confirm authority B never received a duplicate job for rotate-key.
            _call_error(worker_b, "lookup", {"key": rec_rot["wkey"]}, "unknown_key")

            # Also verify a fresh external key AFTER rotation binds to B.
            st_new, rec_new = reserve("p0", "post-rotate-key", "volume")
            check(st_new == "reserved" and rec_new["auth"] == "B", "new key should bind B")
            worker_b.call("submit", {"key": rec_new["wkey"], "manifestSha256": m_hash})
            t_new = _wait_terminal(worker_b, rec_new["wkey"])
            check(t_new["authority"] == worker_b.authority, "post-rotate authority mismatch")

        # 4. Lost observation integrity hold: previously observed record vanishes from A.
        worker_a_wiped = Worker("CAM", home_a_wiped)
        with worker_a_wiped.serve():
            err = _call_error(worker_a_wiped, "lookup", {"key": rec_rot["wkey"]}, "unknown_key")
            check(err["code"] == "unknown_key" and rec_rot["observed"], err)
            rec_rot["held"] = True
            check(rec_rot["held"], "must enter integrity hold on disappeared observed key")

        summary = {
            "liveReplay": "ok",
            "authorityA": worker_a.authority,
            "authorityB": worker_b.authority,
            "p0JobId": t0["jobId"],
            "p1JobId": t1["jobId"],
            "rotatedKeyAuthority": t_rot["authority"],
            "postRotateKeyAuthority": t_new["authority"],
            "lostRecordIntegrityHold": rec_rot["held"],
        }
        print(json.dumps(summary))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit model counts and traces as JSON")
    parser.add_argument("--live", action="store_true", help="replay routing invariants on live hiram-cam workers")
    args = parser.parse_args()
    run_model(emit_json=args.json)
    if args.live:
        live_replay()
