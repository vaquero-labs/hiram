"""Finite safety models for the proposed API and the v1 journal. Python 3.9+."""
from collections import deque
from typing import NamedTuple


class Route(NamedTuple):
    # One principal and external key. Both projections use the same STEP manifest.
    current: str = "A"
    binding: tuple = ()
    requests: tuple = ((), ())
    jobs: frozenset = frozenset()


def routes(s, fault):
    yield "rotate", s._replace(current="B" if s.current == "A" else "A")
    for i, request in enumerate(s.requests):
        def slot(value):
            return s.requests[:i] + (value,) + s.requests[i + 1:]

        if not request:
            for op in ("volume", "area"):
                yield f"begin {i} {op}@{s.current}", s._replace(requests=slot((op, s.current, False)))
            continue
        op, proposed, ready = request
        yield f"drop {i}", s._replace(requests=slot(()))
        if not ready:
            # Atomic insert-or-read. A concurrent winner overrides our stale selection.
            bound = s.binding or (op, proposed)
            if op != bound[0] and fault != "manifest-only":
                yield f"conflict {i}", s._replace(requests=slot(()))
            else:
                yield f"reserve {i}", s._replace(binding=bound, requests=slot((op, bound[1], True)))
        else:
            # Delivery of the reply is optional. A retry can begin in either slot.
            dest = s.current if fault == "reroute" and s.jobs else proposed
            yield f"submit {i}@{dest}", s._replace(requests=slot(()), jobs=s.jobs | {dest})


def routing_error(old, event, new):
    if old.binding and old.binding != new.binding:
        return "binding changed"
    if any(req and req[2] and req[:2] != new.binding for req in new.requests):
        return "different projection accepted"
    if len(new.jobs) > 1:
        return "two authorities admitted one key"
    if new.jobs and new.binding[1] not in new.jobs:
        return "wrong authority"


class Job(NamedTuple):
    state: str = "absent"
    execution: int = 0
    revision: int = 0
    code: str = ""
    availability: str = ""
    archived: bool = False

    def save(self, **changes):
        return self._replace(revision=self.revision + 1, **changes)

    def terminal(self, code):
        outcome = {"ok": "succeeded", "cancelled": "cancelled"}.get(code, "failed")
        return self.save(state=outcome, code=code, availability="retained")


def journal(s, fault):
    # One bound key and digest. Omit rejected calls and unchanged replay steps.
    if s.state == "absent":
        yield "submit", s.save(state="queued")
    if s.state in ("absent", "queued"):
        yield "cancel", s.terminal("cancelled")
    if s.state == "queued":
        yield "claim", s.save(state="running", execution=s.execution + 1)
    if s.state == "running":
        yield "cancel", s.save(state="cancelling")
        if s.execution < 2:
            yield "recover", s.save(state="queued")
        else:
            yield "recover", s.terminal("owner_lost")
        for token in range(1, s.execution + 1):
            if token == s.execution or fault == "stale-token":
                yield f"finish {token}", s.terminal("ok")
                yield f"fail {token}", s.terminal("engine_failed")
    if s.state == "cancelling":
        yield "recover", s.terminal("cancelled")
        yield f"finish {s.execution}", s.terminal("cancelled")
    if s.availability == "retained":
        # This precondition belongs to the client. The worker cannot see the archive.
        if not s.archived:
            yield "archive", s._replace(archived=True)
        if s.archived or fault == "early-ack":
            yield "ack", s.save(availability="acknowledged")
    if s.availability in ("retained", "acknowledged"):
        yield "expire", s.save(availability="expired")


def journal_error(old, event, new):
    if new.execution > 2 or new.revision != old.revision + (event != "archive"):
        return "claim or revision bound"
    if old.code and (new.state, new.code, new.execution) != (old.state, old.code, old.execution):
        return "terminal outcome changed"
    if old.state == "cancelling" and new.state != "cancelled":
        return "cancellation lost"
    if event.startswith(("finish ", "fail ")) and int(event.split()[1]) != old.execution:
        return "obsolete claim published"
    if new.availability == "acknowledged" and not new.archived:
        return "ACK before archive"


class Watch(NamedTuple):
    head: int = 0
    cursor: int = 0
    delayed: int = 0


def watch(s, fault):
    # Revisions of a single already authenticated job, one outstanding stale response.
    if s.head < 4:
        yield "commit", s._replace(head=s.head + 1)
    if not s.delayed and s.head:
        yield "buffer", s._replace(delayed=s.head)
    if s.delayed:
        yield "drop", s._replace(delayed=0)
        cursor = s.delayed if fault == "old-event" else max(s.cursor, s.delayed)
        yield "deliver", s._replace(cursor=cursor, delayed=0)
    if s.head > s.cursor:
        yield "resync", s._replace(cursor=s.head)


def watch_error(old, event, new):
    if not old.cursor <= new.cursor <= new.head:
        return "cursor moved backward or past commit"
    if event == "resync" and new.cursor != new.head:
        return "resync missed snapshot"


def explore(initial, steps, violation, fault=None):
    """BFS to a fixed point. Return a shortest failing trace when one exists."""
    paths = {initial: []}
    todo = deque([initial])
    edges = 0
    while todo:
        state = todo.popleft()
        for event, target in steps(state, fault):
            edges += 1
            problem = violation(state, event, target)
            if problem:
                return paths, edges, (problem, paths[state] + [event])
            if target not in paths:
                paths[target] = paths[state] + [event]
                todo.append(target)
    return paths, edges, None


def check(initial, steps, violation, mutations):
    paths, edges, failure = explore(initial, steps, violation)
    if failure:
        raise ValueError(failure)
    print(f"{steps.__name__}: {len(paths)} states, {edges} transitions")
    for fault, expected in mutations.items():
        _, _, failure = explore(initial, steps, violation, fault)
        if not failure or failure[0] != expected:
            raise ValueError((fault, expected, failure))
        print(f"  {fault}: {expected} via {' -> '.join(failure[1])}")


if __name__ == "__main__":
    check(Route(), routes, routing_error, {"manifest-only": "different projection accepted",
                                          "reroute": "two authorities admitted one key"})
    check(Job(), journal, journal_error, {"stale-token": "obsolete claim published",
                                         "early-ack": "ACK before archive"})
    check(Watch(), watch, watch_error, {"old-event": "cursor moved backward or past commit"})
