"""Additional finite models for the proposed router, blob store and authority handoff."""
from typing import NamedTuple

from operation import check


class Binding(NamedTuple):
    # Two principals use the same external key. 0 denotes absence, 1 and 2 are pin sets.
    current: int = 1
    pins: tuple = (0, 0)
    # Each worker key stores the owning principal (1 or 2), zero means absent.
    jobs: tuple = (0, 0)
    observed: tuple = (False, False)
    read: tuple = ()


def put(pair, i, value):
    return pair[:i] + (value,) + pair[i + 1:]


def bindings(s, fault):
    yield "change pins", s._replace(current=3 - s.current)
    for i in (0, 1):
        if not s.pins[i]:
            yield f"reserve {i}", s._replace(pins=put(s.pins, i, s.current))
            continue
        if s.pins[i] != s.current and fault == "rebind":
            yield f"retry {i}", s._replace(pins=put(s.pins, i, s.current))
        key = 0 if fault == "alias" else i
        if s.jobs[key]:
            # Commit and delivery are separate actions. A delayed observer may reconnect.
            yield f"read {i}", s._replace(read=(i + 1, s.jobs[key]), observed=put(s.observed, i, True))
            if s.observed[i]:
                yield f"lose record {i}", s._replace(jobs=put(s.jobs, key, 0))
        elif (not s.observed[i] or fault == "replace") and s.current == s.pins[i]:
            yield f"admit {i}", s._replace(jobs=put(s.jobs, key, i + 1))


def binding_error(old, event, new):
    if new.read and new.read[0] != new.read[1]:
        return "foreign result"
    for i in (0, 1):
        if old.pins[i] and old.pins[i] != new.pins[i]:
            return "original pins replaced"
        if old.observed[i] and not old.jobs[i] and new.jobs[i]:
            return "lost observation resubmitted"


class Blob(NamedTuple):
    # Atomic publish without replacement, then directory sync, then metadata commit.
    phase: str = "empty"
    referenced: bool = False
    reader: bool = False


def objects(s, fault):
    if s.phase == "empty":
        yield "write", s._replace(phase="temp")
    if s.phase == "temp":
        yield "sync file", s._replace(phase="synced")
    if s.phase == "synced":
        yield "publish", s._replace(phase="named")
    if s.phase == "named":
        yield "sync directory", s._replace(phase="durable")
    if s.phase in ("temp", "synced", "named"):
        # Include the crash outcome in which the newly created name is lost.
        yield "crash loses name", Blob(referenced=s.referenced)
    if s.phase == "named":
        yield "crash preserves name", Blob("durable", s.referenced)
    if s.phase == "durable" or (s.phase == "named" and fault == "early-ref"):
        if not s.referenced:
            yield "publish reference", s._replace(referenced=True)
    if s.referenced:
        yield "expire", s._replace(referenced=False)
        if not s.reader:
            yield "open read lease", s._replace(reader=True)
    if s.reader:
        yield "close read lease", s._replace(reader=False)
    if s.phase == "durable" and not s.referenced and (not s.reader or fault == "gc"):
        yield "collect", s._replace(phase="empty")


def object_error(old, event, new):
    if new.referenced and new.phase == "empty":
        return "reference without bytes"
    if new.reader and new.phase == "empty":
        return "collected leased object"


class Epoch(NamedTuple):
    # Abstract a single agreed epoch register. Does not implement consensus.
    epoch: int = 1
    claims: frozenset = frozenset()
    outcomes: frozenset = frozenset()


def epochs(s, fault):
    if s.epoch == 1:
        yield "advance", s._replace(epoch=2)
    # Even a stale read that allowed speculative work cannot authorize publication.
    if s.epoch not in s.claims:
        yield "claim", s._replace(claims=s.claims | {s.epoch})
    for claim in sorted(s.claims):
        if not s.outcomes or fault == "overwrite":
            if claim == s.epoch or fault == "unfenced":
                yield f"publish {claim}", s._replace(outcomes=s.outcomes | {claim})


def epoch_error(old, event, new):
    if len(new.outcomes) > 1:
        return "two terminal publications"
    if new.outcomes - old.outcomes - {old.epoch}:
        return "obsolete owner published"


if __name__ == "__main__":
    check(Binding(), bindings, binding_error, {"alias": "foreign result",
                                              "rebind": "original pins replaced",
                                              "replace": "lost observation resubmitted"})
    check(Blob(), objects, object_error, {"early-ref": "reference without bytes",
                                        "gc": "collected leased object"})
    check(Epoch(), epochs, epoch_error, {"unfenced": "obsolete owner published",
                                        "overwrite": "two terminal publications"})
