"""Reference arithmetic for a single-tool filament-length dialect, never printer control."""
from fractions import Fraction as Q
from math import ceil, floor
import unittest


def consume(debt, delta):
    """Carry retraction through resets. Positive filament first repays debt."""
    if debt < 0:
        raise ValueError("negative retraction debt")
    return max(0, debt - delta), max(0, delta - debt)


def allocate(start, end, extrusion, pitch=1):
    """Assign uniform positive E on one XY chord to half-open cells in exact arithmetic."""
    if (len(start) != 2 or len(end) != 2 or
            not all(isinstance(x, (Q, int)) for x in (*start, *end, pitch, extrusion)) or
            pitch <= 0 or extrusion < 0 or start == end):
        raise ValueError("outside fixed-layer chord model")
    delta = [b - a for a, b in zip(start, end)]
    cuts = {Q(0), Q(1)}
    for a, b, d in zip(start, end, delta):
        if d:
            lower = floor(Q(min(a, b), pitch)) + 1
            upper = ceil(Q(max(a, b), pitch))
            if upper - lower > 10000:
                raise ValueError("fixture crossing budget")
            cuts.update(Q(i * pitch - a, d) for i in range(lower, upper))
    cuts = sorted(cuts)
    output = {}
    for left, right in zip(cuts, cuts[1:]):
        middle = (left + right) / 2
        cell = tuple(floor((a + middle*d) / pitch) for a, d in zip(start, delta))
        output[cell] = output.get(cell, 0) + (right - left) * extrusion
    return output


def deviations(expected, actual):
    keys = set(expected) | set(actual)
    diff = [actual.get(k, 0) - expected.get(k, 0) for k in keys]
    return sum(max(x, 0) for x in diff), sum(max(-x, 0) for x in diff)


class Deposition(unittest.TestCase):
    def test_retraction_and_reset(self):
        debt, deposited = 0, 0
        # Absolute E readings. Reset changes only the current E origin.
        last = 0
        for mode, value in [("move", 2), ("move", 1), ("reset", 0),
                            ("move", Q(1, 2)), ("move", 2)]:
            if mode == "move":
                debt, positive = consume(debt, value - last)
                deposited += positive
            last = value
        self.assertEqual((debt, deposited), (0, 3))

    def test_grid(self):
        points = [(x, y) for x in range(-2, 3) for y in range(-2, 3)]
        for a in points:
            for b in points:
                if a != b:
                    cells = allocate(a, b, Q(17, 5))
                    self.assertEqual(sum(cells.values()), Q(17, 5))
                    self.assertEqual(cells, allocate(b, a, Q(17, 5)))
        self.assertEqual(allocate((-1, 0), (2, 0), 3), {(-1, 0): 1, (0, 0): 1, (1, 0): 1})
        self.assertEqual(allocate((0, 0), (2, 2), 4), {(0, 0): 2, (1, 1): 2})

    def test_cancelling_errors(self):
        nominal = allocate((0, 0), (2, 0), 4)
        changed = {(0, 0): 3, (1, 0): 1}
        self.assertEqual(sum(nominal.values()), sum(changed.values()))
        self.assertEqual(deviations(nominal, changed), (1, 1))

    def test_coverage(self):
        for end in [(0, 0), (1, 2, 3), (50000, 0)]:
            with self.assertRaises(ValueError):
                allocate((0, 0), end, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
