"""Research oracles only. Use integer or rational coordinates in one consistent unit."""
from fractions import Fraction as Q
from itertools import product
from math import cos, pi
import unittest


def dot(a, b):
    return sum(x * y for x, y in zip(a, b))


def witness(a, b, box, radius, height, limit):
    """Return an exact time t witnessing penetration > limit, or None.

    Vertical flat-ended cylinder translating linearly. The tip follows a -> b.
    The box must be axis aligned in the same frame. Strict inequality is deliberate.
    """
    lo, hi = box
    if not (all(isinstance(n, (int, Q)) for n in (*a, *b, *lo, *hi, radius, height, limit)) and
            len(a) == len(b) == len(lo) == len(hi) == 3 and
            0 <= limit < radius and height > 0 and all(x < y for x, y in zip(lo, hi))):
        raise ValueError("outside oracle domain")
    delta = [y - x for x, y in zip(a, b)]
    low_z, high_z = lo[2] + limit - height, hi[2] - limit
    if low_z >= high_z:
        return None
    cuts = {Q(0), Q(1)}
    for i, sides in enumerate(((lo[0], hi[0]), (lo[1], hi[1]), (low_z, high_z))):
        if delta[i]:
            for side in sides:
                t = Q(side - a[i], delta[i])
                if 0 < t < 1:
                    cuts.add(t)
    cuts = sorted(cuts)
    threshold = (radius - limit) ** 2
    for left, right in zip(cuts, cuts[1:]):
        mid = (left + right) / 2
        if not low_z < a[2] + mid * delta[2] < high_z:
            continue
        # Squared distance to the XY rectangle is a convex quadratic on this piece.
        d, v = [], []
        for i in (0, 1):
            x = a[i] + mid * delta[i]
            if not lo[i] <= x <= hi[i]:
                d.append(a[i] - min(hi[i], max(lo[i], x)))
                v.append(delta[i])

        def squared(t):
            return sum((x + t * y) ** 2 for x, y in zip(d, v))

        t = min(right, max(left, Q(-dot(d, v), dot(v, v)))) if dot(v, v) else mid
        minimum = squared(t)
        if minimum < threshold:
            # Move strictly inside the piece, including at an excluded Z endpoint.
            # Convexity bounds the value at the interpolated point.
            weight = Q(threshold - minimum, 2 * (squared(mid) - minimum + threshold - minimum))
            return t + weight * (mid - t)
    return None


def check_point(a, b, box, radius, height, limit, t):
    """Recheck the returned time directly from the original geometry."""
    if not 0 <= t <= 1:
        return False
    x, y, z = [p + (q - p) * t for p, q in zip(a, b)]
    lo, hi = box
    if min(hi[2] - z, z + height - lo[2]) <= limit:
        return False
    dx = max(0, lo[0] - x, x - hi[0])
    dy = max(0, lo[1] - y, y - hi[1])
    return dx*dx + dy*dy < (radius - limit)**2


def beyond_circle(center, start, axis, maximum):
    """Full turn. Start is a radius vector. Axis maps local XY to one machine coordinate."""
    gap = maximum - center
    return gap < 0 or dot(axis, axis) * dot(start, start) > gap * gap


def stock_after(stock, cut):
    """Bitsets of definitely and possibly occupied cells, on a common finite grid."""
    definite, possible = stock
    certain_cut, possible_cut = cut
    return definite & ~possible_cut, possible & ~certain_cut


def grid_bytes(pitch_um, spans, dims=(500000, 400000, 250000)):
    x, y, z = ((n + pitch_um - 1) // pitch_um for n in dims)
    return x*y*z*4, (x*y + y*z + z*x)*spans*8


class Reference(unittest.TestCase):
    def test_measured_box(self):
        box = (0, 0, -20000), (100000, 80000, -2000)
        for depth in (0, 1, 5, 49, 50, 51, 60):
            args = ((10000, 10000, 5000), (10000, 10000, -2000-depth), box, 3000, 30000, 50)
            t = witness(*args)
            self.assertEqual(t is not None, depth > 50)
            if t is not None:
                self.assertTrue(check_point(*args, t))
        with self.assertRaises(ValueError):
            witness(*args[:3], 50, 30000, 50)

    def test_side_corner_and_stationary(self):
        box = (0, 0, 0), (10, 10, 10)
        for a, b, crosses in [
            ((-3, -4, 0), (-3, -4, 0), False),  # exact 3-4-5 tangency
            ((-3, -3, 0), (-3, -3, 0), True),
            ((-6, 5, 0), (16, 5, 0), True),   # both endpoints clear
            ((-5, 5, 0), (-5, 5, 1), False),
            ((-6, 5, -3), (-4, 5, -1), True),
            ((-6, 5, -1), (-4, 5, -3), False),  # open intervals only meet at equality
        ]:
            args = a, b, box, 5, 2, 0
            t = witness(*args)
            self.assertEqual(t is not None, crosses)
            if crosses:
                self.assertTrue(check_point(*args, t))

    def test_grid_crosscheck(self):
        # Exact samples are a lower bound on detected cases, never a proof of absence.
        box = (0, 0, 0), (4, 4, 4)
        points = list(product((-3, 1, 6), (-1, 2, 5), (-3, 1, 5)))
        for a, b in product(points, repeat=2):
            args = a, b, box, 2, 3, Q(1, 2)
            t = witness(*args)
            self.assertEqual(t is None, witness(b, a, *args[2:]) is None)
            if t is not None:
                self.assertTrue(check_point(*args, t))
            else:
                self.assertFalse(any(check_point(*args, Q(i, 16)) for i in range(17)))

    def test_full_circle_and_mesh_pitch(self):
        # Scale the earlier arc into nanometres. Both directions visit the maximum.
        self.assertTrue(beyond_circle(499830000, (141421, 141421), (1, 0), 500000000))
        self.assertFalse(beyond_circle(499800000, (200000, 0), (1, 0), 500000000))
        self.assertTrue(beyond_circle(0, (3, 4), (Q(3, 5), Q(4, 5)), 4))
        # 10 mm diameter, strict < 1 micrometre polygonal sagitta in XY.
        self.assertGreaterEqual(5000*(1-cos(pi/157)), 1)
        self.assertLess(5000*(1-cos(pi/158)), 1)

    def test_stock_enclosure(self):
        cases = [(lo, hi) for lo in range(8) for hi in range(8) if lo & hi == lo]

        def members(bounds):
            lo, hi = bounds
            return [v for v in range(8) if lo & v == lo and hi & v == v]

        for stock, cut in product(cases, repeat=2):
            lo, hi = stock_after(stock, cut)
            actual = [s & ~c for s in members(stock) for c in members(cut)]
            self.assertIn(lo, actual)
            self.assertIn(hi, actual)
            self.assertTrue(all(lo & x == lo and x & hi == x for x in actual))

    def test_capacity(self):
        self.assertEqual(grid_bytes(100, 1)[0], 200000000000)
        self.assertEqual(grid_bytes(10, 1)[1], 34000000000)
        self.assertEqual(grid_bytes(10, 3)[1], 102000000000)


if __name__ == "__main__":
    for um in (10, 25, 100):
        dense, one = grid_bytes(um, 1)
        print(f"{um} um: dense {dense/2**30:.3f} GiB, one span {one/2**30:.3f} GiB,"
              f" three spans {3*one/2**30:.3f} GiB")
    unittest.main(verbosity=2)
