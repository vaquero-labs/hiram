"""Run with python3 -B docs/forward-deployed/test_plan.py."""
import unittest

import check_plan as plan


class Planner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tasks, cls.ancestors = plan.validate(plan.PLAN.read_text(encoding="utf-8"))
        cls.notes = plan.METHODS.read_text(encoding="utf-8")
        plan.check_checklist(plan.CHECKLIST.read_text(encoding="utf-8"), cls.tasks)
        plan.attach_methods(cls.tasks, cls.notes)

    def run_plan(self, target, after=()):
        return plan.schedule(self.tasks, self.ancestors, target, after)

    def test_all_targets(self):
        for target in set(self.tasks) | plan.REQUIREMENTS | plan.GATES | plan.BUNDLES.keys():
            result = self.run_plan(target)
            with self.subTest(target=target):
                self.assertTrue(result["ready"])
                seen = set()
                for task in result["remaining"]:
                    self.assertTrue(task["method"] and task["technology"] and task["test_evidence"])
                    self.assertTrue(set(task["needs"]) <= seen)
                    self.assertNotIn(task["id"], seen)
                    seen.add(task["id"])
                if target in plan.REQUIREMENTS | plan.GATES:
                    self.assertIn(target, result["references"])
                else:
                    self.assertTrue(set(plan.BUNDLES.get(target, (target,))) <= seen)

    def test_first_then_phase_one(self):
        first = self.run_plan("FIRST")
        self.assertEqual(first["ready"], ["BASE"])
        self.assertEqual(len(first["remaining"]), 18)
        self.assertEqual(len(self.run_plan("PHASE1")["remaining"]), 40)
        rest = self.run_plan("PHASE1", plan.BUNDLES["FIRST"])
        self.assertEqual(rest, self.run_plan("PHASE1", ["FIRST"]))
        self.assertEqual(set(rest["assumed_complete"]), {t["id"] for t in first["remaining"]})
        self.assertEqual(len(rest["remaining"]), 22)
        self.assertEqual(len(self.run_plan("PHASE2", ["PHASE1"])["remaining"]), 19)
        self.assertEqual(len(self.run_plan("PHASE3", ["PHASE2"])["remaining"]), 5)
        self.assertEqual([task["id"] for task in self.run_plan(None, ["PHASE3"])["remaining"]], ["SSE"])
        self.assertEqual(self.run_plan("CONVERT", ["CONVERT"])["remaining"], [])
        for target, after in (("typo", []), ("G1", ["typo"])):
            with self.assertRaises(ValueError):
                self.run_plan(target, after)

    def test_bad_methods(self):
        row = next(line for line in self.notes.splitlines() if line.startswith("| LINE |"))
        for replacement in ("", row + "\n" + row, "| LINE | gap |", row.replace("LINE", "MISSING")):
            with self.assertRaises(ValueError):
                plan.attach_methods({k: {} for k in self.tasks}, self.notes.replace(row, replacement))

    def test_readiness_maps_to_task(self):
        report = plan.PLAN.parents[1] / "research" / "forward-options.md"
        seen = set()
        for line in report.read_text(encoding="utf-8").splitlines():
            if line.startswith("| FR-"):
                requirement, baseline, result = (cell.strip() for cell in line.strip("|").split("|"))
                task, separator, description = result.partition(" · ")
                self.assertTrue(baseline and separator and description)
                self.assertNotIn(requirement, seen)
                self.assertIn(requirement, self.tasks[task]["prd"])
                seen.add(requirement)
        self.assertEqual(seen, plan.REQUIREMENTS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
