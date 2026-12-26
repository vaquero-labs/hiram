"""Local OCCT tests. No OrcaSlicer, network or machine required."""
import json
from pathlib import Path
import tempfile
import unittest

from OCP.BRep import BRep_Builder
from OCP.BRepPrimAPI import BRepPrimAPI_MakeBox
from OCP.gp import gp_Trsf, gp_Vec
from OCP.STEPControl import STEPControl_Writer, STEPControl_AsIs
from OCP.TopLoc import TopLoc_Location
from OCP.TopoDS import TopoDS_Compound

from occt import analyze


class Geometry(unittest.TestCase):
    def test_repeated_occurrences(self):
        box = BRepPrimAPI_MakeBox(10., 20., 30.).Shape()
        move = gp_Trsf()
        move.SetTranslation(gp_Vec(40., 0., 0.))
        assembly = TopoDS_Compound()
        builder = BRep_Builder()
        builder.MakeCompound(assembly)
        builder.Add(assembly, box)
        builder.Add(assembly, box.Moved(TopLoc_Location(move)))
        writer = STEPControl_Writer()
        writer.Transfer(assembly, STEPControl_AsIs)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pair.step"
            writer.Write(str(path))
            result = analyze(path)
        metrics = json.loads(result["metrics"])
        self.assertEqual(metrics["solidOccurrences"], 2)
        self.assertAlmostEqual(metrics["volumeMm3"], 12000.)
        self.assertAlmostEqual(metrics["areaMm2"], 4400.)
        for actual, expected in zip(metrics["boundsMm"], [0, 0, 0, 50, 20, 30], strict=True):
            self.assertAlmostEqual(actual, expected, places=5)
        faces = json.loads(result["face_map"])["faces"]
        self.assertEqual(len(faces), 12)
        features = json.loads(result["features"])
        self.assertTrue(features["requiresReview"])
        self.assertEqual(features["holes"], "unknown")
        for f in features["surfaces"]:
            self.assertEqual(f["surface"], "Plane")
            self.assertEqual(len(f["neighbors"]), 4)
            for n in f["neighbors"]:
                self.assertEqual(faces[n]["solid"], faces[f["face"]]["solid"])
                self.assertIn(f["face"], features["surfaces"][n]["neighbors"])


if __name__ == "__main__":
    unittest.main()
