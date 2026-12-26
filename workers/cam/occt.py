"""OCCT analysis for the reviewed Hiram examples. No post or machine access."""
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys


def encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def pack_digest():
    # Bind the adapter, interpreter and installed OCCT extension and libraries.
    from importlib.metadata import distribution
    h = hashlib.sha256()
    h.update(sys.version.encode())
    with open(sys.executable, "rb") as interpreter:
        h.update(hashlib.file_digest(interpreter, "sha256").digest())
    h.update(Path(__file__).read_bytes())
    for name in ("cadquery-ocp-novtk", "cadquery-ocp-proxy"):
        package = distribution(name)
        if package.version != "8.0.1.2.0":
            raise ValueError("unsupported OCCT binding")
        for member in sorted(package.files, key=str):
            if member.suffix == ".pyc" or member.name == "RECORD":
                continue
            with member.locate().open("rb") as stream:
                h.update(str(member).encode() + b"\0")
                h.update(hashlib.file_digest(stream, "sha256").digest())
    return h.hexdigest()


def glb(vertices, indices):
    # glTF is metres, Y up. Keep OCCT face order in one indexed triangle mesh.
    points = b"".join(struct.pack("<3f", *v) for v in vertices)
    binary = points + struct.pack(f"<{len(indices)}I", *indices)
    xyz = list(zip(*struct.iter_unpack("<3f", points)))
    doc = encode({
        "asset": {"version": "2.0", "generator": "Hiram CAM"},
        "scene": 0, "scenes": [{"nodes": [0]}], "nodes": [{"mesh": 0}],
        "meshes": [{"primitives": [{"attributes": {"POSITION": 0}, "indices": 1}]}],
        "buffers": [{"byteLength": len(binary)}],
        "bufferViews": [
            {"buffer": 0, "byteLength": len(points), "target": 34962},
            {"buffer": 0, "byteOffset": len(points), "byteLength": len(indices)*4, "target": 34963}],
        "accessors": [
            {"bufferView": 0, "componentType": 5126, "count": len(vertices), "type": "VEC3",
             "min": list(map(min, xyz)), "max": list(map(max, xyz))},
            {"bufferView": 1, "componentType": 5125, "count": len(indices), "type": "SCALAR"}]
    })
    doc += b" " * (-len(doc) % 4)
    return (struct.pack("<4sIII4s", b"glTF", 2, 28 + len(doc) + len(binary), len(doc), b"JSON")
            + doc + struct.pack("<I4s", len(binary), b"BIN\0") + binary)


def analyze(path):
    from OCP.Bnd import Bnd_Box
    from OCP.BRep import BRep_Tool
    from OCP.BRepAdaptor import BRepAdaptor_Surface
    from OCP.BRepBndLib import BRepBndLib
    from OCP.BRepCheck import BRepCheck_Analyzer
    from OCP.BRepGProp import BRepGProp
    from OCP.BRepMesh import BRepMesh_IncrementalMesh
    from OCP.GProp import GProp_GProps
    from OCP.IFSelect import IFSelect_RetDone
    from OCP.STEPControl import STEPControl_Reader
    from OCP.TopAbs import TopAbs_EDGE, TopAbs_FACE, TopAbs_FORWARD, TopAbs_REVERSED, TopAbs_SOLID
    from OCP.TopExp import TopExp_Explorer
    from OCP.TopLoc import TopLoc_Location
    from OCP.TopoDS import TopoDS
    from OCP.collections import (IndexedMap_TopoDS_Shape,
                                 Sequence_TCollection_AsciiString as Sequence)

    def explore(shape, kind):
        iterator = TopExp_Explorer(shape, kind)
        while iterator.More():
            yield iterator.Current()
            iterator.Next()

    reader = STEPControl_Reader()
    if reader.ReadFile(str(path)) != IFSelect_RetDone:
        raise ValueError("invalid STEP")
    names = Sequence()
    reader.FileUnits(names, Sequence(), Sequence())
    units = {names.Value(i+1).ToCString().lower() for i in range(names.Length())}
    if len(units) != 1 or not units <= {"inch", "millimetre", "metre"}:
        raise ValueError("ambiguous length units")
    reader.SetSystemLengthUnit(1.0)
    if reader.TransferRoots() == 0 or reader.SystemLengthUnit() != 1.0:
        raise ValueError("failed transfer")
    shape = reader.OneShape()
    if shape.IsNull() or not BRepCheck_Analyzer(shape).IsValid():
        raise ValueError("invalid B-Rep")
    solids = list(explore(shape, TopAbs_SOLID))
    box = Bnd_Box()

    volume, area = GProp_GProps(), GProp_GProps()
    for solid in solids:
        BRepBndLib.AddOptimal_s(solid, box, False, False)
        part_volume, part_area = GProp_GProps(), GProp_GProps()
        BRepGProp.VolumeProperties_s(solid, part_volume, True, False, False)
        BRepGProp.SurfaceProperties_s(solid, part_area)
        volume.Add(part_volume)
        area.Add(part_area)
    if not volume.Mass() > 0 or not area.Mass() > 0:
        raise ValueError("empty geometry")
    if not BRepMesh_IncrementalMesh(shape, .08, False, .35, False).IsDone():
        raise ValueError("mesh failed")
    vertices, indices, faces, surfaces = [], [], [], []
    # Walk located occurrences. Shared topology in separate instances must
    # neither collapse a repeated part nor create adjacency across solids.
    for instance, solid in enumerate(solids):
        edges = IndexedMap_TopoDS_Shape()
        owners = collections.defaultdict(set)
        for raw in explore(solid, TopAbs_FACE):
            face = TopoDS.Face(raw)
            face_id = len(faces)
            # Neighboring faces usually traverse a shared edge in opposite
            # directions. Normalize orientation, retaining its placement.
            for edge in explore(face, TopAbs_EDGE):
                owners[edges.Add(edge.Oriented(TopAbs_FORWARD))].add(face_id)
            surface = BRepAdaptor_Surface(face)
            kind = surface.GetType().name.removeprefix("GeomAbs_")
            evidence = {"face": face_id, "surface": kind, "neighbors": set()}
            if kind == "Cylinder":
                evidence["radiusMm"] = surface.Cylinder().Radius()
            surfaces.append(evidence)
            loc = TopLoc_Location()
            mesh = BRep_Tool.Triangulation_s(face, loc)
            if mesh is None or not mesh.NbTriangles():
                raise ValueError("missing mesh")
            start = len(vertices)
            for i in range(1, mesh.NbNodes()+1):
                p = mesh.Node(i).Transformed(loc.Transformation())
                vertices.append((p.X()/1000, p.Z()/1000, -p.Y()/1000))
            faces.append({"id": face_id, "solid": instance, "firstTriangle": len(indices)//3,
                          "triangles": mesh.NbTriangles()})
            for i in range(1, mesh.NbTriangles()+1):
                a, b, c = mesh.Triangle(i).Get()
                if face.Orientation() == TopAbs_REVERSED:
                    b, c = c, b
                indices.extend((start+a-1, start+b-1, start+c-1))
        for group in owners.values():
            for index in group:
                surfaces[index]["neighbors"].update(group - {index})
    if not solids or not indices or max(indices) >= len(vertices):
        raise ValueError("invalid mesh")
    for evidence in surfaces:
        evidence["neighbors"] = sorted(evidence["neighbors"])
    model = glb(vertices, indices)
    source = hashlib.sha256(path.read_bytes()).hexdigest()
    metrics = {"stepSha256": source, "sourceUnit": units.pop(), "units": "mm",
               "volumeMm3": volume.Mass(), "areaMm2": area.Mass(), "boundsMm": [v for p in (box.CornerMin(), box.CornerMax()) for v in (p.X(), p.Y(), p.Z())],
               "solidOccurrences": len(solids), "faces": len(faces), "triangles": len(indices)//3}
    features = {"surfaces": surfaces, "holes": "unknown", "threads": "unknown", "pockets": "unknown",
                "pmi": "unknown", "requiresReview": True}
    mapping = {"stepSha256": source, "glbSha256": hashlib.sha256(model).hexdigest(), "faces": faces}
    return dict(metrics=encode(metrics), features=encode(features), glb=model, face_map=encode(mapping))


if __name__ == "__main__":
    try:
        fingerprint = pack_digest()
    except (OSError, ImportError, ValueError):
        sys.exit(3)
    if sys.argv[1:] == ["--probe"]:
        import OCP
        print(fingerprint)
    elif sys.argv[1:] == [fingerprint]:
        for role, data in analyze(Path("input.step")).items():
            Path(role).write_bytes(data)
    else:
        sys.exit(3)
