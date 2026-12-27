// The private stream has no pointers or OCCT objects crossing the ABI.
// All numeric fields use native byte order in this single-process exchange.
#include <BRepAdaptor_Surface.hxx>
#include <BRepBndLib.hxx>
#include <BRepCheck_Analyzer.hxx>
#include <BRepGProp.hxx>
#include <BRepMesh_IncrementalMesh.hxx>
#include <BRep_Tool.hxx>
#include <GProp_GProps.hxx>
#include <NCollection_IndexedMap.hxx>
#include <STEPControl_Reader.hxx>
#include <TopExp_Explorer.hxx>
#include <TopoDS.hxx>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <vector>

namespace {
struct Stream {
  std::unique_ptr<FILE, decltype(&std::fclose)> out{std::fopen("geometry", "wbx"), std::fclose};
  void write(const void* src, size_t size) {
    if (!out || std::fwrite(src, size, 1, out.get()) != 1) throw std::runtime_error("write");
  }
  void count(uint32_t n) { write(&n, 4); }
  void number(double x) { write(&x, 8); }
  void point(const gp_Pnt& p) { number(p.X()); number(p.Y()); number(p.Z()); }
};
std::vector<TopoDS_Shape> children(const TopoDS_Shape& shape, TopAbs_ShapeEnum kind) {
  std::vector<TopoDS_Shape> result;
  for (TopExp_Explorer it(shape, kind); it.More(); it.Next()) result.push_back(it.Current());
  return result;
}
}

extern "C" int hiram_step() noexcept {
  try {
    STEPControl_Reader reader;
    if (reader.ReadFile("input.step") != IFSelect_RetDone) return 1;
    NCollection_Sequence<TCollection_AsciiString> names, angles, solid_angles;
    reader.FileUnits(names, angles, solid_angles);
    int units = 0;
    for (auto name : names) {
      name.LowerCase();
      int next = name == "millimetre" ? 1 : name == "metre" ? 2 : name == "inch" ? 3 : 0;
      if (!next || (units && next != units)) return 1;
      units = next;
    }
    reader.SetSystemLengthUnit(1.);
    if (!units || !reader.TransferRoots() || reader.SystemLengthUnit() != 1.) return 1;
    auto shape = reader.OneShape();
    if (shape.IsNull() || !BRepCheck_Analyzer(shape).IsValid()) return 1;
    auto solids = children(shape, TopAbs_SOLID);
    Bnd_Box box;
    GProp_GProps volume, area;
    for (const auto& solid : solids) {
      BRepBndLib::AddOptimal(solid, box, false, false);
      GProp_GProps v, a;
      BRepGProp::VolumeProperties(solid, v, true, false, false);
      BRepGProp::SurfaceProperties(solid, a);
      volume.Add(v);
      area.Add(a);
    }
    if (!(volume.Mass() > 0 && area.Mass() > 0) ||
        !BRepMesh_IncrementalMesh(shape, .08, false, .35, false).IsDone()) return 1;
    Stream s;
    s.count(units);
    s.number(volume.Mass());
    s.number(area.Mass());
    s.point(box.CornerMin());
    s.point(box.CornerMax());
    s.count(solids.size());
    for (const auto& solid : solids) {
      // Each located occurrence owns a separate adjacency graph.
      NCollection_IndexedMap<TopoDS_Shape> ids;
      auto faces = children(solid, TopAbs_FACE);
      s.count(faces.size());
      for (const auto& raw : faces) {
        auto face = TopoDS::Face(raw);
        BRepAdaptor_Surface surface(face);
        s.count(surface.GetType());
        if (surface.GetType() == GeomAbs_Cylinder) s.number(surface.Cylinder().Radius());
        auto edges = children(face, TopAbs_EDGE);
        s.count(edges.size());
        for (const auto& edge : edges) s.count(ids.Add(edge.Oriented(TopAbs_FORWARD)));
        TopLoc_Location loc;
        auto mesh = BRep_Tool::Triangulation(face, loc);
        if (mesh.IsNull() || !mesh->NbTriangles()) return 1;
        s.count(mesh->NbNodes());
        for (int i = 1; i <= mesh->NbNodes(); ++i)
          s.point(mesh->Node(i).Transformed(loc.Transformation()));
        s.count(mesh->NbTriangles());
        for (int i = 1; i <= mesh->NbTriangles(); ++i) {
          int a, b, c;
          mesh->Triangle(i).Get(a, b, c);
          if (face.Orientation() == TopAbs_REVERSED) std::swap(b, c);
          s.count(a-1); s.count(b-1); s.count(c-1);
        }
      }
    }
    if (std::fclose(s.out.release())) return 1;
    return 0;
  } catch (...) { return 1; }
}
