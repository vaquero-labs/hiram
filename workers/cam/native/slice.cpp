// Direct B-Rep horizontal slicing (`slice-brep.v1`) using already-linked OCCT 8.0.1
// `libTKBO.a` (`BRepAlgoAPI_Section` with `Approximation(false)`) + horizontal-plane
// face Z pre-filter + `ShapeAnalysis_FreeBounds::ConnectEdgesToWires`.
//
// Emits exact analytical `GeomAbs_Circle` arcs (`G2`/`G3`) and `GeomAbs_Line`
// segments (`G1`) per Z layer over a private endian-native binary stream (`HSL1`),
// with zero OCCT pointers crossing the C ABI.

#include <BRepAdaptor_Curve.hxx>
#include <BRepAdaptor_Surface.hxx>
#include <BRepAlgoAPI_Cut.hxx>
#include <BRepAlgoAPI_Section.hxx>
#include <BRepBndLib.hxx>
#include <BRepPrimAPI_MakeBox.hxx>
#include <BRepPrimAPI_MakeCylinder.hxx>
#include <BRepTools_WireExplorer.hxx>
#include <BRep_Builder.hxx>
#include <BRep_Tool.hxx>
#include <Bnd_Box.hxx>
#include <GCPnts_QuasiUniformDeflection.hxx>
#include <GeomAbs_CurveType.hxx>
#include <GeomAbs_SurfaceType.hxx>
#include <Interface_Static.hxx>
#include <NCollection_HSequence.hxx>
#include <NCollection_Sequence.hxx>
#include <STEPControl_Reader.hxx>
#include <STEPControl_Writer.hxx>
#include <ShapeAnalysis_FreeBounds.hxx>
#include <TCollection_AsciiString.hxx>
#include <TopExp_Explorer.hxx>
#include <TopoDS.hxx>
#include <TopoDS_Compound.hxx>
#include <TopoDS_Edge.hxx>
#include <TopoDS_Face.hxx>
#include <TopoDS_Shape.hxx>
#include <TopoDS_Wire.hxx>
#include <gp_Ax2.hxx>
#include <gp_Circ.hxx>
#include <gp_Dir.hxx>
#include <gp_Pln.hxx>
#include <gp_Pnt.hxx>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <vector>

namespace {

constexpr uint32_t MAX_SLICE_LAYERS = 100000;
constexpr double PI = 3.14159265358979323846;

// Serialize OCCT STEP global parser/writer state across threads.
std::mutex g_slice_occt_mutex;

struct SliceStream {
  std::unique_ptr<FILE, decltype(&std::fclose)> out;
  explicit SliceStream(const char* path)
      : out{std::fopen(path, "wb"), std::fclose} {}

  void write(const void* src, size_t size) {
    if (!out || (size > 0 && std::fwrite(src, size, 1, out.get()) != 1)) {
      throw std::runtime_error("write_failed");
    }
  }
  void u8(uint8_t v) { write(&v, 1); }
  void u32(uint32_t v) { write(&v, 4); }
  void f64(double x) {
    if (!std::isfinite(x)) throw std::runtime_error("nonfinite");
    if (x == 0.0) x = 0.0; // canonicalize -0.0 -> +0.0
    write(&x, 8);
  }
};

struct FaceZSpan {
  TopoDS_Face face;
  double zmin;
  double zmax;
  bool is_horizontal_plane;
  double plane_z;
};

struct SlicePrim {
  uint8_t tag; // 0 = Line, 1 = Arc
  double sx, sy;
  double ex, ey;
  double cx, cy;
  double radius;
  double sweep_rad;
  uint8_t ccw;
};

struct SliceWire {
  uint8_t closed;
  std::vector<SlicePrim> prims;
};

struct SliceLayerOut {
  double z_mm;
  std::vector<SliceWire> wires;
};

void append_edge_prims(
    const TopoDS_Edge& edge,
    TopAbs_Orientation orient,
    double z_plane,
    double chord_tol_mm,
    std::vector<SlicePrim>& out) {
  if (BRep_Tool::Degenerated(edge)) return;

  BRepAdaptor_Curve curve(edge);
  double u_first = curve.FirstParameter();
  double u_last = curve.LastParameter();
  if (!std::isfinite(u_first) || !std::isfinite(u_last) || (u_last - u_first) <= 1e-12) {
    return;
  }

  bool reversed = (orient == TopAbs_REVERSED);
  double u_start = reversed ? u_last : u_first;
  double u_end = reversed ? u_first : u_last;

  GeomAbs_CurveType ctype = curve.GetType();
  if (ctype == GeomAbs_Circle) {
    gp_Circ circ = curve.Circle();
    double r = circ.Radius();
    double az = circ.Axis().Direction().Z();
    gp_Pnt ctr = circ.Location();
    if (r > 1e-7 && std::abs(std::abs(az) - 1.0) < 1e-4 && std::abs(ctr.Z() - z_plane) < 1e-2) {
      gp_Pnt p0 = curve.Value(u_start);
      gp_Pnt p1 = curve.Value(u_end);
      double sweep = std::abs(u_last - u_first);
      if (sweep > 2.0 * PI) sweep = 2.0 * PI;
      bool ccw = reversed ? (az < 0.0) : (az > 0.0);
      SlicePrim prim{};
      prim.tag = 1;
      prim.sx = p0.X();
      prim.sy = p0.Y();
      prim.ex = p1.X();
      prim.ey = p1.Y();
      prim.cx = ctr.X();
      prim.cy = ctr.Y();
      prim.radius = r;
      prim.sweep_rad = sweep;
      prim.ccw = ccw ? 1 : 0;
      out.push_back(prim);
      return;
    }
  } else if (ctype == GeomAbs_Line) {
    gp_Pnt p0 = curve.Value(u_start);
    gp_Pnt p1 = curve.Value(u_end);
    double dx = p1.X() - p0.X();
    double dy = p1.Y() - p0.Y();
    if (std::hypot(dx, dy) > 1e-9) {
      SlicePrim prim{};
      prim.tag = 0;
      prim.sx = p0.X();
      prim.sy = p0.Y();
      prim.ex = p1.X();
      prim.ey = p1.Y();
      out.push_back(prim);
    }
    return;
  }

  // Non-circular/non-linear intersection curve (ellipse, BSpline, tilted conic):
  // discretize adaptively to `chord_tol_mm`.
  double tol = std::max(chord_tol_mm, 1e-4);
  GCPnts_QuasiUniformDeflection disc(curve, tol, u_first, u_last);
  if (disc.IsDone() && disc.NbPoints() >= 2) {
    int n = disc.NbPoints();
    for (int k = 1; k < n; ++k) {
      int i0 = reversed ? (n - k + 1) : k;
      int i1 = reversed ? (n - k) : (k + 1);
      gp_Pnt p0 = disc.Value(i0);
      gp_Pnt p1 = disc.Value(i1);
      if (std::hypot(p1.X() - p0.X(), p1.Y() - p0.Y()) > 1e-9) {
        SlicePrim prim{};
        prim.tag = 0;
        prim.sx = p0.X();
        prim.sy = p0.Y();
        prim.ex = p1.X();
        prim.ey = p1.Y();
        out.push_back(prim);
      }
    }
  } else {
    gp_Pnt p0 = curve.Value(u_start);
    gp_Pnt p1 = curve.Value(u_end);
    if (std::hypot(p1.X() - p0.X(), p1.Y() - p0.Y()) > 1e-9) {
      SlicePrim prim{};
      prim.tag = 0;
      prim.sx = p0.X();
      prim.sy = p0.Y();
      prim.ex = p1.X();
      prim.ey = p1.Y();
      out.push_back(prim);
    }
  }
}

} // namespace

extern "C" int hiram_slice_brep_step(
    const char* input_step_path,
    const char* output_path,
    const double* z_planes,
    uint32_t z_plane_count,
    double chord_tol_mm,
    double wire_connect_tol_mm) {
  if (!input_step_path || !output_path || z_plane_count > MAX_SLICE_LAYERS) {
    return 1;
  }
  if (z_plane_count > 0 && !z_planes) {
    return 1;
  }
  if (!std::isfinite(chord_tol_mm) || chord_tol_mm <= 0.0 ||
      !std::isfinite(wire_connect_tol_mm) || wire_connect_tol_mm <= 0.0) {
    return 1;
  }

  std::lock_guard<std::mutex> lock(g_slice_occt_mutex);
  try {
    Interface_Static::SetCVal("xstep.cascade.unit", "MM");
    STEPControl_Reader reader;
    if (reader.ReadFile(input_step_path) != IFSelect_RetDone) {
      return 1;
    }

    NCollection_Sequence<TCollection_AsciiString> names, angles, solid_angles;
    reader.FileUnits(names, angles, solid_angles);
    uint32_t units = 0;
    for (int i = 1; i <= names.Length(); ++i) {
      TCollection_AsciiString name = names.Value(i);
      name.LowerCase();
      uint32_t next = (name == "millimetre") ? 1 : (name == "metre") ? 2 : (name == "inch") ? 3 : 0;
      if (!next || (units && next != units)) {
        return 3;
      }
      units = next;
    }
    if (!units) {
      return 3;
    }
    if (reader.TransferRoots() <= 0) {
      return 2;
    }
    TopoDS_Shape shape = reader.OneShape();
    if (shape.IsNull()) {
      return 2;
    }

    Bnd_Box overall_box;
    BRepBndLib::Add(shape, overall_box, false);
    if (overall_box.IsVoid()) {
      return 2;
    }
    double xmin = 0.0, ymin = 0.0, zmin = 0.0;
    double xmax = 0.0, ymax = 0.0, zmax = 0.0;
    overall_box.Get(xmin, ymin, zmin, xmax, ymax, zmax);

    // Pre-compute per-face Z spans for horizontal-plane Z pre-filtering.
    std::vector<FaceZSpan> faces;
    for (TopExp_Explorer fexp(shape, TopAbs_FACE); fexp.More(); fexp.Next()) {
      TopoDS_Face f = TopoDS::Face(fexp.Current());
      Bnd_Box fbox;
      BRepBndLib::Add(f, fbox, false);
      if (fbox.IsVoid()) continue;
      double fx0, fy0, fz0, fx1, fy1, fz1;
      fbox.Get(fx0, fy0, fz0, fx1, fy1, fz1);
      bool is_horiz = false;
      double pz = 0.0;
      BRepAdaptor_Surface surf(f, false);
      if (surf.GetType() == GeomAbs_Plane) {
        gp_Pln pln = surf.Plane();
        if (std::abs(std::abs(pln.Axis().Direction().Z()) - 1.0) < 1e-6) {
          is_horiz = true;
          pz = pln.Location().Z();
        }
      }
      faces.push_back(FaceZSpan{f, fz0, fz1, is_horiz, pz});
    }
    if (faces.empty()) {
      return 2;
    }

    std::vector<SliceLayerOut> layers;
    layers.reserve(z_plane_count);
    constexpr double Z_PREFILTER_EPS = 1e-4;

    for (uint32_t li = 0; li < z_plane_count; ++li) {
      double z = z_planes[li];
      if (!std::isfinite(z)) {
        return 1;
      }
      SliceLayerOut layer;
      layer.z_mm = z;

      // Horizontal-plane Z pre-filter: include only faces whose Z-span crosses `z`,
      // excluding coplanar horizontal faces lying strictly on `Z = z`.
      TopoDS_Compound filtered;
      BRep_Builder builder;
      builder.MakeCompound(filtered);
      size_t kept = 0;
      for (const auto& fs : faces) {
        if (fs.zmax < z - Z_PREFILTER_EPS || fs.zmin > z + Z_PREFILTER_EPS) {
          continue;
        }
        if (fs.is_horizontal_plane && std::abs(fs.plane_z - z) < 1e-4) {
          continue;
        }
        builder.Add(filtered, fs.face);
        ++kept;
      }

      if (kept > 0) {
        gp_Pln plane(gp_Pnt(0.0, 0.0, z), gp_Dir(0.0, 0.0, 1.0));
        BRepAlgoAPI_Section section(filtered, plane, false);
        section.ComputePCurveOn1(false);
        section.ComputePCurveOn2(false);
        section.Approximation(false);
        section.Build();

        if (section.IsDone()) {
          occ::handle<NCollection_HSequence<TopoDS_Shape>> edges =
              new NCollection_HSequence<TopoDS_Shape>();
          for (TopExp_Explorer eexp(section.Shape(), TopAbs_EDGE); eexp.More(); eexp.Next()) {
            TopoDS_Edge e = TopoDS::Edge(eexp.Current());
            if (!BRep_Tool::Degenerated(e)) {
              edges->Append(e);
            }
          }

          if (!edges->IsEmpty()) {
            occ::handle<NCollection_HSequence<TopoDS_Shape>> wires =
                ShapeAnalysis_FreeBounds::ConnectEdgesToWires(edges, wire_connect_tol_mm, false);
            if (!wires.IsNull()) {
              for (int wi = 1; wi <= wires->Length(); ++wi) {
                TopoDS_Wire w = TopoDS::Wire(wires->Value(wi));
                SliceWire sw{};
                size_t explored = 0;
                for (BRepTools_WireExplorer we(w); we.More(); we.Next()) {
                  append_edge_prims(we.Current(), we.Orientation(), z, chord_tol_mm, sw.prims);
                  ++explored;
                }
                if (explored == 0) {
                  for (TopExp_Explorer we2(w, TopAbs_EDGE); we2.More(); we2.Next()) {
                    TopoDS_Edge e = TopoDS::Edge(we2.Current());
                    append_edge_prims(e, e.Orientation(), z, chord_tol_mm, sw.prims);
                  }
                }
                if (!sw.prims.empty()) {
                  const auto& first = sw.prims.front();
                  const auto& last = sw.prims.back();
                  double gap = std::hypot(last.ex - first.sx, last.ey - first.sy);
                  sw.closed = (gap <= std::max(wire_connect_tol_mm * 2.0, 1e-3)) ? 1 : 0;
                  layer.wires.push_back(std::move(sw));
                }
              }
            }
          }
        }
      }

      layers.push_back(std::move(layer));
    }

    SliceStream s(output_path);
    s.write("HSL1", 4);
    s.u32(1);
    s.f64(xmin);
    s.f64(ymin);
    s.f64(zmin);
    s.f64(xmax);
    s.f64(ymax);
    s.f64(zmax);
    s.u32(static_cast<uint32_t>(layers.size()));
    for (const auto& layer : layers) {
      s.f64(layer.z_mm);
      s.u32(static_cast<uint32_t>(layer.wires.size()));
      for (const auto& w : layer.wires) {
        s.u8(w.closed);
        s.u32(static_cast<uint32_t>(w.prims.size()));
        for (const auto& p : w.prims) {
          s.u8(p.tag);
          s.f64(p.sx);
          s.f64(p.sy);
          s.f64(p.ex);
          s.f64(p.ey);
          if (p.tag == 1) {
            s.f64(p.cx);
            s.f64(p.cy);
            s.f64(p.radius);
            s.f64(p.sweep_rad);
            s.u8(p.ccw);
          }
        }
      }
    }
    s.write("END1", 4);
    if (std::fclose(s.out.release()) != 0) {
      return 1;
    }
    return 0;
  } catch (...) {
    return 1;
  }
}

extern "C" int hiram_slice_brep_write_bore_fixture_step(
    const char* output_step_path,
    double block_w_mm,
    double block_d_mm,
    double block_h_mm,
    double bore_cx_mm,
    double bore_cy_mm,
    double bore_diameter_mm) {
  if (!output_step_path ||
      !std::isfinite(block_w_mm) || block_w_mm <= 0.0 ||
      !std::isfinite(block_d_mm) || block_d_mm <= 0.0 ||
      !std::isfinite(block_h_mm) || block_h_mm <= 0.0 ||
      !std::isfinite(bore_cx_mm) || !std::isfinite(bore_cy_mm) ||
      !std::isfinite(bore_diameter_mm) || bore_diameter_mm <= 0.0) {
    return 1;
  }
  std::lock_guard<std::mutex> lock(g_slice_occt_mutex);
  try {
    Interface_Static::SetCVal("write.step.unit", "MM");
    TopoDS_Shape box = BRepPrimAPI_MakeBox(gp_Pnt(0.0, 0.0, 0.0), block_w_mm, block_d_mm, block_h_mm).Shape();
    gp_Ax2 ax(gp_Pnt(bore_cx_mm, bore_cy_mm, -1.0), gp_Dir(0.0, 0.0, 1.0));
    TopoDS_Shape cyl = BRepPrimAPI_MakeCylinder(ax, 0.5 * bore_diameter_mm, block_h_mm + 2.0).Shape();
    BRepAlgoAPI_Cut cut(box, cyl);
    if (!cut.IsDone()) {
      return 1;
    }
    STEPControl_Writer writer;
    if (writer.Transfer(cut.Shape(), STEPControl_AsIs) != IFSelect_RetDone) {
      return 1;
    }
    if (writer.Write(output_step_path) != IFSelect_RetDone) {
      return 1;
    }
    return 0;
  } catch (...) {
    return 1;
  }
}
