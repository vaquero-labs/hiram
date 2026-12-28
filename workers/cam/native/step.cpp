// The private stream has no pointers or OCCT objects crossing the ABI.
// All numeric fields use native byte order in this single-process exchange.
#include <BRepAdaptor_Curve.hxx>
#include <BRepAdaptor_Surface.hxx>
#include <BRepBndLib.hxx>
#include <BRepCheck_Analyzer.hxx>
#include <BRepGProp.hxx>
#include <BRepMesh_IncrementalMesh.hxx>
#include <BRepTools.hxx>
#include <BRep_Tool.hxx>
#include <GProp_GProps.hxx>
#include <Geom2d_Curve.hxx>
#include <Interface_EntityIterator.hxx>
#include <Interface_Graph.hxx>
#include <NCollection_IndexedMap.hxx>
#include <NCollection_Map.hxx>
#include <STEPCAFControl_Reader.hxx>
#include <STEPControl_Reader.hxx>
#include <StepAP242_DraughtingModelItemAssociation.hxx>
#include <StepAP242_GeometricItemSpecificUsage.hxx>
#include <StepAP242_ItemIdentifiedRepresentationUsage.hxx>
#include <StepBasic_ConversionBasedUnit.hxx>
#include <StepData_StepModel.hxx>
#include <StepRepr_GlobalUnitAssignedContext.hxx>
#include <StepDimTol_Datum.hxx>
#include <StepDimTol_DatumFeature.hxx>
#include <StepDimTol_DatumReferenceCompartment.hxx>
#include <StepDimTol_DatumReferenceElement.hxx>
#include <StepDimTol_DatumSystem.hxx>
#include <StepDimTol_DatumTarget.hxx>
#include <StepDimTol_SimpleDatumReferenceModifierMember.hxx>
#include <StepRepr_RepresentationItem.hxx>
#include <StepRepr_ShapeAspect.hxx>
#include <StepRepr_ShapeAspectRelationship.hxx>
#include <TDF_ChildIterator.hxx>
#include <TDF_Tool.hxx>
#include <TDataStd_Name.hxx>
#include <TDocStd_Document.hxx>
#include <TopExp_Explorer.hxx>
#include <TopoDS.hxx>
#include <TopoDS_Shell.hxx>
#include <TopoDS_Wire.hxx>
#include <TransferBRep.hxx>
#include <Transfer_TransientProcess.hxx>
#include <UnitsMethods.hxx>
#include <XCAFApp_Application.hxx>
#include <XCAFDimTolObjects_DatumObject.hxx>
#include <XCAFDimTolObjects_DimensionObject.hxx>
#include <XCAFDimTolObjects_GeomToleranceObject.hxx>
#include <XCAFDoc_Datum.hxx>
#include <XCAFDoc_DimTolTool.hxx>
#include <XCAFDoc_Dimension.hxx>
#include <XCAFDoc_DocumentTool.hxx>
#include <XCAFDoc_GeomTolerance.hxx>
#include <XCAFDoc_ShapeTool.hxx>
#include <XSControl_TransferReader.hxx>
#include <XSControl_WorkSession.hxx>
#include <gp_Circ.hxx>
#include <gp_Cone.hxx>
#include <gp_Cylinder.hxx>
#include <gp_Pln.hxx>
#include <gp_Sphere.hxx>
#include <gp_Torus.hxx>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef HIRAM_BRIDGE_FP_FLAGS
#define HIRAM_BRIDGE_FP_FLAGS ""
#endif
#ifndef HIRAM_OCCT_FP_FLAGS
#define HIRAM_OCCT_FP_FLAGS ""
#endif

namespace {

constexpr size_t MAX_STEP_BYTES_V2 = 64u << 20;
constexpr int MAX_ASSEMBLY_DEPTH = 64;
constexpr size_t MAX_OCCURRENCES = 10000;
constexpr double SMOOTH_ANGLE_RAD = 0.035; // ~2.0 degrees

// Serialize OCCT STEP/XCAF global parser and XCAFApp_Application state across threads.
std::mutex g_occt_mutex;

struct Stream {
  std::unique_ptr<FILE, decltype(&std::fclose)> out;
  explicit Stream(const char* path = "geometry")
      : out{std::fopen(path, "wbx"), std::fclose} {}
  void write(const void* src, size_t size) {
    if (!out || (size > 0 && std::fwrite(src, size, 1, out.get()) != 1)) {
      throw std::runtime_error("write");
    }
  }
  void byte(uint8_t b) { write(&b, 1); }
  void count(uint32_t n) { write(&n, 4); }
  void i32(int32_t n) { write(&n, 4); }
  void number(double x) {
    if (!std::isfinite(x)) throw std::runtime_error("nonfinite");
    if (x == 0.0) x = 0.0; // canonicalize -0.0 -> +0.0
    write(&x, 8);
  }
  void point(const gp_Pnt& p) { number(p.X()); number(p.Y()); number(p.Z()); }
  void vec3(const double v[3]) { number(v[0]); number(v[1]); number(v[2]); }
  void dir3(const gp_Dir& d) { number(d.X()); number(d.Y()); number(d.Z()); }
  void str(const std::string& s) {
    if (s.size() > 4096) throw std::runtime_error("string_too_long");
    count(static_cast<uint32_t>(s.size()));
    if (!s.empty()) write(s.data(), s.size());
  }
  void u32vec(const std::vector<uint32_t>& v) {
    count(static_cast<uint32_t>(v.size()));
    for (uint32_t x : v) count(x);
  }
};

std::vector<TopoDS_Shape> children(const TopoDS_Shape& shape, TopAbs_ShapeEnum kind) {
  std::vector<TopoDS_Shape> result;
  for (TopExp_Explorer it(shape, kind); it.More(); it.Next()) result.push_back(it.Current());
  return result;
}

std::string labelEntry(const TDF_Label& l) {
  if (l.IsNull()) return "";
  TCollection_AsciiString s;
  TDF_Tool::Entry(l, s);
  return std::string(s.ToCString());
}

std::string labelName(const TDF_Label& l) {
  if (l.IsNull()) return "";
  occ::handle<TDataStd_Name> attr;
  if (l.FindAttribute(TDataStd_Name::GetID(), attr)) {
    TCollection_AsciiString ascii(attr->Get());
    return std::string(ascii.ToCString());
  }
  return "";
}

std::string hstr(const occ::handle<TCollection_HAsciiString>& s) {
  if (s.IsNull()) return "";
  return std::string(s->ToCString());
}

void writeTrsf4x4(const gp_Trsf& trsf, double out[16]) {
  for (int r = 0; r < 3; ++r) {
    for (int c = 0; c < 4; ++c) {
      out[r * 4 + c] = trsf.Value(r + 1, c + 1);
    }
  }
  out[12] = 0.0;
  out[13] = 0.0;
  out[14] = 0.0;
  out[15] = 1.0;
}

gp_Vec faceOutwardNormalAt(const TopoDS_Face& face, double u, double v, bool mirrored_solid) {
  BRepAdaptor_Surface surf(face);
  gp_Pnt p;
  gp_Vec d1u, d1v;
  surf.D1(u, v, p, d1u, d1v);
  gp_Vec n = d1u.Crossed(d1v);
  double mag = n.Magnitude();
  if (mag <= 1e-12) return gp_Vec(0.0, 0.0, 0.0);
  n /= mag;
  bool flip = (face.Orientation() == TopAbs_REVERSED);
  if (mirrored_solid) flip = !flip;
  if (flip) n.Reverse();
  return n;
}

struct DocGuard {
  occ::handle<XCAFApp_Application> app;
  occ::handle<TDocStd_Document> doc;
  ~DocGuard() {
    if (!app.IsNull() && !doc.IsNull()) app->Close(doc);
  }
};

// Bounded STEP Part-21 fallback scanner for AP242 Edition 2 typed select lists
// SET_REPRESENTATION_ITEM((#...)) and LIST_REPRESENTATION_ITEM((#...)) inside
// ITEM_IDENTIFIED_REPRESENTATION_USAGE / GEOMETRIC_ITEM_SPECIFIC_USAGE records.
// OCCT 8.0.1's RWStepAP242_RWItemIdentifiedRepresentationUsage leaves these
// typed select lists null, dropping semantic datum-to-face associations on
// AP242e2 files such as NIST CTC 03.
std::unordered_map<int, std::vector<int>> parsePart21IiruSetItems(const char* path) {
  std::unordered_map<int, std::vector<int>> result;
  std::ifstream in(path, std::ios::binary | std::ios::ate);
  if (!in) return result;
  auto fsize = in.tellg();
  if (fsize <= 0 || static_cast<size_t>(fsize) > MAX_STEP_BYTES_V2) return result;
  std::string raw(static_cast<size_t>(fsize), '\0');
  in.seekg(0, std::ios::beg);
  if (!in.read(raw.data(), fsize)) return result;

  // Strip /* ... */ comments outside single-quoted STEP strings while flattening whitespace.
  std::string clean;
  clean.reserve(raw.size());
  bool inStr = false;
  for (size_t i = 0; i < raw.size(); ++i) {
    char c = raw[i];
    if (inStr) {
      clean.push_back(c);
      if (c == '\'') {
        if (i + 1 < raw.size() && raw[i + 1] == '\'') {
          clean.push_back(raw[++i]);
        } else {
          inStr = false;
        }
      }
      continue;
    }
    if (c == '\'') {
      inStr = true;
      clean.push_back(c);
    } else if (c == '/' && i + 1 < raw.size() && raw[i + 1] == '*') {
      i += 2;
      while (i + 1 < raw.size() && !(raw[i] == '*' && raw[i + 1] == '/')) ++i;
      ++i;
      clean.push_back(' ');
    } else if (c == '\r' || c == '\n' || c == '\t') {
      clean.push_back(' ');
    } else {
      clean.push_back(c);
    }
  }

  // Scan semicolon-delimited STEP statements.
  size_t pos = 0;
  while (pos < clean.size()) {
    size_t semi = pos;
    bool s = false;
    while (semi < clean.size()) {
      char c = clean[semi];
      if (s) {
        if (c == '\'') {
          if (semi + 1 < clean.size() && clean[semi + 1] == '\'') {
            semi += 2;
            continue;
          }
          s = false;
        }
      } else if (c == '\'') {
        s = true;
      } else if (c == ';') {
        break;
      }
      ++semi;
    }
    if (semi >= clean.size()) break;
    std::string stmt = clean.substr(pos, semi - pos);
    pos = semi + 1;

    // Quick prefilter: only inspect statements containing REPRESENTATION_ITEM.
    std::string upper = stmt;
    for (char& ch : upper) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    size_t setPos = upper.find("SET_REPRESENTATION_ITEM");
    if (setPos == std::string::npos) setPos = upper.find("LIST_REPRESENTATION_ITEM");
    if (setPos == std::string::npos) continue;

    bool isIiru = upper.find("ITEM_IDENTIFIED_REPRESENTATION_USAGE") != std::string::npos ||
                  upper.find("GEOMETRIC_ITEM_SPECIFIC_USAGE") != std::string::npos;
    if (!isIiru) continue;
    // Never accept graphical draughting presentation associations as semantic geometry.
    if (upper.find("DRAUGHTING_MODEL_ITEM_ASSOCIATION") != std::string::npos) continue;

    // Parse leading #<id>=
    size_t p = 0;
    while (p < upper.size() && upper[p] == ' ') ++p;
    if (p >= upper.size() || upper[p] != '#') continue;
    ++p;
    int usageId = 0;
    bool hasDigits = false;
    bool overflow = false;
    while (p < upper.size() && std::isdigit(static_cast<unsigned char>(upper[p]))) {
      if (usageId > 100000000) {
        overflow = true;
        break;
      }
      usageId = usageId * 10 + (upper[p] - '0');
      hasDigits = true;
      ++p;
    }
    if (!hasDigits || overflow) continue;

    // Extract balanced parenthesized payload following SET_REPRESENTATION_ITEM / LIST_REPRESENTATION_ITEM
    size_t lp = upper.find('(', setPos);
    if (lp == std::string::npos) continue;
    int depth = 0;
    size_t endp = lp;
    for (; endp < upper.size(); ++endp) {
      if (upper[endp] == '(') ++depth;
      else if (upper[endp] == ')') {
        --depth;
        if (depth == 0) break;
      }
    }
    if (depth != 0) continue;
    std::vector<int> ids;
    for (size_t k = lp; k < endp; ++k) {
      if (upper[k] == '#') {
        ++k;
        int itemId = 0;
        bool ok = false;
        bool itemOverflow = false;
        while (k < endp && std::isdigit(static_cast<unsigned char>(upper[k]))) {
          if (itemId > 100000000) {
            itemOverflow = true;
            break;
          }
          itemId = itemId * 10 + (upper[k] - '0');
          ok = true;
          ++k;
        }
        if (ok && !itemOverflow) ids.push_back(itemId);
      }
    }
    if (!ids.empty()) result[usageId] = std::move(ids);
  }
  return result;
}

struct PrototypeRec {
  uint32_t prototype_id = 0;
  std::string label_entry;
  std::string name;
  uint32_t solid_count = 0;
  uint32_t open_shell_count = 0;
};

struct AssemblyNodeRec {
  uint32_t node_id = 0;
  int32_t parent_node_id = -1;
  int32_t prototype_id = -1;
  uint8_t is_assembly = 0;
  std::string label_entry;
  std::string name;
  double local_transform[16] = {};
  double world_transform[16] = {};
  double determinant = 1.0;
  uint8_t is_mirrored = 0;
};

struct OccurrenceRec {
  uint32_t occurrence_id = 0;
  uint32_t prototype_id = 0;
  uint32_t node_id = 0;
  std::string assembly_path;
  std::string prototype_label;
  std::string prototype_name;
  std::string occurrence_name;
  double transform[16] = {};
  double determinant = 1.0;
  double scale = 1.0;
  uint8_t is_mirrored = 0;
  uint8_t brep_valid = 0;
  uint32_t closed_shells = 0;
  uint32_t open_shells = 0;
  double signed_volume_mm3 = 0.0;
  double volume_mm3 = 0.0;
  double area_mm2 = 0.0;
  double center_of_mass_mm[3] = {};
  double bounds_mm[6] = {};
  TopoDS_Shape located_solid;
};

struct LoopRec {
  uint8_t is_outer = 0;
  std::vector<uint32_t> edge_ids;
};

struct FaceRec {
  uint32_t face_id = 0;
  uint32_t occurrence_id = 0;
  uint32_t surface_kind = 10;
  uint8_t orientation = 0;
  uint8_t material_side = 0;
  double area_mm2 = 0.0;
  double centroid_mm[3] = {};
  double bounds_mm[6] = {};
  double u_min = 0.0, u_max = 0.0, v_min = 0.0, v_max = 0.0;
  uint8_t geom_tag = 0;
  // Plane
  double plane_origin[3] = {}, plane_normal[3] = {};
  // Cylinder
  double cyl_origin[3] = {}, cyl_dir[3] = {}, cyl_radius = 0.0;
  double cyl_u_start[3] = {}, cyl_u_mid[3] = {}, cyl_u_end[3] = {};
  // Cone
  double cone_apex[3] = {}, cone_origin[3] = {}, cone_dir[3] = {};
  double cone_semi_angle = 0.0, cone_ref_radius = 0.0;
  // Sphere
  double sphere_center[3] = {}, sphere_radius = 0.0;
  // Torus
  double torus_origin[3] = {}, torus_dir[3] = {};
  double torus_major = 0.0, torus_minor = 0.0;
  std::vector<LoopRec> loops;
  TopoDS_Face located_face;
};

struct EdgeRec {
  uint32_t edge_id = 0;
  uint32_t occurrence_id = 0;
  uint32_t curve_kind = 8;
  double length_mm = 0.0;
  double start_mm[3] = {}, mid_mm[3] = {}, end_mm[3] = {};
  std::vector<uint32_t> face_ids;
  uint8_t sense = 6;
  double dihedral_angle_rad = 0.0;
  uint8_t has_circle = 0;
  double circle_radius = 0.0;
  double circle_center[3] = {};
  double circle_normal[3] = {};
};

struct StepDatumDefRec {
  uint32_t step_entity_id = 0;
  std::string identification;
  std::string name;
  std::string description;
  std::vector<uint32_t> datum_feature_entity_ids;
  std::vector<uint32_t> usage_entity_ids;
  std::vector<uint32_t> item_entity_ids;
  std::string resolution_path;
  std::vector<uint32_t> resolved_face_ids;
  std::vector<uint32_t> resolved_occurrence_ids;
  uint8_t has_graphical_presentation = 0;
  uint8_t binding_status = 2;
};

struct StepDatumCompRec {
  uint32_t position = 0;
  uint32_t compartment_entity_id = 0;
  uint32_t datum_entity_id = 0;
  std::string datum_id;
  std::vector<uint32_t> modifiers;
};

struct StepDatumSystemRec {
  uint32_t step_entity_id = 0;
  std::string name;
  std::vector<StepDatumCompRec> compartments;
};

struct XdeDimRec {
  std::string label_entry;
  uint32_t dim_type = 0;
  std::string semantic_name;
  double value = 0.0;
  uint8_t has_range = 0;
  double lower_bound = 0.0, upper_bound = 0.0;
  uint8_t has_plus_minus = 0;
  double lower_tol = 0.0, upper_tol = 0.0;
  uint32_t qualifier = 0;
  std::vector<uint32_t> modifiers;
  std::vector<uint32_t> first_face_ids;
  std::vector<uint32_t> second_face_ids;
  uint8_t has_ref_shape_label = 0;
  uint8_t has_graphical_presentation = 0;
  uint8_t binding_status = 2;
};

struct XdeTolDatumRefRec {
  std::string datum_label_entry;
  std::string datum_name;
  int32_t position = 0;
  std::vector<uint32_t> modifiers;
  uint32_t modifier_with_value = 0;
  double modifier_value = 0.0;
  uint8_t is_datum_target = 0;
  std::vector<uint32_t> xcaf_ref_face_ids;
  uint8_t has_graphical_presentation = 0;
};

struct XdeTolRec {
  std::string label_entry;
  uint32_t tol_type = 0;
  uint32_t value_type = 0;
  double value = 0.0;
  uint32_t mat_req_modifier = 0;
  uint32_t zone_modifier = 0;
  double zone_modifier_value = 0.0;
  std::vector<uint32_t> modifiers;
  std::string semantic_name;
  std::vector<uint32_t> ref_face_ids;
  uint8_t has_ref_shape_label = 0;
  std::vector<XdeTolDatumRefRec> datum_refs;
  uint8_t has_graphical_presentation = 0;
  uint8_t binding_status = 2;
};

struct XdeDatumLabelRec {
  std::string label_entry;
  std::string name;
  std::string semantic_name;
  int32_t position = 0;
  std::vector<uint32_t> modifiers;
  uint8_t is_datum_target = 0;
  uint8_t reached_from_tolerance = 0;
  uint8_t reached_from_shape = 0;
  std::vector<uint32_t> xcaf_ref_face_ids;
  uint8_t has_graphical_presentation = 0;
};

void sortDedup(std::vector<uint32_t>& v) {
  std::sort(v.begin(), v.end());
  v.erase(std::unique(v.begin(), v.end()), v.end());
}

void mapShapeFaces(const TopoDS_Shape& shape,
                   const std::vector<FaceRec>& faces,
                   std::vector<uint32_t>& out_face_ids,
                   std::vector<uint32_t>* out_occ_ids = nullptr) {
  if (shape.IsNull()) return;
  for (TopExp_Explorer it(shape, TopAbs_FACE); it.More(); it.Next()) {
    const TopoDS_Shape& target = it.Current();
    bool exact = false;
    for (const auto& f : faces) {
      if (f.located_face.IsSame(target)) {
        out_face_ids.push_back(f.face_id);
        if (out_occ_ids) out_occ_ids->push_back(f.occurrence_id);
        exact = true;
      }
    }
    if (!exact) {
      for (const auto& f : faces) {
        if (f.located_face.TShape() == target.TShape()) {
          out_face_ids.push_back(f.face_id);
          if (out_occ_ids) out_occ_ids->push_back(f.occurrence_id);
        }
      }
    }
  }
}

void mapShapeLabels(const NCollection_Sequence<TDF_Label>& labels,
                    const std::vector<FaceRec>& faces,
                    std::vector<uint32_t>& out_face_ids) {
  for (int i = 1; i <= labels.Length(); ++i) {
    TopoDS_Shape sh;
    if (XCAFDoc_ShapeTool::GetShape(labels.Value(i), sh) && !sh.IsNull()) {
      mapShapeFaces(sh, faces, out_face_ids);
    }
  }
  sortDedup(out_face_ids);
}

void collectSimpleModifiers(
    const occ::handle<NCollection_HArray1<StepDimTol_DatumReferenceModifier>>& mods,
    std::vector<uint32_t>& out) {
  if (mods.IsNull()) return;
  for (int i = mods->Lower(); i <= mods->Upper(); ++i) {
    const StepDimTol_DatumReferenceModifier& m = mods->Value(i);
    if (m.CaseNumber() == 2 && !m.SimpleDatumReferenceModifierMember().IsNull()) {
      out.push_back(static_cast<uint32_t>(m.SimpleDatumReferenceModifierMember()->Value()));
    }
  }
}

} // namespace

extern "C" const char* hiram_step_compiler_flags() noexcept {
  return HIRAM_BRIDGE_FP_FLAGS;
}

extern "C" const char* hiram_step_occt_flags() noexcept {
  return HIRAM_OCCT_FP_FLAGS;
}

// Legacy analyze.v1 entry point: strictly preserved for 100% oracle & byte parity.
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
    Stream s("geometry");
    s.count(units);
    s.number(volume.Mass());
    s.number(area.Mass());
    s.point(box.CornerMin());
    s.point(box.CornerMax());
    s.count(static_cast<uint32_t>(solids.size()));
    for (const auto& solid : solids) {
      // Each located occurrence owns a separate adjacency graph.
      NCollection_IndexedMap<TopoDS_Shape> ids;
      auto faces = children(solid, TopAbs_FACE);
      s.count(static_cast<uint32_t>(faces.size()));
      for (const auto& raw : faces) {
        auto face = TopoDS::Face(raw);
        BRepAdaptor_Surface surface(face);
        s.count(surface.GetType());
        if (surface.GetType() == GeomAbs_Cylinder) s.number(surface.Cylinder().Radius());
        auto edges = children(face, TopAbs_EDGE);
        s.count(static_cast<uint32_t>(edges.size()));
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
          s.count(a - 1);
          s.count(b - 1);
          s.count(c - 1);
        }
      }
    }
    if (std::fclose(s.out.release())) return 1;
    return 0;
  } catch (...) {
    return 1;
  }
}

// Isolated analyze.v2 entry point: XDE STEPCAFControl_Reader, assembly DAG,
// exact first moments (center of mass), AP242 PMI association tracing, and AAG.
extern "C" int hiram_step_v2(const char* input_path, const char* output_path) noexcept {
  try {
    if (!input_path || !output_path || !input_path[0] || !output_path[0]) return 2;
    std::lock_guard<std::mutex> occt_lock(g_occt_mutex);

    DocGuard guard;
    guard.app = XCAFApp_Application::GetApplication();
    guard.app->NewDocument("BinXCAF", guard.doc);
    XCAFDoc_DocumentTool::SetLengthUnit(guard.doc, 1.0, UnitsMethods_LengthUnit_Millimeter);

    STEPCAFControl_Reader reader;
    reader.SetGDTMode(true);
    reader.SetNameMode(true);
    reader.SetPropsMode(true);
    reader.SetColorMode(false);
    reader.ChangeReader().SetSystemLengthUnit(1.0);

    if (reader.ReadFile(input_path) != IFSelect_RetDone) return 1;

    // Guard against OCCT 8.0.1 STEPControl_Reader::findUnits null dereference on
    // malformed CONVERSION_BASED_UNIT / GlobalUnitAssignedContext entities.
    auto pre_model = reader.Reader().StepModel();
    if (pre_model.IsNull() || pre_model->NbEntities() == 0) return 1;
    for (int i = 1; i <= pre_model->NbEntities(); ++i) {
      auto ent = pre_model->Value(i);
      if (ent.IsNull()) continue;
      if (auto cu = occ::down_cast<StepBasic_ConversionBasedUnit>(ent); !cu.IsNull()) {
        if (cu->ConversionFactor().IsNull()) return 1;
      }
      if (auto guac = occ::down_cast<StepRepr_GlobalUnitAssignedContext>(ent); !guac.IsNull()) {
        if (guac->Units().IsNull()) return 1;
        for (int u = 1; u <= guac->NbUnits(); ++u) {
          if (guac->UnitsValue(u).IsNull()) return 1;
        }
      }
    }

    NCollection_Sequence<TCollection_AsciiString> names, angles, solid_angles;
    reader.ChangeReader().FileUnits(names, angles, solid_angles);
    uint32_t units = 0;
    for (auto name : names) {
      name.LowerCase();
      uint32_t next = name == "millimetre" ? 1 : name == "metre" ? 2 : name == "inch" ? 3 : 0;
      if (!next || (units && next != units)) return 1;
      units = next;
    }
    if (!units) return 1;

    if (!reader.Transfer(guard.doc)) return 1;
    double scale_mm = 0.0;
    if (!XCAFDoc_DocumentTool::GetLengthUnit(guard.doc, scale_mm, UnitsMethods_LengthUnit_Millimeter) ||
        std::abs(scale_mm - 1.0) > 1e-9) {
      return 1;
    }

    auto shapeTool = XCAFDoc_DocumentTool::ShapeTool(guard.doc->Main());
    auto dimTolTool = XCAFDoc_DocumentTool::DimTolTool(guard.doc->Main());

    // -----------------------------------------------------------------------
    // 1. Assembly & Occurrence DAG Traversal (XCAFDoc_ShapeTool)
    // -----------------------------------------------------------------------
    std::vector<PrototypeRec> prototypes;
    std::map<std::string, uint32_t> protoByEntry;
    std::vector<AssemblyNodeRec> nodes;
    std::vector<OccurrenceRec> occurrences;
    uint32_t standalone_open_shells = 0;

    auto getOrAddProto = [&](const TDF_Label& protoLabel, const TopoDS_Shape& protoShape) -> uint32_t {
      std::string entry = labelEntry(protoLabel);
      auto it = protoByEntry.find(entry);
      if (it != protoByEntry.end()) return it->second;
      PrototypeRec rec;
      rec.prototype_id = static_cast<uint32_t>(prototypes.size());
      rec.label_entry = entry;
      rec.name = labelName(protoLabel);
      for (TopExp_Explorer sit(protoShape, TopAbs_SOLID); sit.More(); sit.Next()) {
        ++rec.solid_count;
      }
      for (TopExp_Explorer shit(protoShape, TopAbs_SHELL, TopAbs_SOLID); shit.More(); shit.Next()) {
        ++rec.open_shell_count;
      }
      protoByEntry[entry] = rec.prototype_id;
      prototypes.push_back(std::move(rec));
      return prototypes.back().prototype_id;
    };

    std::vector<std::string> ancestorStack;
    auto walkLabel = [&](auto&& self,
                         const TDF_Label& label,
                         int32_t parent_node_id,
                         const TopLoc_Location& accum_loc,
                         const std::string& path_prefix,
                         int depth) -> void {
      if (depth > MAX_ASSEMBLY_DEPTH) throw std::runtime_error("assembly_depth");
      std::string entry = labelEntry(label);
      if (std::find(ancestorStack.begin(), ancestorStack.end(), entry) != ancestorStack.end()) {
        throw std::runtime_error("assembly_cycle");
      }
      ancestorStack.push_back(entry);

      std::string cur_path = path_prefix.empty() ? entry : (path_prefix + "/" + entry);
      std::string cur_name = labelName(label);

      if (XCAFDoc_ShapeTool::IsReference(label)) {
        TopLoc_Location local_loc = XCAFDoc_ShapeTool::GetLocation(label);
        TopLoc_Location world_loc = accum_loc.Multiplied(local_loc);
        TDF_Label refLabel;
        if (XCAFDoc_ShapeTool::GetReferredShape(label, refLabel)) {
          if (XCAFDoc_ShapeTool::IsAssembly(refLabel)) {
            AssemblyNodeRec node;
            node.node_id = static_cast<uint32_t>(nodes.size());
            node.parent_node_id = parent_node_id;
            node.prototype_id = -1;
            node.is_assembly = 1;
            node.label_entry = entry;
            node.name = cur_name.empty() ? labelName(refLabel) : cur_name;
            writeTrsf4x4(local_loc.Transformation(), node.local_transform);
            writeTrsf4x4(world_loc.Transformation(), node.world_transform);
            node.determinant = world_loc.Transformation().VectorialPart().Determinant();
            node.is_mirrored = (node.determinant < 0.0 || world_loc.Transformation().IsNegative()) ? 1 : 0;
            uint32_t nid = node.node_id;
            nodes.push_back(std::move(node));

            NCollection_Sequence<TDF_Label> comps;
            XCAFDoc_ShapeTool::GetComponents(refLabel, comps, false);
            for (int i = 1; i <= comps.Length(); ++i) {
              self(self, comps.Value(i), static_cast<int32_t>(nid), world_loc, cur_path, depth + 1);
            }
          } else {
            TopoDS_Shape protoShape = XCAFDoc_ShapeTool::GetShape(refLabel);
            uint32_t pid = getOrAddProto(refLabel, protoShape);
            AssemblyNodeRec node;
            node.node_id = static_cast<uint32_t>(nodes.size());
            node.parent_node_id = parent_node_id;
            node.prototype_id = static_cast<int32_t>(pid);
            node.is_assembly = 0;
            node.label_entry = entry;
            node.name = cur_name.empty() ? labelName(refLabel) : cur_name;
            writeTrsf4x4(local_loc.Transformation(), node.local_transform);
            writeTrsf4x4(world_loc.Transformation(), node.world_transform);
            node.determinant = world_loc.Transformation().VectorialPart().Determinant();
            node.is_mirrored = (node.determinant < 0.0 || world_loc.Transformation().IsNegative()) ? 1 : 0;
            uint32_t nid = node.node_id;
            nodes.push_back(std::move(node));

            for (TopExp_Explorer shit(protoShape, TopAbs_SHELL, TopAbs_SOLID); shit.More(); shit.Next()) {
              ++standalone_open_shells;
            }
            for (TopExp_Explorer sit(protoShape, TopAbs_SOLID); sit.More(); sit.Next()) {
              if (occurrences.size() >= MAX_OCCURRENCES) throw std::runtime_error("too_many_occurrences");
              TopoDS_Shape located = sit.Current().Moved(world_loc);
              OccurrenceRec occ;
              occ.occurrence_id = static_cast<uint32_t>(occurrences.size());
              occ.prototype_id = pid;
              occ.node_id = nid;
              occ.assembly_path = cur_path;
              occ.prototype_label = labelEntry(refLabel);
              occ.prototype_name = labelName(refLabel);
              occ.occurrence_name = cur_name;
              gp_Trsf tr = located.Location().Transformation();
              writeTrsf4x4(tr, occ.transform);
              occ.determinant = tr.VectorialPart().Determinant();
              occ.scale = tr.ScaleFactor();
              occ.is_mirrored = (occ.determinant < 0.0 || tr.IsNegative()) ? 1 : 0;
              occ.located_solid = located;
              occurrences.push_back(std::move(occ));
            }
          }
        }
      } else if (XCAFDoc_ShapeTool::IsAssembly(label)) {
        TopLoc_Location local_loc = XCAFDoc_ShapeTool::GetLocation(label);
        TopLoc_Location world_loc = accum_loc.Multiplied(local_loc);
        AssemblyNodeRec node;
        node.node_id = static_cast<uint32_t>(nodes.size());
        node.parent_node_id = parent_node_id;
        node.prototype_id = -1;
        node.is_assembly = 1;
        node.label_entry = entry;
        node.name = cur_name;
        writeTrsf4x4(local_loc.Transformation(), node.local_transform);
        writeTrsf4x4(world_loc.Transformation(), node.world_transform);
        node.determinant = world_loc.Transformation().VectorialPart().Determinant();
        node.is_mirrored = (node.determinant < 0.0 || world_loc.Transformation().IsNegative()) ? 1 : 0;
        uint32_t nid = node.node_id;
        nodes.push_back(std::move(node));

        NCollection_Sequence<TDF_Label> comps;
        XCAFDoc_ShapeTool::GetComponents(label, comps, false);
        for (int i = 1; i <= comps.Length(); ++i) {
          self(self, comps.Value(i), static_cast<int32_t>(nid), world_loc, cur_path, depth + 1);
        }
      } else {
        TopoDS_Shape protoShape = XCAFDoc_ShapeTool::GetShape(label);
        if (!protoShape.IsNull()) {
          uint32_t pid = getOrAddProto(label, protoShape);
          TopLoc_Location local_loc = protoShape.Location();
          TopLoc_Location world_loc = accum_loc.Multiplied(local_loc);
          AssemblyNodeRec node;
          node.node_id = static_cast<uint32_t>(nodes.size());
          node.parent_node_id = parent_node_id;
          node.prototype_id = static_cast<int32_t>(pid);
          node.is_assembly = 0;
          node.label_entry = entry;
          node.name = cur_name;
          writeTrsf4x4(local_loc.Transformation(), node.local_transform);
          writeTrsf4x4(world_loc.Transformation(), node.world_transform);
          node.determinant = world_loc.Transformation().VectorialPart().Determinant();
          node.is_mirrored = (node.determinant < 0.0 || world_loc.Transformation().IsNegative()) ? 1 : 0;
          uint32_t nid = node.node_id;
          nodes.push_back(std::move(node));

          for (TopExp_Explorer shit(protoShape, TopAbs_SHELL, TopAbs_SOLID); shit.More(); shit.Next()) {
            ++standalone_open_shells;
          }
          for (TopExp_Explorer sit(protoShape, TopAbs_SOLID); sit.More(); sit.Next()) {
            if (occurrences.size() >= MAX_OCCURRENCES) throw std::runtime_error("too_many_occurrences");
            TopoDS_Shape located = accum_loc.IsIdentity() ? sit.Current() : sit.Current().Moved(accum_loc);
            OccurrenceRec occ;
            occ.occurrence_id = static_cast<uint32_t>(occurrences.size());
            occ.prototype_id = pid;
            occ.node_id = nid;
            occ.assembly_path = cur_path;
            occ.prototype_label = entry;
            occ.prototype_name = cur_name;
            occ.occurrence_name = cur_name;
            gp_Trsf tr = located.Location().Transformation();
            writeTrsf4x4(tr, occ.transform);
            occ.determinant = tr.VectorialPart().Determinant();
            occ.scale = tr.ScaleFactor();
            occ.is_mirrored = (occ.determinant < 0.0 || tr.IsNegative()) ? 1 : 0;
            occ.located_solid = located;
            occurrences.push_back(std::move(occ));
          }
        }
      }

      ancestorStack.pop_back();
    };

    NCollection_Sequence<TDF_Label> freeShapes;
    shapeTool->GetFreeShapes(freeShapes);
    for (int i = 1; i <= freeShapes.Length(); ++i) {
      walkLabel(walkLabel, freeShapes.Value(i), -1, TopLoc_Location(), "", 0);
    }
    if (occurrences.empty()) return 1;

    // -----------------------------------------------------------------------
    // 2. First Moments (Volume, Area, Center of Mass) & Bounds per Occurrence
    // -----------------------------------------------------------------------
    Bnd_Box totalBox;
    double total_volume_mm3 = 0.0;
    double total_area_mm2 = 0.0;
    double total_moment[3] = {0.0, 0.0, 0.0};
    for (auto& occ : occurrences) {
      occ.brep_valid = BRepCheck_Analyzer(occ.located_solid).IsValid() ? 1 : 0;
      for (TopExp_Explorer shit(occ.located_solid, TopAbs_SHELL); shit.More(); shit.Next()) {
        TopoDS_Shell sh = TopoDS::Shell(shit.Current());
        if (sh.Closed()) ++occ.closed_shells;
        else ++occ.open_shells;
      }
      Bnd_Box sbox;
      BRepBndLib::AddOptimal(occ.located_solid, sbox, false, false);
      BRepBndLib::AddOptimal(occ.located_solid, totalBox, false, false);
      if (!sbox.IsVoid()) {
        gp_Pnt lo = sbox.CornerMin(), hi = sbox.CornerMax();
        occ.bounds_mm[0] = lo.X(); occ.bounds_mm[1] = lo.Y(); occ.bounds_mm[2] = lo.Z();
        occ.bounds_mm[3] = hi.X(); occ.bounds_mm[4] = hi.Y(); occ.bounds_mm[5] = hi.Z();
      }
      GProp_GProps vp, ap;
      BRepGProp::VolumeProperties(occ.located_solid, vp, true, false, false);
      BRepGProp::SurfaceProperties(occ.located_solid, ap);
      occ.signed_volume_mm3 = vp.Mass();
      // For reflected occurrences (det < 0), OCCT's signed volume integral is negative;
      // use positive magnitude for mass/moment accumulation when explicitly mirrored.
      occ.volume_mm3 = (occ.is_mirrored && vp.Mass() < 0.0) ? std::abs(vp.Mass()) : vp.Mass();
      occ.area_mm2 = ap.Mass();
      gp_Pnt com = vp.CentreOfMass();
      occ.center_of_mass_mm[0] = com.X();
      occ.center_of_mass_mm[1] = com.Y();
      occ.center_of_mass_mm[2] = com.Z();
      total_volume_mm3 += occ.volume_mm3;
      total_area_mm2 += occ.area_mm2;
      total_moment[0] += occ.volume_mm3 * com.X();
      total_moment[1] += occ.volume_mm3 * com.Y();
      total_moment[2] += occ.volume_mm3 * com.Z();
    }
    if (!(total_volume_mm3 > 0.0 && total_area_mm2 > 0.0) || totalBox.IsVoid()) {
      return 1;
    }
    double total_centroid_mm[3] = {
      total_moment[0] / total_volume_mm3,
      total_moment[1] / total_volume_mm3,
      total_moment[2] / total_volume_mm3,
    };

    // -----------------------------------------------------------------------
    // 3. Attributed Adjacency Graph (AAG) per Solid Occurrence
    // -----------------------------------------------------------------------
    std::vector<FaceRec> faces;
    std::vector<EdgeRec> edges;

    for (const auto& occ : occurrences) {
      bool mirrored = occ.is_mirrored != 0;
      uint32_t occEdgeBase = static_cast<uint32_t>(edges.size());
      NCollection_IndexedMap<TopoDS_Shape> occEdgeMap;
      std::vector<std::vector<std::pair<uint32_t, TopoDS_Edge>>> edgeOwners;

      // Pass 1: enumerate faces and collect unique non-degenerated edges in this occurrence.
      for (TopExp_Explorer fit(occ.located_solid, TopAbs_FACE); fit.More(); fit.Next()) {
        TopoDS_Face face = TopoDS::Face(fit.Current());
        FaceRec frec;
        frec.face_id = static_cast<uint32_t>(faces.size());
        frec.occurrence_id = occ.occurrence_id;
        frec.located_face = face;
        frec.orientation = (face.Orientation() == TopAbs_REVERSED) ? 1 : 0;

        BRepAdaptor_Surface surf(face);
        frec.surface_kind = static_cast<uint32_t>(surf.GetType());
        frec.u_min = surf.FirstUParameter();
        frec.u_max = surf.LastUParameter();
        frec.v_min = surf.FirstVParameter();
        frec.v_max = surf.LastVParameter();

        GProp_GProps fp;
        BRepGProp::SurfaceProperties(face, fp);
        frec.area_mm2 = fp.Mass();
        gp_Pnt fc = fp.CentreOfMass();
        frec.centroid_mm[0] = fc.X();
        frec.centroid_mm[1] = fc.Y();
        frec.centroid_mm[2] = fc.Z();

        Bnd_Box fbox;
        BRepBndLib::AddOptimal(face, fbox, false, false);
        if (!fbox.IsVoid()) {
          gp_Pnt lo = fbox.CornerMin(), hi = fbox.CornerMax();
          frec.bounds_mm[0] = lo.X(); frec.bounds_mm[1] = lo.Y(); frec.bounds_mm[2] = lo.Z();
          frec.bounds_mm[3] = hi.X(); frec.bounds_mm[4] = hi.Y(); frec.bounds_mm[5] = hi.Z();
        }

        double u_mid = 0.5 * (frec.u_min + frec.u_max);
        double v_mid = 0.5 * (frec.v_min + frec.v_max);

        switch (surf.GetType()) {
          case GeomAbs_Plane: {
            frec.geom_tag = 1;
            frec.material_side = 0;
            gp_Pln pln = surf.Plane();
            gp_Pnt orig = pln.Location();
            frec.plane_origin[0] = orig.X();
            frec.plane_origin[1] = orig.Y();
            frec.plane_origin[2] = orig.Z();
            gp_Vec n = faceOutwardNormalAt(face, u_mid, v_mid, mirrored);
            if (n.Magnitude() <= 0.5) {
              gp_Dir d = pln.Axis().Direction();
              n = gp_Vec(d.X(), d.Y(), d.Z());
              if (frec.orientation == 1) n.Reverse();
              if (mirrored) n.Reverse();
            }
            frec.plane_normal[0] = n.X();
            frec.plane_normal[1] = n.Y();
            frec.plane_normal[2] = n.Z();
            break;
          }
          case GeomAbs_Cylinder: {
            frec.geom_tag = 2;
            gp_Cylinder cyl = surf.Cylinder();
            gp_Pnt orig = cyl.Location();
            gp_Dir dir = cyl.Axis().Direction();
            frec.cyl_origin[0] = orig.X();
            frec.cyl_origin[1] = orig.Y();
            frec.cyl_origin[2] = orig.Z();
            frec.cyl_dir[0] = dir.X();
            frec.cyl_dir[1] = dir.Y();
            frec.cyl_dir[2] = dir.Z();
            frec.cyl_radius = cyl.Radius();

            gp_Pnt p0 = surf.Value(frec.u_min, v_mid);
            gp_Pnt pm = surf.Value(u_mid, v_mid);
            gp_Pnt p1 = surf.Value(frec.u_max, v_mid);
            frec.cyl_u_start[0] = p0.X(); frec.cyl_u_start[1] = p0.Y(); frec.cyl_u_start[2] = p0.Z();
            frec.cyl_u_mid[0] = pm.X();   frec.cyl_u_mid[1] = pm.Y();   frec.cyl_u_mid[2] = pm.Z();
            frec.cyl_u_end[0] = p1.X();   frec.cyl_u_end[1] = p1.Y();   frec.cyl_u_end[2] = p1.Z();

            gp_Vec n = faceOutwardNormalAt(face, u_mid, v_mid, mirrored);
            gp_Vec rel(orig, pm);
            gp_Vec ax(dir.X(), dir.Y(), dir.Z());
            gp_Vec rad = rel - ax * rel.Dot(ax);
            double dot = n.Dot(rad);
            frec.material_side = (dot < -1e-9) ? 1 : (dot > 1e-9 ? 2 : 3);
            break;
          }
          case GeomAbs_Cone: {
            frec.geom_tag = 3;
            gp_Cone cone = surf.Cone();
            gp_Pnt apex = cone.Apex();
            gp_Pnt orig = cone.Location();
            gp_Dir dir = cone.Axis().Direction();
            frec.cone_apex[0] = apex.X(); frec.cone_apex[1] = apex.Y(); frec.cone_apex[2] = apex.Z();
            frec.cone_origin[0] = orig.X(); frec.cone_origin[1] = orig.Y(); frec.cone_origin[2] = orig.Z();
            frec.cone_dir[0] = dir.X(); frec.cone_dir[1] = dir.Y(); frec.cone_dir[2] = dir.Z();
            frec.cone_semi_angle = cone.SemiAngle();
            frec.cone_ref_radius = cone.RefRadius();

            gp_Pnt pm = surf.Value(u_mid, v_mid);
            gp_Vec n = faceOutwardNormalAt(face, u_mid, v_mid, mirrored);
            gp_Vec rel(orig, pm);
            gp_Vec ax(dir.X(), dir.Y(), dir.Z());
            gp_Vec rad = rel - ax * rel.Dot(ax);
            double dot = n.Dot(rad);
            frec.material_side = (dot < -1e-9) ? 1 : (dot > 1e-9 ? 2 : 3);
            break;
          }
          case GeomAbs_Sphere: {
            frec.geom_tag = 4;
            gp_Sphere sph = surf.Sphere();
            gp_Pnt c = sph.Location();
            frec.sphere_center[0] = c.X(); frec.sphere_center[1] = c.Y(); frec.sphere_center[2] = c.Z();
            frec.sphere_radius = sph.Radius();
            gp_Pnt pm = surf.Value(u_mid, v_mid);
            gp_Vec n = faceOutwardNormalAt(face, u_mid, v_mid, mirrored);
            gp_Vec rad(c, pm);
            double dot = n.Dot(rad);
            frec.material_side = (dot < -1e-9) ? 1 : (dot > 1e-9 ? 2 : 3);
            break;
          }
          case GeomAbs_Torus: {
            frec.geom_tag = 5;
            gp_Torus tor = surf.Torus();
            gp_Pnt orig = tor.Location();
            gp_Dir dir = tor.Axis().Direction();
            frec.torus_origin[0] = orig.X(); frec.torus_origin[1] = orig.Y(); frec.torus_origin[2] = orig.Z();
            frec.torus_dir[0] = dir.X(); frec.torus_dir[1] = dir.Y(); frec.torus_dir[2] = dir.Z();
            frec.torus_major = tor.MajorRadius();
            frec.torus_minor = tor.MinorRadius();
            frec.material_side = 3;
            break;
          }
          default:
            frec.geom_tag = 0;
            frec.material_side = 3;
            break;
        }

        // Wire loops: outer vs inner
        TopoDS_Wire outerWire = BRepTools::OuterWire(face);
        for (TopExp_Explorer wit(face, TopAbs_WIRE); wit.More(); wit.Next()) {
          LoopRec loop;
          loop.is_outer = (!outerWire.IsNull() && wit.Current().IsSame(outerWire)) ? 1 : 0;
          for (TopExp_Explorer eit(wit.Current(), TopAbs_EDGE); eit.More(); eit.Next()) {
            TopoDS_Edge e = TopoDS::Edge(eit.Current());
            if (BRep_Tool::Degenerated(e)) continue;
            int localIdx = occEdgeMap.Add(e.Oriented(TopAbs_FORWARD));
            if (static_cast<size_t>(localIdx) > edgeOwners.size()) {
              edgeOwners.resize(static_cast<size_t>(localIdx));
            }
            uint32_t globalEid = occEdgeBase + static_cast<uint32_t>(localIdx - 1);
            loop.edge_ids.push_back(globalEid);
            edgeOwners[static_cast<size_t>(localIdx - 1)].push_back({frec.face_id, e});
          }
          frec.loops.push_back(std::move(loop));
        }
        faces.push_back(std::move(frec));
      }

      // Pass 2: compute edge attributes and signed dihedral angles for this occurrence.
      for (int idx = 1; idx <= occEdgeMap.Extent(); ++idx) {
        const auto& owners = edgeOwners[static_cast<size_t>(idx - 1)];
        TopoDS_Edge baseEdge = TopoDS::Edge(occEdgeMap.FindKey(idx));
        EdgeRec erec;
        erec.edge_id = occEdgeBase + static_cast<uint32_t>(idx - 1);
        erec.occurrence_id = occ.occurrence_id;

        BRepAdaptor_Curve curve(baseEdge);
        erec.curve_kind = static_cast<uint32_t>(curve.GetType());
        GProp_GProps lp;
        BRepGProp::LinearProperties(baseEdge, lp);
        erec.length_mm = lp.Mass();

        double cf = curve.FirstParameter(), cl = curve.LastParameter();
        double cm = 0.5 * (cf + cl);
        gp_Pnt ps = curve.Value(cf), pm = curve.Value(cm), pe = curve.Value(cl);
        erec.start_mm[0] = ps.X(); erec.start_mm[1] = ps.Y(); erec.start_mm[2] = ps.Z();
        erec.mid_mm[0] = pm.X();   erec.mid_mm[1] = pm.Y();   erec.mid_mm[2] = pm.Z();
        erec.end_mm[0] = pe.X();   erec.end_mm[1] = pe.Y();   erec.end_mm[2] = pe.Z();

        if (curve.GetType() == GeomAbs_Circle) {
          gp_Circ circ = curve.Circle();
          erec.has_circle = 1;
          erec.circle_radius = circ.Radius();
          gp_Pnt cc = circ.Location();
          gp_Dir cn = circ.Axis().Direction();
          erec.circle_center[0] = cc.X(); erec.circle_center[1] = cc.Y(); erec.circle_center[2] = cc.Z();
          erec.circle_normal[0] = cn.X(); erec.circle_normal[1] = cn.Y(); erec.circle_normal[2] = cn.Z();
        }

        // Group edge occurrences by distinct face ID.
        std::map<uint32_t, TopoDS_Edge> distinctFaces;
        for (const auto& [fid, orientedEdge] : owners) {
          distinctFaces.emplace(fid, orientedEdge);
        }
        for (const auto& [fid, _] : distinctFaces) {
          erec.face_ids.push_back(fid);
        }

        if (distinctFaces.size() == 1) {
          erec.sense = (owners.size() >= 2) ? 3 : 4; // 3=seam, 4=boundary
          erec.dihedral_angle_rad = 0.0;
        } else if (distinctFaces.size() > 2) {
          erec.sense = 5; // non_manifold
          erec.dihedral_angle_rad = 0.0;
        } else {
          auto it = distinctFaces.begin();
          uint32_t f1 = it->first;
          TopoDS_Edge e1 = it->second;
          ++it;
          uint32_t f2 = it->first;
          TopoDS_Edge e2 = it->second;

          double a1 = 0.0, b1 = 0.0, a2 = 0.0, b2 = 0.0;
          auto pc1 = BRep_Tool::CurveOnSurface(e1, faces[f1].located_face, a1, b1);
          auto pc2 = BRep_Tool::CurveOnSurface(e2, faces[f2].located_face, a2, b2);

          BRepAdaptor_Curve c1(e1);
          double tc = 0.5 * (c1.FirstParameter() + c1.LastParameter());
          gp_Pnt cp;
          gp_Vec tang;
          c1.D1(tc, cp, tang);
          if (e1.Orientation() == TopAbs_REVERSED) tang.Reverse();
          if (mirrored) tang.Reverse();
          double tmag = tang.Magnitude();

          if (!pc1.IsNull() && !pc2.IsNull() && tmag > 1e-12) {
            tang /= tmag;
            gp_Pnt2d uv1 = pc1->Value(0.5 * (a1 + b1));
            gp_Pnt2d uv2 = pc2->Value(0.5 * (a2 + b2));
            gp_Vec n1 = faceOutwardNormalAt(faces[f1].located_face, uv1.X(), uv1.Y(), mirrored);
            gp_Vec n2 = faceOutwardNormalAt(faces[f2].located_face, uv2.X(), uv2.Y(), mirrored);
            if (n1.Magnitude() > 0.5 && n2.Magnitude() > 0.5) {
              double s_val = n1.Crossed(n2).Dot(tang);
              double c_val = n1.Dot(n2);
              double ang = std::atan2(s_val, c_val);
              erec.dihedral_angle_rad = ang;
              if (std::abs(ang) <= SMOOTH_ANGLE_RAD) erec.sense = 0; // smooth
              else if (ang > SMOOTH_ANGLE_RAD) erec.sense = 1;       // convex
              else erec.sense = 2;                                   // concave
            } else {
              erec.sense = 6; // unknown
            }
          } else {
            erec.sense = 6; // unknown
          }
        }
        edges.push_back(std::move(erec));
      }
    }

    // -----------------------------------------------------------------------
    // 4. XDE AP242 PMI & STEP Transfer Association Tracing
    // -----------------------------------------------------------------------
    NCollection_Sequence<TDF_Label> dimLabels, tolLabels, datumLabels;
    dimTolTool->GetDimensionLabels(dimLabels);
    dimTolTool->GetGeomToleranceLabels(tolLabels);
    dimTolTool->GetDatumLabels(datumLabels);

    NCollection_Map<TDF_Label> datumsFromTolMap, datumsFromShapeMap;
    for (int i = 1; i <= tolLabels.Length(); ++i) {
      NCollection_Sequence<TDF_Label> refs;
      XCAFDoc_DimTolTool::GetDatumOfTolerLabels(tolLabels.Value(i), refs);
      for (int j = 1; j <= refs.Length(); ++j) datumsFromTolMap.Add(refs.Value(j));
    }
    for (TDF_ChildIterator it(guard.doc->Main(), true); it.More(); it.Next()) {
      if (!XCAFDoc_ShapeTool::IsShape(it.Value())) continue;
      NCollection_Sequence<TDF_Label> refs;
      dimTolTool->GetRefDatumLabel(it.Value(), refs);
      for (int j = 1; j <= refs.Length(); ++j) datumsFromShapeMap.Add(refs.Value(j));
    }

    uint32_t xcaf_datums_from_tolerances = 0;
    uint32_t xcaf_datums_from_shapes = 0;
    for (int i = 1; i <= datumLabels.Length(); ++i) {
      if (datumsFromTolMap.Contains(datumLabels.Value(i))) ++xcaf_datums_from_tolerances;
      if (datumsFromShapeMap.Contains(datumLabels.Value(i))) ++xcaf_datums_from_shapes;
    }

    // Build STEP entity index and AP242e2 Part-21 SET_REPRESENTATION_ITEM fallback map.
    auto ws = reader.Reader().WS();
    auto tr = ws->TransferReader();
    auto tp = tr->TransientProcess();
    auto model = reader.Reader().StepModel();
    const Interface_Graph& graph = tp->Graph();

    std::unordered_map<int, occ::handle<Standard_Transient>> byStepId;
    for (int i = 1; i <= model->NbEntities(); ++i) {
      auto ent = model->Value(i);
      int sid = model->IdentLabel(ent);
      if (sid > 0) byStepId[sid] = ent;
    }
    auto p21Sets = parsePart21IiruSetItems(input_path);

    // Helper: extract semantic representation items from a non-draughting IIRU/GISU.
    auto collectIiruFaces = [&](const occ::handle<StepAP242_ItemIdentifiedRepresentationUsage>& iiru,
                                std::vector<uint32_t>& usageIds,
                                std::vector<uint32_t>& itemIds,
                                std::vector<uint32_t>& outFaces,
                                std::vector<uint32_t>& outOccs) -> bool {
      if (iiru.IsNull()) return false;
      // NEVER follow graphical PMI presentation associations into B-Rep faces.
      if (iiru->IsKind(STANDARD_TYPE(StepAP242_DraughtingModelItemAssociation))) return false;
      int uid = model->IdentLabel(iiru);
      bool resolvedAny = false;
      bool sawNullItem = false;
      for (int k = 1; k <= iiru->NbIdentifiedItem(); ++k) {
        auto item = iiru->IdentifiedItemValue(k);
        if (item.IsNull()) {
          sawNullItem = true;
          continue;
        }
        int iid = model->IdentLabel(item);
        TopoDS_Shape sh = TransferBRep::ShapeResult(tp, item);
        size_t before = outFaces.size();
        mapShapeFaces(sh, faces, outFaces, &outOccs);
        if (outFaces.size() > before) {
          resolvedAny = true;
          if (uid > 0) usageIds.push_back(static_cast<uint32_t>(uid));
          if (iid > 0) itemIds.push_back(static_cast<uint32_t>(iid));
        }
      }
      // Fallback for AP242 Edition 2 SET_REPRESENTATION_ITEM / LIST_REPRESENTATION_ITEM.
      if ((sawNullItem || iiru->NbIdentifiedItem() == 0) && uid > 0) {
        auto pit = p21Sets.find(uid);
        if (pit != p21Sets.end()) {
          for (int iid : pit->second) {
            auto eit = byStepId.find(iid);
            if (eit == byStepId.end()) continue;
            auto repItem = occ::down_cast<StepRepr_RepresentationItem>(eit->second);
            if (repItem.IsNull()) continue;
            TopoDS_Shape sh = TransferBRep::ShapeResult(tp, repItem);
            size_t before = outFaces.size();
            mapShapeFaces(sh, faces, outFaces, &outOccs);
            if (outFaces.size() > before) {
              resolvedAny = true;
              usageIds.push_back(static_cast<uint32_t>(uid));
              itemIds.push_back(static_cast<uint32_t>(iid));
            }
          }
        }
      }
      return resolvedAny;
    };

    // 4a. Trace every STEP Datum entity (both DatumFeature->IIRU and direct Datum->GISU/IIRU).
    std::vector<StepDatumDefRec> stepDatums;
    std::vector<StepDatumSystemRec> stepDatumSystems;

    for (int i = 1; i <= model->NbEntities(); ++i) {
      auto ent = model->Value(i);
      if (auto dat = occ::down_cast<StepDimTol_Datum>(ent); !dat.IsNull()) {
        StepDatumDefRec rec;
        int dsid = model->IdentLabel(dat);
        rec.step_entity_id = dsid > 0 ? static_cast<uint32_t>(dsid) : 0;
        rec.identification = hstr(dat->Identification());
        rec.name = hstr(dat->Name());
        rec.description = hstr(dat->Description());

        bool viaDirect = false;
        bool viaFeature = false;

        for (Interface_EntityIterator it = graph.Sharings(dat); it.More(); it.Next()) {
          auto sh = it.Value();
          if (sh->IsKind(STANDARD_TYPE(StepAP242_DraughtingModelItemAssociation))) {
            rec.has_graphical_presentation = 1;
            continue;
          }
          if (auto iiru = occ::down_cast<StepAP242_ItemIdentifiedRepresentationUsage>(sh); !iiru.IsNull()) {
            if (collectIiruFaces(iiru, rec.usage_entity_ids, rec.item_entity_ids,
                                 rec.resolved_face_ids, rec.resolved_occurrence_ids)) {
              viaDirect = true;
            }
          }
          if (auto sar = occ::down_cast<StepRepr_ShapeAspectRelationship>(sh);
              !sar.IsNull() && !sar->RelatingShapeAspect().IsNull()) {
            auto df = sar->RelatingShapeAspect();
            int dfid = model->IdentLabel(df);
            if (dfid > 0) rec.datum_feature_entity_ids.push_back(static_cast<uint32_t>(dfid));
            for (Interface_EntityIterator it2 = graph.Sharings(df); it2.More(); it2.Next()) {
              auto sh2 = it2.Value();
              if (sh2->IsKind(STANDARD_TYPE(StepAP242_DraughtingModelItemAssociation))) {
                rec.has_graphical_presentation = 1;
                continue;
              }
              if (auto iiru2 = occ::down_cast<StepAP242_ItemIdentifiedRepresentationUsage>(sh2); !iiru2.IsNull()) {
                if (collectIiruFaces(iiru2, rec.usage_entity_ids, rec.item_entity_ids,
                                     rec.resolved_face_ids, rec.resolved_occurrence_ids)) {
                  viaFeature = true;
                }
              }
            }
          }
        }

        sortDedup(rec.datum_feature_entity_ids);
        sortDedup(rec.usage_entity_ids);
        sortDedup(rec.item_entity_ids);
        sortDedup(rec.resolved_face_ids);
        sortDedup(rec.resolved_occurrence_ids);

        if (!rec.resolved_face_ids.empty()) {
          rec.binding_status = 0; // semantic
          if (viaDirect && viaFeature) rec.resolution_path = "step_datum_both";
          else if (viaDirect) rec.resolution_path = "step_datum_direct_iiru";
          else rec.resolution_path = "step_datum_feature_iiru";
        } else if (rec.has_graphical_presentation) {
          rec.binding_status = 1; // graphical_only
          rec.resolution_path = "graphical_only";
        } else {
          rec.binding_status = 2; // unresolved
          rec.resolution_path = "unresolved";
        }
        stepDatums.push_back(std::move(rec));
      } else if (auto dsys = occ::down_cast<StepDimTol_DatumSystem>(ent); !dsys.IsNull()) {
        StepDatumSystemRec srec;
        int ssid = model->IdentLabel(dsys);
        srec.step_entity_id = ssid > 0 ? static_cast<uint32_t>(ssid) : 0;
        srec.name = hstr(dsys->Name());
        auto comps = dsys->Constituents();
        if (!comps.IsNull()) {
          uint32_t pos = 0;
          for (int k = comps->Lower(); k <= comps->Upper(); ++k) {
            ++pos;
            auto drc = comps->Value(k);
            if (drc.IsNull()) continue;
            StepDatumCompRec crec;
            crec.position = pos;
            int cid = model->IdentLabel(drc);
            crec.compartment_entity_id = cid > 0 ? static_cast<uint32_t>(cid) : 0;
            collectSimpleModifiers(drc->Modifiers(), crec.modifiers);
            auto base = drc->Base();
            if (auto d = base.Datum(); !d.IsNull()) {
              int did = model->IdentLabel(d);
              crec.datum_entity_id = did > 0 ? static_cast<uint32_t>(did) : 0;
              crec.datum_id = hstr(d->Identification());
            } else if (auto cd = base.CommonDatumList(); !cd.IsNull()) {
              std::string joined;
              for (int m = cd->Lower(); m <= cd->Upper(); ++m) {
                auto dre = cd->Value(m);
                if (!dre.IsNull() && !dre->Base().Datum().IsNull()) {
                  if (!joined.empty()) joined.push_back('-');
                  joined += hstr(dre->Base().Datum()->Identification());
                }
              }
              crec.datum_id = joined;
            }
            srec.compartments.push_back(std::move(crec));
          }
        }
        stepDatumSystems.push_back(std::move(srec));
      }
    }

    std::sort(stepDatums.begin(), stepDatums.end(), [](const auto& a, const auto& b) {
      return std::tie(a.identification, a.step_entity_id) < std::tie(b.identification, b.step_entity_id);
    });
    std::sort(stepDatumSystems.begin(), stepDatumSystems.end(), [](const auto& a, const auto& b) {
      return a.step_entity_id < b.step_entity_id;
    });

    // 4b. XCAF Dimensions
    std::vector<XdeDimRec> xdeDims;
    for (int i = 1; i <= dimLabels.Length(); ++i) {
      TDF_Label dl = dimLabels.Value(i);
      XdeDimRec rec;
      rec.label_entry = labelEntry(dl);
      NCollection_Sequence<TDF_Label> first, second;
      XCAFDoc_DimTolTool::GetRefShapeLabel(dl, first, second);
      rec.has_ref_shape_label = (!first.IsEmpty() || !second.IsEmpty()) ? 1 : 0;
      mapShapeLabels(first, faces, rec.first_face_ids);
      mapShapeLabels(second, faces, rec.second_face_ids);

      occ::handle<XCAFDoc_Dimension> dimAttr;
      if (dl.FindAttribute(XCAFDoc_Dimension::GetID(), dimAttr)) {
        auto obj = dimAttr->GetObject();
        if (!obj.IsNull()) {
          rec.dim_type = static_cast<uint32_t>(obj->GetType());
          rec.semantic_name = hstr(obj->GetSemanticName());
          double val = obj->GetValue();
          rec.value = std::isfinite(val) ? val : 0.0;
          rec.has_range = obj->IsDimWithRange() ? 1 : 0;
          if (rec.has_range) {
            rec.lower_bound = obj->GetLowerBound();
            rec.upper_bound = obj->GetUpperBound();
          }
          rec.has_plus_minus = obj->IsDimWithPlusMinusTolerance() ? 1 : 0;
          if (rec.has_plus_minus) {
            rec.lower_tol = obj->GetLowerTolValue();
            rec.upper_tol = obj->GetUpperTolValue();
          }
          rec.qualifier = obj->HasQualifier() ? static_cast<uint32_t>(obj->GetQualifier()) : 0;
          auto mods = obj->GetModifiers();
          for (int m = 1; m <= mods.Length(); ++m) {
            rec.modifiers.push_back(static_cast<uint32_t>(mods.Value(m)));
          }
          rec.has_graphical_presentation = (!obj->GetPresentation().IsNull()) ? 1 : 0;
        }
      }
      if (!rec.first_face_ids.empty() || !rec.second_face_ids.empty()) {
        rec.binding_status = 0;
      } else if (rec.has_graphical_presentation) {
        rec.binding_status = 1;
      } else {
        rec.binding_status = 2;
      }
      xdeDims.push_back(std::move(rec));
    }

    // 4c. XCAF Geometric Tolerances
    std::vector<XdeTolRec> xdeTols;
    for (int i = 1; i <= tolLabels.Length(); ++i) {
      TDF_Label tl = tolLabels.Value(i);
      XdeTolRec rec;
      rec.label_entry = labelEntry(tl);
      NCollection_Sequence<TDF_Label> first, second;
      XCAFDoc_DimTolTool::GetRefShapeLabel(tl, first, second);
      rec.has_ref_shape_label = (!first.IsEmpty() || !second.IsEmpty()) ? 1 : 0;
      mapShapeLabels(first, faces, rec.ref_face_ids);
      mapShapeLabels(second, faces, rec.ref_face_ids);

      occ::handle<XCAFDoc_GeomTolerance> gtAttr;
      if (tl.FindAttribute(XCAFDoc_GeomTolerance::GetID(), gtAttr)) {
        auto obj = gtAttr->GetObject();
        if (!obj.IsNull()) {
          rec.tol_type = static_cast<uint32_t>(obj->GetType());
          rec.value_type = static_cast<uint32_t>(obj->GetTypeOfValue());
          double val = obj->GetValue();
          rec.value = std::isfinite(val) ? val : 0.0;
          rec.mat_req_modifier = static_cast<uint32_t>(obj->GetMaterialRequirementModifier());
          rec.zone_modifier = static_cast<uint32_t>(obj->GetZoneModifier());
          double zv = obj->GetValueOfZoneModifier();
          rec.zone_modifier_value = std::isfinite(zv) ? zv : 0.0;
          auto mods = obj->GetModifiers();
          for (int m = 1; m <= mods.Length(); ++m) {
            rec.modifiers.push_back(static_cast<uint32_t>(mods.Value(m)));
          }
          rec.semantic_name = hstr(obj->GetSemanticName());
          rec.has_graphical_presentation = (!obj->GetPresentation().IsNull()) ? 1 : 0;
        }
      }

      NCollection_Sequence<TDF_Label> drefs;
      XCAFDoc_DimTolTool::GetDatumOfTolerLabels(tl, drefs);
      for (int d = 1; d <= drefs.Length(); ++d) {
        TDF_Label dl = drefs.Value(d);
        XdeTolDatumRefRec drec;
        drec.datum_label_entry = labelEntry(dl);
        NCollection_Sequence<TDF_Label> df1, df2;
        XCAFDoc_DimTolTool::GetRefShapeLabel(dl, df1, df2);
        mapShapeLabels(df1, faces, drec.xcaf_ref_face_ids);
        mapShapeLabels(df2, faces, drec.xcaf_ref_face_ids);

        occ::handle<XCAFDoc_Datum> da;
        if (dl.FindAttribute(XCAFDoc_Datum::GetID(), da)) {
          auto dobj = da->GetObject();
          if (!dobj.IsNull()) {
            drec.datum_name = hstr(dobj->GetName());
            drec.position = dobj->GetPosition();
            auto dmods = dobj->GetModifiers();
            for (int m = 1; m <= dmods.Length(); ++m) {
              drec.modifiers.push_back(static_cast<uint32_t>(dmods.Value(m)));
            }
            XCAFDimTolObjects_DatumModifWithValue mwv = XCAFDimTolObjects_DatumModifWithValue_None;
            double mval = 0.0;
            dobj->GetModifierWithValue(mwv, mval);
            drec.modifier_with_value = static_cast<uint32_t>(mwv);
            drec.modifier_value = std::isfinite(mval) ? mval : 0.0;
            drec.is_datum_target = dobj->IsDatumTarget() ? 1 : 0;
            drec.has_graphical_presentation = (!dobj->GetPresentation().IsNull()) ? 1 : 0;
          }
          if (drec.datum_name.empty()) drec.datum_name = hstr(da->GetIdentification());
        }
        rec.datum_refs.push_back(std::move(drec));
      }
      // Preserve explicit ASME/ISO datum reference order (primary=1, secondary=2, tertiary=3).
      std::sort(rec.datum_refs.begin(), rec.datum_refs.end(), [](const auto& a, const auto& b) {
        return std::tie(a.position, a.datum_name, a.datum_label_entry) <
               std::tie(b.position, b.datum_name, b.datum_label_entry);
      });

      if (!rec.ref_face_ids.empty()) rec.binding_status = 0;
      else if (rec.has_graphical_presentation) rec.binding_status = 1;
      else rec.binding_status = 2;
      xdeTols.push_back(std::move(rec));
    }

    // 4d. All XCAF Datum Labels
    std::vector<XdeDatumLabelRec> xdeDatumLabels;
    for (int i = 1; i <= datumLabels.Length(); ++i) {
      TDF_Label dl = datumLabels.Value(i);
      XdeDatumLabelRec rec;
      rec.label_entry = labelEntry(dl);
      rec.reached_from_tolerance = datumsFromTolMap.Contains(dl) ? 1 : 0;
      rec.reached_from_shape = datumsFromShapeMap.Contains(dl) ? 1 : 0;
      NCollection_Sequence<TDF_Label> df1, df2;
      XCAFDoc_DimTolTool::GetRefShapeLabel(dl, df1, df2);
      mapShapeLabels(df1, faces, rec.xcaf_ref_face_ids);
      mapShapeLabels(df2, faces, rec.xcaf_ref_face_ids);

      occ::handle<XCAFDoc_Datum> da;
      if (dl.FindAttribute(XCAFDoc_Datum::GetID(), da)) {
        auto dobj = da->GetObject();
        if (!dobj.IsNull()) {
          rec.name = hstr(dobj->GetName());
          rec.semantic_name = hstr(dobj->GetSemanticName());
          rec.position = dobj->GetPosition();
          auto dmods = dobj->GetModifiers();
          for (int m = 1; m <= dmods.Length(); ++m) {
            rec.modifiers.push_back(static_cast<uint32_t>(dmods.Value(m)));
          }
          rec.is_datum_target = dobj->IsDatumTarget() ? 1 : 0;
          rec.has_graphical_presentation = (!dobj->GetPresentation().IsNull()) ? 1 : 0;
        }
        if (rec.name.empty()) rec.name = hstr(da->GetIdentification());
      }
      xdeDatumLabels.push_back(std::move(rec));
    }

    // -----------------------------------------------------------------------
    // 5. Serialize Bounded Binary Stream v2 ("HGM2")
    // -----------------------------------------------------------------------
    Stream s(output_path);
    s.write("HGM2", 4);
    s.count(2);
    s.count(units);
    s.number(total_volume_mm3);
    s.number(total_area_mm2);
    s.vec3(total_centroid_mm);
    s.point(totalBox.CornerMin());
    s.point(totalBox.CornerMax());
    s.count(standalone_open_shells);

    s.count(static_cast<uint32_t>(prototypes.size()));
    for (const auto& p : prototypes) {
      s.count(p.prototype_id);
      s.str(p.label_entry);
      s.str(p.name);
      s.count(p.solid_count);
      s.count(p.open_shell_count);
    }

    s.count(static_cast<uint32_t>(nodes.size()));
    for (const auto& n : nodes) {
      s.count(n.node_id);
      s.i32(n.parent_node_id);
      s.i32(n.prototype_id);
      s.byte(n.is_assembly);
      s.str(n.label_entry);
      s.str(n.name);
      for (double x : n.local_transform) s.number(x);
      for (double x : n.world_transform) s.number(x);
      s.number(n.determinant);
      s.byte(n.is_mirrored);
    }

    s.count(static_cast<uint32_t>(occurrences.size()));
    for (const auto& o : occurrences) {
      s.count(o.occurrence_id);
      s.count(o.prototype_id);
      s.count(o.node_id);
      s.str(o.assembly_path);
      s.str(o.prototype_label);
      s.str(o.prototype_name);
      s.str(o.occurrence_name);
      for (double x : o.transform) s.number(x);
      s.number(o.determinant);
      s.number(o.scale);
      s.byte(o.is_mirrored);
      s.byte(o.brep_valid);
      s.count(o.closed_shells);
      s.count(o.open_shells);
      s.number(o.signed_volume_mm3);
      s.number(o.volume_mm3);
      s.number(o.area_mm2);
      s.vec3(o.center_of_mass_mm);
      for (double x : o.bounds_mm) s.number(x);
    }

    s.count(static_cast<uint32_t>(faces.size()));
    for (const auto& f : faces) {
      s.count(f.face_id);
      s.count(f.occurrence_id);
      s.count(f.surface_kind);
      s.byte(f.orientation);
      s.byte(f.material_side);
      s.number(f.area_mm2);
      s.vec3(f.centroid_mm);
      for (double x : f.bounds_mm) s.number(x);
      s.number(f.u_min);
      s.number(f.u_max);
      s.number(f.v_min);
      s.number(f.v_max);
      s.byte(f.geom_tag);
      if (f.geom_tag == 1) {
        s.vec3(f.plane_origin);
        s.vec3(f.plane_normal);
      } else if (f.geom_tag == 2) {
        s.vec3(f.cyl_origin);
        s.vec3(f.cyl_dir);
        s.number(f.cyl_radius);
        s.vec3(f.cyl_u_start);
        s.vec3(f.cyl_u_mid);
        s.vec3(f.cyl_u_end);
      } else if (f.geom_tag == 3) {
        s.vec3(f.cone_apex);
        s.vec3(f.cone_origin);
        s.vec3(f.cone_dir);
        s.number(f.cone_semi_angle);
        s.number(f.cone_ref_radius);
      } else if (f.geom_tag == 4) {
        s.vec3(f.sphere_center);
        s.number(f.sphere_radius);
      } else if (f.geom_tag == 5) {
        s.vec3(f.torus_origin);
        s.vec3(f.torus_dir);
        s.number(f.torus_major);
        s.number(f.torus_minor);
      }
      s.count(static_cast<uint32_t>(f.loops.size()));
      for (const auto& l : f.loops) {
        s.byte(l.is_outer);
        s.u32vec(l.edge_ids);
      }
    }

    s.count(static_cast<uint32_t>(edges.size()));
    for (const auto& e : edges) {
      s.count(e.edge_id);
      s.count(e.occurrence_id);
      s.count(e.curve_kind);
      s.number(e.length_mm);
      s.vec3(e.start_mm);
      s.vec3(e.mid_mm);
      s.vec3(e.end_mm);
      s.u32vec(e.face_ids);
      s.byte(e.sense);
      s.number(e.dihedral_angle_rad);
      s.byte(e.has_circle);
      if (e.has_circle) {
        s.number(e.circle_radius);
        s.vec3(e.circle_center);
        s.vec3(e.circle_normal);
      }
    }

    // PMI
    s.count(static_cast<uint32_t>(dimLabels.Length()));
    s.count(static_cast<uint32_t>(tolLabels.Length()));
    s.count(static_cast<uint32_t>(datumLabels.Length()));
    s.count(xcaf_datums_from_tolerances);
    s.count(xcaf_datums_from_shapes);

    s.count(static_cast<uint32_t>(stepDatums.size()));
    for (const auto& d : stepDatums) {
      s.count(d.step_entity_id);
      s.str(d.identification);
      s.str(d.name);
      s.str(d.description);
      s.u32vec(d.datum_feature_entity_ids);
      s.u32vec(d.usage_entity_ids);
      s.u32vec(d.item_entity_ids);
      s.str(d.resolution_path);
      s.u32vec(d.resolved_face_ids);
      s.u32vec(d.resolved_occurrence_ids);
      s.byte(d.has_graphical_presentation);
      s.byte(d.binding_status);
    }

    s.count(static_cast<uint32_t>(stepDatumSystems.size()));
    for (const auto& ds : stepDatumSystems) {
      s.count(ds.step_entity_id);
      s.str(ds.name);
      s.count(static_cast<uint32_t>(ds.compartments.size()));
      for (const auto& c : ds.compartments) {
        s.count(c.position);
        s.count(c.compartment_entity_id);
        s.count(c.datum_entity_id);
        s.str(c.datum_id);
        s.u32vec(c.modifiers);
      }
    }

    s.count(static_cast<uint32_t>(xdeDims.size()));
    for (const auto& d : xdeDims) {
      s.str(d.label_entry);
      s.count(d.dim_type);
      s.str(d.semantic_name);
      s.number(d.value);
      s.byte(d.has_range);
      s.number(d.lower_bound);
      s.number(d.upper_bound);
      s.byte(d.has_plus_minus);
      s.number(d.lower_tol);
      s.number(d.upper_tol);
      s.count(d.qualifier);
      s.u32vec(d.modifiers);
      s.u32vec(d.first_face_ids);
      s.u32vec(d.second_face_ids);
      s.byte(d.has_ref_shape_label);
      s.byte(d.has_graphical_presentation);
      s.byte(d.binding_status);
    }

    s.count(static_cast<uint32_t>(xdeTols.size()));
    for (const auto& t : xdeTols) {
      s.str(t.label_entry);
      s.count(t.tol_type);
      s.count(t.value_type);
      s.number(t.value);
      s.count(t.mat_req_modifier);
      s.count(t.zone_modifier);
      s.number(t.zone_modifier_value);
      s.u32vec(t.modifiers);
      s.str(t.semantic_name);
      s.u32vec(t.ref_face_ids);
      s.byte(t.has_ref_shape_label);
      s.count(static_cast<uint32_t>(t.datum_refs.size()));
      for (const auto& dr : t.datum_refs) {
        s.str(dr.datum_label_entry);
        s.str(dr.datum_name);
        s.i32(dr.position);
        s.u32vec(dr.modifiers);
        s.count(dr.modifier_with_value);
        s.number(dr.modifier_value);
        s.byte(dr.is_datum_target);
        s.u32vec(dr.xcaf_ref_face_ids);
        s.byte(dr.has_graphical_presentation);
      }
      s.byte(t.has_graphical_presentation);
      s.byte(t.binding_status);
    }

    s.count(static_cast<uint32_t>(xdeDatumLabels.size()));
    for (const auto& dl : xdeDatumLabels) {
      s.str(dl.label_entry);
      s.str(dl.name);
      s.str(dl.semantic_name);
      s.i32(dl.position);
      s.u32vec(dl.modifiers);
      s.byte(dl.is_datum_target);
      s.byte(dl.reached_from_tolerance);
      s.byte(dl.reached_from_shape);
      s.u32vec(dl.xcaf_ref_face_ids);
      s.byte(dl.has_graphical_presentation);
    }

    s.write("END2", 4);
    if (std::fclose(s.out.release())) return 1;
    return 0;
  } catch (...) {
    return 1;
  }
}

// Additive analyze.v2 certified mesh tessellator (leaves hiram_step and hiram_step_v2 untouched).
// Return codes:
//   0 = success (stream "HGM3" written to output_path)
//   1 = parse / transfer / tessellation failure
//   2 = invalid arguments
//   3 = invalid_geometry (open shells, standalone open shells, or invalid B-Rep solids)
extern "C" int hiram_step_v2_mesh(const char* input_path,
                                  const char* output_path,
                                  double lin_deflection,
                                  double ang_deflection) noexcept {
  try {
    if (!input_path || !output_path || !input_path[0] || !output_path[0]) return 2;
    if (!std::isfinite(lin_deflection) || lin_deflection <= 0.0 || lin_deflection > 1.0) return 2;
    if (!std::isfinite(ang_deflection) || ang_deflection <= 0.0 || ang_deflection > 1.5) return 2;
    std::lock_guard<std::mutex> occt_lock(g_occt_mutex);

    DocGuard guard;
    guard.app = XCAFApp_Application::GetApplication();
    guard.app->NewDocument("BinXCAF", guard.doc);
    XCAFDoc_DocumentTool::SetLengthUnit(guard.doc, 1.0, UnitsMethods_LengthUnit_Millimeter);

    STEPCAFControl_Reader reader;
    reader.SetGDTMode(false);
    reader.SetNameMode(false);
    reader.SetPropsMode(false);
    reader.SetColorMode(false);
    reader.ChangeReader().SetSystemLengthUnit(1.0);

    if (reader.ReadFile(input_path) != IFSelect_RetDone) return 1;

    auto pre_model = reader.Reader().StepModel();
    if (pre_model.IsNull() || pre_model->NbEntities() == 0) return 1;
    for (int i = 1; i <= pre_model->NbEntities(); ++i) {
      auto ent = pre_model->Value(i);
      if (ent.IsNull()) continue;
      if (auto cu = occ::down_cast<StepBasic_ConversionBasedUnit>(ent); !cu.IsNull()) {
        if (cu->ConversionFactor().IsNull()) return 1;
      }
      if (auto guac = occ::down_cast<StepRepr_GlobalUnitAssignedContext>(ent); !guac.IsNull()) {
        if (guac->Units().IsNull()) return 1;
        for (int u = 1; u <= guac->NbUnits(); ++u) {
          if (guac->UnitsValue(u).IsNull()) return 1;
        }
      }
    }

    NCollection_Sequence<TCollection_AsciiString> names, angles, solid_angles;
    reader.ChangeReader().FileUnits(names, angles, solid_angles);
    uint32_t units = 0;
    for (auto name : names) {
      name.LowerCase();
      uint32_t next = name == "millimetre" ? 1 : name == "metre" ? 2 : name == "inch" ? 3 : 0;
      if (!next || (units && next != units)) return 1;
      units = next;
    }
    if (!units) return 1;

    if (!reader.Transfer(guard.doc)) return 1;
    double scale_mm = 0.0;
    if (!XCAFDoc_DocumentTool::GetLengthUnit(guard.doc, scale_mm, UnitsMethods_LengthUnit_Millimeter) ||
        std::abs(scale_mm - 1.0) > 1e-9) {
      return 1;
    }

    auto shapeTool = XCAFDoc_DocumentTool::ShapeTool(guard.doc->Main());

    struct MeshOcc {
      uint32_t occurrence_id = 0;
      uint8_t is_mirrored = 0;
      TopoDS_Shape located_solid;
    };
    std::vector<MeshOcc> occurrences;
    uint32_t standalone_open_shells = 0;
    std::vector<std::string> ancestorStack;

    auto walkLabel = [&](auto&& self,
                         const TDF_Label& label,
                         const TopLoc_Location& accum_loc,
                         int depth) -> void {
      if (depth > MAX_ASSEMBLY_DEPTH) throw std::runtime_error("assembly_depth");
      std::string entry = labelEntry(label);
      if (std::find(ancestorStack.begin(), ancestorStack.end(), entry) != ancestorStack.end()) {
        throw std::runtime_error("assembly_cycle");
      }
      ancestorStack.push_back(entry);

      if (XCAFDoc_ShapeTool::IsReference(label)) {
        TopLoc_Location local_loc = XCAFDoc_ShapeTool::GetLocation(label);
        TopLoc_Location world_loc = accum_loc.Multiplied(local_loc);
        TDF_Label refLabel;
        if (XCAFDoc_ShapeTool::GetReferredShape(label, refLabel)) {
          if (XCAFDoc_ShapeTool::IsAssembly(refLabel)) {
            NCollection_Sequence<TDF_Label> comps;
            XCAFDoc_ShapeTool::GetComponents(refLabel, comps, false);
            for (int i = 1; i <= comps.Length(); ++i) {
              self(self, comps.Value(i), world_loc, depth + 1);
            }
          } else {
            TopoDS_Shape protoShape = XCAFDoc_ShapeTool::GetShape(refLabel);
            for (TopExp_Explorer shit(protoShape, TopAbs_SHELL, TopAbs_SOLID); shit.More(); shit.Next()) {
              ++standalone_open_shells;
            }
            for (TopExp_Explorer sit(protoShape, TopAbs_SOLID); sit.More(); sit.Next()) {
              if (occurrences.size() >= MAX_OCCURRENCES) throw std::runtime_error("too_many_occurrences");
              TopoDS_Shape located = sit.Current().Moved(world_loc);
              gp_Trsf tr = located.Location().Transformation();
              MeshOcc occ;
              occ.occurrence_id = static_cast<uint32_t>(occurrences.size());
              occ.is_mirrored = (tr.VectorialPart().Determinant() < 0.0 || tr.IsNegative()) ? 1 : 0;
              occ.located_solid = located;
              occurrences.push_back(std::move(occ));
            }
          }
        }
      } else if (XCAFDoc_ShapeTool::IsAssembly(label)) {
        TopLoc_Location local_loc = XCAFDoc_ShapeTool::GetLocation(label);
        TopLoc_Location world_loc = accum_loc.Multiplied(local_loc);
        NCollection_Sequence<TDF_Label> comps;
        XCAFDoc_ShapeTool::GetComponents(label, comps, false);
        for (int i = 1; i <= comps.Length(); ++i) {
          self(self, comps.Value(i), world_loc, depth + 1);
        }
      } else {
        TopoDS_Shape protoShape = XCAFDoc_ShapeTool::GetShape(label);
        if (!protoShape.IsNull()) {
          for (TopExp_Explorer shit(protoShape, TopAbs_SHELL, TopAbs_SOLID); shit.More(); shit.Next()) {
            ++standalone_open_shells;
          }
          for (TopExp_Explorer sit(protoShape, TopAbs_SOLID); sit.More(); sit.Next()) {
            if (occurrences.size() >= MAX_OCCURRENCES) throw std::runtime_error("too_many_occurrences");
            TopoDS_Shape located = accum_loc.IsIdentity() ? sit.Current() : sit.Current().Moved(accum_loc);
            gp_Trsf tr = located.Location().Transformation();
            MeshOcc occ;
            occ.occurrence_id = static_cast<uint32_t>(occurrences.size());
            occ.is_mirrored = (tr.VectorialPart().Determinant() < 0.0 || tr.IsNegative()) ? 1 : 0;
            occ.located_solid = located;
            occurrences.push_back(std::move(occ));
          }
        }
      }

      ancestorStack.pop_back();
    };

    NCollection_Sequence<TDF_Label> freeShapes;
    shapeTool->GetFreeShapes(freeShapes);
    for (int i = 1; i <= freeShapes.Length(); ++i) {
      walkLabel(walkLabel, freeShapes.Value(i), TopLoc_Location(), 0);
    }
    if (standalone_open_shells > 0) return 3;
    if (occurrences.empty()) return 1;

    // Fail closed with invalid_geometry (3) on any open shell or invalid B-Rep solid.
    for (const auto& occ : occurrences) {
      if (!BRepCheck_Analyzer(occ.located_solid).IsValid()) return 3;
      uint32_t closed_shells = 0;
      uint32_t open_shells = 0;
      for (TopExp_Explorer shit(occ.located_solid, TopAbs_SHELL); shit.More(); shit.Next()) {
        TopoDS_Shell sh = TopoDS::Shell(shit.Current());
        if (sh.Closed()) ++closed_shells;
        else ++open_shells;
      }
      if (open_shells > 0 || closed_shells == 0) return 3;
    }

    // Deterministic single-threaded incremental meshing at absolute linear deflection <= lin_deflection.
    for (const auto& occ : occurrences) {
      BRepMesh_IncrementalMesh mesher(occ.located_solid, lin_deflection, false, ang_deflection, false);
      if (!mesher.IsDone()) return 1;
    }

    Stream s(output_path);
    s.write("HGM3", 4);
    s.count(1);
    s.count(static_cast<uint32_t>(occurrences.size()));
    for (const auto& occ : occurrences) {
      s.count(occ.occurrence_id);
      auto faces = children(occ.located_solid, TopAbs_FACE);
      s.count(static_cast<uint32_t>(faces.size()));
      for (const auto& raw : faces) {
        auto face = TopoDS::Face(raw);
        TopLoc_Location loc;
        auto mesh = BRep_Tool::Triangulation(face, loc);
        if (mesh.IsNull() || !mesh->NbTriangles()) return 1;
        const gp_Trsf& tr = loc.Transformation();
        s.count(static_cast<uint32_t>(mesh->NbNodes()));
        for (int i = 1; i <= mesh->NbNodes(); ++i) {
          s.point(mesh->Node(i).Transformed(tr));
        }
        s.count(static_cast<uint32_t>(mesh->NbTriangles()));
        bool flip = (face.Orientation() == TopAbs_REVERSED) ^ (occ.is_mirrored != 0);
        for (int i = 1; i <= mesh->NbTriangles(); ++i) {
          int a, b, c;
          mesh->Triangle(i).Get(a, b, c);
          if (flip) std::swap(b, c);
          s.count(static_cast<uint32_t>(a - 1));
          s.count(static_cast<uint32_t>(b - 1));
          s.count(static_cast<uint32_t>(c - 1));
        }
      }
    }
    s.write("END3", 4);
    if (std::fclose(s.out.release())) return 1;
    return 0;
  } catch (...) {
    return 1;
  }
}
