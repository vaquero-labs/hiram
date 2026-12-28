// Offline OCCT experiment with only the two analytic solids in the CAM tests.
#include <BRepGProp.hxx>
#include <GProp_GProps.hxx>
#include <STEPControl_Reader.hxx>
#include <TopExp_Explorer.hxx>
#include <cmath>
#include <iostream>
#include <vector>

static bool closeTo(double a, double b) {
  return std::isfinite(a) && std::abs(a - b) < 1e-6;
}

static bool check(const char* path, bool pair) {
  STEPControl_Reader reader;
  if (reader.ReadFile(path) != IFSelect_RetDone) return false;
  reader.SetSystemLengthUnit(1.);
  if (!reader.TransferRoots()) return false;
  auto shape = reader.OneShape();
  GProp_GProps volume, area, weighted;
  std::vector<double> centers;
  for (TopExp_Explorer it(shape, TopAbs_SOLID); it.More(); it.Next()) {
    GProp_GProps solid, skin;
    BRepGProp::VolumeProperties(it.Current(), solid, true, false, false);
    BRepGProp::SurfaceProperties(it.Current(), skin);
    volume.Add(solid);
    area.Add(skin);
    double x = solid.CentreOfMass().X();
    centers.push_back(x);
    // Synthetic densities in g/mm^3. Assign by location, independent of enumeration order.
    weighted.Add(solid, pair && x > 20 ? 0.003 : 0.001);
  }
  auto c = volume.CentreOfMass();
  auto w = weighted.CentreOfMass();
  std::cout << path << " V=" << volume.Mass() << " A=" << area.Mass()
            << " centroid=" << c.X() << ',' << c.Y() << ',' << c.Z()
            << " mass=" << weighted.Mass() << " g center=" << w.X() << ','
            << w.Y() << ',' << w.Z() << '\n';
  return centers.size() == (pair ? 2u : 1u)
      && closeTo(volume.Mass(), pair ? 12000 : 144000)
      && closeTo(area.Mass(), pair ? 4400 : 22480)
      && closeTo(c.X(), pair ? 25 : 50) && closeTo(c.Y(), pair ? 10 : 40)
      && closeTo(c.Z(), pair ? 15 : -11) && closeTo(weighted.Mass(), pair ? 24 : 144)
      && closeTo(w.X(), pair ? 35 : 50) && closeTo(w.Y(), c.Y()) && closeTo(w.Z(), c.Z());
}

int main() {
  return check("workers/cam/tests/fixtures/box.step", false)
      && check("workers/cam/tests/fixtures/pair.step", true) ? 0 : 1;
}
