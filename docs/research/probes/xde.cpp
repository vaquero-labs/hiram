// Exploratory label counts on the public fixtures, outside the worker.
#include <NCollection_Map.hxx>
#include <STEPCAFControl_Reader.hxx>
#include <TDF_ChildIterator.hxx>
#include <TDocStd_Document.hxx>
#include <XCAFApp_Application.hxx>
#include <XCAFDoc_DimTolTool.hxx>
#include <XCAFDoc_DocumentTool.hxx>
#include <XCAFDoc_ShapeTool.hxx>
#include <iostream>

using Labels = NCollection_Sequence<TDF_Label>;

int withShape(const Labels& labels) {
  int count = 0;
  for (const auto& label : labels) {
    Labels first, second;
    XCAFDoc_DimTolTool::GetRefShapeLabel(label, first, second);
    if (!first.IsEmpty() || !second.IsEmpty()) ++count;
  }
  return count;
}

int main() {
  const char* file = "workers/cam/examples/fixtures/nist_ctc_03_asme1_ap242-e2.stp";
  auto app = XCAFApp_Application::GetApplication();
  occ::handle<TDocStd_Document> doc;
  app->NewDocument("BinXCAF", doc);
  STEPCAFControl_Reader reader;
  reader.SetGDTMode(true);
  reader.SetNameMode(true);
  reader.SetPropsMode(true);
  if (reader.ReadFile(file) != IFSelect_RetDone || !reader.Transfer(doc)) return 1;
  auto tool = XCAFDoc_DocumentTool::DimTolTool(doc->Main());
  Labels dimensions, tolerances, datums;
  tool->GetDimensionLabels(dimensions);
  tool->GetGeomToleranceLabels(tolerances);
  tool->GetDatumLabels(datums);

  // Count distinct datum labels reached in each direction. A tolerance can
  // reference several datums. None of these counts establishes correctness.
  NCollection_Map<TDF_Label> fromTolerance, fromShape;
  for (const auto& tol : tolerances) {
    Labels refs;
    tool->GetDatumOfTolerLabels(tol, refs);
    for (const auto& ref : refs) fromTolerance.Add(ref);
  }
  for (TDF_ChildIterator it(doc->Main(), true); it.More(); it.Next()) {
    if (!XCAFDoc_ShapeTool::IsShape(it.Value())) continue;
    Labels refs;
    tool->GetRefDatumLabel(it.Value(), refs);
    for (const auto& ref : refs) fromShape.Add(ref);
  }
  int toleranceLinks = 0, shapeLinks = 0;
  for (const auto& datum : datums) {
    toleranceLinks += fromTolerance.Contains(datum);
    shapeLinks += fromShape.Contains(datum);
  }
  std::cout << "labels (dimension tolerance datum) " << dimensions.Length() << ' '
            << tolerances.Length() << ' ' << datums.Length()
            << "\nwith shape references " << withShape(dimensions) << ' '
            << withShape(tolerances) << ' ' << withShape(datums)
            << "\ndatums reached from tolerances " << toleranceLinks
            << "\ndatums reached from shapes " << shapeLinks << '\n';
  app->Close(doc);
}
