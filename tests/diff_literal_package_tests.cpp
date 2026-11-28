#include "diff_literal_fixture.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/export.hpp"
#include <chrono>
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace {
void require(bool value, const char *message) {
  if (!value)
    throw std::runtime_error(message);
}
void structural_conflicts(const std::filesystem::path &root) {
  for (auto state : {ReferenceState::Accepted, ReferenceState::Rejected}) {
    const auto path =
        root / (state == ReferenceState::Accepted ? "symbolic" : "numeric");
    require(std::filesystem::create_directory(path),
            "Cannot create structural fixture");
    testing::LiteralFixture fixture(path, true, state);
    const auto packet = d::load_package(fixture.full);
    const auto &selected = packet.select("unit", "entry", true);
    auto input = packet.input(selected);
    const auto base = packet.read_base(selected, packet.object("unit"),
                                       selected.object_index);
    const bool allowed = state == ReferenceState::Rejected;
    require(d::compare(input, base).complete == allowed,
            "Symbolic storage was mistaken for a scalar value");
    d::capture_real_literal_values(input, fixture.image);
    require(
        d::compare(input, base).complete == allowed,
        "Image bits erased a known symbolic conflict or reopened a rejection");
  }
}
void tests(const std::filesystem::path &root) {
  for (bool correct : {false, true}) {
    const auto work = root / (correct ? "matching" : "mismatch");
    require(std::filesystem::create_directory(work),
            "Cannot create case directory");
    testing::LiteralFixture fixture(work, correct);
    const auto &image = fixture.image;
    const auto full = d::load_package(work / "full");
    const auto &selected = full.select("unit", "entry", true);
    const auto original = full.input(selected);
    auto external =
        full.read_base(selected, full.object("unit"), selected.object_index);
    require(original.references[0].target_value_hash ==
                sha256(image.read(Rva{0x2000}, 4)),
            "Package did not capture a foreign unit's original literal value");
    require(!external.references[0].target_value_hash,
            "Rebuilt external borrowed original value evidence");
    require(d::compare(original, external).complete == correct,
            "Package literal name hid mismatched stored value");
    const auto partial = d::load_package(work / "partial");
    const auto &scope = partial.select("unit", "entry", true);
    auto input = partial.input(scope);
    const auto base =
        partial.read_base(scope, partial.object("unit"), scope.object_index);
    require(!input.references[0].target_value_hash &&
                !d::compare(input, base).complete,
            "Partial package invented a missing literal value");
    d::capture_real_literal_values(input, image);
    require(
        d::compare(input, base).complete == correct,
        "Original image value did not constrain partial package comparison");
  }
}
} // namespace
int main(int argc, char **argv) {
  try {
    if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
      const auto root = std::filesystem::absolute(argv[2]);
      require(std::filesystem::create_directory(root),
              "Fixture directory must be new");
      for (bool correct : {false, true}) {
        const auto path = root / (correct ? "matching" : "mismatch");
        std::filesystem::create_directory(path);
        testing::LiteralFixture fixture(path, correct);
      }
      return 0;
    }
    const auto root =
        std::filesystem::temp_directory_path() /
        ("diffzilla-literal-package-" +
         std::to_string(
             std::chrono::steady_clock::now().time_since_epoch().count()));
    require(std::filesystem::create_directory(root),
            "Cannot create literal test directory");
    struct Cleanup {
      std::filesystem::path path;
      ~Cleanup() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
      }
    } cleanup{root};
    tests(root);
    structural_conflicts(root);
    std::cout << "Literal package checks passed\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
