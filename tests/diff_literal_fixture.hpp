#pragma once
#include "diff_fixture.hpp"
#include "diffzilla/export.hpp"
namespace diffzilla::testing {
struct LiteralFixture {
  DiffFixture seed;
  PeImage image;
  std::filesystem::path project_root, full, partial;
  explicit LiteralFixture(const std::filesystem::path &root,
                          bool correct = true,
                          std::optional<ReferenceState> symbolic = {})
      : seed(root, true), image([&] {
          auto bytes = read_binary(seed.image_path);
          put32(bytes, SyntheticPe::at(0x2000),
                symbolic  ? 0x402000
                : correct ? 0x3f800000
                          : 0x40000000);
          return parse_pe(std::move(bytes));
        }()),
        project_root(root / "literal-project"), full(root / "full"),
        partial(root / "partial") {
    auto project = seed.project;
    project.image.sha256 = image.sha256();
    const auto section =
        std::ranges::find_if(project.sections, [](const auto &s) {
          return s.start.value == 0x2000;
        });
    if (section == project.sections.end())
      throw std::runtime_error("Missing literal section");
    project.modules.push_back(
        {"constants", "Constants", "constants.obj", "modules/constants.toml"});
    project.contributions.push_back({"values", "constants", section->id,
                                     Rva{0x2000}, 4, SectionKind::ReadOnlyData,
                                     4});
    auto &constant = project.symbols[1];
    constant.name = symbolic ? "__real@00402000" : "__real@3f800000";
    constant.contribution_id = "values";
    constant.size = 4;
    if (symbolic) {
      project.references.push_back({"scalar-field", "values", Rva{0x2000},
                                    RelocationKind::Dir32, "external", 0,
                                    Rva{0x2000}});
      project.references.back().state = *symbolic;
    }
    save_project_new(project, project_root);
    const auto snapshot = load_project_snapshot(project_root);
    (void)export_project(snapshot, image, full);
    (void)export_module(snapshot, image, "unit", partial);
    std::ofstream output(seed.image_path, std::ios::binary | std::ios::trunc);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    output.write(reinterpret_cast<const char *>(image.bytes().data()),
                 static_cast<std::streamsize>(image.bytes().size()));
    output.close();
  }
};
} // namespace diffzilla::testing
