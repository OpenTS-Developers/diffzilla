#include "allocation_counter.hpp"
#include "diff_literal_fixture.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/diff_package.hpp"
#include <chrono>
#include <iostream>
#ifdef _DEBUG
#error Run allocation injection in Release only.
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
using namespace diffzilla::benchmark;
namespace {
void require(bool b, const char *text) {
  if (!b)
    throw std::runtime_error(text);
}
template <class F, class Check>
void failures(const char *name, F operation, Check unchanged) {
  begin_allocations();
  operation();
  const auto count = end_allocations().calls;
  require(count > 0, "No allocations in fault fixture");
  for (std::uint64_t at = 0; at < count; ++at) {
    bool refused = false;
    fail_allocation_after(at);
    try {
      operation();
    } catch (const std::exception &) {
      refused = true;
    }
    const auto triggered = end_allocation_failure();
    require(triggered && refused, "Allocation refusal returned success");
    unchanged();
  }
  operation();
  unchanged();
  std::cout << name << ": " << count << " refusal positions\n";
}
void tests(const std::filesystem::path &root) {
  testing::LiteralFixture fixture(root);
  const auto package = d::load_package(fixture.full);
  const auto &selected = package.select("unit", "entry", true);
  const auto expected = sha256(fixture.image.read(Rva{0x2000}, 4));
  const auto identity = package.identity().export_id,
             object_hash = package.object("unit").sha256();
  const auto unchanged = [&] {
    require(package.identity().export_id == identity &&
                package.object("unit").sha256() == object_hash,
            "Fault changed retained package identity");
    require(package.input(selected).references[0].target_value_hash == expected,
            "Fault changed retained literal evidence");
  };
  failures(
      "literal package admission",
      [&] {
        const auto captured = d::load_package(fixture.full);
        require(captured.input(captured.select("unit", "entry", true))
                        .references[0]
                        .target_value_hash == expected,
                "Literal cache changed after refusal");
      },
      unchanged);
  failures(
      "literal package capture",
      [&] {
        require(package.input(selected).references[0].target_value_hash ==
                    expected,
                "Literal capture changed after refusal");
      },
      unchanged);
  auto input = package.input(selected);
  input.references[0].target_value_hash.reset();
  failures(
      "literal original image capture",
      [&] {
        auto captured = input;
        d::capture_real_literal_values(captured, fixture.image);
        require(captured.references[0].target_value_hash == expected,
                "Image literal value changed");
      },
      [&] {
        require(!input.references[0].target_value_hash,
                "Image capture changed its source snapshot");
      });
  const auto scalar = fixture.image.read(Rva{0x2000}, 8);
  for (auto format :
       {d::RealNameFormat::Extended, d::RealNameFormat::RawBits}) {
    const auto expected_name = d::real_literal_name(scalar, format);
    failures(
        "literal name generation",
        [&] {
          require(d::real_literal_name(scalar, format) == expected_name,
                  "Computed real name changed");
        },
        unchanged);
  }
  input = package.input(selected);
  failures(
      "literal comparison",
      [&] {
        const auto result = d::compare(input, input);
        require(result.complete && result.strict_percent == 100,
                "Literal comparison changed after refusal");
      },
      unchanged);
}
} // namespace
int main() {
  try {
    const auto root =
        std::filesystem::temp_directory_path() /
        ("diffzilla-literal-failures-" +
         std::to_string(
             std::chrono::steady_clock::now().time_since_epoch().count()));
    require(std::filesystem::create_directory(root),
            "Cannot create fault directory");
    struct Cleanup {
      std::filesystem::path path;
      ~Cleanup() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
      }
    } cleanup{root};
    tests(root);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
