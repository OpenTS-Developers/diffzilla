#pragma once
#include <string_view>
// Spellings that are part of the stored format. Each one reaches stored IDs, stored proof digests or written
// objects, so changing one is a format break:
// - the PE ID seed derives the stable ID of every imported record and of every source row the program finds again;
// - the fold seed derives the IDs of fold records;
// - the dependency domains frame the digests stored with ownership and view proofs;
// - the anchor prefix spells the symbols that stand for a contribution's address in written objects.
namespace diffzilla::stored_format
{
inline constexpr std::string_view pe_id_seed = "diffzilla:pe:";
inline constexpr std::string_view fold_id_seed = "diffzilla:fold:v1;";
inline constexpr std::string_view data_view_dependencies = "diffzilla/ordinary-data-view/dependencies/v1";
inline constexpr std::string_view source_classification_dependencies =
    "diffzilla/reference-source-classification/dependencies/v1";
inline constexpr std::string_view comparison_storage_dependencies =
    "diffzilla/function-owned-comparison-storage/dependencies/v1";
inline constexpr std::string_view switch_storage_dependencies =
    "diffzilla/function-owned-switch-storage/dependencies/v2";
inline constexpr char anchor_prefix[] = "__diffzilla_anchor_";
// Also the evidence kind of a data-view proof, which feeds the same digests.
inline constexpr std::string_view data_view_contract = "ordinary-data-view-v1";
} // namespace diffzilla::stored_format
