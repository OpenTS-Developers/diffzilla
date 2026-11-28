#pragma once
#include "diffzilla/project_read.hpp"
#include <map>
#include <string>
#include <string_view>

namespace diffzilla
{
// Reserved evidence kinds generated-role-v*; only v1 is supported, under
// schema 3 and required feature generated-symbol-roles = 1.
bool is_generated_role_evidence_kind(std::string_view) noexcept;

// The closed role set (plan 6.12). Owners: static locals, static guards, EH data
// and EH funclets name a function; initializers and terminators name a data
// symbol; literals and labels have none.
enum class GeneratedRole { StringLiteral, FloatLiteral, Initializer, Terminator, StaticLocal, StaticGuard, EhData, EhFunclet, Label };
std::string_view generated_role_name(GeneratedRole) noexcept;
std::optional<GeneratedRole> parse_generated_role(std::string_view) noexcept;
enum class GeneratedOwner { None, Function, Data };
GeneratedOwner generated_role_owner(GeneratedRole) noexcept;

struct GeneratedRoleRecord {
    StableId evidence_id, symbol, owner;
    GeneratedRole role = GeneratedRole::Label;
};
struct GeneratedRoles {
    std::map<StableId, GeneratedRoleRecord, std::less<>> roles; // by symbol
    std::size_t visited_records = 0;
};
struct GeneratedRoleLimits {
    std::size_t roles = 1000000, visited_records = 64000000;
};
// Validates and indexes every generated-role record: one per symbol, a known
// role, and an existing owner of the required kind (never the symbol itself).
GeneratedRoles generated_roles(const Project&, GeneratedRoleLimits = {}, const NativeTaskControl* = nullptr);
GeneratedRoles generated_roles(const ProjectReadView&, GeneratedRoleLimits = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla
