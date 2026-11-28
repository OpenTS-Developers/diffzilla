#pragma once
#include "diffzilla/diff_settings.hpp"
#include "toml.hpp"
#include <functional>
namespace diffzilla::detail {
using SettingsProblemSink = std::function<void(std::size_t, const std::string&, DiffSettingsProblemCode)>;
std::string keep_setting_spelling(std::string_view replacement, std::string_view before);
void sanitize_hand_settings(toml::table&, DiffSettingsFile, const SettingsProblemSink&);
}
