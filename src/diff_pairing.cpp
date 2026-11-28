#include "diffzilla/diff.hpp"
#include <algorithm>

namespace diffzilla::diff {
std::string_view pairing_rule_label(PairingRule rule) noexcept
{
    switch(rule) {
    case PairingRule::Explicit:return "explicit selection";
    case PairingRule::Saved:return "saved manual pair";
    case PairingRule::PackageIdentity:return "captured package identity";
    case PairingRule::Exact:return "exact linkage name";
    case PairingRule::MsvcAnonymous:return "MSVC anonymous namespace";
    case PairingRule::ObservedAlias:return "observed mapping alias";
    case PairingRule::Link:return "link";
    }
    return "unknown";
}
std::optional<std::string> anonymous_namespace_key(std::string_view name,const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if(name.size()>1024*1024)throw ValidationError("Pairing name limit exceeded");
    if(!name.starts_with('?') || name.starts_with("??_C@"))return {};
    std::optional<std::string> result;
    // The raw ?A0x########@@ discriminator rule is also used by objdiff.
    // Preserve every other mangled byte; inspect only bounded components.
    for(std::size_t next=1;;) {
        detail::task_checkpoint(control);const auto at=name.find("?A0x",next);
        if(at==std::string_view::npos)break;next=at+4;
        if(!at || name[at-1]!='@')continue;
        if(name.size()-at<14 || name.substr(at+12,2)!="@@")return {};
        const auto hash=name.substr(at+4,8);
        if(!std::ranges::all_of(hash,[](unsigned char c) { return (c>='0' && c<='9') || (c>='a' && c<='f') || (c>='A' && c<='F'); }))return {};
        if(!result)result=std::string(name);
        result->replace(at+4,8,"00000000");next=at+14;
    }
    return result;
}
std::optional<std::size_t> find_anonymous_definition(const Object& object,std::string_view name,const NativeTaskControl* control)
{
    const auto key=anonymous_namespace_key(name,control);if(!key)return {};
    std::optional<std::size_t> found;std::size_t work=0;
    for(std::size_t i=0;i<object.symbols().size();++i) {
        detail::task_checkpoint(control);const auto& symbol=object.symbols()[i];
        const auto cost=std::size_t{1}+symbol.name.size();
        if(cost>4000000-work)throw ValidationError("Normalized pairing work limit; select an explicit pair");work+=cost;
        if(symbol.section_symbol || symbol.marker() || (!symbol.section && symbol.location!=Location::Common)
            || (symbol.section && object.sections()[*symbol.section].storage==Storage::Metadata))continue;
        const auto candidate=anonymous_namespace_key(symbol.name,control);
        if(candidate && *candidate==*key) {
            if(found)throw ValidationError("Several rebuilt definitions share this anonymous-namespace name; select an explicit pair");
            found=i;
        }
    }
    return found;
}
} // namespace diffzilla::diff
