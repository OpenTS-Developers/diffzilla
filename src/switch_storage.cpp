#include "data_view.hpp"
#include "diffzilla/project.hpp"
#include "source_classification.hpp"
#include "switch_storage_v2.hpp"

namespace diffzilla {
std::vector<FunctionSwitchStorage> function_switch_storage(const Project& p, const PeImage* image,
                                                          std::string_view module, const NativeTaskControl* control) {
    detail::task_checkpoint(control);
    detail::validate_switch_storage_features(p, control);
    (void)detail::reference_source_classifications(p,image,control);
    detail::validate_ordinary_data_views(p, image, control);
    return detail::function_switch_storage_v2(p, image, module, control);
}
detail::SwitchAdoptionReplay detail::replay_changed_function_storage(const Project& before, const Project& candidate,
                                                                     const PeImage& image, const NativeTaskControl* control) {
    task_checkpoint(control);
    validate_switch_storage_features(candidate, control);
    (void)reference_source_classifications(candidate, &image, control);
    validate_ordinary_data_views(candidate, &image, control);
    return replay_changed_switch_storage_v2(before, candidate, image, control);
}
} // namespace diffzilla
