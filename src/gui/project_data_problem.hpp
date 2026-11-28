#pragma once
#include <string>
#include <string_view>

namespace diffzilla::gui
{
inline std::string recovery_message(std::string_view message, std::string_view detail)
{
    std::string result(message);
    result += "\nDetails: ";
    result += detail;
    return result;
}
inline std::string too_large(std::string_view detail)
{
    return recovery_message("This is too large to show. Narrow the filter or the object list.", detail);
}
inline std::string internal_error(std::string_view detail)
{
    return recovery_message("diffzilla hit an internal error. Copy Details into a bug report.", detail);
}
inline std::string project_data_problem(std::string_view detail)
{
    std::string message = "The project data is inconsistent. Run Check mapping and reopen the project. "
                          "If it happens again, include the details in a bug report.\nDetails: ";
    message += detail;
    return message;
}
}
