#include "build_local_records.hpp"
#include "process_environment.hpp"
#include <QJsonDocument>
#include <QJsonObject>
#include <stdexcept>

namespace diffzilla::gui
{
namespace
{
namespace fs = std::filesystem;
void need(bool good, const char* message)
{
    if (!good)
        throw std::invalid_argument(message);
}
} // namespace
fs::path local_record_path(const QString& text)
{
#ifdef _WIN32
    return fs::path(text.toStdWString());
#else
    const auto raw = text.toUtf8();
    return fs::path(std::string(raw.constData(), static_cast<std::size_t>(raw.size())));
#endif
}
detail::ProcessEnvironment local_record_environment(bool inherit, const QJsonArray& values)
{
    need(values.size() <= 4096, "Too many environment variables");
    detail::ProcessEnvironment result;
    result.inherit = inherit;
    for (const auto& item : values) {
        need(item.isArray(), "Environment entries must be [name, value] arrays");
        const auto row = item.toArray();
        need(row.size() == 2 && row[0].isString() && (row[1].isNull() || row[1].isString()),
             "Environment entry needs a name and string or null value");
        result.variables.push_back(
            {local_record_path(row[0].toString()).native(),
             row[1].isNull() ? std::nullopt : std::optional{local_record_path(row[1].toString()).native()}});
    }
    return result;
}
std::vector<fs::path> local_record_arguments(const QJsonArray& values)
{
    need(values.size() <= 4096, "Too many command arguments");
    std::vector<fs::path> out;
    for (const auto& value : values) {
        need(value.isString(), "Every argument must be a string");
        out.push_back(local_record_path(value.toString()));
    }
    return out;
}
build::CommandProposal decode_local_record(const QString& root, const QByteArray& raw, std::string& scope, std::string& inputs,
                              std::string& paths, bool& program_override)
{
    const auto require = [](bool valid, const char* detail) {
        if (!valid)
            throw std::invalid_argument(std::string(detail));
    };
    require(raw.size() <= 16 * 1024 * 1024, "The stored build command is too large.");
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(raw, &error);
    require(error.error == QJsonParseError::NoError && document.isObject(), "The stored build command could not be read.");
    const auto row = document.object();
    // The three shapes encode() writes: 1 plain, 3 shared with bound paths, 4 with a captured environment.
    require(row["version"].isDouble() &&
             (row["version"].toDouble() == 1 || row["version"].toDouble() == 3 || row["version"].toDouble() == 4),
         "Invalid stored build version");
    const auto version = row["version"].toInt();
    const bool captured = version >= 4;
    const bool shared = version == 3 || (version == 4 && row.contains("shared_scope"));
    const bool bound_paths = version == 3 || (captured && shared);
    QStringList expected = {"version", "root",      "program",      "cwd",          "arguments",
                            "inherit", "variables", "stdout_limit", "stderr_limit", "tail"};
    if (captured)
        expected += QStringList{"environment_snapshot"};
    if (shared)
        expected += QStringList{"shared_scope", "shared_inputs"};
    if (bound_paths)
        expected += QStringList{"shared_paths", "shared_program_override"};
    require(row.size() == expected.size(), "Invalid stored build fields");
    for (const auto& field : expected)
        require(row.contains(field), "Missing stored build field");
    require(row["root"].isString() && row["root"].toString() == root && row["program"].isString() &&
             row["cwd"].isString() && row["arguments"].isArray() && row["inherit"].isBool() &&
             row["variables"].isArray() && row["tail"].isBool(),
         "Invalid stored build configuration");
    scope.clear();
    inputs.clear();
    paths.clear();
    program_override = false;
    if (shared) {
        require(row["shared_scope"].isString() && row["shared_inputs"].isString(), "Missing shared command binding");
        scope = row["shared_scope"].toString().toUtf8().toStdString();
        inputs = row["shared_inputs"].toString().toUtf8().toStdString();
        require((scope == "all" || scope == "unit") && !inputs.empty() && inputs.size() <= 128 * 1024,
             "Invalid shared command binding");
    }
    if (bound_paths) {
        require(row["shared_paths"].isString() && row["shared_program_override"].isBool(),
             "Missing resolved path binding");
        const auto encoded = row["shared_paths"].toString().toLatin1();
        require(!encoded.isEmpty() && encoded.size() <= 512 * 1024, "Invalid resolved path binding size");
        const auto decoded = QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
        require(!decoded.isEmpty() && decoded.size() <= 256 * 1024 && decoded.toBase64() == encoded,
             "Invalid resolved path binding");
        paths = decoded.toStdString();
        program_override = row["shared_program_override"].toBool();
    }
    build::CommandSpecification specification;
    specification.project_root = local_record_path(root);
    auto& command = specification.process;
    command.executable = local_record_path(row["program"].toString());
    command.working_directory = local_record_path(row["cwd"].toString());
    command.arguments = local_record_arguments(row["arguments"].toArray());
    command.environment = local_record_environment(row["inherit"].toBool(), row["variables"].toArray());
    if (captured) {
        require(!command.environment.inherit && row["environment_snapshot"].isString(),
             "Invalid frozen environment policy");
        const auto encoded = row["environment_snapshot"].toString().toLatin1();
        require(!encoded.isEmpty() && encoded.size() <= 4 * 1024 * 1024, "Invalid frozen environment size");
        const auto decoded = QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
        require(!decoded.isEmpty() && decoded.toBase64() == encoded, "Invalid frozen environment encoding");
        if (const auto failed = detail::read_process_environment_snapshot(
                std::string_view(decoded.constData(), static_cast<std::size_t>(decoded.size())),
                command.environment.snapshot))
            throw std::invalid_argument(failed->message);
    }
    const auto limit = [&](const char* name) {
        const auto value = row[name].toDouble(-1);
        require(row[name].isDouble() && value >= 0 && value <= 16 * 1024 * 1024 && value == static_cast<qint64>(value),
             "Invalid stored output limit");
        return static_cast<std::size_t>(value);
    };
    command.stdout_limit = limit("stdout_limit");
    command.stderr_limit = limit("stderr_limit");
    command.output_policy =
        row["tail"].toBool() ? detail::ProcessOutputPolicy::RetainTail : detail::ProcessOutputPolicy::HardLimit;
    return build::propose_command(std::move(specification));
}
} // namespace diffzilla::gui
