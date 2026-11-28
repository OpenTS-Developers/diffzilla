#include "compile_records.hpp"
#include "json.hpp"
#include "sha256.hpp"
#include <stdexcept>

namespace diffzilla::build
{
struct CompileDatabaseData {
    std::vector<CompileRecord> records;
    std::string hash;
};
namespace
{
namespace fs = std::filesystem;
using Json = nlohmann::json;
void need(bool good, const char* message)
{
    if (!good)
        throw std::invalid_argument(message);
}
void string_value(const std::string& value, bool empty = false)
{
    need((empty || !value.empty()) && value.size() <= 65536 && value.find('\0') == value.npos,
         "Compile database string is empty, oversized or contains NUL");
}
// The accepted format has exactly three container levels: root array, record
// object, arguments array. Refuse other shapes before allocating a JSON DOM.
class RecordReader final : public nlohmann::json_sax<Json>
{
  public:
    RecordReader(CompileDatabaseData& output, const NativeTaskControl* control) : output_(output), control_(control) {}
    bool null() override { return invalid(); }
    bool boolean(bool) override { return invalid(); }
    bool number_integer(number_integer_t) override { return invalid(); }
    bool number_unsigned(number_unsigned_t) override { return invalid(); }
    bool number_float(number_float_t, const string_t&) override { return invalid(); }
    bool binary(binary_t&) override { return invalid(); }
    bool string(string_t& value) override
    {
        event();
        need(in_record_, "Compile database string is outside a record");
        if (in_arguments_) {
            string_value(value, true);
            need(record_.arguments.size() < 4097, "Compile record argument count exceeded");
            if (!record_.arguments.empty() && value.starts_with('@'))
                record_.response_files = true;
            record_.arguments.push_back(std::move(value));
            return true;
        }
        string_value(value);
        switch (field_) {
        case Directory:
            record_.directory = std::move(value);
            break;
        case File:
            record_.source = std::move(value);
            break;
        case Output:
            record_.output = std::move(value);
            break;
        case Command:
            record_.command = std::move(value);
            break;
        default:
            throw std::invalid_argument("Compile database requires string fields and an argument array");
        }
        field_ = None;
        return true;
    }
    bool start_object(std::size_t) override
    {
        event();
        need(root_started_ && !root_finished_ && !in_record_,
             "Compile database record must be an object in the root array");
        need(output_.records.size() < 16384, "Compile database record count exceeds 16384");
        in_record_ = true;
        fields_ = 0;
        field_ = None;
        record_ = CompileRecord{};
        record_.index = output_.records.size();
        return true;
    }
    bool key(string_t& value) override
    {
        event();
        need(in_record_ && !in_arguments_ && field_ == None, "Unexpected compile database key");
        Field next = None;
        if (value == "directory")
            next = Directory;
        else if (value == "file")
            next = File;
        else if (value == "output")
            next = Output;
        else if (value == "arguments")
            next = Arguments;
        else if (value == "command")
            next = Command;
        need(next != None, "Compile database record contains an unsupported field");
        need(!(fields_ & next), "Compile database contains a duplicate key");
        fields_ |= next;
        field_ = next;
        return true;
    }
    bool end_object() override
    {
        event();
        need(in_record_ && !in_arguments_ && field_ == None, "Invalid compile database object");
        need((fields_ & Directory) && (fields_ & File), "Compile database record requires directory and file");
        need(bool(fields_ & Arguments) != bool(fields_ & Command),
             "Specify exactly one of arguments or command for the compile record");
        output_.records.push_back(std::move(record_));
        in_record_ = false;
        detail::task_progress(control_, "compile-database", output_.records.size());
        return true;
    }
    bool start_array(std::size_t) override
    {
        event();
        if (!root_started_) {
            root_started_ = true;
            return true;
        }
        need(in_record_ && !in_arguments_ && field_ == Arguments, "Unexpected array in compile database");
        in_arguments_ = true;
        return true;
    }
    bool end_array() override
    {
        event();
        if (in_arguments_) {
            need(!record_.arguments.empty() && !record_.arguments.front().empty(),
                 "Compile record requires an executable argument");
            in_arguments_ = false;
            field_ = None;
            return true;
        }
        need(root_started_ && !root_finished_ && !in_record_, "Invalid compile database root array");
        root_finished_ = true;
        return true;
    }
    bool parse_error(std::size_t, const std::string&, const Json::exception&) override { return false; }
    bool complete() const noexcept { return root_finished_ && !in_record_; }

  private:
    enum Field : unsigned { None = 0, Directory = 1, File = 2, Output = 4, Arguments = 8, Command = 16 };
    bool invalid() { throw std::invalid_argument("Compile database requires string fields and argument arrays"); }
    void event()
    {
        need(++events_ <= 262144, "Compile database JSON token budget exceeded");
        if ((events_ & 255) == 0)
            detail::task_checkpoint(control_);
    }
    CompileDatabaseData& output_;
    const NativeTaskControl* control_;
    CompileRecord record_;
    Field field_ = None;
    unsigned fields_ = 0;
    std::size_t events_ = 0;
    bool root_started_ = false, root_finished_ = false, in_record_ = false, in_arguments_ = false;
};
fs::path path(const std::string& value)
{
    return fs::path(std::u8string(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}
fs::path directory(const CompileRecord& record)
{
    auto result = path(record.directory);
    need(result.is_absolute(), "Compile record working directory must be absolute on this host");
    return result;
}
} // namespace
std::vector<std::string> decode_command_line(std::string_view text)
{
    for (const unsigned char c : text)
        need(c >= 0x20 && c != 0x7f, "A command string contains a control character");
    std::vector<std::string> out;
    std::size_t n = 0;
    std::string program;
    if (n < text.size() && text[n] == '"') {
        const auto end = text.find('"', n + 1);
        need(end != text.npos, "A command string's program has no closing quote");
        program = text.substr(n + 1, end - n - 1);
        n = end + 1;
    } else
        while (n < text.size() && text[n] != ' ' && text[n] != '\t') {
            need(std::string_view("&|<>^").find(text[n]) == std::string_view::npos,
                 "A command string uses shell syntax");
            program += text[n++];
        }
    need(!program.empty(), "A command string has no program");
    need(n >= text.size() || text[n] == ' ' || text[n] == '\t', "A command string's program continues after its quote");
    out.push_back(std::move(program));
    while (true) {
        while (n < text.size() && (text[n] == ' ' || text[n] == '\t')) ++n;
        if (n >= text.size()) break;
        std::string argument;
        bool quoted = false;
        while (n < text.size() && (quoted || (text[n] != ' ' && text[n] != '\t'))) {
            std::size_t slashes = 0;
            while (n < text.size() && text[n] == '\\') ++slashes, ++n;
            if (n < text.size() && text[n] == '"') {
                argument.append(slashes / 2, '\\');
                if (slashes % 2) {
                    argument += '"';
                } else {
                    // Old and new CRTs read a doubled quote inside quotes differently.
                    need(!(quoted && n + 1 < text.size() && text[n + 1] == '"'),
                         "A command string doubles a quote inside quotes");
                    quoted = !quoted;
                }
                ++n;
                continue;
            }
            argument.append(slashes, '\\');
            if (n >= text.size() || (!quoted && (text[n] == ' ' || text[n] == '\t'))) break;
            need(quoted || std::string_view("&|<>^").find(text[n]) == std::string_view::npos,
                 "A command string uses shell syntax");
            argument += text[n++];
        }
        need(!quoted, "A command string has an unclosed quote");
        need(out.size() < 4097, "Compile record argument count exceeded");
        out.push_back(std::move(argument));
    }
    return out;
}
CompileDatabase::CompileDatabase(std::shared_ptr<const CompileDatabaseData> data) : data_(std::move(data)) {}
std::span<const CompileRecord> CompileDatabase::records() const noexcept { return data_->records; }
const std::string& CompileDatabase::sha256() const noexcept { return data_->hash; }
CompileDatabase parse_compile_database(std::string_view input, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(input.size() <= 8 * 1024 * 1024, "Compile database exceeds 8 MiB");
    // Capture before a progress callback can modify the caller's original.
    const std::string owned(input);
    detail::task_progress(control, "compile-database", 0);
    auto staged = std::make_shared<CompileDatabaseData>();
    RecordReader reader(*staged, control);
    need(Json::sax_parse(owned, &reader) && reader.complete(),
         "Compile database is not valid UTF-8 JSON in the supported format");
    detail::Sha256 hash;
    for (std::size_t offset = 0; offset < owned.size(); offset += 65536) {
        detail::task_checkpoint(control);
        hash.update(std::string_view(owned).substr(offset, 65536));
    }
    staged->hash = hash.finish();
    return CompileDatabase(std::move(staged));
}
CommandProposal compile_record_proposal(const CompileRecord& record, fs::path root,
                                        detail::ProcessEnvironment environment, std::optional<fs::path> resolved,
                                        std::stop_token stop)
{
    const auto arguments = record.command ? decode_command_line(*record.command) : record.arguments;
    need(!arguments.empty(), "Compile record requires an executable argument");
    // Check the actual argv too: a copied public record cannot clear the flag
    // to bypass response-file admission.
    for (std::size_t i = 1; i < arguments.size(); ++i)
        need(!arguments[i].starts_with('@'), "Read the compile record's response files before replaying the command");
    CommandSpecification specification;
    specification.project_root = std::move(root);
    auto& command = specification.process;
    const auto recorded_executable = path(arguments.front());
    if (recorded_executable.is_absolute() && resolved)
        need(*resolved == recorded_executable, "An absolute recorded compiler cannot be substituted during replay");
    if (!recorded_executable.is_absolute() && recorded_executable.has_parent_path()) {
        const auto exact = (directory(record) / recorded_executable);
        if (resolved)
            need(*resolved == exact, "A relative recorded compiler path must resolve against its recorded directory");
        command.executable = exact;
    } else
        command.executable = resolved ? *resolved : recorded_executable;
    need(command.executable.is_absolute(),
         "Choose the executable for this compile record. The importer does not use PATH");
    command.working_directory = directory(record);
    command.environment = std::move(environment);
    command.output_policy = detail::ProcessOutputPolicy::RetainTail;
    for (std::size_t i = 1; i < arguments.size(); ++i)
        command.arguments.push_back(path(arguments[i]));
    return propose_command(std::move(specification), stop);
}
fs::path compile_record_source(const CompileRecord& record)
{
    const auto source = path(record.source);
    return (source.is_absolute() ? source : directory(record) / source);
}
std::optional<fs::path> compile_record_output(const CompileRecord& record)
{
    if (!record.output)
        return {};
    const auto output = path(*record.output);
    return (output.is_absolute() ? output : directory(record) / output);
}
} // namespace diffzilla::build
