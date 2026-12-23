#include "gui/symbol_names.hpp"

#include <atomic>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include "test_case.hpp"

namespace {
using namespace diffzilla::gui;

void expect(const QString& actual, const QString& expected, const char* context)
{
    ::diffzilla::test::need(true, "Local check helper reached");
    if (actual != expected) throw std::runtime_error(std::string(context) + ": expected ["
        + expected.toStdString() + "] but received [" + actual.toStdString() + "]");
}

void fallback()
{
    const std::vector<QString> names{
        {}, QStringLiteral("plain_name"), QStringLiteral("_malloc"), QStringLiteral("__private"),
        QStringLiteral("_ZN3foo3bar17h0123456789abcdefE"), QStringLiteral("_RNvCs1234_4demo4main"),
        QStringLiteral("@Unit@Widget@Method$qv"), QStringLiteral("WatcomName_"),
        QStringLiteral("?unknown"), QStringLiteral("?foo@@"), QStringLiteral("?foo@@garbage"),
        QStringLiteral("?foo@@YAXXZgarbage"), QStringLiteral("__imp_?unknown"),
        QStringLiteral("_Foo@3"), QStringLiteral("_Foo@08"), QStringLiteral("_Foo@-4"),
        QStringLiteral("_Foo@4294967296"), QStringLiteral("_Foo@4garbage"), QStringLiteral("_Foo@@4"),
        QStringLiteral("__imp_"), QStringLiteral("_9name@4"), QString::fromUtf8("_\xc3\xa9toile"),
        QStringLiteral("?a@@YAHD@Z\n"), QString::fromLatin1("?a@@YAHD@Z\0tail", 15),
        u'?' + QString(4096, u'x') + QStringLiteral("@@YAXXZ")
    };
    for (const auto& raw : names) {
        expect(readable_symbol_name(raw), raw, "readable fallback");
        expect(full_symbol_signature(raw), raw, "signature fallback");
    }
}

void c_decorations()
{
    expect(printable_symbol_name(QStringLiteral("_plain")), QStringLiteral("_plain"), "plain name unchanged");
    expect(printable_symbol_name(QString::fromLatin1("\x7f" "KERNEL32_NULL_THUNK_DATA")), QStringLiteral("\\x7fKERNEL32_NULL_THUNK_DATA"), "control character shown");
    expect(readable_symbol_name(QStringLiteral("_CreateFileA@28")), QStringLiteral("CreateFileA"), "stdcall");
    expect(full_symbol_signature(QStringLiteral("_CreateFileA@28")),
        QStringLiteral("__stdcall CreateFileA [28 argument bytes]"), "stdcall details");
    expect(readable_symbol_name(QStringLiteral("@Fast@12")), QStringLiteral("Fast"), "fastcall");
    expect(full_symbol_signature(QStringLiteral("@Fast@12")),
        QStringLiteral("__fastcall Fast [12 argument bytes]"), "fastcall details");
    expect(readable_symbol_name(QStringLiteral("__private@8")), QStringLiteral("_private"), "real underscore retained");
    expect(readable_symbol_name(QStringLiteral("_foo_bar@0")), QStringLiteral("foo_bar"), "zero arguments");
    expect(readable_symbol_name(QStringLiteral("__imp__CreateFileA@28")), QStringLiteral("import CreateFileA"), "import stdcall");
    expect(full_symbol_signature(QStringLiteral("__imp__CreateFileA@28")),
        QStringLiteral("import __stdcall CreateFileA [28 argument bytes]"), "import convention");
    expect(readable_symbol_name(QStringLiteral("__imp__malloc")), QStringLiteral("import _malloc"), "ambiguous import underscore");
    expect(readable_symbol_name(QStringLiteral("__imp_CreateFileA")), QStringLiteral("import CreateFileA"), "plain import");
}

struct Name { const char* raw; const char* readable; const char* full; };

void vc6_names()
{
#ifdef _WIN32
    const Name names[]{
        {"?Timer_Callback_Audio_Handler@@YAKPAU_VQAHandle@@@Z", "Timer_Callback_Audio_Handler",
            "unsigned long __cdecl Timer_Callback_Audio_Handler(struct _VQAHandle *)"},
        {"?End@Benchmark@@QAEXXZ", "Benchmark::End", "public: void __thiscall Benchmark::End(void)"},
        {"?ActionName@@3QBQBDB", "ActionName", "char const * const * const ActionName"},
        {"??_7AnimFile@@6B@", "AnimFile::`vftable'", "const AnimFile::`vftable'"},
        {"??1AlphaLightingRemapInitClass@@QAE@XZ", "AlphaLightingRemapInitClass::~AlphaLightingRemapInitClass",
            "public: __thiscall AlphaLightingRemapInitClass::~AlphaLightingRemapInitClass(void)"},
        {"??_7?$RLEBlitTransZRemapXlatZReadWrite@E@@6B@", "RLEBlitTransZRemapXlatZReadWrite<unsigned char>::`vftable'",
            "const RLEBlitTransZRemapXlatZReadWrite<unsigned char>::`vftable'"}
    };
    for (const auto& entry : names) {
        const auto raw = QString::fromLatin1(entry.raw);
        expect(readable_symbol_name(raw), QString::fromLatin1(entry.readable), "VC6 readable");
        expect(full_symbol_signature(raw), QString::fromLatin1(entry.full), "VC6 signature");
        expect(raw, QString::fromLatin1(entry.raw), "raw identity retained");
    }
    expect(readable_symbol_name(QStringLiteral("__imp_?End@Benchmark@@QAEXXZ")),
        QStringLiteral("import Benchmark::End"), "import C++");
    const QString long_name(4000, u'x');
    expect(readable_symbol_name(u'?' + long_name + QStringLiteral("@@YAXXZ")), long_name, "long name not truncated");
    expect(full_symbol_signature(u'?' + long_name + QStringLiteral("@@YAXXZ")),
        QStringLiteral("void __cdecl ") + long_name + QStringLiteral("(void)"), "long signature not truncated");
#else
    expect(readable_symbol_name(QStringLiteral("?End@Benchmark@@QAEXXZ")),
        QStringLiteral("?End@Benchmark@@QAEXXZ"), "unsupported host fallback");
#endif
}

void concurrent_calls()
{
#ifdef _WIN32
    std::atomic<bool> failed = false;
    {
        std::vector<std::jthread> threads;
        for (unsigned i = 0; i < 4; ++i) {
            threads.emplace_back([&] {
                for (unsigned call = 0; call < 64; ++call) {
                    if (readable_symbol_name(QStringLiteral("?End@Benchmark@@QAEXXZ")) != QStringLiteral("Benchmark::End")
                        || full_symbol_signature(QStringLiteral("?ActionName@@3QBQBDB")) != QStringLiteral("char const * const * const ActionName")) {
                        failed = true;
                    }
                }
            });
        }
    }
    ::diffzilla::test::need(!failed, "Concurrent DbgHelp calls changed the result");
#endif
}

void watcom_cpp_names()
{
    const Name names[]{
        // Functions, operators and data.
        {"W?Run$n()v", "Run", "void Run()"},
        {"W?Run$:Unit$n(ipnxa)i", "Unit::Run", "int Unit::Run(int, char const *)"},
        {"W?Size$:Unit$n.x()ul", "Unit::Size", "unsigned long Unit::Size() const"},
        {"W?Get$:Unit$n.yx()uc", "Unit::Get", "unsigned char Unit::Get() volatile const"},
        {"W?$ct:Unit$n(i)_", "Unit::Unit", "Unit::Unit(int)"},
        {"W?$dt:Part$:Unit$n()_", "Unit::Part::~Part", "Unit::Part::~Part()"},
        {"W?$cv:Unit$n.x()pnxa", "Unit::operator char const *", "Unit::operator char const *() const"},
        {"W?$aa:Unit$n(rnx$0$)rn$0$", "Unit::operator=", "Unit & Unit::operator=(Unit const &)"},
        {"W?$rb:Unit$n(rnx$0$)i", "Unit::operator!=", "int Unit::operator!=(Unit const &)"},
        {"W?$op:Unit$n(i)i", "Unit::operator()", "int Unit::operator()(int)"},
        {"W?$oun(ii)i", "operator||", "int operator||(int, int)"},
        {"W?$nwn(ui)pnv", "operator new", "void * operator new(unsigned int)"},
        {"W?$dan(pnv)v", "operator delete[]", "void operator delete[](void *)"},
        {"W?count$ni", "count", "int count"},
        {"W?table$:Unit$n[]xi", "Unit::table", "int const Unit::table[]"},
        {"W?grid$n[][3]s", "grid", "short grid[][3]"},
        // Types.
        {"W?All$n(abcdilstqwze)v", "All",
            "void All(char, float, signed char, double, int, long, short, long double, bool, wchar_t, __int64, ...)"},
        {"W?hook$npn(ia)i", "hook", "int (* hook)(int, char)"},
        {"W?hooks$n[]pn()v", "hooks", "void (* hooks[])()"},
        {"W?rows$npn[3]i", "rows", "int (* rows)[3]"},
        {"W?Pick$n(i)pn(a)v", "Pick", "void (* Pick(int))(char)"},
        {"W?Sort$n(pnpn(pnvpnv)i)v", "Sort", "void Sort(int (**)(void *, void *))"},
        {"W?Far$f(pfa)v", "Far", "void __far Far(char __far *)"},
        {"W?Base$n(pjvapjsapjl05_TEXTa)v", "Base", "void Base(char __based(void) *, char __based(__self) *, char __based(\"_TEXT\") *)"},
        {"W?Last$nxpnyi", "Last", "int volatile * const Last"},
        {"W?call$nm$Unit$$n(i)v", "call", "void (Unit::* call)(int)"},
        {"W?field$nm$Unit$$ni", "field", "int Unit::* field"},
        {"W?Kind$n($$TE$$)v", "Kind", "void Kind(`anonymous enum')"},
        // A digit is an earlier name. Every name counts, and an operator or a block doesn't.
        {"W?Find$:List$n(pn$Node$$pn$2$)rn$1$", "List::Find", "List & List::Find(Node *, Node *)"},
        {"W?Mark$:Unit$n($Mode$:1$)$2:1$", "Unit::Mark", "Unit::Mode Unit::Mark(Unit::Mode)"},
        {"W?last$:.0$:?Run$n(i)i:Unit$n$2$", "Unit::Run::.0::last", "Unit Unit::Run(int)::.0::last"},
        {"W?last$:.1a$:?$ctn()_:Unit$ni", "Unit::Unit::.1a::last", "int Unit::Unit()::.1a::last"},
        // Templates.
        {"W?Add$:List$::1n$Unit$$n(rnx$2$)v", "List<Unit>::Add", "void List<Unit>::Add(Unit const &)"},
        {"W?$ct:List$::1npnan(rnx$0::1npna$)_", "List<char *>::List", "List<char *>::List(List<char *> const &)"},
        {"W?bits$n$Bits$::1ni020z01y$", "bits", "Bits<int, 64, -1> bits"},
        {"W?all$n$List$::1n$List$::1ni$$", "all", "List<List<int>> all"},
        {"W?old$:.0$:?Gcd$n(i)i::1nini", "Gcd<int>::.0::old", "int Gcd<int>(int)::.0::old"},
        {"W?Get$:Slot$::?Main$nin(rn$1::?2ni$)i", "Slot<&Main>::Get", "int Slot<&Main>::Get(Slot<&Main> &)"},
        {"W?Run$:Hook$::?Call$n(a)in(rn$Unit$$)v", "Hook<&Call>::Run", "void Hook<&Call>::Run(Unit &)"},
        {"W?Run$:Pair$::?Main$ni?Last$:Unit$ni05zn(pn$4$)v", "Pair<&Main, &Unit::Last, 5>::Run", "void Pair<&Main, &Unit::Last, 5>::Run(Unit *)"},
        // What the compiler makes by itself.
        {"W?$Wvf08o0:Unit$$nx[]pn()v", "Unit::`vftable'", "Unit::`vftable'"},
        {"W?$Wvf0do1c:Part$:Unit$$nx[]pn()v", "", ""},
        {"W?$Wvf0fo1c:Part$:Unit$$nx[]pn()v", "Unit::Part::`vftable' at offset 48", "Unit::Part::`vftable' at offset 48"},
        {"W?$Wvb08o4:Unit$$nx[]ui", "Unit::`vbtable' at offset 4", "Unit::`vbtable' at offset 4"},
        {"W?$Wva08o0:Unit$$nx[]uc", "Unit::`RTTI'", "Unit::`RTTI'"},
        {"W?$Wts08n$Unit$$$nx[]uc", "Unit `type signature'", "Unit `type signature'"},
        {"W?$Wth04nrni$nx[]uc", "int & `throw information'", "int & `throw information'"},
        {"W?$Wti07$Unit$$$n[]uc", "Unit `type id'", "Unit `type id'"},
        {"W?$Wda0212$:Unit$n(ui)pnv", "Unit::`destructor for an array of 12'", "Unit::`destructor for an array of 12'"},
        {"W?$Wcm012$nx[]uc", "`state table command 2'", "`state table command 2'"},
        {"W?$Wbi00$:.0$:?Run$n(i)vn[]uc", "Run::.0::`initialized flag'", "Run(int)::.0::`initialized flag'"},
        {"W?$Wsi09name$n[]a$:.0$:?Run$n(i)vnx[]a", "Run::.0::`initial value of name'", "Run(int)::.0::`initial value of name'"},
        {"W?$Wdf0bRun$n(ii)i1$:Unit$n()i", "Unit::`default argument 2 of Run'", "Unit::`default argument 2 of Run(int, int)'"},
        {"W?$Wdf09$ctn(i)_0$:Unit$n()i", "Unit::`default argument 1 of constructor'", "Unit::`default argument 1 of constructor(int)'"},
        {"W?$Wdf0lm$n(iiiiiiiiiiiii)i10$:P$n()i", "P::`default argument 11 of m'",
            "P::`default argument 11 of m(int, int, int, int, int, int, int, int, int, int, int, int, int)'"},
        {"W?$Wmp09Run$n(i)v$:Unit$n()pn(i)v", "Unit::`member pointer thunk to Run'", "Unit::`member pointer thunk to Run(int)'"},
        {"W?$Wvt0mRun:Unit$c$:0Run$n(i)v$:Base$n(i)v", "Base::`virtual function thunk to Unit::Run'",
            "Base::`virtual function thunk to Unit::Run(int)'"},
        {"W?$Wvt0p$opDTOR$:Unit$o2i$:0$dtn()_$:Base$n()pnv", "", ""},
        {"W?$Wvt0r$opDTOR$:Unit$o2i$:0$dtn()_$:Base$n()pnv", "Base::`virtual function thunk to Unit::~Unit'",
            "Base::`virtual function thunk to Unit::~Unit()'"},
        {"W?.fn_init$n()v", "`module initializer'", "void `module initializer'()"},
        {"W?.mod_init$npn()v", "`module initializer pointer'", "void (* `module initializer pointer')()"},
    };
    for (const auto& entry : names) {
        // An empty text is a name that nothing can be read from, here because the length of the own text is wrong.
        const auto raw = QString::fromLatin1(entry.raw);
        const auto text = [&](const char* expected) { return *expected ? QString::fromLatin1(expected) : raw; };
        expect(readable_symbol_name(raw), text(entry.readable), entry.raw);
        expect(full_symbol_signature(raw), text(entry.full), entry.raw);
    }
    expect(readable_symbol_name(QStringLiteral("__imp_W?Run$:Unit$n()v")), QStringLiteral("import Unit::Run"), "import");
}

void watcom_unread_names()
{
    const char* names[]{
        "W?", "W?Run", "W?Run$", "W?Run$n(", "W?Run$n()", "W?Run$n()v ", "W?Run$n()vv", "W?Run$n()v!", "w?Run$n()v",
        "W?$", "W?$zz:Unit$n()v", "W?$AA:Unit$n()v", "W?$ctn()_", "W?$ov:Unit$n()v", "W?Run$:$n()v", "W?Run$:1$n()v",
        "W?Run$n(pn$3$)v", "W?Run$n(pn$Unit$)v", "W?x$nui$", "W?x$nub", "W?x$nuui", "W?x$nk", "W?x$n[12i", "W?x$n$Bits$::$",
        "W?x$n$Bits$::1$", "W?x$n$Bits$::0z$", "W?x$n$Bits$::0wz$", "W?Run$n(i)n(i)v", "W?$Wzz01a$ni", "W?$Wvfzzo0:Unit$$nx[]pn()v",
        "W?$Wvf07o0:Unit$$nx[]pn()v", "W?$Wda01a$:Unit$n(ui)pnv", "W?Run$:$Wcm012$n()v",
        "W?$Wdf0dRun$n(i)i1000$:Unit$n()i", "W?Run$:Slot$::?n()v", "W?Run$:Slot$::?Main$n()v",
        // Watcom cuts off a long name and adds a number made from the whole name.
        "T?12abRun$n(pn$Unit$"
    };
    for (const auto* name : names) {
        const auto raw = QString::fromLatin1(name);
        expect(readable_symbol_name(raw), raw, "unread name");
        expect(full_symbol_signature(raw), raw, "unread signature");
    }
    const auto unread = [](const QString& raw) { expect(full_symbol_signature(raw), raw, "limit"); };
    unread(QStringLiteral("W?x$n") + QString(3000, u'p') + u'i');
    unread(QStringLiteral("W?x$n") + QString(3000, u'('));
    unread(QStringLiteral("W?x$n") + QStringLiteral("$A$::1").repeated(600));
    unread(QStringLiteral("W?x$:?").repeated(600));
    // Every short reference stands for a long name.
    unread(u"W?" + QString(1000, u'x') + QStringLiteral("$n(") + QStringLiteral("$0$").repeated(900) + QStringLiteral(")v"));
}

void watcom_c_names()
{
    const auto check = [](const char* raw, const char* readable, const char* full) {
        expect(readable_symbol_name(QString::fromLatin1(raw)), QString::fromLatin1(readable), raw);
        expect(full_symbol_signature(QString::fromLatin1(raw)), QString::fromLatin1(full), raw);
    };
    check("main_", "main_", "main_");
    check("_count", "_count", "_count");
    use_watcom_c_names(true);
    try {
        check("main_", "main", "main");
        check("_count", "count", "count");
        check("_Open@8", "Open", "__stdcall Open [8 argument bytes]");
        check("__imp__Open@8", "import Open", "import __stdcall Open [8 argument bytes]");
        check("__imp__Open", "import Open", "import Open");
        check("W?Run$n()v", "Run", "void Run()");
        for (const auto* same : {"plain", "_exit_", "__chk__", "__CHK", "_", "__", "_9", "_TEXT", "_DATA", "_BSS", "a.b_", "IF@EXP"}) check(same, same, same);
    } catch (...) {
        use_watcom_c_names(false);
        throw;
    }
    use_watcom_c_names(false);
    check("main_", "main_", "main_");
}

void two_names_shown_together()
{
    const auto check = [](const char* first, const char* second, const char* first_shown, const char* second_shown) {
        const auto shown = readable_symbol_names(QString::fromLatin1(first), QString::fromLatin1(second));
        expect(shown.first, QString::fromLatin1(first_shown), first);
        expect(shown.second, QString::fromLatin1(second_shown), second);
    };
    check("_Open@8", "_Close@8", "Open", "Close");
    check("_Open@8", "_Open@8", "Open", "Open");
    check("_Open@8", "@Open@8", "_Open@8", "@Open@8");
    check("_Open@8", "Open", "_Open@8", "Open");
    check("W?Run$n(i)v", "W?Run$n(a)v", "W?Run$n(i)v", "W?Run$n(a)v");
    check("_Open@8", "", "Open", "");
}

void watcom_corrupted_names()
{
    const std::vector<std::string> seeds{
        "W?Find$:List$::1npn$Unit$$n.x(rnx$0::1npn$2$$pn(ipnxa)v)$Mode$:1$", "W?last$:.0$:?$ctn(i)_:Unit$n[][3]$2$",
        "W?bits$n$Bits$::1ni020z01y$", "W?call$nm$Unit$$n(i)pn[3]xuc", "W?$cv:Unit$n()pn()v",
        "W?$Wvf0fo1c:Part$:Unit$$nx[]pn()v", "W?$Wvt0r$opDTOR$:Unit$o2i$:0$dtn()_$:Base$n()pnv",
        "W?$Wdf0bRun$n(ii)i1$:Unit$n()i", "W?$Wsi09name$n[]a$:.0$:?Run$n(i)vnx[]a", "W?x$n(pjl05_TEXTa)v"};
    constexpr std::string_view letters = "abcdefijlmnoprstuvwxyz0123456789$$$:::?.()[]WTE_";
    std::mt19937 random(1);
    const auto at = [&](std::size_t size) { return std::uniform_int_distribution<std::size_t>(0, size - 1)(random); };
    std::size_t read = 0;
    for (int round = 0; round < 20000; ++round) {
        auto name = seeds[at(seeds.size())];
        for (auto change = at(4) + 1; change-- > 0;) {
            const auto place = 2 + at(name.size() - 2);
            switch (at(4)) {
            case 0: name[place] = letters[at(letters.size())]; break;
            case 1: name.insert(place, 1, letters[at(letters.size())]); break;
            case 2: name.erase(place, 1 + at(3)); break;
            default: name.insert(place, name.substr(2 + at(name.size() - 2), 1 + at(20))); break;
            }
            if (name.size() < 4) name += "ni";
        }
        const auto raw = QString::fromStdString(name);
        const auto readable = readable_symbol_name(raw), full = full_symbol_signature(raw);
        // Both texts come from one reading: it works for both or for none.
        ::diffzilla::test::need(!readable.isEmpty() && !full.isEmpty() && full.size() < 100000 && (readable == raw) == (full == raw),
            "A changed name was read in part: " + name);
        read += readable != raw;
    }
    ::diffzilla::test::need(read > 100 && read < 19900, "The changed names don't cover both outcomes");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"fallback", fallback},
        {"c_decorations", c_decorations},
        {"vc6_names", vc6_names},
        {"concurrent_calls", concurrent_calls},
        {"watcom_cpp_names", watcom_cpp_names},
        {"watcom_unread_names", watcom_unread_names},
        {"watcom_c_names", watcom_c_names},
        {"watcom_corrupted_names", watcom_corrupted_names},
        {"two_names_shown_together", two_names_shown_together},
    });
}
