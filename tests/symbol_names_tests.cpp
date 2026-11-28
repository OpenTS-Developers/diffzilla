#include "gui/symbol_names.hpp"

#include <atomic>
#include <iostream>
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

void vc6_names()
{
#ifdef _WIN32
    struct Name { const char* raw; const char* readable; const char* full; };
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

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"fallback", fallback},
        {"c_decorations", c_decorations},
        {"vc6_names", vc6_names},
        {"concurrent_calls", concurrent_calls},
    });
}
