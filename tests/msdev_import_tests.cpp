// Synthetic Developer Studio projects and exported makefiles; nothing is built.
#include "msdev_import.hpp"

#include <iostream>
#include <stdexcept>

using namespace diffzilla::detail;
namespace
{
void need(bool value, const std::string& text)
{
    if (!value)
        throw std::runtime_error(text);
}
template <class F> void refuses(F&& f, std::string_view text)
{
    try {
        f();
    } catch (const std::runtime_error& error) {
        need(std::string_view(error.what()).find(text) != std::string_view::npos,
             std::string("Wrong refusal: ") + error.what());
        return;
    }
    throw std::runtime_error("Accepted: " + std::string(text));
}
std::vector<std::string> arguments(const nlohmann::json& record)
{
    return record.at("arguments").get<std::vector<std::string>>();
}
std::string joined(const std::vector<std::string>& values)
{
    std::string out;
    for (const auto& v : values)
        out += (out.empty() ? "" : " ") + v;
    return out;
}
// The shape MSDEV 6 writes: two configurations, a PCH creator and users, an
// excluded file, a custom build step and per-file overrides.
constexpr const char* dsp = R"msdev(# Microsoft Developer Studio Project File - Name="Game" - Package Owner=<4>
# Microsoft Developer Studio Generated Build File, Format Version 6.00
# ** DO NOT EDIT **

# TARGTYPE "Win32 (x86) Application" 0x0101

CFG=Game - Win32 Release
!MESSAGE This is not a valid makefile.
!MESSAGE "Game - Win32 Release" (based on "Win32 (x86) Application")
!MESSAGE "Game - Win32 Debug" (based on "Win32 (x86) Application")
!MESSAGE

# Begin Project
# PROP AllowPerConfigDependencies 0
# PROP Scc_ProjName ""
CPP=cl.exe
RSC=rc.exe

!IF  "$(CFG)" == "Game - Win32 Release"

# PROP BASE Intermediate_Dir "Release"
# PROP Intermediate_Dir "Build/Game"
# ADD BASE CPP /nologo /W3 /GX /O2 /D "WIN32" /YX /FD /c
# ADD CPP /nologo /W3 /GX /Zi /O2 /I "..\lib\code\\" /D "WIN32" /D "NDEBUG" /Yu"stdafx.h" /FD /c
# ADD LINK32 kernel32.lib /nologo /map /machine:I386

!ELSEIF  "$(CFG)" == "Game - Win32 Debug"

# PROP Intermediate_Dir "Debug"
# ADD CPP /nologo /MTd /W3 /Gm /ZI /Od /D "WIN32" /D "_DEBUG" /FR /FD /c
# SUBTRACT CPP /YX /Yc /Yu

!ENDIF

# Begin Target

# Name "Game - Win32 Release"
# Name "Game - Win32 Debug"
# Begin Group "Source Files"

# PROP Default_Filter "cpp;c"
# Begin Source File

SOURCE=.\code\stdafx.cpp
# ADD CPP /Yc"stdafx.h"
# End Source File
# Begin Source File

SOURCE=.\code\unit.cpp
# End Source File
# Begin Source File

SOURCE=".\code\fast path.cpp"

!IF  "$(CFG)" == "Game - Win32 Release"

# ADD CPP /W4 /O1 /D "FAST=1"
# SUBTRACT CPP /Yu

!ELSEIF  "$(CFG)" == "Game - Win32 Debug"

# PROP Exclude_From_Build 1

!ENDIF

# End Source File
# Begin Source File

SOURCE=.\code\blit.asm

!IF  "$(CFG)" == "Game - Win32 Release"

# Begin Custom Build - Assembling
InputPath=.\code\blit.asm
"$(IntDir)\blit.obj" : $(SOURCE) "$(INTDIR)"
	ml /c /Fo$(IntDir)\blit.obj $(InputPath)
# End Custom Build

!ENDIF

# End Source File
# Begin Source File

SOURCE=.\code\custom.c
# PROP Ignore_Default_Tool 1
# Begin Custom Build
InputPath=.\code\custom.c
# End Custom Build
# End Source File
# Begin Source File

SOURCE=.\code\game.rc
# End Source File
# Begin Source File

SOURCE=.\code\unit.h
# End Source File
# End Group
# End Target
# End Project
)msdev";
} // namespace
int main()
{
    try {
        const std::filesystem::path root = std::filesystem::path("C:/work/game");
        auto release = import_dsp(dsp, {}, root);
        need(release.project == "Game" && release.configuration == "Game - Win32 Release" &&
                 release.configurations == std::vector<std::string>{"Game - Win32 Release", "Game - Win32 Debug"},
             "Configurations were not read");
        need(release.compile_commands.size() == 3, "Release compiles three sources");
        const auto& creator = release.compile_commands[0];
        // /Yc replaces /Yu in place; /Fp precedes it; /Fo and /Fd precede /FD.
        need(joined(arguments(creator)) ==
                 "cl.exe /nologo /W3 /GX /Zi /O2 /I ..\\lib\\code\\ /D WIN32 /D NDEBUG /Fp.\\Build/Game\\Game.pch "
                 "/Ycstdafx.h /Fo.\\Build/Game\\ /Fd.\\Build/Game\\ /FD /c .\\code\\stdafx.cpp",
             "PCH creator command: " + joined(arguments(creator)));
        need(creator.at("output") == ".\\Build/Game\\stdafx.obj" && creator.at("directory") == "C:/work/game",
             "Creator output or directory");
        need(joined(arguments(release.compile_commands[1])).find("/Fp.\\Build/Game\\Game.pch /Yustdafx.h") !=
                 std::string::npos,
             "PCH user keeps the project /Yu");
        // A per-file /W4 and /O1 replace their families; a new /D goes before /FD; /Yu is removed.
        need(joined(arguments(release.compile_commands[2])) ==
                 "cl.exe /nologo /W4 /GX /Zi /O1 /I ..\\lib\\code\\ /D WIN32 /D NDEBUG /D FAST=1 "
                 "/Fo.\\Build/Game\\ /Fd.\\Build/Game\\ /FD /c .\\code\\fast path.cpp",
             "Overridden file: " + joined(arguments(release.compile_commands[2])));
        need(release.skipped.size() == 2, "Release skips the custom step and the resource");
        const auto skipped = [&](const MsdevImport& i, std::string_view file) {
            for (const auto& s : i.skipped)
                if (s.at("file").get<std::string>() == file)
                    return s.at("reason").get<std::string>();
            return std::string{};
        };
        need(skipped(release, ".\\code\\custom.c") == "custom build step" &&
                 skipped(release, ".\\code\\game.rc").starts_with("resource"),
             "Custom build or resource not reported");

        const auto debug = import_dsp(dsp, "Game - Win32 Debug", root);
        need(debug.compile_commands.size() == 2 && skipped(debug, ".\\code\\fast path.cpp") ==
                                                       "excluded from this configuration",
             "Debug exclusion");
        // /FR takes the intermediate directory; without a PCH there is no /Fp.
        need(joined(arguments(debug.compile_commands[1])) ==
                 "cl.exe /nologo /MTd /W3 /Gm /ZI /Od /D WIN32 /D _DEBUG /FR.\\Debug\\ /Fo.\\Debug\\ /Fd.\\Debug\\ "
                 "/FD /c .\\code\\unit.cpp",
             "Debug user: " + joined(arguments(debug.compile_commands[1])));
        // A file /Yc in a configuration without a PCH goes before /FD, after /FR.
        need(joined(arguments(debug.compile_commands[0])).find("/FR.\\Debug\\ /Fp.\\Debug\\Game.pch /Ycstdafx.h "
                                                                "/Fo.\\Debug\\") != std::string::npos,
             "Debug creator: " + joined(arguments(debug.compile_commands[0])));

        refuses([&] { (void)import_dsp(dsp, "Game - Win32 Profile", root); }, "Unknown configuration");
        need(import_dsp(dsp, "GAME - WIN32 DEBUG", root).configuration == "Game - Win32 Debug",
             "Configuration names ignore case");
        std::string stale = dsp;
        stale.replace(stale.find("CFG=Game - Win32 Release"), 24, "CFG=Game - Win32 Old");
        const auto first = import_dsp(stale, {}, root);
        need(first.configuration == "Game - Win32 Release" && first.configuration_note.find("Old") != std::string::npos,
             "A stale default selects the first configuration");
        std::string odd = dsp;
        odd.replace(odd.find("# Begin Target"), 14, "# Begin Target\n# FROB 1");
        refuses([&] { (void)import_dsp(odd, {}, root); }, "unsupported project line");
        std::string condition = dsp;
        condition.replace(condition.find("!ENDIF"), 6, "!ENDIF\n!IF \"$(OS)\" == \"Windows_NT\"\n!ENDIF");
        refuses([&] { (void)import_dsp(condition, {}, root); }, "unsupported preprocessor line");
        std::string loose = dsp;
        loose.replace(loose.find("/FD /c\n# ADD LINK32"), 6, "/FD /c stray.cpp");
        refuses([&] { (void)import_dsp(loose, {}, root); }, "unexpected compiler argument");

        // The exported makefile of the same project gives the same records.
        constexpr const char* mak = R"msdev(# Microsoft Developer Studio Generated NMAKE File, Based on Game.dsp
!IF "$(CFG)" == ""
CFG=Game - Win32 Release
!MESSAGE No configuration specified. Defaulting to Game - Win32 Release.
!ENDIF
!MESSAGE "Game - Win32 Release" (based on "Win32 (x86) Application")
!MESSAGE "Game - Win32 Debug" (based on "Win32 (x86) Application")

!IF "$(OS)" == "Windows_NT"
NULL=
!ELSE
NULL=nul
!ENDIF

!IF  "$(CFG)" == "Game - Win32 Release"

OUTDIR=.\Build/Game
INTDIR=.\Build/Game

CPP=cl.exe
CPP_PROJ=/nologo /W3 /GX /Zi /O2 /I "..\lib\code\\" /D "WIN32" /D "NDEBUG"\
 /Fp"$(INTDIR)\Game.pch" /Yu"stdafx.h" /Fo"$(INTDIR)\\" /Fd"$(INTDIR)\\" /FD /c
LINK32_OBJS= \
	"$(INTDIR)\stdafx.obj" \
	"$(INTDIR)\unit.obj" \
	"$(INTDIR)\fast path.obj"

!ELSEIF  "$(CFG)" == "Game - Win32 Debug"

INTDIR=.\Debug
CPP=cl.exe
CPP_PROJ=/nologo /MTd /W3 /Gm /ZI /Od /D "WIN32" /D "_DEBUG" /FR"$(INTDIR)\\" /Fo"$(INTDIR)\\"\
 /Fd"$(INTDIR)\\" /FD /c
LINK32_OBJS= \
	"$(INTDIR)\stdafx.obj" \
	"$(INTDIR)\unit.obj"

!ENDIF

.cpp{$(INTDIR)}.obj::
   $(CPP) @<<
   $(CPP_PROJ) $<
<<

!IF "$(CFG)" == "Game - Win32 Release" || "$(CFG)" == "Game - Win32 Debug"
SOURCE=.\code\stdafx.cpp

!IF  "$(CFG)" == "Game - Win32 Release"

CPP_SWITCHES=/nologo /W3 /GX /Zi /O2 /I "..\lib\code\\" /D "WIN32" /D "NDEBUG"\
 /Fp"$(INTDIR)\Game.pch" /Yc"stdafx.h" /Fo"$(INTDIR)\\" /Fd"$(INTDIR)\\" /FD /c

"$(INTDIR)\stdafx.obj" : $(SOURCE) "$(INTDIR)"
	$(CPP) @<<
  $(CPP_SWITCHES) $(SOURCE)
<<

!ELSEIF  "$(CFG)" == "Game - Win32 Debug"

CPP_SWITCHES=/nologo /MTd /W3 /Gm /ZI /Od /D "WIN32" /D "_DEBUG" /FR"$(INTDIR)\\"\
 /Fp"$(INTDIR)\Game.pch" /Yc"stdafx.h" /Fo"$(INTDIR)\\" /Fd"$(INTDIR)\\" /FD /c

!ENDIF

SOURCE=.\code\unit.cpp
SOURCE=".\code\fast path.cpp"

!IF  "$(CFG)" == "Game - Win32 Release"

CPP_SWITCHES=/nologo /W4 /GX /Zi /O1 /I "..\lib\code\\" /D "WIN32" /D "NDEBUG" /D "FAST=1"\
 /Fo"$(INTDIR)\\" /Fd"$(INTDIR)\\" /FD /c

!ENDIF

SOURCE=.\code\game.rc
!ENDIF
)msdev";
        for (const auto* name : {"Game - Win32 Release", "Game - Win32 Debug"}) {
            const auto from_project = import_dsp(dsp, name, root);
            const auto from_makefile = import_exported_makefile(mak, name, root);
            need(from_makefile.compile_commands == from_project.compile_commands,
                 std::string("Makefile and project differ for ") + name + ":\n" + from_makefile.compile_commands.dump(1) +
                     "\n" + from_project.compile_commands.dump(1));
        }
        need(import_exported_makefile(mak, {}, root).configuration == "Game - Win32 Release", "Makefile default");
        std::string guarded = mak;
        guarded.replace(guarded.find("NULL=nul"), 8, "INTDIR=.\\Elsewhere");
        refuses([&] { (void)import_exported_makefile(guarded, {}, root); }, "condition on something other than CFG");
        std::string macro = mak;
        macro.replace(macro.find("/D \"FAST=1\""), 11, "/D \"$(EXTRA)\"");
        refuses([&] { (void)import_exported_makefile(macro, {}, root); }, "unsupported macro");
        std::cout << "msdev_import_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
