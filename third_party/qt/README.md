# Qt SDK provenance

The optional Widgets GUI uses the shared Qt 6.11.2 MSVC2022 x64 SDK. Only the qtbase archive is installed. Core, Gui, Widgets, Test, qtpaths, and windeployqt are available in that archive; Qt Creator and Qt Tools are not required.

The SDK is external build input under .local/qt, not vendored source. tools/bootstrap_qt.ps1 installs it through aqtinstall commit 8c3695d4a4e1ceabf6a74dc6c79681656dc6b74b. That commit includes the upstream Windows Qt 6.11 repository-layout fix. CMake never downloads the SDK.

Qt's installed SBOM identifies qtbase source commit ef55f427f2c8b410d34f8a7681020a3000cf6866. SOURCES.json records the exact SDK revision, source locations, and hashes of the unchanged upstream license texts copied into LICENSES.

Qt Core, Gui, and Widgets provide the LGPL-3.0-only, GPL-2.0-only, and GPL-3.0-only license alternatives stated by their source and SBOM, as well as commercial licensing. The SDK includes third-party components with their own licenses. Local deployment copies these license texts and the SDK's complete SPDX SBOM; that SDK-level inventory includes components not used by this application.

tools/deploy_gui.ps1 stages the application, required Qt DLLs/plugins, dependency notices, and a source/file manifest. It excludes compiler runtime files and SDK/development content. Release packages require the official Microsoft Visual C++ 2015-2022 x64 Redistributable. Debug staging is for developer and CI verification. The scripts do not publish packages.

Upstream references:
- https://doc.qt.io/qt-6.11/windows.html
- https://doc.qt.io/qt-6.11/windows-deployment.html
- https://doc.qt.io/qt-6.11/licensing.html
- https://github.com/miurahr/aqtinstall/pull/1000
- https://github.com/qt/qtbase/tree/ef55f427f2c8b410d34f8a7681020a3000cf6866
