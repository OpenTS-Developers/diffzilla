# Legacy include-reporting observations

The synthetic unit, headers and line-override unit are compiled/preprocessed
only; generated outputs never execute. tools/probe_type_includes.py records
source/collector/compiler hashes, the help version, option refusal and reported
preprocessor filenames. Raw logs stay in its new private --out directory.

CL 11.00.7022 and 12.00.8168 both ignore /showIncludes with D4002. /E emits
#line directives naming ordinary headers and caller-supplied logical names.
The line-override unit names reported-not-read.h even though that file does not
exist. These records cannot certify complete source/header dependency coverage.
The facts describe these exact installed builds, not every compiler release.
