#pragma once
#include "diffzilla/model.hpp"
#include <Zydis/Zydis.h>

namespace diffzilla::detail
{
// The one place that sets up a decoder for the original's and the objects' code: 32-bit x86.
inline ZydisDecoder code_decoder()
{
    ZydisDecoder decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32)))
        throw ValidationError("Cannot initialize the x86 decoder");
    return decoder;
}
} // namespace diffzilla::detail
