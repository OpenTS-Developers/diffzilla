#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/post_link.hpp"
namespace diffzilla::diff
{
void capture_real_literal_values_source(SymbolInput&, const PeImage&, const PostLinkPatchSet*,
                                        const NativeTaskControl*);
// Reads what a numbered name holds; a field whose bytes can't be read keeps none and stays a difference.
void capture_numbered_data_source(SymbolInput&, const PeImage&, const PostLinkPatchSet*, const NativeTaskControl*);
}
