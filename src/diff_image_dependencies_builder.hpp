#pragma once
#include "diff_image_dependencies.hpp"
#include "diff_image_capture.hpp"
#include <span>
#include "diff_decision_index.hpp"
#include <map>
#include <vector>
namespace diffzilla::detail { struct DataFieldEvidence; }
namespace diffzilla::diff
{
struct ImageAnalysisContext;
struct ImageModeReport;
struct ImageDependencyBuilder {
    // Only the native producer calls this after pairing/normalization. The
    // paired count must equal the retained capture count or proof is unavailable.
    // An input with no unit gives the key its own saved pairs and masks are kept under.
    static ImageInputDependencies capture(const ProjectReadView&, const PeImage&, const Object&,
                                          const ImageDetailCollection&, std::size_t paired, std::size_t rows,
                                          std::size_t input_index, std::string_view unit, std::size_t limit,
                                          const NativeTaskControl* = nullptr, std::string_view object_key = {},
                                          const ImageDecisionIndex* = nullptr);
    // Collect the proof while the paired inputs are live, before detail eviction.
    class Input {
      public:
        Input(const ProjectReadView&, const PeImage&, const Object&, std::size_t input_index,
              std::string_view unit, std::size_t limit, const NativeTaskControl*, std::string_view object_key,
              const ImageDecisionIndex*, std::optional<std::size_t> definition_index = {});
        void add(const SymbolInput& target, const SymbolInput& base);
        void add_data_fields(std::span<const detail::DataFieldEvidence>, const PeImage&);
        ImageInputDependencies finish(std::size_t paired, std::size_t rows, bool pack = false);
      private:
        void query(std::string_view);
        void owner(std::string_view);
        void identity(std::string_view);
        void refuse(std::string_view);
        ProjectReadView model_;
        std::shared_ptr<const ProjectNameIndex> index_;
        const NativeTaskControl* control_;
        std::size_t limit_, work_ = 0, paired_ = 0;
        ImageInputDependencies out_;
        std::shared_ptr<ImageInputDependencyData> data_;
    };
    static std::size_t object_proof_bytes(const ImageInputDependencies&);
    static ImageInputDependencies at_input(ImageInputDependencies proof, std::size_t index)
    {
        proof.input_index_ = index;
        return proof;
    }
    // Exactly one paired row at local index zero, tied to one raw COFF symbol.
    // Proves normalization dependencies only; not a completed-input/report proof.
    // The image, object and details are borrowed for the call, not copied: keep them unchanged until it returns.
    static ImageInputDependencies capture_definition(const ProjectReadView&, const PeImage&, const Object&,
                                                     std::size_t definition_index, const ImageDetailCollection&,
                                                     std::string_view unit, std::size_t limit,
                                                     const NativeTaskControl* = nullptr, const ImageDecisionIndex* = nullptr,
                                                     std::string_view object_key = {});
    // Canonical input order, exactly one producer-captured proof per input.
    static ImageReportDependencies complete(const ProjectReadView&, const ImageModeReport&, const ImageAnalysisContext&,
                                            std::span<const ImageInputDependencies>, std::size_t limit,
                                            const NativeTaskControl* = nullptr);

  private:
    static ImageInputDependencies capture_impl(const ProjectReadView&, const PeImage&, const Object&,
                                               const ImageDetailCollection&, std::size_t paired, std::size_t rows,
                                               std::size_t input_index, std::optional<std::size_t> definition_index,
                                               std::string_view unit, std::size_t limit, const NativeTaskControl*,
                                               std::string_view object_key, const ImageDecisionIndex*);
};
} // namespace diffzilla::diff
