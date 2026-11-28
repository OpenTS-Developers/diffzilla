#pragma once

#include <QStringList>
#include "diffzilla/diff_settings.hpp"

class QSettings;

namespace diffzilla::gui {

// Candidates are paths only; the worker must check existence and verify image bytes.
QStringList image_location_candidates(const QSettings& settings, const QString& project_root,
                                      const QString& image_name, const QString& image_sha256,
                                      const QString& explicit_path = {}, const QString& environment_path = {});
// Call only with the hash and path of an image successfully verified by the worker.
void remember_verified_image_location(QSettings& settings, const QString& image_sha256, const QString& verified_path);

bool network_path(const QString& path);
bool may_probe_network_path(const QSettings&, const QString& root, const QString& path);
void remember_network_path(QSettings&, const QString& root, const QString& path);
// Cached per configuration and consent list, never a per-object refresh walk.
QStringList blocked_network_paths(const DiffConfiguration&, const QString& root);
void use_network_path(const DiffConfiguration&, const QString& root);

} // namespace diffzilla::gui
