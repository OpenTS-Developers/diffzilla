"""Shared native assignment fixture and independent export checks. The PE is data only."""


from function_fixture import switch_image, switch_project


EXPECTED_METHODS = set("""service.capabilities service.activity project.open project.create project.attach project.pin project.refresh
project.close snapshot.close view.open view.close draft.begin draft.info draft.apply draft.preview draft.check
draft.undo draft.redo draft.discard draft.rebase draft.commit operation.status operation.reconcile operation.abandon_unknown
history.list history.get catalog.query inspect.reference inspect.symbol inspect.claim inspect.contribution reference.preview image.read
listing.page listing.resume listing.previous listing.sweep listing.decode history.reverse job.start job.status job.list
job.results job.cancel job.close job.apply_scan function.discover function.list function.results function.close
draft.promote_function""".split())
EXPECTED_METHODS |= {"inspect.fold","fold.verify_preview", "inspect.symbol_leads_preview","inspect.switch_storage_preview", "inspect.switch_storage_reproof_preview", "inspect.data_view_preview"}
EXPECTED_METHODS |= {"diff.name_proposals", "draft.apply_names", "names.plan", "draft.apply_names_list", "module.plan_from_objects", "draft.create_modules", "draft.move_symbol_owner"}
def fixture(root, image_data=None):
    """Create a synthetic image and native project."""
    root.mkdir()
    if image_data is None:
        image_data = bytearray(switch_image())
        image_data[0x300] = 0xc3
        image_data = bytes(image_data)
    image, project, source = root / "original.exe", root / "project", root / "names.csv"
    image.write_bytes(image_data)
    switch_project(project, image_data)
    return image_data, image, project, source
