"""Construct existing-Evidence refreshes on a guarded private copy; never applies or commits."""
import argparse
import hashlib
import json
from pathlib import Path
import queue
import shutil
import subprocess
import threading


def require(value, message):
    if not value:
        raise RuntimeError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(root):
    result = {}
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root)
        if any(part.startswith('.') or part == 'out' for part in relative.parts):
            continue
        require(not path.is_symlink(), 'Project copy refuses links')
        if path.is_file():
            result[relative.as_posix()] = sha(path)
    return result


def run(args):
    backend = args.backend.resolve(strict=True)
    project = args.project.resolve(strict=True)
    image = args.image.resolve(strict=True)
    output = args.output.resolve()
    require(sha(backend) == args.backend_sha256, 'Backend artifact hash differs')
    require(sha(image) == args.image_sha256, 'Original image hash differs')
    require(not output.exists(), 'Output must be a new private directory')
    require(not output.is_relative_to(project), 'Private output cannot be inside the original project')
    request = json.loads(args.request.read_text(encoding='utf-8'))
    require(set(request) <= {'roots', 'prerequisite_operations'} and request.get('roots'), 'Expected roots and optional prerequisites only')
    original = inventory(project)
    output.mkdir(parents=True)
    private = output / 'native'
    private.mkdir()
    for relative in original:
        source = project / relative
        # Refuse Windows junctions/reparse indirection as well as symlinks.
        require(source.resolve(strict=True).is_relative_to(project), 'Project file escapes its source root')
        target = private / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    require(inventory(project) == original == inventory(private), 'Project changed during private copy')
    require(sha(backend) == args.backend_sha256, 'Backend changed before launch')
    process = subprocess.Popen([str(backend), '--project-root', str(private), '--image-root', str(image.parent),
                                '--output-root', str(output)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               cwd=Path(__file__).resolve().parents[1])
    replies = queue.Queue()
    stderr = bytearray()

    def read_stdout():
        try:
            for line in process.stdout:
                require(len(line) <= 4 * 1024 * 1024 + 1, 'Native response exceeds transport bound')
                replies.put(json.loads(line))
        except BaseException as failure:
            replies.put(failure)

    def read_stderr():
        while chunk := process.stderr.read(4096):
            stderr.extend(chunk)

    readers = [threading.Thread(target=read_stdout, daemon=True), threading.Thread(target=read_stderr, daemon=True)]
    for reader in readers:
        reader.start()
    sequence = 0
    calls = []

    def call(method, params):
        nonlocal sequence
        # Deliberately no draft/apply/commit/job/publication method is reachable.
        require(method in {'service.capabilities', 'project.open', 'view.open', 'view.close', 'snapshot.close',
                           'project.close', 'inspect.switch_storage_reproof_preview'}, 'Non-preview method refused')
        sequence += 1
        message = dict(jsonrpc='2.0', id=sequence, method=method, params=params)
        process.stdin.write((json.dumps(message) + '\n').encode())
        process.stdin.flush()
        reply = replies.get(timeout=120)
        if isinstance(reply, BaseException):
            raise reply
        require(reply.get('id') == sequence and 'result' in reply, 'Native preview request failed: ' + str(reply))
        calls.append(dict(method=method, request=params, response=reply['result']))
        return reply['result']

    try:
        capabilities = call('service.capabilities', {})
        require(capabilities.get('switch_storage_reproof_version') == 3, 'Backend lacks expanded existing-root reproof')
        require(capabilities.get('package_format') == 'diffzilla-package' and capabilities.get('package_revision') == 2,
                'Unexpected package contract')
        opened = call('project.open', dict(path=str(private), image=str(image)))
        snapshot = opened['snapshot']
        require(snapshot['digest'] == args.digest, 'Copied snapshot differs from expected captured native digest')
        view = call('view.open', dict(snapshot=snapshot['snapshot']))
        proof = call('inspect.switch_storage_reproof_preview', dict(ctx=dict(view=view['view']), **request))
        require(proof['input_digest'] == args.digest and proof['base_digest'] == args.digest, 'Preview captured a different input')
        require(proof['image_sha256'] == args.image_sha256 and proof['project_id'] == snapshot['project_id'], 'Preview identity differs')
        call('view.close', dict(view=view['view']))
        call('snapshot.close', dict(snapshot=snapshot['snapshot']))
        call('project.close', dict(project=opened['project']))
        process.stdin.close()
        require(process.wait(timeout=120) == 0, 'Private native process failed')
        for reader in readers:
            reader.join(timeout=5)
        require(inventory(project) == original == inventory(private), 'Preview changed source or copied native metadata')
        require(sha(image) == args.image_sha256 and sha(backend) == args.backend_sha256, 'Image/backend changed during preview')
        receipt = dict(status='ready' if proof['ready'] else 'refused', backend=str(backend), backend_sha256=args.backend_sha256,
                       runner_sha256=sha(Path(__file__)),
                       source_project=str(project), private_project=str(private), native_digest=args.digest,
                       image_sha256=args.image_sha256, native_files=original, calls=calls, proof=proof,
                       canonical_mutations=False, deployment=False, profile_changes=False)
        (output / 'preview-receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
        print(json.dumps(dict(status=receipt['status'], receipt=str(output / 'preview-receipt.json'),
                             candidate_digest=proof['candidate_digest'], updates=len(proof['updates']))))
        return 0 if proof['ready'] else 2
    finally:
        if process.poll() is None:
            process.stdin.close()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()  # Only the private child this runner created.
                process.wait(timeout=10)
        (output / 'native-stderr.txt').write_bytes(stderr)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--backend', type=Path, required=True)
    parser.add_argument('--backend-sha256', required=True)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--digest', required=True)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--image-sha256', required=True)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    raise SystemExit(run(parser.parse_args()))
