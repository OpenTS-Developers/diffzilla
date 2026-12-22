"""The CLI and service must enforce the same owner-move proof fence."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from service_rpc_workflow import Client, draft_params


def main():
    parser = argparse.ArgumentParser()
    for name in ('driver', 'cli', 'service'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='move-proof-') as temp:
        base = Path(temp)
        subprocess.run([str(args.driver), '--switch-fixture', str(base)], check=True)
        root, image, objects = base / 'project', base / 'original.exe', base / 'objects'
        move = [str(args.cli), 'move-symbol-owner', str(root), '--image', str(image), '--rebuilt-root', str(objects),
                '--object', 'object:yours.obj', '--symbol', 'gap']
        # The preview stores its comparison before it tries the move; apply then moves with that comparison.
        reasons = []
        for step in ('--preview', '--apply'):
            result = subprocess.run([*move, step], capture_output=True, encoding='utf-8')
            assert result.returncode != 0, ('CLI accepted a stale switch-storage proof', step, result.stdout)
            reasons.append(result.stderr.strip().removeprefix('Error: '))
        assert reasons[0] == reasons[1], reasons
        cli_reason = reasons[1]
        with Client(args.service, base, ('--object-root', str(objects))) as client:
            opened = client.call('project.open', {'path': str(root), 'image': str(image)})
            draft = client.call('draft.begin', {'snapshot': opened['snapshot']['snapshot']})
            plan = client.call('module.plan_from_objects', {**draft_params(draft), 'objects_folder': str(objects)})
            # Use the protocol's error response to compare the complete native reason.
            reply = client.receive(client.send('draft.move_symbol_owner', {**draft_params(draft), 'digest': plan['digest'],
                'object': 'object:yours.obj', 'symbol': 'gap', 'description': 'Move symbol owner'}))
            assert 'error' in reply, reply
            service_reason = reply['error']['message']
            expected = ('function-owned-switch-storage-v2: stale project dependency digest: evidence switch-proof, '
                        'owner _switch at RVA 0x1000. To renew the proof in the same edit as the change it depends on, '
                        'use inspect.switch_storage_reproof_preview.')
            assert cli_reason == expected, cli_reason
            assert service_reason.removeprefix('mapping service: ') == expected, service_reason
        print(json.dumps({'refused': True, 'reason': cli_reason}))


if __name__ == '__main__':
    main()
