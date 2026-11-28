"""Exercise retained classification proofs with a generated, never executed PE."""
import argparse
from pathlib import Path
import tempfile

from source_classification_workflow import fixture, native_preview


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='diffzilla-retained-classification-') as temp:
        root = Path(temp) / 'case'
        *_, descriptor = fixture(root)
        result = native_preview(args.driver, root, descriptor)
        assert result['ready'], result
    print('Retained classification proof, closure, history and refusal controls passed')


if __name__ == '__main__':
    main()
