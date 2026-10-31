"""Synthetic approved and stale reviews, with a real harmless proof command."""
import json
from pathlib import Path
import sys
import tempfile
import gate


def main():
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
        repo = Path(directory)
        source = repo / 'example.txt'
        source.write_text('first')
        review = {'verdict': 'APPROVED', 'fingerprint': gate.fingerprint(repo),
                  'summary': 'Synthetic review', 'findings': [], 'coverage': ['example.txt'], 'limitations': []}
        proof = [sys.executable, '-B', '-c', 'raise SystemExit(0)']
        for changed in (False, True):
            if changed:
                source.write_text('other')
            result, code = gate.gate(repo, review, proof)
            print(json.dumps({'status': result['status'], 'exit': code}, sort_keys=True))
        print(gate.watcher_state(repo, False, 10, 0, 0, 5)[0])


if __name__ == '__main__':
    main()
