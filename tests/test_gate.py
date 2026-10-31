import os
import subprocess
import sys
from types import SimpleNamespace
import pytest
import gate


def review(repo):
    return {'verdict': 'APPROVED', 'fingerprint': gate.fingerprint(repo),
            'summary': 'Synthetic review', 'findings': [], 'coverage': ['fixture'], 'limitations': []}


def test_real_proof_and_content_fingerprint(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    path = repo / 'code.py'
    path.write_text('first')
    approved = review(repo)
    command = [sys.executable, '-B', '-c', 'print("synthetic proof")']
    assert gate.gate(repo, approved, command)[1] == 0
    stamp = path.stat().st_mtime_ns
    path.write_text('other')
    os.utime(path, ns=(stamp, stamp))
    assert gate.gate(repo, approved, command)[0]['reason'] == 'review-or-fingerprint'


@pytest.mark.parametrize('change', ['verdict', 'fingerprint', 'findings', 'coverage', 'summary'])
def test_rejected_review_never_runs(tmp_path, change):
    record = review(tmp_path)
    record[change] = {'verdict': 'REVISE', 'fingerprint': 'wrong',
                      'findings': [{'severity': 'high'}], 'coverage': [], 'summary': ''}[change]
    assert gate.gate(tmp_path, record, ['proof'], runner=lambda *_a, **_k: pytest.fail('must not run'))[1] == 1


def test_proof_failure(tmp_path):
    assert gate.gate(tmp_path, review(tmp_path), ['proof'], runner=lambda *_a, **_k: SimpleNamespace(returncode=7))[0]['reason'] == 'proof-failed'


def test_proof_modification_blocks(tmp_path):
    approved = review(tmp_path)
    def runner(*_args, **_kwargs):
        (tmp_path / 'new').write_text('changed')
        return SimpleNamespace(returncode=0)
    assert gate.gate(tmp_path, approved, ['proof'], runner=runner)[0]['reason'] == 'tree-changed'


def test_timeout_blocks(tmp_path):
    def runner(*_args, **_kwargs):
        raise subprocess.TimeoutExpired('proof', 1)
    assert gate.gate(tmp_path, review(tmp_path), ['proof'], runner=runner)[1] == 1


@pytest.mark.parametrize('alive,now,size,changed,wanted', [
    (False, 10, 0, 0, 'DIED'), (True, 10, 0, 0, 'STALL'),
    (True, 2, 0, 0, 'RUNNING'), (True, 10, -1, 0, 'RUNNING')])
def test_watcher(tmp_path, alive, now, size, changed, wanted):
    assert gate.watcher_state(tmp_path, alive, now, size, changed, 5)[0] == wanted


def test_finished_wins_over_dead_pid(tmp_path):
    (tmp_path / 'run.done').write_text('done')
    assert gate.watcher_state(tmp_path, False, 10, 0, 0, 5)[0] == 'DONE'


def test_log_growth_resets_stall_clock(tmp_path):
    (tmp_path / 'agent.log').write_text('new output')
    state, size, changed = gate.watcher_state(tmp_path, True, 10, 0, 0, 5)
    assert state == 'RUNNING' and size == 10 and changed == 10


def test_own_pid_alive():
    assert gate.process_alive(os.getpid())


@pytest.mark.parametrize('value', [float('nan'), 0, -1])
def test_invalid_timeout(tmp_path, value):
    assert gate.gate(tmp_path, review(tmp_path), ['proof'], value)[1] == 1
