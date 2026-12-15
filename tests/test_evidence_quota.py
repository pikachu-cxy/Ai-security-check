"""Isolated development checks with synthetic evidence and scanner results."""
import pytest

from test_development_risks import sample, scanner, submit
from security_runtime.audit_stream_service import absence_evidence
from security_runtime.development_views import EvidenceWindow, read_contexts


def fill(risks, count):
    with risks.store.transaction() as db:
        row = risks.load(db)
        seq = risks.current_check()['dirty_seq']
        for i in range(count):
            row['evidence'][f'dre1-{i:032x}'] = dict(file_path='fixture', dirty_seq=seq,
                line_start=i+1, line_end=i+1, sha256='0'*64)
        risks.store._put(db, risks.ref, row)


def test_reserve_and_deduplication(sample, monkeypatch):
    risks = sample[-1]
    scanner(sample, monkeypatch)
    risks.sync_scanner()
    fill(risks, 223)
    first = absence_evidence(risks, 'gone.py')
    assert first == absence_evidence(risks, 'gone.py')
    with pytest.raises(ValueError, match='EVIDENCE_LIMIT'):
        absence_evidence(risks, 'other.py')
    with pytest.raises(ValueError, match='EVIDENCE_LIMIT'):
        risks.read('query.py', 1, 2)
    page = risks.get(review_only=True)
    assert page['candidates'][0]['evidence_refs']
    assert page['evidence_quota'] == dict(used=225, limit=256, ordinary_remaining=0)
    result = read_contexts(risks, [EvidenceWindow(file_path='query.py', start_line=2, end_line=2)],
                           scanner_review=True)
    assert len(result['evidence']) == 1
    with pytest.raises(ValueError, match='EVIDENCE_LIMIT'):
        risks.read('query.py', 1, 1, scanner_review=True)


def test_disabled_reserve_and_version_cleanup(sample):
    root, service, ref, risks = sample
    _, value = submit(sample)
    saved = value['evidence_refs'][0]
    with risks.checks.transaction() as db:
        check = risks.checks._get(db, ref)
        check['effective_config']['values']['agent']['review_scanner_findings'] = False
        risks.checks._put(db, ref, check)
    fill(risks, 254)
    unused = risks.read('query.py', 1, 1)['evidence_ref']
    with pytest.raises(ValueError, match='EVIDENCE_LIMIT'):
        absence_evidence(risks, 'gone.py')
    service.record(root, ref, ['query.py'])
    fresh = risks.read('query.py', 1, 1)['evidence_ref']
    assert fresh != unused
    assert set(risks.load()['evidence']) == {saved, fresh}


def test_quota_allows_six_decisions_and_keeps_three_pending(sample, monkeypatch):
    root, _, _, risks = sample
    (root/'query.py').write_text('pass\n'*900)
    finding = scanner(sample, monkeypatch)
    findings = [dict(finding, id=str(i), fingerprint=str(i), line_start=i*100+2, line_end=i*100+2)
                for i in range(9)]
    monkeypatch.setattr('security_runtime.storage.ReadOnlySQLiteStore.get_scan',
                        lambda *_: dict(target_profile=dict(path=str(root)), findings=findings))
    risks.sync_scanner()
    fill(risks, 250)
    page = risks.get(review_only=True, limit=None)
    assert page['evidence_quota']['used'] == 256
    assert '停止' in page['submission_hint']
    values = [dict(same_issue_as=c['id'], decision='DISMISSED', rationale='Fixture safe',
                   evidence_refs=c['evidence_refs']) for c in page['candidates'] if c['evidence_refs']]
    assert len(values) == 6
    risks.submit(values, page['dirty_seq'], scan_id=page['scan_id'])
    progress = risks.get()['review_progress']
    assert len(progress['pending_scanner_ids']) == 3
    assert set(progress['pending_scanner_ids']) == {c['id'] for c in page['candidates'] if not c['evidence_refs']}
    assert not progress['host_review_completed']
    again = risks.get(review_only=True)
    assert len(again['candidates']) == 3 and not again['evidence']
    assert len(risks.load()['reviews']) == 1


def test_concurrent_last_ordinary_slot_and_rescan(sample, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from security_runtime.development_risks import DevelopmentRiskError

    risks = sample[-1]
    scanner(sample, monkeypatch)
    risks.sync_scanner()
    fill(risks, 223)
    barrier = Barrier(2)

    def write(absent):
        barrier.wait(timeout=10)
        try:
            return absence_evidence(risks, 'gone.py') if absent else risks.read('query.py')
        except DevelopmentRiskError as error:
            assert error.reason_code == 'DEVELOPMENT_RISK_EVIDENCE_LIMIT'
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(bool(item) for item in pool.map(write, [True, False])) == 1
    with risks.checks.transaction() as db:
        check = risks.checks._get(db, risks.ref)
        risks.checks._put(db, risks.ref, dict(check, scan_id='scan-2'))
    risks.sync_scanner()
    with pytest.raises(ValueError, match='EVIDENCE_LIMIT'):
        absence_evidence(risks, 'another.py')
    assert len(risks.load()['evidence']) == 224


def test_cleanup_preserves_worker_and_repair_references():
    from security_runtime.development_risks import prune_old_evidence
    worker, repair, unused = ['dre1-' + c*32 for c in 'abc']
    row = dict(evidence={ref: dict(dirty_seq=1) for ref in (worker, repair, unused)},
               risks={'risk': dict(repairs=[dict(evidence_refs=[repair])])})
    check = dict(dirty_seq=2, security_result=row, deep_audit=dict(issued={worker: True}))
    prune_old_evidence(check, row)
    assert set(row['evidence']) == {worker, repair}
