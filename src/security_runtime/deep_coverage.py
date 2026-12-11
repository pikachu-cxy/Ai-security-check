"""Required coverage independent of the Planner's bounded evidence preview."""
from .audit_assets import _identifier


def targets(job):
    return {target['id']: target for target in job.get('coverage_targets', [])}


def public(target):
    return {key: value for key, value in target.items() if key != 'sha256'}


def _matches_region(target, node):
    if node['id'] == target['id']:
        return True
    if node['file_path'] != target['file_path']:
        return False
    if target['line_start'] is None:
        return True
    return (node.get('line_start') is not None and node['line_start'] <= target['line_end']
            and target['line_start'] <= node['line_end'])


def pending(job, covered=None):
    assigned = {key for task in job['tasks'] for key in task.get('coverage_ids', [])}
    if covered is None:
        covered = set(job['closed_coverage_ids']) if 'closed_coverage_ids' in job else {
            key for task in job['tasks'] if task.get('planner_decision') == 'ACCEPTED'
            for key in task.get('covered_ids', [])}
    return [dict(public(target), state='UNREVIEWED' if target['id'] in assigned else 'UNASSIGNED')
            for target in job.get('coverage_targets', []) if target['id'] not in covered]


def bind(job, task, assets, required):
    if 'coverage_targets' not in job:
        return []
    selected = [assets[key] for key in task['asset_ids']]
    ids = {target['id'] for target in required.values() if not target.get('context') and
           any(_matches_region(target, node) for node in selected)}
    ids.update(key for key in task['asset_ids'] if key in required)
    windows = [(w['file_path'], w['start_line'], w['end_line'], None) for w in task['evidence_windows']]
    windows.extend((node['file_path'], node['line_start'] if node['kind'] == 'SOURCE_REGION' else None,
                    node['line_end'] if node['kind'] == 'SOURCE_REGION' else None, node.get('sha256'))
                   for node in selected if node['id'] not in required and node['file_path'] not in job['paths'])
    for path, start, end, sha256 in windows:
        key = _identifier('REQUIRED_CONTEXT', path, start, end)
        required.setdefault(key, dict(id=key, file_path=path, line_start=start, line_end=end,
                                      sha256=sha256, context=True))
        ids.add(key)
    return sorted(ids)


def covers(target, evidence):
    snapshot_hash = target['sha256']
    context_without_hash = target.get('context') and snapshot_hash is None
    items = [item for item in evidence if item['file_path'] == target['file_path']
             and (context_without_hash or item['sha256'] == snapshot_hash)]
    cursor, last = target['line_start'], target['line_end']
    if cursor is None:
        return bool(items)
    for item in sorted(items, key=lambda item: item['line_start']):
        if item['line_start'] > cursor:
            break
        cursor = max(cursor, item['line_end'] + 1)
        if cursor > last:
            return True
    return False


def reason(target):
    path = target['file_path']
    if target['line_start'] is None:
        return f'{path} 未覆盖本轮变更（变更行尚未定位）'
    kind = '必要关联证据' if target.get('context') else '变更片段'
    return f"{path}:{target['line_start']}-{target['line_end']} {kind}未覆盖"
