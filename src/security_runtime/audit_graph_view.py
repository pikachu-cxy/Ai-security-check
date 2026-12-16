"""Read-only projections of the saved, version-bound local audit graphs."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re


GAPS = {
    'SOURCE_UNREADABLE': '文件不可读，未生成源码片段',
    'EMPTY_FILE': '文件没有可取证源码行',
    'CHANGED_LINES_UNKNOWN': '未定位到变更行，由 Worker 按需取证',
    'CHECK_PATH_DIFF_NOT_SESSION_ATTRIBUTED': '片段由已记录路径的 HEAD 差异定位，行级编辑归属未知',
    'INITIAL_PATH_BUDGET': '初始取证文件数达到上限',
    'INITIAL_EVIDENCE_WINDOW_LIMIT': '部分源码片段未取得同版本证据',
    'ASSET_GRAPH_RESPONSE_LIMIT': '达到资产首包的响应容量上限',
    'RESPONSE_BUDGET_EXCEEDED': '证据读取超出响应容量',
    'DEVELOPMENT_RISK_EVIDENCE_LIMIT': '本轮该类取证额度已用完',
    'EVIDENCE_READ_FAILED': '证据读取失败',
    'DEVELOPMENT_RISK_RANGE_INVALID': '证据行范围超出文件',
    'DEVELOPMENT_RISK_PATH_NOT_OBSERVED': '路径不在本轮已记录范围',
}


def graphs(check):
    from .deep_audit import gap_items
    from .incremental_audit import progress

    stream = check.get('audit_stream') or {}
    round_id = progress(check).get('round_id')
    job = check.get('deep_audit')
    if job and job['dirty_seq'] == check['dirty_seq'] and job['round_id'] == round_id:
        nodes = []
        for task in job['tasks']:
            result = task.get('result', {})
            gaps = gap_items(task)
            nodes.append(dict(id=task['id'], kind='TASK', title=task['direction'],
                question=task['question'], acceptance=task.get('acceptance', ''), state=task['state'],
                planner_decision=task.get('planner_decision', 'PENDING'), wave=task['wave'],
                timing=task.get('timing', {}),
                asset_ids=task['asset_ids'], depends_on=task['depends_on'],
                conclusion=result.get('conclusion'), hypotheses=result.get('hypotheses', []),
                evidence_refs=result.get('evidence_refs', []),
                gaps=[gap['reason'] for gap in gaps if gap['scope'] != 'OUT_OF_SCOPE']))
        return dict(round_id=round_id, dirty_seq=check['dirty_seq'], asset_graph=job['asset_graph'],
                    board=(job.get('board') or {}).get('entries', []),
                    audit_graph=dict(tasks=nodes, status=job['stage'], stop_reason=job.get('stop_reason'),
                                     audit_timing=job.get('timing', {}),
                                     gaps=job.get('gaps', []), reviewed_paths=job.get('reviewed_paths', []),
                                     limitations=job.get('limitations', [])))
    assets, links, gaps, tasks = {}, [], [], []
    result = progress(check)
    for batch in stream.get('batches', {}).values():
        graph = batch.get('asset_graph')
        if not graph or batch['round_id'] != round_id or batch.get('asset_graph_seq') != check['dirty_seq']:
            continue
        assets.update((node['id'], node) for node in graph['nodes'])
        links.extend(graph['edges'])
        gaps.extend(graph['gaps'])
        receipt = stream.get('receipts', {}).get(batch.get('request_id'), {})
        reviews = receipt.get('payload', {}).get('business_reviews', [])
        for item in reviews:
            if item['file_path'] not in receipt.get('applied_paths', []):
                continue
            tasks.append(dict(id=batch['batch_id'] + ':' + item['file_path'], kind='TASK',
                title=item['file_path'], state=item.get('coverage') or 'UNKNOWN',
                asset_ids=[n['id'] for n in graph['nodes'] if n['file_path'] == item['file_path']],
                depends_on=[], conclusion=item['rationale'], evidence_refs=item['evidence_refs'],
                gaps=item.get('uncovered', []), hypotheses=[]))
    return dict(round_id=round_id, dirty_seq=check['dirty_seq'],
                asset_graph=dict(nodes=list(assets.values())[:128], edges=links[:192], gaps=gaps[:60]),
                audit_graph=dict(tasks=tasks[:50], status=result['status'], gaps=[]))


def merged_gaps(gaps):
    """Merge only overlapping ranges with identical paths and coverage reasons."""
    groups, other = {}, {}
    for gap in gaps:
        match = re.fullmatch(r'(.+):(\d+)-(\d+) (变更片段未覆盖|必要关联证据未覆盖)', gap)
        if not match:
            other[gap] = None
            continue
        path, first, last, label = match.groups()
        groups.setdefault((path, label), []).append((int(first), int(last)))
    result = list(other)
    for (path, label), ranges in groups.items():
        merged = []
        for first, last in sorted(ranges):
            if merged and first <= merged[-1][1]:
                merged[-1][1] = max(last, merged[-1][1])
            else:
                merged.append([first, last])
        result.extend(f'{path}:{first}-{last} {label}' for first, last in merged)
    return result


def report_lines(check, progress=None, *, linked=False):
    progress = progress or {}
    data = graphs(check) if check.get('audit_stream') else {}
    audit = data.get('audit_graph', {})
    job = check.get('deep_audit') or {}
    active = bool(job and data and job['dirty_seq'] == check['dirty_seq'] and job['round_id'] == data['round_id'])
    pending = set(progress.get('pending_business_paths', []))
    gaps = progress.get('business_coverage_gaps', [])
    partial = {g['file_path'] for g in gaps}
    if active and audit['status'] != 'COMPLETE':
        for gap in audit.get('gaps', []):
            match = re.fullmatch(r'(.+?)(?::\d+-\d+ (?:变更片段|必要关联证据)未覆盖| 未覆盖本轮变更（变更行尚未定位）)', gap)
            if match:
                partial.add(match[1])
    partial -= pending
    lines = []
    if pending or partial or (active and audit['status'] != 'COMPLETE'):
        counts = []
        if pending:
            counts.append(f'{len(pending)} 个文件未审')
        if partial:
            counts.append(f'{len(partial)} 个文件覆盖不完整或待核实')
        if active:
            state = '深度业务审计部分完成'
            why = audit.get('stop_reason') or ''
            if audit['status'] == 'INTERRUPTED' or '时间' in why or '超时' in why:
                counts.append('审计中断或超时')
            elif any(k in why for k in ('耗尽', '用完', '容量', '预算')):
                counts.append('本轮审计额度已用完')
            else:
                counts.append('仍有证据待核实')
        else:
            from .business_audit import status
            label = {'RUNNING':'进行中', 'FAILED':'失败', 'INTERRUPTED':'已中断',
                     'UNSUPPORTED':'当前宿主不支持', 'CANCELLED':'已取消'}
            state = '业务逻辑审计' + (label.get(status(check)['status'], '尚未完成') if pending else '部分完成')
        lines.append('，'.join([state, *counts]) + '。')
        if not linked:
            if pending:
                lines.append('待审文件：' + '、'.join(sorted(pending)) + '。')
            if partial:
                reasons = dict.fromkeys(reason.rstrip('。') for gap in gaps
                                        for reason in gap.get('reasons', []) if reason and
                                        not re.search(r':\d+-\d+ (变更片段|必要关联证据)未覆盖', reason))
                detail = '，' + '、'.join(list(reasons)[:3]) if reasons else ''
                lines.append('覆盖待核实：' + '、'.join(sorted(partial)) + detail + '。')
    elif active:
        if not job['paths'] and job.get('static_only_paths'):
            return ['本轮没有需要业务审计回执的文件。']
        lines.append('深度业务审计本轮计划范围已完成。')
    if not active and (check.get('audit_mode_fallback') or {}).get('dirty_seq') == check.get('dirty_seq', -1):
        lines.append('本轮采用标准业务审计。')
    limits = list(dict.fromkeys(v.rstrip('。') for v in audit.get('limitations', []) if v))
    if limits:
        lines.append('结论适用边界包括' + '；'.join(limits[:2])[:180] + ('等' if len(limits)>2 else '') + '。')
    if data.get('asset_graph', {}).get('gaps') and not (active and audit['status'] == 'COMPLETE'):
        lines.append('部分代码片段的定位或取证受限。')
    return lines


def dashboard_view(query):
    from .dashboard_history import HistoryRecords
    from .hook_state import identity, native_io_path, no_links
    from .risk_dashboard import SOURCES, STATE, open_readonly

    folders = {editor: folder for editor, _, folder in SOURCES}
    required = {'editor', 'workspace', 'check', 'seq'}
    if (not required <= query.keys() or query.keys() - required - {'evidence', 'asset'}
            or query['editor'] not in folders or not re.fullmatch('[a-f0-9]{64}', query['workspace'])
            or not re.fullmatch('[A-Za-z0-9_.-]{1,180}', query['check'])
            or not re.fullmatch('[0-9]{1,18}', query['seq'])):
        raise ValueError('AUDIT_GRAPH_QUERY_INVALID')
    wid = query['workspace']
    path = native_io_path(STATE / folders[query['editor']] / wid / 'hooks' / wid / 'development-checks.db')
    no_links(path)
    if not path.is_file():
        raise ValueError('AUDIT_GRAPH_UNAVAILABLE')
    with closing(open_readonly(path)) as db:
        entry = db.execute("SELECT json_extract(data, '$.workspace') FROM records WHERE key=?",
                           (query['check'],)).fetchone()
    if not entry or not isinstance(entry[0], str) or not Path(entry[0]).is_absolute():
        raise ValueError('AUDIT_GRAPH_UNAVAILABLE')
    root = Path(entry[0])
    if identity(os.path.normcase(str(root))) != wid:
        raise ValueError('AUDIT_GRAPH_WORKSPACE_MISMATCH')
    check = HistoryRecords(path, root).read(query['check'])
    if (not check or check['owner']['host'] != query['editor']
            or check['dirty_seq'] != int(query['seq'])):
        raise ValueError('AUDIT_GRAPH_VERSION_CHANGED')
    view = graphs(check)
    ref = query.get('evidence')
    asset = query.get('asset')
    if ref is None and asset is None:
        from .development_risks import evidence_quota
        audit = view['audit_graph']
        audit['gaps'] = merged_gaps(audit['gaps'])
        audit['limitations'] = list(dict.fromkeys(audit.get('limitations', [])))
        result = check.get('security_result')
        if result and 'evidence' in result:
            view['evidence_quota'] = evidence_quota(check, result)
        view['asset_graph'] = dict(view['asset_graph'], gaps=[
            dict(gap, label=GAPS.get(gap['reason'], '部分初始证据未取得'))
            for gap in view['asset_graph']['gaps']])
        return view
    refs = {item['evidence_ref'] for item in [*view['asset_graph']['nodes'], *view['asset_graph']['edges']]}
    refs.update(ref for task in view['audit_graph']['tasks'] for ref in task['evidence_refs'])
    item = (check.get('security_result') or {}).get('evidence', {}).get(ref)
    if ref not in refs or not item:
        raise ValueError('AUDIT_GRAPH_EVIDENCE_UNAVAILABLE')
    if asset is not None:
        node = next((n for n in view['asset_graph']['nodes'] if n['id'] == asset and n['evidence_ref'] == ref), None)
        if not node:
            raise ValueError('AUDIT_GRAPH_EVIDENCE_UNAVAILABLE')
        item = dict(item, line_start=node['line_start'], line_end=node['line_end'])
    return evidence_view(root, item)


def evidence_view(root, item):
    from .dashboard_detail import code_lines
    from .local_evidence import WorkspaceReader, safe_source

    name, first, last = (item[k] for k in ('file_path', 'line_start', 'line_end'))
    output = dict(file_path=name, absolute_path=str(root / name), line_start=first, line_end=last)
    try:
        raw, source = WorkspaceReader(root).read(name)
        if hashlib.sha256(raw).hexdigest() == item['sha256']:
            lines = safe_source(source, source_path=name, redaction_version=2, max_line_chars=None)
            output['current'] = dict(label='当前代码与证据摘要一致', matches_record=True,
                                     lines=code_lines('\n'.join(lines[first - 1:last]), first, first, last))
    except (OSError, ValueError):
        pass
    if 'current' not in output:
        output['unavailable'] = '当前代码无法读取或证据版本已变化，已保留原位置。'
    return output
