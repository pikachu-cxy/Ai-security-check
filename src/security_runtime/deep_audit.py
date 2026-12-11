"""Planner handoff, shared board and task leases for bounded, read-only business audits."""
import hashlib
import hmac
import secrets
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from . import audit_assets, deep_coverage, incremental_audit as stream
from .development_risks import BusinessReview, Observation, require, safe
from .development_views import EvidenceWindow, read_contexts
from .dependency_inputs import is_static_only_dependency_input
from .business_scope import required_paths
from .review_delivery import json_bytes, response_budget
from .performance_trace import timed
from .scan_request import relative_path
from .user_config import batch_config

MAX_TASKS = 4
MAX_WINDOWS = 48
DEADLINE_SECONDS = 600
MAX_BOARD = 100
MAX_BOARD_BATCH = 4
DECISIONS = ('ACCEPTED', 'NEEDS_EVIDENCE', 'INCONCLUSIVE')


class AuditTask(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    direction: str = Field(min_length=1, max_length=100)
    question: str = Field(min_length=1, max_length=400)
    acceptance: str = Field(min_length=1, max_length=200)
    priority: int = Field(ge=1, le=5)
    asset_ids: list[str] = Field(min_length=1, max_length=12)
    depends_on: list[str] = Field(default_factory=list, max_length=4)
    paths: list[str] = Field(default_factory=list, max_length=8)
    evidence_windows: list[EvidenceWindow] = Field(default_factory=list, max_length=8)
    resolves: list[str] = Field(default_factory=list, max_length=8)


class BoardEntry(BaseModel):
    """A summarized, evidence-indexed observation shared during the same round."""
    model_config = ConfigDict(extra='forbid', strict=True)
    summary: str = Field(min_length=1, max_length=400)
    evidence_refs: list[str] = Field(min_length=1, max_length=8)


class TaskResult(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    conclusion: str = Field(min_length=1, max_length=600)
    evidence_refs: list[str] = Field(min_length=1, max_length=20)
    gaps: list[str] = Field(default_factory=list, max_length=8,
                            description='Evidence missing for a planned item. Put scope limits in business_reviews.limitations.')
    hypotheses: list[str] = Field(default_factory=list, max_length=8)
    resolves: list[str] = Field(default_factory=list, max_length=8)


class GapDecision(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    gap_id: str = Field(min_length=1, max_length=32)
    scope: Literal['IN_SCOPE', 'OUT_OF_SCOPE']


def gap_items(task):
    scopes = task.get('gap_scopes', {})
    items = []
    for i, reason in enumerate(task.get('result', {}).get('gaps', [])):
        gap_id = f"{task['id']}:{i}"
        items.append(dict(id=gap_id, task_id=task['id'], reason=reason, scope=scopes.get(gap_id, 'PENDING')))
    return items


def current(check):
    job = check.get('deep_audit')
    if job and job['dirty_seq'] == check['dirty_seq']:
        return job
    return None


def authenticate(check, token, agent_ref):
    job = current(check)
    grant = (job or {}).get('workers', {}).get(agent_ref)
    require(grant and isinstance(token, str) and
            hmac.compare_digest(grant['token_hash'], hashlib.sha256(token.encode()).hexdigest()),
            'AUDIT_CAPABILITY_INVALID')
    return job


def status(job):
    pending = deep_coverage.pending(job)
    return dict(audit_round=job['round_id'], dirty_seq=job['dirty_seq'],
                stage=job['stage'], wave=job['wave'], worker_limit=job['worker_limit'],
                worker_count=len(job['workers']), stop_reason=job.get('stop_reason'),
                limitations=job.get('limitations', []),
                windows_left=MAX_WINDOWS - job['windows_used'],
                coverage=dict(pending=pending[:MAX_WINDOWS], pending_count=len(pending),
                              waves_left=max(0, 2 - job['wave'])),
                audit_timing=job.get('timing', {}),
                tasks=[dict(id=t['id'], direction=t['direction'], state=t['state'], wave=t['wave'],
                            acceptance=t.get('acceptance', ''),
                            timing=t.get('timing', {}),
                            planner_decision=t.get('planner_decision', 'PENDING'))
                       for t in job['tasks']])


def _board_view(job, after_seq=0):
    board = job.get('board') or {}
    entries = [entry for entry in board.get('entries', []) if entry['seq'] > after_seq]
    return dict(seq=board.get('seq', 0), entries=entries[-MAX_BOARD:])


def _planner_view(job):
    return dict(status(job), board=_board_view(job),
                conclusions=[dict(task_id=t['id'], receipt_id=t.get('request_id'), question=t['question'],
                                  acceptance=t.get('acceptance', ''),
                                  state=t['state'],
                                  planner_decision=t.get('planner_decision', 'PENDING'),
                                  conclusion=t['result']['conclusion'],
                                  evidence_refs=t['result']['evidence_refs'],
                                  gaps=t['result']['gaps'], gap_items=gap_items(t))
                             for t in job['tasks'] if t.get('result')],
                unresolved=_unresolved(job),
                planner_instruction='已发布的观察和已提交任务的结论可立即读取，不必等整波任务完成。'
                '用 deep_decide_task 对当前回执判定 ACCEPTED、NEEDS_EVIDENCE 或 INCONCLUSIVE；'
                '按任务的 question 和 acceptance 逐条提交 gap_decisions（gap_id、scope），'
                'scope 为 IN_SCOPE 或 OUT_OF_SCOPE。文件明确漏审的事项必须为 IN_SCOPE。'
                '只有 ACCEPTED 解锁依赖任务。用 coverage.pending 查未派发或未覆盖的必审区域。'
                '有剩余预算时用这些 ID 作为 asset_ids 补派；也可补证 IN_SCOPE 缺口且不依赖原任务。')


def _unresolved(job):
    resolved = {gap for t in job['tasks']
                if t['state'] == 'VERIFIED' and t.get('planner_decision') == 'ACCEPTED'
                for gap in t['result']['resolves']}
    return [gap for task in job['tasks'] for gap in gap_items(task)
            if gap['id'] not in resolved and gap['scope'] != 'OUT_OF_SCOPE']


@timed('deep_audit.prepare')
def prepare(risks, related_paths, host_parallel):
    started_at = time.time()
    check = risks.current_check()
    policy = batch_config(check)
    require(policy['agent']['audit_business_logic'] and
            policy['development']['business_audit_mode'] == 'deep', 'DEEP_AUDIT_DISABLED')
    existing = current(check)
    if existing:
        if existing['stage'] in {'COMPLETE', 'PARTIAL'}:
            return _finish_view(existing)
        return _initial_view(existing) if existing['wave'] == 0 else _planner_view(existing)
    observed = list(check['observed_paths'])
    require(observed, 'BUSINESS_AUDIT_NO_OBSERVED_PATHS')
    paths = required_paths(check)
    if 'business_audit_paths' not in check:
        paths = [path for path in paths if not is_static_only_dependency_input(path)]
    static_only = set(observed) - set(paths)
    if paths and (check['owner'].get('host') != 'codex' or not host_parallel):
        return fallback(risks, check, related_paths, 'HOST_PARALLEL_UNAVAILABLE')
    related = sorted({relative_path(path) for path in related_paths} - set(paths))
    required = []
    windows, nodes, edges, gaps = audit_assets.plan(risks.root, paths, related, required=required) if paths else ([], [], [], [])
    context = read_contexts(risks, [EvidenceWindow(**w, related=w['file_path'] in related)
                                    for w in windows])
    graph = audit_assets.project(nodes, edges, gaps, context['evidence'])
    graph['gaps'].extend(dict(file_path=e['file_path'], reason=e['reason_code']) for e in context['errors'])
    budget = response_budget(check) - 6000
    # Reserve half of the remaining budget for readable source excerpts so the
    # first package never degrades into bare paths and line numbers.
    audit_assets.bound(graph, max(2000, budget // 2))
    if paths and not graph['nodes'] and not any(target['sha256'] for target in required):
        return fallback(risks, check, related, 'NO_EVIDENCE_BACKED_ASSETS')
    package = audit_assets.first_package(context['evidence'], budget - json_bytes(graph))
    with risks.checks.transaction() as db:
        row = risks.checks._get(db, risks.ref)
        require(row['dirty_seq'] == check['dirty_seq'] == context['dirty_seq'], 'AUDIT_ROUND_CHANGED')
        require(not current(row), 'DEEP_AUDIT_ALREADY_PREPARED')
        require(not (row.get('audit_delegate') or {}).get('agent_ref') or
                row['audit_delegate'].get('revoked'), 'DEEP_AUDIT_STANDARD_EXECUTOR_ACTIVE')
        stream.record_changes(row, observed if not row.get('audit_stream') else [])
        round_id = stream.progress(row)['round_id']
        job = dict(dirty_seq=row['dirty_seq'], round_id=round_id, wave=0, stage='PLANNING',
                   asset_graph=graph, first_package=package, paths=paths, static_only_paths=sorted(static_only),
                   coverage_targets=required,
                   related=related, tasks=[],
                   workers={}, board=dict(seq=0, entries=[], requests={}),
                   worker_limit=policy['development']['business_audit_workers'],
                   windows_used=len(windows), deadline=time.time() + DEADLINE_SECONDS,
                   timing=dict(prepare_started_at=started_at, prepared_at=time.time()))
        row['deep_audit'] = job
        risks.checks._put(db, risks.ref, row)
    if not paths:
        return finish(risks, '本批没有需要业务审计回执的文件。')
    return _initial_view(job)


def fallback(risks, check, related_paths, reason):
    from .audit_stream_service import manage

    result = manage(risks, 'prepare', related_paths=related_paths)
    with risks.checks.transaction() as db:
        row = risks.checks._get(db, risks.ref)
        require(row['dirty_seq'] == check['dirty_seq'], 'AUDIT_ROUND_CHANGED')
        row['audit_mode_fallback'] = dict(dirty_seq=row['dirty_seq'], reason=reason)
        risks.checks._put(db, risks.ref, row)
    return dict(result, deep_fallback=reason, execution_mode='standard')


def _initial_view(job):
    return dict(status(job), asset_graph=job['asset_graph'],
                first_package=job.get('first_package', []),
                changed_paths=job['paths'][:50], execution_mode='deep',
                static_only_paths=job.get('static_only_paths', [])[:50],
                plan_task_schema=AuditTask.model_json_schema(),
                planner_instruction='按业务问题规划最多 4 个只读任务，绑定 coverage.pending 中的必审 ID，'
                '或 SOURCE_REGION、定位未知的 FILE 资产 ID。先让每个必审文件及变更片段都有任务。'
                'deep_plan 的 tasks 每项严格使用 plan_task_schema 中的字段；'
                'asset_ids 是资产 ID 数组，priority 是 1–5 的整数。参数被拒绝时保留本轮并修正后重试一次。'
                'FILE 只有文件定位和总行数，由 Worker 决定读取范围；首包没有源码时仍可按文件规划。'
                f"提交 deep_plan 后，先并发启动 {job['worker_limit']} 个真实只读子 Agent，"
                '用 deep_started 分别登记实际 ID，再分别交付各自 child_call。'
                '子 Agent 自己领取、取证、发布观察并提交；父会话用 deep_status 查看黑板与结论，'
                '用 deep_decide_task 验收。结案缺少必审覆盖时，按 deep_finish 返回的待办补派；'
                '确实无法派发时用 allow_partial=true 结束并说明宿主限制。'
                '保留本轮实际启动的子 Agent ID，供保存结果后逐个关闭。')


def manage(risks, action, *, tasks=(), agent_ref=None, reason=None, related_paths=(), host_parallel=False,
           task_id=None, receipt_id=None, decision=None, gap_decisions=(), allow_partial=False):
    if action == 'prepare':
        return prepare(risks, related_paths, host_parallel)
    if action == 'status':
        job = current(risks.current_check())
        return _planner_view(job) if job else dict(stage='AUDIT_ROUND_CHANGED')
    if action == 'finish':
        return finish(risks, reason, allow_partial=allow_partial)
    if action == 'decide_task':
        return decide(risks, task_id, receipt_id, decision, reason, gap_decisions)
    token = None
    with risks.checks.transaction() as db:
        row = risks.checks._get(db, risks.ref)
        job = current(row)
        require(job, 'AUDIT_ROUND_CHANGED')
        require(job['stage'] not in {'COMPLETE', 'PARTIAL'}, 'DEEP_AUDIT_CLOSED')
        require(time.time() < job['deadline'], 'DEEP_AUDIT_BUDGET_EXHAUSTED')
        if action == 'plan':
            if job['wave']:
                ledger = risks.load(db)
                for task in job['tasks']:
                    if task['state'] == 'VERIFIED':
                        receipt = row['audit_stream']['receipts'][task['request_id']]
                        for ref in _proof_refs(receipt['payload']):
                            risks.evidence(ledger, [ref])
            _plan(job, tasks)
            job.setdefault('timing', {})[f"wave_{job['wave']}_planned_at"] = time.time()
        elif action == 'authorize_paths':
            task = next((t for t in job['tasks'] if t['id'] == task_id), None)
            require(task and task['state'] in {'QUEUED', 'RUNNING'}, 'DEEP_AUDIT_TASK_CHANGED')
            requested = {relative_path(path) for path in related_paths}
            related = set(job['related']) | (requested - set(job['paths']))
            paths = set(task['paths']) | requested
            require(0 < len(requested) <= 8 and len(related) <= 50 and len(paths) <= 8,
                    'AUDIT_RELATED_LIMIT')
            job['related'] = sorted(related)
            task['paths'] = sorted(paths)
        else:
            require(action == 'started' and job['stage'] == 'WORKING', 'DEEP_AUDIT_ACTION_INVALID')
            require(isinstance(agent_ref, str) and 1 <= len(agent_ref) <= 200
                    and agent_ref not in job['workers'] and
                    len(job['workers']) < job['worker_limit'], 'DEEP_AUDIT_WORKER_LIMIT')
            token = 'deep1-' + secrets.token_hex(32)
            job['workers'][agent_ref] = dict(token_hash=hashlib.sha256(token.encode()).hexdigest(),
                                            registered_at=time.time())
        risks.checks._put(db, risks.ref, row)
    result = status(job)
    if token:
        result['child_call'] = dict(tool='development_review', operation='process_development_audit',
            arguments=dict(workspace_path=str(risks.root), check_ref=risks.ref, agent_ref=agent_ref,
                           audit_token=token, action='claim'))
    return result


def _plan(job, values):
    wave = job['wave'] + 1
    require(1 <= len(values) <= MAX_TASKS and wave <= 2, 'DEEP_AUDIT_PLAN_LIMIT')
    require(not any(t['state'] == 'RUNNING' for t in job['tasks']), 'DEEP_AUDIT_TASKS_PENDING')
    assets = {node['id']: node for node in job['asset_graph']['nodes']
              if node['kind'] == 'SOURCE_REGION'
              or (node['kind'] == 'FILE' and node.get('locator') == audit_assets.CHANGED_LINES_UNKNOWN)}
    required = deep_coverage.targets(job)
    assets.update(required)
    pending = {target['id'] for target in deep_coverage.pending(job)}
    unresolved = {gap['id'] for gap in _unresolved(job) if gap['scope'] == 'IN_SCOPE'}
    allowed = set(job['paths']) | set(job['related'])
    known = {t['id'] for t in job['tasks']}
    signatures = set()
    additions = []
    for index, value in enumerate(values, 1):
        task = AuditTask.model_validate(value).model_dump()
        identifier = f'w{wave}-t{index}'
        require(set(task['asset_ids']) <= assets.keys(), 'DEEP_AUDIT_ASSET_UNKNOWN')
        explicit_paths = {relative_path(p) for p in task['paths']}
        paths = {assets[a]['file_path'] for a in task['asset_ids']} | explicit_paths
        task['paths'] = sorted(paths)
        require(len(paths) <= 8 and paths <= allowed, 'DEEP_AUDIT_PATH_FORBIDDEN')
        require(set(task['depends_on']) <= known, 'DEEP_AUDIT_DEPENDENCY_INVALID')
        require(all(w['file_path'] in paths and w['start_line'] <= w['end_line']
                    for w in task['evidence_windows']), 'AUDIT_WINDOWS_INVALID')
        coverage_ids = deep_coverage.bind(job, task, assets, required)
        require((wave == 1 and not task['resolves']) or (wave == 2 and set(task['resolves']) <= unresolved
                and (task['resolves'] or pending.intersection(coverage_ids))), 'DEEP_AUDIT_FOLLOWUP_INVALID')
        # A follow-up task must stay claimable while the task it supplements is
        # still undecided; otherwise the round deadlocks.
        require(not (set(task['depends_on']) & {gap.split(':')[0] for gap in task['resolves']}),
                'DEEP_AUDIT_FOLLOWUP_DEPENDENCY_INVALID')
        direction = safe(task['direction']).strip()
        question = safe(task['question']).strip()
        acceptance = safe(task['acceptance']).strip()
        signature = (direction.casefold(), question.casefold(), tuple(sorted(set(task['asset_ids']))))
        require(direction and question and acceptance and signature not in signatures,
                'DEEP_AUDIT_TASK_DUPLICATE')
        signatures.add(signature)
        additions.append(dict(task, id=identifier, direction=direction, question=question,
                              acceptance=acceptance, state='QUEUED', wave=wave,
                              planner_decision='PENDING', coverage_ids=coverage_ids))
        known.add(identifier)
    job.update(wave=wave, stage='WORKING')
    if 'coverage_targets' in job:
        job['coverage_targets'] = list(required.values())
    job['tasks'].extend(additions)


def _claim(row, job, agent_ref, token):
    now = time.time()
    batches = row['audit_stream']['batches']
    for task in job['tasks']:
        if task['state'] == 'RUNNING' and batches[task['batch_id']]['lease_until'] <= now:
            stream.cancel(row, task['batch_id'])
            task['state'] = 'QUEUED'
            timing = task.setdefault('timing', {})
            timing['expired_attempts'] = timing.get('expired_attempts', 0) + 1
    for task in job['tasks']:
        if task['state'] == 'RUNNING' and batches[task['batch_id']]['agent_ref'] == agent_ref:
            return task
    accepted = {t['id'] for t in job['tasks'] if t.get('planner_decision') == 'ACCEPTED'}
    for task in sorted(job['tasks'], key=lambda t: -t['priority']):
        if task['state'] != 'QUEUED' or not set(task['depends_on']) <= accepted:
            continue
        require(len(batches) < stream.MAX_BATCHES, 'BUSINESS_AUDIT_CAPACITY_REQUIRED')
        identifier = 'ab-' + secrets.token_hex(12)
        batches[identifier] = dict(batch_id=identifier, round_id=job['round_id'], task_id=task['id'],
            status='RUNNING', agent_ref=agent_ref, token_hash=hashlib.sha256(token.encode()).hexdigest(),
            created_at=now, lease_until=min(now + stream.LEASE_SECONDS, job['deadline']))
        task.update(state='RUNNING', batch_id=identifier)
        timing = task.setdefault('timing', {})
        for key in ('first_evidence_at', 'last_evidence_at', 'read_calls', 'read_ms', 'verified_at', 'submit_ms'):
            timing.pop(key, None)
        timing.update(claimed_at=now, registered_at=job['workers'][agent_ref].get('registered_at', now))
        return task
    return None


def _task(row, job, batch_id, token, agent_ref, *, retry=False):
    batch = stream.authenticate(row, batch_id, token, agent_ref)
    task = next((t for t in job['tasks'] if t.get('batch_id') == batch_id), None)
    require(task and batch['round_id'] == job['round_id'], 'DEEP_AUDIT_TASK_CHANGED')
    if retry and task['state'] == 'VERIFIED':
        return task, batch
    require(job['stage'] == 'WORKING' and task['state'] == 'RUNNING' and
            batch['lease_until'] > time.time(), 'DEEP_AUDIT_LEASE_EXPIRED')
    return task, batch


def process(risks, action, *, audit_token, agent_ref, batch_id=None, request_id=None,
            windows=(), observations=(), business_reviews=(), task_result=None,
            board_entries=(), after_seq=0):
    if action == 'read':
        return _read(risks, audit_token, agent_ref, batch_id, windows)
    if action == 'board':
        return _board(risks, audit_token, agent_ref, batch_id, request_id, board_entries, after_seq)
    with risks.checks.transaction() as db:
        row = risks.checks._get(db, risks.ref)
        job = authenticate(row, audit_token, agent_ref)
        if action == 'claim':
            require(job['stage'] == 'WORKING' and time.time() < job['deadline'], 'DEEP_AUDIT_CLOSED')
            task = _claim(row, job, agent_ref, audit_token)
            output = dict(task=None, scanner_run=False)
            if task:
                output['task'] = {k: v for k, v in task.items() if k != 'result'}
                output['assets'] = [n for n in job['asset_graph']['nodes'] if n['id'] in task['asset_ids']]
                required = deep_coverage.targets(job)
                output['required_coverage'] = [deep_coverage.public(required[key]) for key in task.get('coverage_ids', [])]
                output['lease_until'] = row['audit_stream']['batches'][task['batch_id']]['lease_until']
                output['submission_contract'] = dict(
                    read_window_schema=EvidenceWindow.model_json_schema(),
                    observation_schema=Observation.model_json_schema(),
                    business_review_schema=BusinessReview.model_json_schema(),
                    task_result_schema=TaskResult.model_json_schema())
                output['instructions'] = ('按任务自行选择文件和行段，用 read 取证后直接 submit。'
                    '沿用 child_call 中的身份字段。read 传 task.batch_id 和 windows，每窗仅使用 file_path、start_line、end_line'
                    '（可选 related）；不用 task_id、asset_id 或 line_start/line_end。'
                    'submit 传同一 batch_id、稳定 request_id、business_reviews 和 task_result；'
                    '有发现时 observations 每项按 observation_schema 填写，无发现传空数组。'
                    '单窗可超过 80 行；遇到响应容量限制时缩短行段。无变更行定位的 FILE 提供总行数。'
                    '按 required_coverage 读取已分配变更区及必要关联区；未知行号时自行定位相关逻辑。'
                    '只按本任务的变更和验收所需的关联代码判断覆盖，不要求读完整文件。'
                    '每个实际审阅的本轮文件提交一条 business_reviews，含 file_path、rationale、同文件 evidence_refs 和 coverage。'
                    'COMPLETE 表示本任务分配给该文件的必审范围已审；实际漏审的必审区域填 PARTIAL 和 uncovered。'
                    '即使未发现问题也提交文件回执。每条 observations 的文件必须有同次提交的文件回执；'
                    '只有本任务 question 或 acceptance 要求、但缺少证据的事项才填 task_result.gaps。'
                    '未读的范围外旧代码和其他结论边界只放 business_reviews.limitations。'
                    'task_result 记录总体结论。未提交前可用 board 发布有证据的观察；'
                    'board 只共享摘要和引用索引，其他任务仍需自行取证。提交后可用 claim 领下一项。'
                    '没有任务时向父会话报告空闲，等待续接。')
        elif action == 'recover':
            task, batch = _task(row, job, batch_id, audit_token, agent_ref, retry=True)
            receipt = row['audit_stream']['receipts'].get(request_id)
            require(receipt and receipt['batch_id'] == batch_id, 'BUSINESS_AUDIT_RECEIPT_UNKNOWN')
            return _receipt(receipt, task, True)
        elif action == 'heartbeat':
            _, batch = _task(row, job, batch_id, audit_token, agent_ref)
            batch['lease_until'] = min(time.time() + stream.LEASE_SECONDS, job['deadline'])
            output = dict(lease_until=batch['lease_until'], scanner_run=False)
        else:
            require(action == 'submit', 'AUDIT_ACTION_INVALID')
            task, batch = _task(row, job, batch_id, audit_token, agent_ref, retry=True)
            output = _submit(risks, risks.load(db), row, job, task, batch, audit_token, request_id,
                             observations, business_reviews, task_result)
        risks.checks._put(db, risks.ref, row)
    return output


def _board(risks, token, agent_ref, batch_id, request_id, entries, after_seq):
    require(type(after_seq) is int and 0 <= after_seq <= 1_000_000, 'DEEP_AUDIT_BOARD_INPUT_INVALID')
    values = [BoardEntry.model_validate(v).model_dump() for v in entries]
    require(len(values) <= MAX_BOARD_BATCH, 'DEEP_AUDIT_BOARD_INPUT_INVALID')
    repeated = False
    with risks.checks.transaction() as db:
        row = risks.checks._get(db, risks.ref)
        job = authenticate(row, token, agent_ref)
        board = job.setdefault('board', dict(seq=0, entries=[], requests={}))
        if values:
            require(job['stage'] == 'WORKING' and time.time() < job['deadline'], 'DEEP_AUDIT_CLOSED')
            require(isinstance(batch_id, str) and isinstance(request_id, str) and
                    8 <= len(request_id) <= 128, 'DEEP_AUDIT_BOARD_INPUT_INVALID')
            task, batch = _task(row, job, batch_id, token, agent_ref)
            issued = set(batch.get('issued_evidence', []))
            payload = [dict(summary=safe(v['summary']).strip(), evidence_refs=v['evidence_refs'])
                       for v in values]
            require(all(v['summary'] and set(v['evidence_refs']) <= issued for v in payload),
                    'AUDIT_EVIDENCE_NOT_ISSUED')
            digest = stream._digest(payload)
            previous = board['requests'].get(request_id)
            if previous:
                require(previous['digest'] == digest and previous['task_id'] == task['id'],
                        'DEEP_AUDIT_BOARD_REQUEST_CONFLICT')
                repeated = True
            else:
                require(len(board['entries']) + len(payload) <= MAX_BOARD,
                        'BUSINESS_AUDIT_CAPACITY_REQUIRED')
                for item in payload:
                    board['seq'] += 1
                    board['entries'].append(dict(seq=board['seq'], task_id=task['id'],
                        worker=agent_ref, wave=task['wave'], round_id=job['round_id'],
                        request_id=request_id, summary=item['summary'],
                        evidence_refs=item['evidence_refs'], published_at=time.time()))
                board['requests'][request_id] = dict(digest=digest, task_id=task['id'],
                                                     seq=board['seq'])
        risks.checks._put(db, risks.ref, row)
    return dict(_board_view(job, after_seq), repeated=repeated, round_id=job['round_id'],
                dirty_seq=job['dirty_seq'], scanner_run=False)


def decide(risks, task_id, receipt_id, decision, reason, gap_decisions=()):
    """Planner-only acceptance of one current task receipt."""
    require(decision in DECISIONS, 'DEEP_AUDIT_DECISION_INVALID')
    require(isinstance(reason, str) and 0 < len(reason.strip()) <= 300,
            'DEEP_AUDIT_DECISION_REASON_REQUIRED')
    with risks.checks.transaction() as db:
        row = risks.checks._get(db, risks.ref)
        job = current(row)
        require(job, 'AUDIT_ROUND_CHANGED')
        require(job['stage'] not in {'COMPLETE', 'PARTIAL'}, 'DEEP_AUDIT_CLOSED')
        require(time.time() < job['deadline'], 'DEEP_AUDIT_BUDGET_EXHAUSTED')
        task = next((t for t in job['tasks'] if t['id'] == task_id), None)
        require(task and task['state'] == 'VERIFIED', 'DEEP_AUDIT_RECEIPT_UNKNOWN')
        require(receipt_id == task.get('request_id'), 'DEEP_AUDIT_RECEIPT_UNKNOWN')
        receipt = row['audit_stream']['receipts'].get(receipt_id)
        require(receipt and receipt['batch_id'] == task.get('batch_id'), 'DEEP_AUDIT_RECEIPT_UNKNOWN')
        gaps = gap_items(task)
        dispositions = [GapDecision.model_validate(value) for value in gap_decisions]
        scopes = {item.gap_id: item.scope for item in dispositions}
        required_ids = [gap['id'] for gap in gaps]
        uncovered = {detail for review in receipt['payload']['business_reviews']
                     for detail in review.get('uncovered', [])}
        protected_ids = [gap['id'] for gap in gaps if gap['reason'] in uncovered]
        if (set(scopes) != set(required_ids) or len(scopes) != len(dispositions)
                or any(scopes.get(gap_id) != 'IN_SCOPE' for gap_id in protected_ids)):
            return dict(status='INPUT_INVALID', reason_code='DEEP_AUDIT_GAP_DECISIONS_INVALID',
                        field_errors=[dict(field='gap_decisions', code='CLASSIFY_CURRENT_GAPS')],
                        recoverable=True, review_saved=False, scanner_run=False,
                        required_gap_ids=required_ids, file_coverage_gap_ids=protected_ids,
                        message='逐项分类 required_gap_ids。file_coverage_gap_ids 必须为 IN_SCOPE。')
        task.update(planner_decision=decision, planner_reason=safe(reason).strip(),
                    gap_scopes=scopes, decided_at=time.time())
        task.setdefault('timing', {})['decided_at'] = task['decided_at']
        risks.checks._put(db, risks.ref, row)
    return dict(status(job), task=dict(id=task['id'], state=task['state'],
                                       planner_decision=decision))


@timed('deep_audit.read')
def _read(risks, token, agent_ref, batch_id, windows):
    started = time.perf_counter()
    require(windows and len(windows) <= 20, 'AUDIT_WINDOWS_INVALID')
    with risks.checks.transaction() as db:
        row = risks.checks._get(db, risks.ref)
        job = authenticate(row, token, agent_ref)
        task, _ = _task(row, job, batch_id, token, agent_ref)
        extra = {relative_path(w['file_path']) for w in windows} - set(task['paths'])
        if extra:
            return dict(error='AUDIT_RELATED_AUTHORIZATION_REQUIRED', task_id=task['id'],
                        requested_related_paths=sorted(extra), parent_action='deep_authorize_paths',
                        scanner_run=False)
        require(job['windows_used'] + len(windows) <= MAX_WINDOWS, 'DEEP_AUDIT_BUDGET_EXHAUSTED')
        job['windows_used'] += len(windows)
        risks.checks._put(db, risks.ref, row)
    result = read_contexts(risks, [EvidenceWindow(**dict(w, related=True)) for w in windows],
                           worker_selected=True)
    with risks.checks.transaction() as db:
        row = risks.checks._get(db, risks.ref)
        job = authenticate(row, token, agent_ref)
        task, batch = _task(row, job, batch_id, token, agent_ref)
        require(result['dirty_seq'] == job['dirty_seq'], 'AUDIT_ROUND_CHANGED')
        batch['issued_evidence'] = sorted(set(batch.get('issued_evidence', [])) |
                                          {e['evidence_ref'] for e in result['evidence']})
        timing = task.setdefault('timing', {})
        timing['read_calls'] = timing.get('read_calls', 0) + 1
        timing['read_ms'] = round(timing.get('read_ms', 0) + (time.perf_counter() - started) * 1000, 3)
        if result['evidence']:
            timing['last_evidence_at'] = time.time()
            timing.setdefault('first_evidence_at', timing['last_evidence_at'])
        risks.checks._put(db, risks.ref, row)
    return result


def _receipt(receipt, task, repeated=False):
    return dict(received=True, repeated=repeated, task_id=task['id'],
                status=receipt['status'], request_id=receipt['request_id'], scanner_run=False)


@timed('deep_audit.submit')
def _submit(risks, ledger, row, job, task, batch, token, request_id, observations, reviews, result):
    started = time.perf_counter()
    from .audit_stream_service import _scrub

    values = [Observation.model_validate(v).model_dump() for v in observations]
    coverage = [BusinessReview.model_validate(v).model_dump() for v in reviews]
    require(result is not None and len(values) <= 16 and len(coverage) <= 8, 'DEEP_AUDIT_RESULT_INVALID')
    require(all(item['coverage'] and (item['coverage'] == 'PARTIAL') == bool(item['uncovered'])
                for item in coverage), 'BUSINESS_COVERAGE_DETAIL_REQUIRED')
    conclusion = TaskResult.model_validate(result).model_dump()
    gaps = [gap for item in coverage for gap in item['uncovered']]
    conclusion['gaps'] = list(dict.fromkeys([*conclusion['gaps'], *gaps]))[:8]
    payload = _scrub(dict(observations=values, business_reviews=coverage, task_result=conclusion))
    require(json_bytes(payload) <= 32768, 'DEEP_AUDIT_RESULT_LIMIT')
    if task['state'] == 'VERIFIED':
        return _receipt(stream.receive(row, batch['batch_id'], token, request_id, payload), task, True)
    require(set(conclusion['resolves']) <= set(task['resolves']), 'DEEP_AUDIT_FOLLOWUP_INVALID')
    require(all(not v.get('same_issue_as') and not v.get('scan_id') and not v.get('duplicate_of') for v in values),
            'AUDIT_SCANNER_AUTHORITY_FORBIDDEN')
    issued = set(batch.get('issued_evidence', []))
    supported = set(task['paths']) & set(job['paths'])
    require(all(v['file_path'] in supported for v in [*values, *coverage]), 'AUDIT_PATH_NOT_CLAIMED')
    checked_paths = {item['file_path'] for item in coverage}
    require(all(item['file_path'] in checked_paths for item in values), 'AUDIT_FINDING_WITHOUT_COVERAGE')
    proof_paths = set()
    reviewed_evidence, task_evidence = {}, {}
    for item in [*values, *coverage, conclusion]:
        refs = item['evidence_refs']
        require(set(refs) <= issued, 'AUDIT_EVIDENCE_NOT_ISSUED')
        evidence = risks.evidence(ledger, refs)
        proof_paths.update(e['file_path'] for e in evidence)
        task_evidence.update(zip(refs, evidence))
        require(all(e['dirty_seq'] == job['dirty_seq'] for e in evidence), 'AUDIT_ROUND_CHANGED')
        if 'file_path' in item:
            path = item['file_path']
            require(any(e['file_path'] == path and
                    ('line_start' not in item or
                     e['line_start'] <= item['line_start'] <= item['line_end'] <= e['line_end'])
                    for e in evidence), 'DEVELOPMENT_RISK_LOCATION_UNREAD')
            if item.get('coverage') == 'COMPLETE':
                reviewed_evidence[path] = evidence
    required = deep_coverage.targets(job)
    covered_ids = []
    for key in task.get('coverage_ids', []):
        target = required[key]
        evidence = task_evidence.values() if target.get('context') else reviewed_evidence.get(target['file_path'], [])
        if deep_coverage.covers(target, evidence):
            covered_ids.append(key)
    receipt = stream.receive(row, batch['batch_id'], token, request_id, payload)
    receipt['status'] = 'VERIFIED'
    batch['status'] = 'COMPLETE'
    task.update(state='VERIFIED', request_id=request_id, result=payload['task_result'],
                proof_paths=sorted(proof_paths), covered_ids=covered_ids, planner_decision='PENDING')
    task.setdefault('timing', {}).update(verified_at=time.time(),
                                        submit_ms=round((time.perf_counter() - started) * 1000, 3))
    return _receipt(receipt, task)


def _proof_refs(payload):
    conclusion = payload['task_result']
    items = [*payload['business_reviews'], *payload['observations'], conclusion]
    return {ref for item in items for ref in item['evidence_refs']}


def _finish_view(job):
    return dict(status(job), registered_worker_refs=list(job['workers']),
                cleanup_instruction='Runtime 已封存结果。父会话用宿主关闭工具关闭本轮实际启动的 Worker，'
                '也包括启动成功但登记失败的 Worker。以宿主回执核对退出；无法关闭时如实记录。')


@timed('deep_audit.finish')
def finish(risks, reason, *, allow_partial=False):
    finish_started_at = time.time()
    check = risks.current_check()
    job = current(check)
    require(job, 'AUDIT_ROUND_CHANGED')
    if job['stage'] in {'COMPLETE', 'PARTIAL'}:
        return _finish_view(job)
    require(isinstance(reason, str) and 0 < len(reason.strip()) <= 500, 'DEEP_AUDIT_REASON_REQUIRED')
    values, reviews, proof, gaps, limitations = {}, {}, set(), [], []
    covered = set()
    evidence_current = True
    ledger = risks.load()
    for task in job['tasks']:
        if task['state'] != 'VERIFIED':
            gaps.append(f"{task['id']} {task['direction']} 未完成")
            continue
        if task.get('planner_decision') != 'ACCEPTED':
            gaps.append(f"{task['id']} {task['direction']} 未被 Planner 接受")
            continue
        payload = check['audit_stream']['receipts'][task['request_id']]['payload']
        refs = _proof_refs(payload)
        try:
            for ref in refs:
                risks.evidence(ledger, [ref])
        except (OSError, ValueError):
            evidence_current = False
            gaps.append(f"{task['id']} {task['direction']} 的证据已失效")
            continue
        proof.update(refs)
        covered.update(task.get('covered_ids', []))
        limitations.extend(gap['reason'] for gap in gap_items(task) if gap['scope'] == 'OUT_OF_SCOPE')
        for item in payload['business_reviews']:
            name = item['file_path']
            limitations.extend(item.get('limitations', []))
            previous = reviews.get(name)
            if previous:
                item = dict(item, evidence_refs=list(dict.fromkeys([
                    *item['evidence_refs'], *previous['evidence_refs']]))[:20])
                if previous['coverage'] != 'COMPLETE' and not task['result']['resolves']:
                    item.update(coverage='PARTIAL', uncovered=previous.get('uncovered') or ['先前任务有覆盖缺口'])
            reviews[name] = item
        for item in payload['observations']:
            key = item['file_path'], item['category'], item['issue_key']
            previous = values.get(key)
            if previous and previous['decision'] != item['decision']:
                gaps.append(f"{task['id']} 存在需要人工复核的发现分歧")
                item = dict(item, decision='INCONCLUSIVE')
            values[key] = item
    pending = deep_coverage.pending(job, covered)
    if (pending and not allow_partial and evidence_current and job['wave'] == 1 and
            all(t['state'] == 'VERIFIED' and t.get('planner_decision') != 'PENDING' for t in job['tasks']) and
            job['windows_used'] < MAX_WINDOWS and time.time() < job['deadline']):
        view = _planner_view(job)
        view['coverage'].update(pending=pending[:MAX_WINDOWS], pending_count=len(pending))
        return dict(view, status='NEEDS_FOLLOWUP', next_action='deep_plan',
                    message='仍有必审文件或片段未覆盖。用 coverage.pending 的 ID 在同轮补派；'
                            '确实无法继续时用 allow_partial=true 并说明原因。')
    for target in pending:
        path = target['file_path']
        coverage_reason = deep_coverage.reason(target)
        if path in reviews and not target.get('context'):
            review = reviews[path]
            review.update(coverage='PARTIAL', uncovered=list(dict.fromkeys([*review['uncovered'], coverage_reason]))[:20])
        if path in reviews or target.get('context') or target['line_start'] is not None:
            gaps.append(coverage_reason)
    limitations.extend(f"{target['file_path']} 未定位到变更行，结论限实际审阅范围"
                       for target in job.get('coverage_targets', []) if target['id'] in covered
                       and target['line_start'] is None and not target.get('context'))
    gaps.extend(g['reason'] for g in _unresolved(job))
    omitted = set(job['paths']) - reviews.keys()
    gaps.extend(f'{name} 缺少当前版本的审计回执' for name in sorted(omitted)[:30])
    gaps.extend(f'{name} 审计覆盖不足' for name, item in reviews.items() if item['coverage'] != 'COMPLETE')
    if job['paths'] and not job['tasks']:
        gaps.append('未提交计划或宿主中断')
    if gaps and (time.time() >= job['deadline'] or job['windows_used'] >= MAX_WINDOWS):
        gaps.append('本次审计共享预算已用完')
    if len(values) > 50 or len(reviews) > 50:
        gaps.append('审计结果超出单次报告保存容量')
    reviews = dict(list(reviews.items())[:50])
    commit = dict(deep=True, batch_id='deep-' + secrets.token_hex(12), round_id=job['round_id'],
                  snapshot=stream._digest(job), evidence_refs=sorted(proof), valid_paths=sorted(reviews),
                  stop_reason=safe(reason), gaps=list(dict.fromkeys(gaps))[:40], closed_coverage_ids=sorted(covered),
                  limitations=list(dict.fromkeys(limitations))[:12], finish_started_at=finish_started_at)
    risks._submit([v for v in list(values.values())[:50] if v['file_path'] in reviews],
        job['dirty_seq'], business_reviews=list(reviews.values()), return_risks=False,
        scan_id=None, audit_id=None, stream_commit=commit)
    # Successful publication sealed this snapshot even if another edit now
    # makes it historical. Return that round's cleanup handoff.
    return _finish_view(dict(job, stage='PARTIAL' if commit['gaps'] else 'COMPLETE',
                             stop_reason=commit['stop_reason'], limitations=commit['limitations'],
                             closed_coverage_ids=commit['closed_coverage_ids'],
                             timing=commit['sealed_timing']))


def validate_finish(risks, row, check, commit):
    job = current(check)
    require(job and job['round_id'] == commit['round_id'] and stream._digest(job) == commit['snapshot'],
            'DEEP_AUDIT_FINALIZATION_CHANGED')
    for ref in commit['evidence_refs']:
        risks.evidence(row, [ref])


def seal_finish(check, commit, business_reviews):
    job = current(check)
    require(job and stream._digest(job) == commit['snapshot'], 'DEEP_AUDIT_FINALIZATION_CHANGED')
    progress = stream.progress(check)
    require(job['round_id'] == progress['round_id'], 'AUDIT_ROUND_CHANGED')
    state = check['audit_stream']
    current_round = state['rounds'][-1]
    versions = {name: current_round['required'][name] for name in commit['valid_paths']
                if name in current_round['required']}
    identifier = commit['batch_id']
    require(len(state['batches']) < stream.MAX_BATCHES and len(state['receipts']) < stream.MAX_RECEIPTS,
            'BUSINESS_AUDIT_CAPACITY_REQUIRED')
    state['batches'][identifier] = dict(batch_id=identifier, status='RECEIVED',
        round_id=job['round_id'], request_id=identifier, versions=versions, aggregate=True)
    state['receipts'][identifier] = dict(request_id=identifier, batch_id=identifier, status='RECEIVED',
        payload=dict(business_reviews=business_reviews), applied_paths=[])
    dependencies = {p: sorted({e for t in job['tasks'] if t['state'] == 'VERIFIED'
                                and t.get('planner_decision') == 'ACCEPTED'
                                for e in t.get('proof_paths', [])}) for p in versions}
    stream.complete(check, identifier, identifier, list(versions), dependencies=dependencies)
    for task in job['tasks']:
        if task['state'] == 'RUNNING':
            stream.cancel(check, task['batch_id'])
    job.update(stage='PARTIAL' if commit['gaps'] else 'COMPLETE',
               stop_reason=commit['stop_reason'], gaps=commit['gaps'],
               closed_coverage_ids=commit['closed_coverage_ids'],
               limitations=commit['limitations'], reviewed_paths=commit['valid_paths'], published_evidence=commit['evidence_refs'],
               publication_id=identifier)
    timing = job.setdefault('timing', {})
    timing.update(finish_started_at=commit['finish_started_at'], sealed_at=time.time())
    commit['sealed_timing'] = dict(timing)


def revalidate(risks, check, row):
    job = current(check)
    if not job or job['stage'] not in {'COMPLETE', 'PARTIAL'} or job.get('evidence_stale'):
        return
    try:
        for ref in job['published_evidence']:
            risks.evidence(row, [ref])
    except (OSError, ValueError):
        stream_data = check['audit_stream']
        publication_id = job['publication_id']
        for round_data in stream_data['rounds']:
            for path, accepted in list(round_data['accepted'].items()):
                if accepted['request_id'] == publication_id:
                    round_data['accepted'].pop(path)
                    round_data['pending'][path] = accepted['seq']
        for path, accepted in list(stream_data['accepted_current'].items()):
            if accepted['request_id'] == publication_id:
                stream_data['accepted_current'].pop(path)
        job.update(stage='PARTIAL', evidence_stale=True, reviewed_paths=[], closed_coverage_ids=[],
                   gaps=[*job['gaps'], '本轮共享证据版本已变化，须按当前代码重新核验'])
