"""Thin user-level MCP router; security logic remains workspace-bound."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import threading
import time
from collections import OrderedDict
from concurrent.futures import Future, InvalidStateError, ThreadPoolExecutor
from pathlib import Path

from .global_workspace import (resolve_workspace, workspace_state, source_snapshot, write_bootstrap,
                               workspace_rejection, WORKSPACE_REJECTIONS, WorkspaceClaimError)
from .hook_state import HookStateStore, identity, no_links
from .integration_state import WorkspaceBinding
from .workspace import WorkspaceResolver
from .host_events import EventKind, OperationClass
from .codex_event_adapter import CodexEventAdapter
from .bootstrap_diagnostics import BASELINE_REASONS, BaselinePreparationError, baseline_failure_reason
from .mcp_contracts import MCPRegistry, raw_input_failure
from .performance_trace import timed
from .mcp_tools.development_check import TOOLS as DEVELOPMENT_CHECK_TOOLS

HOOKS = {'handle_readiness_event', 'handle_hook_event', 'handle_stop_event', 'handle_before_hook_event'}
GLOBAL_READS = {'get_development_config', 'get_runtime_info', 'get_runtime_guidance', 'get_professional_guidance', 'get_scan_preparation_status',
                'get_task_isolation_capabilities'}
TASK_REVIEW_TOOLS = {'begin_security_task', 'switch_security_task', 'finish_security_task', 'prepare_task_security_review',
    'prepare_task_workspace', 'get_task_isolation_capabilities',
    'get_task_closeout_status', 'wait_task_closeout', 'cancel_task_closeout',
    'get_task_review_plan', 'get_task_review_method', 'submit_task_review_batch',
    'read_task_review_context', 'submit_task_security_review', 'get_task_security_review',
    'get_task_risk_ledger', 'prepare_task_risk_feedback', 'submit_task_risk_feedback',
    'mark_task_risk_false_positive', 'revoke_task_risk_feedback', 'get_task_risk_feedback',
    'set_task_risk_disposition', 'prepare_task_risk_fix', 'cancel_task_risk_fix'}
LIMIT = 16
MAX_SESSIONS = 64
# Leave room for admission/transport within the native 30-second startup Hook.
# Waiting reuses the existing job; it never starts another baseline scan.
BOOTSTRAP_WAIT_SECONDS = 20
_PRODUCT_EPOCH_PAUSES = {'BUSY': 'BASELINE_BUSY',
    'WAITING_CAPACITY': 'BASELINE_CAPACITY_WAIT',
    'WAITING_PROGRESS': 'BASELINE_PROGRESS_WAIT'}


def _development_request_rejected(reason='DEVELOPMENT_CHECK_REQUEST_REJECTED'):
    from mcp.types import CallToolResult, TextContent
    messages = {
        'AUDIT_FINDING_WITHOUT_COVERAGE':
            '发现缺少同文件的 business_reviews。为每个发现文件补交逐文件审阅记录，'
            '可沿用当前任务已取得的同文件证据，在本批重试提交。总体 task_result 不计入文件覆盖。',
        'DEVELOPMENT_RISK_LOCATION_UNREAD':
            '提交引用的证据未覆盖申报文件或行号。核对位置和证据引用，需要补证时只读取缺失范围。'
            '按原批次修正后重试，保留原发现的 report_content 和其余已填写字段。Worker 提交沿用原 request_id。',
        'TASK_CONNECTION_SCOPE_MISMATCH':
            '该检查创建于连接范围，当前请求的归属与原连接不一致（可能携带了聊天 session_ref）。'
            '请核对创建时的参数并保留原检查；不得自动迁移、删除有效凭据或重建检查绕过校验。'
            '新检查已有有效 session_ref 时须从创建开始一致携带。连接范围检查不保证由聊天 Stop 接管。',
        'TASK_SESSION_SCOPE_MISMATCH':
            '该检查属于不同聊天。请使用原聊天的检查引用与有效 session_ref，不猜测归属或认领其他聊天记录。',
        'TASK_SESSION_BINDING_REQUIRED':
            '该检查需要原聊天的有效 session_ref；从本会话宿主原生上下文（SessionStart/PostToolUse 注入的 task_session_ref）'
            '原样取用，不从 check_ref 推导、不省略、不自行构造，也不要删除凭据重试。'
            '业务审计须在收到准备提示的开发期完成：回到原会话用有效 session_ref 重发 deep_prepare/stream_prepare；'
            '若已到 Stop 交付阶段则本轮保留待办、如实报告未完成，不在 Stop 新开审计。',
    }
    data = dict(contract='observed-development-check-v1', status='INCONCLUSIVE',
        reason_code=reason, scanner_run=False, source_modified=False,
        security_proof=False, repair_authorized=False,
        message=messages.get(reason, '轻量检查请求未被接受。请保留原检查引用与会话归属，不扩大检查范围。'))
    return CallToolResult(isError=True, structuredContent=data,
        content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])


def global_runtime_info(*, tools=None, host=None, include_rule_inventory=True):
    from .guidance.host_guidance import runtime_info
    info = runtime_info(include_rule_inventory=include_rule_inventory and
                        os.getenv('SECURITY_RUNTIME_MCP_SELF_TEST') != '1')
    info['features'] = {**info['features'], 'global_runtime_integration': 'v0.1',
                        'readonly_workspace_binding_status': 'workspace-binding-status-v1; NO_ADMISSION; ROUTING_DIAGNOSTICS',
                        'product_epoch_status': 'product-epoch-status-v1; READ_ONLY; NO_ADMISSION; HASH_ONLY; OBSERVED_ONLY'}
    info['integration_scope'] = 'GLOBAL'
    info['workspace_routing'] = 'EXPLICIT_WORKSPACE_CLAIM'
    if host is not None:
        info['host_connector'] = host
    if tools is not None:
        if host == 'codex':
            from .mcp_tool_groups import describe_groups
            describe_groups(info)
        from .delivery_manifest import delivery_manifest
        info['delivery_manifest'] = delivery_manifest(info, tools)
    return info


class GlobalWorkspaces:
    def __init__(self, *, base=None, integration=None, child_factory=None, host='codex',
                 task_audit_mode=True):
        if type(task_audit_mode) is not bool:
            raise ValueError('Invalid task audit mode')
        from .host_connectors import connector
        self.connector = connector(host)
        self.host = host
        self.task_audit_mode = task_audit_mode
        from .storage import SQLiteStore
        self.base = Path(base or SQLiteStore.default_path().parent / (host+'-workspaces' if host in {'cursor', 'workbuddy'} else 'global-workspaces')).absolute()
        no_links(self.base)
        if integration is None:
            if host == 'workbuddy':
                from .workbuddy_integration import WorkBuddyConnectorInstallation
                integration = WorkBuddyConnectorInstallation()
            elif host == 'cursor':
                from .cursor_connector import CursorConnectorInstallation
                integration = CursorConnectorInstallation()
            else:
                from .global_integration import GlobalCodexIntegration
                integration = GlobalCodexIntegration(home=os.getenv('SECURITY_RUNTIME_CODEX_HOME'))
        self.integration = integration
        self.child_factory = child_factory or self._child
        self.children = {}
        self.sessions = {}
        self.session_context_emitted_at = {}
        from .codex_host_claims import CodexClaimGuard
        self.claim_guard = CodexClaimGuard()
        self.jobs = {}
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix='runtime-bootstrap')
        from .product_epoch_jobs import ProductEpochJobs
        # Custom embeddings own their execution strategy; the installed product
        # continues observation independently of its short-lived MCP process.
        self.epoch_jobs = ProductEpochJobs(self.executor, detached=child_factory is None)
        self.lock = threading.RLock()

    @staticmethod
    def _child(root, directory, binding):
        from .workspace_services import workspace_mcp_server
        return workspace_mcp_server(root, directory, binding)

    @timed('routing.workspace')
    def root(self, value, *, allow_empty=False):
        return resolve_workspace(value, excluded=(self.base,), codex_homes=(self.integration.home,), allow_empty=allow_empty)

    @timed('routing.admission')
    def admit(self, root):
        with self.lock:
            if root in self.children:
                return self.children[root]
            if len(self.children) >= LIMIT:
                raise ValueError('WORKSPACE_CONNECTION_BUDGET_EXCEEDED')
            # Installed config fingerprints are checked without recursively
            # starting a probe MCP process or consulting Codex private state.
            self.validate_layers(root)
            directory = workspace_state(root, self.base)
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            no_links(directory)
            workspace = WorkspaceResolver().resolve(root, allow_non_git_explicit=True, allow_non_git_source=True)
            binding = WorkspaceBinding(identity(os.path.normcase(str(root)))[:24], str(root),
                                       str(root) if workspace.is_git else '', self.host, 'PROJECT', '')
            self.children[root] = self.child_factory(root, directory, binding)
            self.children[root][1].task_audit_mode = self.task_audit_mode
            return self.children[root]

    @timed('routing.configuration')
    def validate_layers(self, cwd):
        if self.integration.configuration_status()['overall'] != 'CONFIGURED':
            raise ValueError('GLOBAL_CONFIGURATION_NOT_READY')
        if any(row['related'] for row in self.integration.inspect_project(cwd)):
            raise ValueError('LEGACY_PROJECT_CONFIGURATION_REQUIRES_REPAIR')

    def bind_session(self, session, root):
        if (not isinstance(session, str) or not session.strip() or len(session) > 500
            or '${' in session or any(ord(c) < 32 for c in session)):
            raise ValueError('INVALID_SESSION_CLAIM')
        key = hashlib.sha256(session.encode()).hexdigest()
        with self.lock:
            if key in self.sessions and self.sessions[key] != root:
                raise ValueError('SESSION_WORKSPACE_MISMATCH')
            if key not in self.sessions and len(self.sessions) >= MAX_SESSIONS:
                raise ValueError('SESSION_CONNECTION_BUDGET_EXCEEDED')
            self.sessions[key] = root
        return key

    def binding_diagnostics(self, root, session):
        """Observe existing canonical registration; never create a binding."""
        key = hashlib.sha256(session.encode()).hexdigest()
        with self.lock:
            bound = self.sessions.get(key)
            return {'workspace_registered': root in self.children,
                    'registered_workspace_hash': identity(os.path.normcase(str(root))) if root in self.children else None,
                    'session_binding_present': bound is not None,
                    'session_workspace_hash': identity(os.path.normcase(str(bound))) if bound is not None else None}

    def bootstrap(self, root, session):
        key = (root, self.bind_session(session, root))
        _, core = self.admit(root)
        if self.task_audit_mode:
            from .task_audit_mode import connection_readiness
            return dict(connection_readiness(), configuration_status='VALIDATED',
                        session_binding_status='MATCH', readiness_status='CONNECTION_OBSERVED')
        with self.lock:
            future = self.jobs.get(key)
            if future is None:
                restored = self._restore_existing(root, session, core)
                if restored is not None:
                    return self._remember_ready(key, restored)
                try:
                    write_bootstrap(root, 'INITIALIZING', 'NOT_ESTABLISHED', base=self.base, session_id=session)
                except (ValueError, OSError) as exc:
                    failed = Future()
                    failed.set_result(self._initialization_failure(root, session, 'DEGRADED', baseline_failure_reason(exc)))
                    self.jobs[key] = failed
                    return failed.result()
                self._start_epoch_initialization(key, root, session, core)
                return {'status': 'INITIALIZING', 'previous_status': 'NEW_WORKSPACE', 'security_proof': False}
            if not future.done():
                return {'status': 'INITIALIZING', 'security_proof': False}
            result = future.result()
            if result['status'] != 'READY':
                # A failed worker is not a permanent session veto. Recover only
                # an existing, validated comparison point from this same host,
                # workspace and session. Never rescan/rebaseline after an edit.
                restored = self._restore_existing(root, session, core,
                    recovered_from=result.get('reason_code'))
                if restored is not None:
                    return self._remember_ready(key, restored)
            return result

    def retry_product_epoch(self, root, session):
        """A new validated SessionStart may resume a paused original epoch."""
        key = (root, hashlib.sha256(session.encode()).hexdigest())
        with self.lock:
            future = self.jobs.get(key)
            if future is not None and future.done() and not future.cancelled():
                try:
                    result = future.result()
                    observed = result.get('product_epoch') or {}
                    paused = (observed.get('state') in _PRODUCT_EPOCH_PAUSES and
                        result.get('reason_code') == _PRODUCT_EPOCH_PAUSES[observed['state']])
                    publication = (result.get('product_epoch_retry') == 'SESSION_PUBLICATION'
                        and result.get('reason_code') == 'BASELINE_BUSY'
                        and observed.get('state') == 'SEALED' and observed.get('epoch_ref'))
                    if result.get('status') != 'DEGRADED' or not (paused or publication):
                        return
                    # Retry is not permission to replace missing history. Read
                    # the original root/policy/ref before discarding its result.
                    from .product_epoch_service import ProductEpochService
                    core = self.children[root][1]
                    current = ProductEpochService(core.store, root).status(
                        epoch_ref=observed.get('epoch_ref'))
                    if (any(current.get(name) != observed.get(name) for name in
                            ('policy_digest', 'workspace_id', 'root_identity'))
                            or observed.get('epoch_ref') is not None and
                            current.get('epoch_ref') != observed['epoch_ref']
                            or publication and current.get('state') != 'SEALED'):
                        return
                    self.jobs.pop(key)
                except Exception:
                    pass

    def _start_epoch_initialization(self, key, root, session, core):
        from .tasks.ownership import session_owner
        future = Future()
        self.jobs[key] = future
        try:
            shared = self.epoch_jobs.start(root, core.store, session_owner(self.host, session))
        except (ValueError, OSError) as exc:
            future.set_result(self._initialization_failure(root, session, 'DEGRADED',
                baseline_failure_reason(exc)))
            return

        def initialized(epoch):
            if future.done():
                return
            try:
                observed = epoch.result()
                if observed['state'] != 'SEALED':
                    reason = {**_PRODUCT_EPOCH_PAUSES,
                              'PLATFORM_UNSUPPORTED': 'BASELINE_PLATFORM_UNSUPPORTED',
                              'HISTORY_UNAVAILABLE': 'BASELINE_HISTORY_UNAVAILABLE'}.get(
                                  observed['state'], 'BASELINE_COVERAGE_INSUFFICIENT')
                    value = self._initialization_failure(root, session, 'DEGRADED',
                        reason)
                    value['product_epoch'] = observed
                    future.set_result(value)
                else:
                    self.executor.submit(self._initialize_into, future, root, session, core)
            except Exception as exc:
                if not future.done():
                    status = 'DEGRADED' if isinstance(exc, (ValueError, OSError)) else 'ERROR'
                    future.set_result(self._initialization_failure(root, session, status,
                        baseline_failure_reason(exc)))
        shared.add_done_callback(initialized)

    def _remember_ready(self, key, result):
        future = Future()
        future.set_result(result)
        self.jobs[key] = future
        return result

    def _snapshot_readiness(self, root, session, snapshot, *, reused=False, recovered_from=None,
                            target_selection=None):
        if snapshot.get('schema_version') == 'hook-product-epoch-v1':
            from .product_epoch_service import ProductEpochService
            observed = ProductEpochService(self.children[root][1].store, root).status(
                epoch_ref=snapshot['epoch_ref'])
            if (observed.get('state') != 'SEALED'
                    or observed.get('policy_digest') != snapshot['policy_digest']
                    or observed.get('root_identity') != snapshot['root_identity']):
                raise ValueError('Product comparison reference cannot be verified')
            value = dict(status='READY', baseline_status='PRODUCT_COMPARISON',
                baseline_reused=reused, initial_scope='PRODUCT_OBSERVED_EPOCH',
                product_epoch=observed, scanner_run=False, project_scan_status='NOT_REQUESTED',
                task_baseline_ready=False, task_baseline_requirement='SYNCHRONOUS_BEFORE_FIRST_EDIT',
                security_proof=False)
            if recovered_from in BASELINE_REASONS:
                value['recovered_from'] = recovered_from
            write_bootstrap(root, 'READY', 'PRODUCT_COMPARISON', base=self.base, session_id=session,
                recovered_from=value.get('recovered_from'))
            return value
        result = snapshot['last_result']
        gaps = snapshot.get('unproven_sast_files') or []
        value = {'status': 'READY', 'baseline_status': result['status'],
                 'baseline_coverage': result['coverage'],
                 'baseline_capabilities': result['capabilities'],
                 'baseline_unproven_code_file_count': len(gaps),
                 'baseline_unproven_code_files': gaps[:20],
                 'baseline_code_gaps_truncated': len(gaps) > 20,
                 'target_selection': target_selection,
                 'baseline_reused': reused, 'security_proof': False,
                 'initial_scope': 'EXISTING_SESSION_SNAPSHOT' if reused else 'BOUNDED_QUICK_BASELINE'}
        value.update(scanner_run=False, project_scan_status='NOT_REQUESTED',
            task_baseline_ready=False, task_baseline_requirement='SYNCHRONOUS_BEFORE_FIRST_EDIT')
        if result['status'] == 'COMPARISON_BASELINE':
            value['initial_scope'] = 'SESSION_COMPARISON_ONLY'
        if recovered_from in BASELINE_REASONS:
            value['recovered_from'] = recovered_from
        write_bootstrap(root, 'READY', result['status'], base=self.base, session_id=session,
                        recovered_from=value.get('recovered_from'))
        return value

    def _restore_existing(self, root, session, core, *, recovered_from=None):
        from .baseline_seed import WorkspaceBaselineSeeds
        try:
            snapshot, _ = core.store.load(core.store.path(root, self.host, session))
            if snapshot is not None and snapshot.get('schema_version') == 'hook-product-epoch-v1':
                if (snapshot.get('host') != self.host or snapshot.get('session_id') != identity(session)
                        or snapshot.get('workspace_id') != identity(os.path.normcase(str(root)))):
                    raise ValueError('Product session does not match')
                return self._snapshot_readiness(root, session, snapshot, reused=True,
                    recovered_from=recovered_from)
            snapshot = WorkspaceBaselineSeeds(integration=self.integration, coordinator=core).existing_session(
                root, session, host=self.host)
            if snapshot is not None:
                return self._snapshot_readiness(root, session, snapshot, reused=True,
                                               recovered_from=recovered_from)
        except (ValueError, OSError):
            pass  # Keep the original failure; no guessed baseline or raw error.
        return None

    def _initialize_into(self, future, root, session, core):
        if not future.done():
            try:
                result = self._initialize(root, session, core)
            except Exception:
                result = self._initialization_failure(root, session, 'ERROR',
                    'INITIALIZATION_INCONCLUSIVE')
            try:
                future.set_result(result)
            except InvalidStateError:
                pass  # The session may have been cancelled during shutdown.

    def _initialization_failure(self, root, session, status, reason):
        value = {'status': status, 'reason_code': reason, 'security_proof': False}
        try:
            write_bootstrap(root, status, reason, base=self.base, reason_code=reason, session_id=session)
        except (ValueError, OSError):
            pass  # Unwritable diagnostics must not hide the actual failure.
        return value

    def _initialize(self, root, session, core):
        from .progress import ScanCancelled
        try:
            # Both hosts publish a filesystem comparison point. Project risk
            # inventory is an explicit scan_project operation, never startup.
            # Actual development still requires its synchronous task baseline.
            result = core.handle_lifecycle(EventKind.SESSION_START, root, self.host, session)
            persisted, _ = core.store.load(core.store.path(root, self.host, session))
            valid = persisted is not None and result.get('baseline_publish_status') in {'PUBLISHED', 'RETAINED'}
            status = 'READY' if valid else 'DEGRADED'
            if status == 'READY':
                value = self._snapshot_readiness(root, session, persisted,
                    reused=result.get('baseline_publish_status') == 'RETAINED')
                value.update(scanner_run=False,
                    project_scan_status='NOT_REQUESTED', task_baseline_ready=False,
                    task_baseline_requirement='SYNCHRONOUS_BEFORE_FIRST_EDIT')
                return value
            reason = {'PRODUCT_EPOCH_PUBLICATION_BUSY': 'BASELINE_BUSY',
                      'PRODUCT_EPOCH_BUSY': 'BASELINE_BUSY',
                      'PRODUCT_EPOCH_WAITING_CAPACITY': 'BASELINE_CAPACITY_WAIT',
                      'PRODUCT_EPOCH_PLATFORM_UNSUPPORTED': 'BASELINE_PLATFORM_UNSUPPORTED'}.get(
                          result.get('reason'), 'BASELINE_COVERAGE_INSUFFICIENT')
            failure = self._initialization_failure(root, session, 'DEGRADED', reason)
            failure.update(baseline_status=result['status'], baseline_coverage=result['coverage'],
                baseline_capabilities=result['capabilities'], target_selection=result.get('target_selection'))
            if result.get('reason') == 'PRODUCT_EPOCH_PUBLICATION_BUSY' and result.get('product_epoch_ref'):
                from .product_epoch_service import ProductEpochService
                observed = ProductEpochService(core.store, root).status(
                    epoch_ref=result['product_epoch_ref'])
                if (observed.get('state') == 'SEALED'
                        and observed.get('policy_digest') == result.get('product_epoch_policy_digest')):
                    failure.update(product_epoch=observed, product_epoch_retry='SESSION_PUBLICATION')
            return failure
        except ScanCancelled:
            return self._initialization_failure(root, session, 'DEGRADED', 'BASELINE_DEADLINE_EXCEEDED')
        except BaselinePreparationError as exc:
            return self._initialization_failure(root, session, 'DEGRADED', exc.code)
        except PermissionError:
            return self._initialization_failure(root, session, 'DEGRADED', 'BASELINE_STATE_PERMISSION_DENIED')
        except (ValueError, OSError) as exc:
            return self._initialization_failure(root, session, 'DEGRADED', baseline_failure_reason(exc))
        except subprocess.TimeoutExpired:
            return self._initialization_failure(root, session, 'DEGRADED', 'BASELINE_GIT_SNAPSHOT_UNAVAILABLE')
        except Exception:
            return self._initialization_failure(root, session, 'ERROR', 'INITIALIZATION_INCONCLUSIVE')

    async def wait_for_bootstrap(self, root, session, readiness):
        """Keep startup ahead of edits, without cancelling a slow worker.

        SessionStart is the only caller. Read-only events and ordinary edits do
        not acquire a new wait, start a scan, or manufacture a pre-edit baseline.
        """
        if readiness.get('status') != 'INITIALIZING':
            return readiness
        key = (root, self.bind_session(session, root))
        with self.lock:
            future = self.jobs.get(key)
        if future is None:
            return readiness
        wrapped = asyncio.wrap_future(future)
        try:
            return await asyncio.wait_for(asyncio.shield(wrapped), BOOTSTRAP_WAIT_SECONDS)
        except TimeoutError:
            return readiness

    def close(self):
        with self.lock:
            for future in self.jobs.values():
                if not future.done():
                    future.cancel()
        self.epoch_jobs.close()
        self.executor.shutdown(wait=True, cancel_futures=True)
        from .development_check import DevelopmentCheckStore
        from .development_file_watch import close_store
        for root, (_, core) in list(self.children.items()):
            close_store(DevelopmentCheckStore(core.store, root))


class _NoProjectSeed:
    @staticmethod
    def load(root):
        return None, 'GLOBAL_SESSION_BASELINE'


def _advisory(reason, readiness=None, claims=None, recovery=None):
    from mcp.types import CallToolResult, TextContent
    data = {'status': 'INCONCLUSIVE', 'reason_code': reason, 'coverage': 'UNKNOWN',
            'scanner_run': False, 'workspace_readiness': readiness or {'status': 'DEGRADED'},
            'source_modified': False, 'security_proof': False}
    if claims is not None:
        data.update(claims)
        data['scanner_skipped_reason'] = reason
    from .integration_readiness import readiness_message
    message = {
        'WORKSPACE_INITIALIZING': readiness_message('INITIALIZING'),
        'WORKSPACE_DEGRADED': readiness_message('DEGRADED', (readiness or {}).get('reason_code')),
        'WORKSPACE_ERROR': readiness_message('ERROR', (readiness or {}).get('reason_code')),
        'WORKSPACE_BASELINE_ATTRIBUTION_UNAVAILABLE': '本次修改尚未完成前后比较：缺少修改前的检查记录，无法判断风险是否由本次修改引入。后续修改会继续自动检查。',
    }.get(reason, '自动安全检查未启动：检查请求未被接受，请查看产品连接和项目接入状态。')
    if (readiness or {}).get('reason_code') in BASELINE_REASONS:
        data['bootstrap_reason'] = readiness['reason_code']
    text = {'continue': True, 'systemMessage': message}
    # Some MCP hosts expose only text content. Keep the fixed diagnostic
    # visible there too, without reflecting exception strings or host claims.
    safe_reason = reason if reason in WORKSPACE_REJECTIONS | {
        'INVALID_HOST_CLAIMS', 'WORKSPACE_CLAIM_REQUIRED', 'INVALID_SESSION_CLAIM',
        'SESSION_WORKSPACE_MISMATCH', 'WORKSPACE_INITIALIZING', 'WORKSPACE_DEGRADED',
        'WORKSPACE_ERROR', 'WORKSPACE_BASELINE_ATTRIBUTION_UNAVAILABLE',
    } else 'WORKSPACE_OR_REFERENCE_REJECTED'
    text['diagnostic'] = dict(status='INCONCLUSIVE', reason_code=safe_reason, scanner_run=False)
    if recovery is not None:
        data['configuration_recovery'] = recovery
        text['systemMessage'] += ' ' + recovery['message']
        if recovery.get('question'):
            text['systemMessage'] += ' ' + recovery['question']
    return CallToolResult(structuredContent=data, content=[TextContent(type='text', text=json.dumps(text))])


def _task_request_rejected(reason):
    """Task protocol errors say nothing about project admission/readiness."""
    from mcp.types import CallToolResult, TextContent
    message = {
        'TASK_CONNECTION_SCOPE_MISMATCH':
            '原任务只绑定创建时的工具连接，没有可恢复的聊天身份。当前请求不能续接该记录；'
            '若原连接已断开，该任务无法跨连接恢复。已有改动和记录保留，不要用修改后的文件补作修改前记录。',
        'TASK_SESSION_SCOPE_MISMATCH':
            '当前请求的聊天身份与原任务不一致，未继续或结束该任务。请回到原聊天续接原任务；'
            '已有修改前记录保留，不要新建任务替代原记录。',
        'TASK_SESSION_BINDING_REQUIRED':
            '原任务已绑定聊天，但当前请求缺少对应的会话身份。请在原聊天沿用已有任务和有效会话记录继续；'
            '不需要重新编辑文件或重新建立修改前记录。',
        'TASK_OWNER_UNAVAILABLE':
            '原任务没有保存可确认的会话归属，当前请求不能续接或结束该记录。已有改动和记录保留；'
            '不能把当前聊天当成原任务所有者，也不能从修改后重新建立修改前记录。',
        'TASK_REVIEW_REVISION_CAPACITY':
            '任务历史与本次复核材料超出存储容量，前一版本记录已保留。当前版本尚未完成复核。',
        'REVIEW_PLAN_REVISION_INVALID':
            '复核版本与原任务记录无法核对，未采用旧证据，也未重建修改前记录。请保留原任务进行诊断。',
        'REVIEW_PLAN_SNAPSHOT_FIXED':
            '当前复核计划不能直接重建。请沿用原任务结束本次改动，再准备对应版本的复核。',
        'REVIEW_PLAN_STALE':
            '复核对应的代码已变化，旧证据不能提交到新版本。请在原任务中结束本次改动并准备新版本复核。',
        'REVIEW_PLAN_SESSION_MISMATCH':
            '本次请求使用了旧的复核会话。请使用原任务当前版本返回的复核会话继续。',
    }.get(reason, '任务复核请求未被接受。请使用当前任务返回的参数继续；这不表示项目准备或产品连接失败。')
    data = dict(status='INCONCLUSIVE', reason_code=reason, scanner_run=False,
        source_modified=False, security_proof=False, repair_authorized=False,
        message=message)
    return CallToolResult(structuredContent=data,
        content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])


def _scan_request_rejected(reason):
    """A scan input error does not diagnose workspace or scanner readiness."""
    from mcp.types import CallToolResult, TextContent
    message = {
        'WORKSPACE_DIRECTORY_REQUIRED':
            '扫描未启动：workspace_path 和旧参数 path 都只接受项目目录，不能传入文件。path 只是项目目录的旧参数别名，'
            '不能用于指定单文件。指定文件应使用文件范围检查；不会自动改为扫描整个项目。',
        'WORKSPACE_ALIAS_MISMATCH':
            '扫描未启动：workspace_path 与旧参数 path 指向了不同项目。path 只是项目目录的别名，'
            '请使用当前项目目录作为 workspace_path 并省略 path；不会改扫其他项目。',
    }[reason]
    data = dict(status='INCONCLUSIVE', reason_code=reason, coverage='UNKNOWN',
        scanner_run=False, source_modified=False, security_proof=False,
        repair_authorized=False, message=message)
    return CallToolResult(structuredContent=data,
        content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])


def create_global_server(*, workspaces=None, host='codex'):
    from .mcp_server import create_server
    from mcp.types import CallToolResult, TextContent
    from jsonschema import Draft202012Validator
    # Obtain the original registry/instructions without creating a writable DB.
    server = create_server(global_mode=False)
    pool = workspaces or GlobalWorkspaces(host=host)
    from mcp.types import ToolAnnotations

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def get_workspace_binding_status(workspace_path: str, session_ref: str | None = None) -> dict:
        """Read path and configuration eligibility, then this credential's existing routing. No admission, bootstrap, scan, key creation or binding changes. A routing match completes this diagnostic without further host checks."""
        from .workspace_binding_status import inspect_binding
        return inspect_binding(pool, workspace_path, session_ref)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def get_product_epoch_status(workspace_path: str) -> dict:
        """Read existing product comparison progress without admission, capture, key creation or task before-image claims."""
        from .product_epoch_status import inspect_product_epoch
        return inspect_product_epoch(pool, workspace_path)

    registry = MCPRegistry(server)
    active_host = getattr(pool, 'host', host)
    from .runtime_update_app import register_update_resource
    register_update_resource(server)
    proxy_key = os.environ.pop('SECURITY_RUNTIME_MCP_PROXY_KEY', '') if os.getenv('SECURITY_RUNTIME_MCP_PROXY_CHILD') == '1' else ''
    server.global_workspaces = pool
    registry.add_instructions('\nGlobal host integration: workspace_path is an untrusted claim. '
        'For every workspace tool supply the current workspace_path, even if only one workspace is admitted. '
        'Never infer a workspace from an opaque reference or use the last workspace. '
        'INITIALIZING/DEGRADED readiness is not a security proof; Core Hooks never request Deep Verification.')
    infos = {t.name: t for t in registry.tools() if active_host not in {'cursor', 'workbuddy'} or t.name not in HOOKS}
    if active_host == 'cursor':
        from .host_connectors import CURSOR_INSTRUCTIONS
        registry.add_instructions(CURSOR_INSTRUCTIONS)
    from .mcp_tool_groups import GROUPS, MERGED_GROUPS, compact_tools, instructions, original_call
    if active_host in {'codex', 'workbuddy'}:
        registry.add_instructions(instructions())

    def operation_tools():
        from mcp.types import Tool
        result = []
        for tool in infos.values():
            schema = json.loads(json.dumps(tool.parameters))
            schema['additionalProperties'] = False
            if tool.name not in HOOKS and tool.name not in GLOBAL_READS and tool.name != 'start_risk_dashboard':
                schema['properties']['workspace_path'] = {'type': 'string', 'minLength': 1,
                    'description': 'Absolute project directory required for global workspace routing, including a single admitted workspace. Not a file or scan target. Never inferred from an opaque ref.'}
                schema['required'] = list(dict.fromkeys([*schema.get('required', []), 'workspace_path']))
            if tool.name in {'scan_diff', 'scan_project'}:
                schema['properties']['path']['description'] = (
                    'Legacy alias of workspace_path for the same project directory. '
                    'Not a file, glob, or scan target. Prefer workspace_path and omit path. '
                    'For selected files use scan_files instead.')
            description = tool.description
            if tool.name in HOOKS:
                description = 'Global cwd-routed Hook. ' + description.replace('Requires SECURITY_RUNTIME_WORKSPACE binding;', 'Requires validated workspace admission;')
            result.append(Tool(name=tool.name, description=description, inputSchema=schema,
                               outputSchema=tool.output_schema, annotations=tool.annotations,
                               _meta=getattr(tool, 'meta', None)))
        return result

    # Tool schemas are fixed for this connection; do not rebuild them per call.
    operations = operation_tools()
    discovery = compact_tools(operations) if active_host in {'codex', 'workbuddy'} else operations
    if active_host == 'cursor':
        # Preserve existing per-operation approval rules and strict-task clients.
        # The routine envelope excludes repair and user disposition operations.
        from .cursor_permissions import REVIEW_OPERATIONS
        review_ops = [op for op in operations if op.name in REVIEW_OPERATIONS]
        discovery = [*operations, *(tool for tool in compact_tools(review_ops,
                                    groups={'development_review': tuple(op.name for op in review_ops)})
                                    if tool.name == 'development_review')]
    schemas = {tool.name: tool.inputSchema for tool in operations}
    validators = {name: Draft202012Validator(schema) for name, schema in schemas.items()}
    # Validate the envelope here; original operation validation supplies the
    # existing field-level/recoverable diagnostics for the inner arguments.
    group_validators = {tool.name: Draft202012Validator({key: value for key, value in tool.inputSchema.items()
                        if key not in {'oneOf', '$defs'}})
                        for tool in discovery if tool.name in GROUPS}

    async def listed():
        return discovery

    host_adapter = CodexEventAdapter()

    async def call(name, arguments):
        # Shared strict raw-model checks precede SDK parsing and workspace admission.
        data = raw_input_failure(name, arguments, require_workspace=True)
        if data is not None:
            return CallToolResult(isError=True, structuredContent=data,
                content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])
        from .codex_host_claims import EVENTS
        claim_diag = (host_adapter.validate_claims(arguments, EVENTS[name], schemas[name])
                      if name in HOOKS and name in schemas else None)
        if (name not in schemas or not isinstance(arguments, dict)
                or not validators[name].is_valid(arguments)
                or claim_diag is not None and claim_diag['host_claim_status'] != 'VALID'):
            if name == 'submit_task_security_review':
                from .task_review.contract import task_review_input_failure
                data = task_review_input_failure(arguments, require_workspace=True)
                return CallToolResult(isError=True, structuredContent=data,
                    content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])
            from .repair_impact_contract import IMPACT_TOOLS, impact_input_failure
            if name in IMPACT_TOOLS:
                data = impact_input_failure(name, arguments, require_workspace=True)
                return CallToolResult(isError=True, structuredContent=data,
                    content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])
            from .feedback_contract import FEEDBACK_TOOLS, feedback_failure
            if name in FEEDBACK_TOOLS:
                data = feedback_failure('FEEDBACK_INPUT_INVALID')
                return CallToolResult(isError=True, structuredContent=data,
                    content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])
            if name in DEVELOPMENT_CHECK_TOOLS:
                planner = (name == 'manage_development_audit' and isinstance(arguments, dict)
                           and arguments.get('action') == 'deep_plan')
                if planner or (name == 'process_development_audit' and isinstance(arguments, dict)):
                    from .audit_stream_adapter import input_failure
                    data = input_failure(validators[name].iter_errors(arguments), planner=planner)
                    return CallToolResult(isError=True, structuredContent=data,
                        content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])
                return _development_request_rejected('DEVELOPMENT_CHECK_REQUEST_INVALID')
            if name in TASK_REVIEW_TOOLS:
                return _task_request_rejected('TASK_REQUEST_INVALID')
            return _advisory('INVALID_HOST_CLAIMS', claims=claim_diag)
        if name == 'start_risk_dashboard':
            from .monitoring.mcp import risk_dashboard_status
            data = risk_dashboard_status()
            return CallToolResult(structuredContent=data, content=[TextContent(type='text', text=json.dumps(data))])
        if name == 'get_runtime_info':
            from .runtime_info_view import runtime_info_view
            view = arguments.get('view', 'summary')
            info = global_runtime_info(tools=await listed(), host=active_host,
                                       include_rule_inventory=view == 'full')
            info['host_connector'] = active_host
            info = runtime_info_view(info, view)
            return CallToolResult(structuredContent=info, content=[TextContent(type='text', text=json.dumps(info))])
        if name == 'get_workspace_binding_status':
            data = get_workspace_binding_status(**arguments)
            return CallToolResult(structuredContent=data, content=[TextContent(type='text', text=json.dumps(data))])
        if name == 'get_product_epoch_status':
            data = get_product_epoch_status(**arguments)
            return CallToolResult(structuredContent=data, content=[TextContent(type='text', text=json.dumps(data))])
        if name == 'get_development_config':
            from .user_config import describe_config
            data = describe_config()
            return CallToolResult(structuredContent=data, content=[TextContent(type='text', text=json.dumps(data))])
        if name == 'get_runtime_guidance':
            from .guidance.guidance_catalog import get_runtime_guidance
            guide = get_runtime_guidance(arguments['topic'])
            return CallToolResult(structuredContent=guide, content=[TextContent(type='text', text=json.dumps(guide))])
        if name == 'get_task_isolation_capabilities':
            from .task_workspaces import capability
            data = capability()
            return CallToolResult(structuredContent=data, content=[TextContent(type='text', text=json.dumps(data))])
        if name == 'get_professional_guidance':
            from .professional_guidance import get_professional_guidance
            guide = get_professional_guidance()
            return CallToolResult(structuredContent=guide, content=[TextContent(type='text', text=json.dumps(guide))])
        if name == 'get_scan_preparation_status':
            from .background_preparation import read_preparation_status
            value = read_preparation_status()
            return CallToolResult(structuredContent=value, content=[TextContent(type='text', text=json.dumps(value))])
        handler_entered = False
        binding_stage = 'RESOLVING_ROOT'
        try:
            claim = arguments.get('workspace_path')
            alias = arguments.get('path') if name in {'scan_diff', 'scan_project'} else None
            if claim is None and alias is not None:
                claim = alias
            if claim is not None:
                root = pool.root(claim, allow_empty=name in HOOKS)
                if name == 'handle_stop_event':
                    from .recent_hooks import bind_current_workspace
                    bind_current_workspace(root)
            else:
                raise ValueError('WORKSPACE_CLAIM_REQUIRED')
            if claim_diag is not None:
                # Only compare filesystem identities after the strict resolver
                # has rejected links, unsafe roots and traversal. Subdirectories
                # bind to the nearest Git root; registration is not a prerequisite.
                candidate = Path(claim).resolve(strict=True)
                if not candidate.is_relative_to(root):
                    raise ValueError('WORKSPACE_CANONICALIZATION_MISMATCH')
                claim_diag.update(workspace_claim_match=True,
                    workspace_claim_hash=identity(os.path.normcase(str(candidate))),
                    resolved_workspace_hash=identity(os.path.normcase(str(root))),
                    workspace_relation='SAME_ROOT' if candidate == root else 'SUBDIRECTORY',
                    workspace_rejection_reason=None)
                claim_diag.update(pool.binding_diagnostics(root, arguments['session_id']))
            if alias is not None and pool.root(alias) != root:
                raise WorkspaceClaimError('WORKSPACE_ALIAS_MISMATCH')
            binding_stage = 'VALIDATING_CONFIGURATION'
            if claim_diag is not None:
                claim_diag['workspace_binding_stage'] = binding_stage
                from .recent_hooks import observe
                observe('HOOK_RECEIVED', **claim_diag)
            from .delivery import verification_session
            with verification_session():
                pool.validate_layers(claim or root)
                binding_stage = 'ADMITTING_WORKSPACE'
                child, _ = pool.admit(root)
            if name in HOOKS:
                claim_diag.update(pool.binding_diagnostics(root, arguments['session_id']))
                binding_stage = 'BINDING_SESSION'
                pool.bind_session(arguments['session_id'], root)
                claim_diag['session_claim_match'] = True
                claim_diag.update(pool.binding_diagnostics(root, arguments['session_id']))
                binding_stage = 'VALIDATING_INVOCATION'
                rejected = host_adapter.accept_invocation(arguments, root, claim_diag, pool.claim_guard)
                if rejected:
                    claim_diag.update(workspace_binding_stage=binding_stage, workspace_rejection_reason=rejected)
                    return _advisory(rejected, claims=claim_diag)
                claim_diag['workspace_binding_stage'] = binding_stage
                from .recent_hooks import observe
                observe('CLAIMS_VALID', **claim_diag)
                normalized = host_adapter.normalize(arguments, root, binding_diagnostics=claim_diag)
                claim_diag.update(normalized.diagnostics())
                classification = host_adapter.legacy_classification(normalized)
                if name == 'handle_before_hook_event':
                    from .codex_mcp_hook import before_normalized_event
                    observed = await asyncio.to_thread(before_normalized_event, normalized, pool.children[root][1])
                    data = {**claim_diag, **observed}
                    output = {'continue': True}
                    if data.get('file_watch_start_failed'):
                        output['hookSpecificOutput'] = dict(hookEventName='PreToolUse',
                            additionalContext='文件变更监听未能完整启动，保留原检查并在收尾说明实际范围缺口。')
                    return CallToolResult(structuredContent=data, content=[TextContent(
                        type='text', text=json.dumps(output, ensure_ascii=False))])
                read_only_hook = (normalized.kind == EventKind.WORKSPACE_ACTIVITY
                                  and normalized.operation in {OperationClass.READ_ONLY, OperationClass.OUTSIDE_WORKSPACE_MUTATION})
                if normalized.kind == EventKind.WORKSPACE_ACTIVITY:
                    observe('CLAIMS_VALID', tool_classification=classification, **normalized.diagnostics())
            if (name in HOOKS and normalized.kind == EventKind.SESSION_START
                    and pool.task_audit_mode):
                from .tasks.ownership import issue_session_ref, session_context
                readiness = pool.bootstrap(root, arguments['session_id'])
                token = issue_session_ref(pool.children[root][1].store, root,
                                          active_host, arguments['session_id'], compact=True)
                data = dict(readiness, **claim_diag, task_session_ref=token)
                output = {'continue': True, 'systemMessage': readiness['message'],
                    'hookSpecificOutput': {'hookEventName': 'SessionStart',
                                           'additionalContext': readiness['message'] + '\n' + session_context(token, native_stop=active_host == 'codex' and pool.task_audit_mode, workspace=root, grouped_codex=active_host == 'codex')}}
                from .development_continuation import context as delivery_context
                from .tasks.ownership import session_owner
                try:
                    note = delivery_context(pool.children[root][1].store, root,
                                            session_owner(active_host, arguments['session_id']))
                except (OSError, ValueError):
                    note = ''
                if note:
                    output['hookSpecificOutput']['additionalContext'] += '\n' + note
                with pool.lock:
                    pool.session_context_emitted_at[(arguments['session_id'], root)] = time.time()
                return CallToolResult(structuredContent=data, content=[TextContent(
                    type='text', text=json.dumps(output, ensure_ascii=False))])
            lightweight = False
            independent_task_before = False
            if (not pool.task_audit_mode and name in HOOKS
                    and normalized.kind == EventKind.WORKSPACE_ACTIVITY):
                from .tasks.activity import lightweight_focus
                owner = dict(host=normalized.context.host, session=normalized.context.session_binding)
                hooks = pool.children[root][1].store
                lightweight = bool(lightweight_focus(hooks, root, owner))
                if not lightweight and not read_only_hook:
                    from .tasks.security_state import TaskSecurityStore
                    from .tasks.ownership import record_owner
                    task = TaskSecurityStore(hooks, root).for_hook(owner['host'], owner['session'])
                    independent_task_before = bool(task and task.get('phase') == 'ACTIVE'
                        and record_owner(task) == owner)
            if (name in HOOKS and not read_only_hook and normalized.kind != EventKind.SESSION_STOP
                    and not pool.task_audit_mode and not lightweight and not independent_task_before):
                binding_stage = 'BOOTSTRAPPING'
                claim_diag['workspace_binding_stage'] = binding_stage
                session_token = None
                if normalized.kind == EventKind.SESSION_START:
                    from .tasks.ownership import issue_session_ref
                    # Claims/configuration/admission were already checked.
                    # Establish stable routing before launching a slow worker;
                    # the token attests no scanner or comparison-point result.
                    session_token = issue_session_ref(pool.children[root][1].store,
                        root, active_host, arguments['session_id'], compact=True)
                pre_snapshot_missing = False
                if normalized.kind == EventKind.WORKSPACE_ACTIVITY:
                    core = pool.children[root][1]
                    previous, _ = core.store.load(core.store.path(root, normalized.context.host, normalized.context._session))
                    pre_snapshot_missing = previous is None
                    if pre_snapshot_missing:
                        observe('RECONCILIATION_STARTED', snapshot_available=False,
                            snapshot_source='LAZY_BOOTSTRAP', snapshot_generation=None,
                            pre_snapshot_match=None, content_delta_detected=None,
                            reconciliation_reason='NO_TRUSTED_PRE_EDIT_SNAPSHOT')
                if normalized.kind == EventKind.SESSION_START:
                    pool.retry_product_epoch(root, arguments['session_id'])
                readiness = pool.bootstrap(root, arguments['session_id'])
                if readiness.get('reason_code') in BASELINE_REASONS:
                    claim_diag['bootstrap_reason'] = readiness['reason_code']
                if readiness.get('recovered_from') in BASELINE_REASONS:
                    claim_diag['bootstrap_recovered_from'] = readiness['recovered_from']
                if normalized.kind == EventKind.SESSION_START:
                    readiness = await pool.wait_for_bootstrap(root, arguments['session_id'], readiness)
                    from .integration_readiness import readiness_message
                    data = {'status': readiness['status'], 'readiness_status': 'READINESS_OBSERVED',
                            'workspace_id': identity(os.path.normcase(str(root))),
                            'workspace_readiness': readiness, 'security_proof': False}
                    data.update(claim_diag)
                    if readiness.get('reason_code') in BASELINE_REASONS:
                        data['bootstrap_reason'] = readiness['reason_code']
                    output={'continue':True,'systemMessage':readiness_message(readiness['status'], readiness.get('reason_code'))}
                    # Identity routing is independent of initial scan readiness.
                    # Slow/busy scanners must not silently downgrade a native
                    # conversation into an unresumable connection-owned task.
                    from .tasks.ownership import session_context
                    data['task_session_ref']=session_token
                    output['hookSpecificOutput']={'hookEventName':'SessionStart','additionalContext':session_context(session_token)}
                    return CallToolResult(structuredContent=data, content=[TextContent(type='text', text=json.dumps({
                        **output}))])
                if readiness['status'] != 'READY':
                    # Observe an existing worker or restore a published session
                    # comparison point; never rerun a failed scan after edits.
                    if normalized.kind == EventKind.WORKSPACE_ACTIVITY:
                        readiness = pool.bootstrap(root, arguments['session_id'])
                    if readiness['status'] != 'READY':
                        return _advisory('WORKSPACE_' + readiness['status'], readiness, claims=claim_diag)
                if pre_snapshot_missing:
                    # This comparison point was captured after the tool ran.
                    # It can serve future edits, never prove this edit was absent.
                    data = _advisory('WORKSPACE_BASELINE_ATTRIBUTION_UNAVAILABLE', readiness, claims=claim_diag)
                    data.structuredContent.update(snapshot_available=False, snapshot_source='LAZY_BOOTSTRAP',
                        snapshot_generation=None, pre_snapshot_match=None, content_delta_detected=None,
                        workspace_mutation_observed=None, changed_file_count=None,
                        reconciliation_reason='NO_TRUSTED_PRE_EDIT_SNAPSHOT')
                    return data
            forwarded = dict(arguments)
            if alias is not None:
                forwarded['path'] = None
            handler_entered = True
            binding_stage = 'FORWARDING_TOOL'
            if claim_diag is not None:
                claim_diag['workspace_binding_stage'] = binding_stage
            child_registry = MCPRegistry(child)
            child_tool = child_registry.tool(name)
            if 'workspace_path' in child_tool.parameters['properties']:
                # Hook file hints are relative to the validated invocation cwd.
                # Keep that cwd while routing through its already admitted root.
                forwarded['workspace_path'] = str(candidate if name in HOOKS else root)
            else:
                forwarded.pop('workspace_path', None)
            # No parsing/rebuilding references or credentials; all other values
            # are forwarded byte-for-byte as supplied to this request's root.
            from .tasks.ownership import owner_scope, session_owner
            if name in HOOKS:
                owner=session_owner(active_host,arguments['session_id'])
            else:
                owner=None
            # Ambiguous host identity remains connection-scoped. Never accept
            # a model-supplied owner or choose the last observed conversation.
            with owner_scope(owner):
                result = await child_registry.dispatch(name, forwarded, convert_result=True)
            if claim_diag is not None and isinstance(result, CallToolResult) and result.structuredContent is not None:
                # Child rejection wins; never overwrite a rejected claim status.
                claim_diag['workspace_binding_stage'] = 'COMPLETE'
                result.structuredContent = {**claim_diag, **result.structuredContent}
                if (name == 'handle_hook_event' and pool.task_audit_mode
                        and active_host == 'codex'
                        and (read_only_hook or result.structuredContent.get('development_check_ref'))):
                    # A chat can become a valid project after SessionStart was
                    # rejected. Recover only this validated event's owner and
                    # exact observed-edit reference, never the latest session.
                    from .tasks.ownership import issue_session_ref, session_context, SESSION_TTL
                    key = (arguments['session_id'], root)
                    with pool.lock:
                        emitted = pool.session_context_emitted_at.get(key)
                        if emitted is None or time.time() - emitted >= SESSION_TTL / 2:
                            token = issue_session_ref(pool.children[root][1].store, root,
                                                      active_host, arguments['session_id'], compact=True)
                            ref = result.structuredContent.get('development_check_ref')
                            output = json.loads(result.content[0].text)
                            paths = result.structuredContent.get('scope', {}).get('paths', [])
                            detail = ('已记录具体文件路径；不证明写入成功或完整范围。' if paths else
                                '仅记录了可能修改，尚未取得具体文件路径。若明确知道实际编辑路径，沿原检查补录；'
                                '否则报告范围缺口，不猜路径、不扩扫项目。')
                            extra = ('\n当前编辑事件关联轻量检查 ' + ref + '；' + detail
                                + '沿用此引用，按当前宿主收尾模式执行。') if ref else ''
                            prior_context = output.get('hookSpecificOutput', {}).get('additionalContext', '')
                            output['hookSpecificOutput'] = dict(hookEventName='PostToolUse',
                                additionalContext=session_context(token, native_stop=active_host == 'codex' and pool.task_audit_mode, workspace=root, grouped_codex=active_host == 'codex') + extra +
                                ('\n'+prior_context if prior_context else ''))
                            result.structuredContent['task_session_ref'] = token
                            result.content = [TextContent(type='text', text=json.dumps(output, ensure_ascii=False))]
                            pool.session_context_emitted_at[key] = time.time()
            return result
        except Exception as exc:
            if name == 'submit_task_security_review':
                from .task_review.contract import find_task_review_input_error
                rejection = find_task_review_input_error(exc)
                if rejection is not None:
                    data = rejection.response()
                    return CallToolResult(isError=True, structuredContent=data,
                        content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])
            from .tasks.diagnostics import owned_storage_failure
            from .tasks.durable import operation_failure
            operation = operation_failure(exc)
            if operation is not None:
                return CallToolResult(isError=False, structuredContent=operation,
                    content=[TextContent(type='text', text=json.dumps(operation, ensure_ascii=False))])
            admission = owned_storage_failure(exc)
            if admission is not None:
                return CallToolResult(isError=False, structuredContent=admission,
                    content=[TextContent(type='text', text=json.dumps(admission, ensure_ascii=False))])
            from .repair_impact_contract import IMPACT_TOOLS, impact_failure
            if name in IMPACT_TOOLS:
                data = impact_failure(exc)
                return CallToolResult(isError=True, structuredContent=data,
                    content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])
            from .feedback_contract import (FEEDBACK_TOOLS, disposition_unavailable,
                                            feedback_failure, feedback_reason)
            if handler_entered and (name in FEEDBACK_TOOLS or disposition_unavailable(exc)):
                reason = feedback_reason(exc, name)
                if reason.startswith('TASK_'):
                    return _task_request_rejected(reason)
                data = feedback_failure(reason)
                return CallToolResult(isError=True, structuredContent=data,
                    content=[TextContent(type='text', text=json.dumps(data, ensure_ascii=False))])
            from .mcp_contracts import unsupported_protocol_failure
            from .tasks.diagnostics import capacity_failure, runtime_compatibility_failure
            unsupported = (unsupported_protocol_failure(exc) or capacity_failure(exc)
                           or runtime_compatibility_failure(exc)) if handler_entered else None
            if unsupported is not None:
                return CallToolResult(isError=False, structuredContent=unsupported,
                    content=[TextContent(type='text', text=json.dumps(unsupported, ensure_ascii=False))])
            if handler_entered and name in DEVELOPMENT_CHECK_TOOLS:
                from .tasks.ownership import TaskOwnershipError
                from .development_risks import DevelopmentRiskError
                cause = exc
                for _ in range(8):
                    if isinstance(cause, (TaskOwnershipError, DevelopmentRiskError)):
                        return _development_request_rejected(cause.reason_code)
                    cause = cause.__cause__ or cause.__context__
                    if cause is None:
                        break
                return _development_request_rejected()
            if (not handler_entered and name in DEVELOPMENT_CHECK_TOOLS
                    and binding_stage == 'VALIDATING_CONFIGURATION'):
                return _development_request_rejected(workspace_rejection(exc, binding_stage))
            if handler_entered and name in TASK_REVIEW_TOOLS:
                # Ownership, expired sessions, unsupported protocol versions and
                # malformed review requests must not masquerade as a broken
                # workspace. Never reflect arbitrary SDK/source/path errors.
                from .tasks.ownership import TaskOwnershipError
                from .task_review.plan import ReviewPlanError
                from .task_review.revisions import ReviewRevisionError
                cause = exc
                for _ in range(8):
                    if isinstance(cause, TaskOwnershipError):
                        return _task_request_rejected(cause.reason_code)
                    if (isinstance(cause, (ReviewPlanError, ReviewRevisionError))
                            and cause.reason_code in {
                                'TASK_REVIEW_REVISION_CAPACITY', 'REVIEW_PLAN_REVISION_INVALID',
                                'REVIEW_PLAN_SNAPSHOT_FIXED', 'REVIEW_PLAN_STALE',
                                'REVIEW_PLAN_SESSION_MISMATCH'}):
                        return _task_request_rejected(cause.reason_code)
                    cause = cause.__cause__ or cause.__context__
                    if cause is None:
                        break
                return _task_request_rejected('TASK_REQUEST_REJECTED')
            if handler_entered or not isinstance(exc, ValueError):
                from .recent_hooks import observe
                observe('HANDLER_ERROR', handler_reason='HANDLER_EXCEPTION')
            # Never echo an arbitrary path, source-like argument or SDK error.
            # Fixed protocol reasons are useful without reflecting host input.
            reason = getattr(exc, 'code', None) or str(exc)
            if (not handler_entered and name in {'scan_diff', 'scan_project'}
                    and reason in {'WORKSPACE_DIRECTORY_REQUIRED', 'WORKSPACE_ALIAS_MISMATCH'}):
                return _scan_request_rejected(reason)
            allowed = {'WORKSPACE_CLAIM_REQUIRED', 'GLOBAL_CONFIGURATION_NOT_READY',
                       'LEGACY_PROJECT_CONFIGURATION_REQUIRES_REPAIR', 'SESSION_WORKSPACE_MISMATCH',
                       'WORKSPACE_CONNECTION_BUDGET_EXCEEDED', 'SESSION_CONNECTION_BUDGET_EXCEEDED',
                       'INVALID_SESSION_CLAIM'}
            allowed |= WORKSPACE_REJECTIONS
            if claim_diag is not None:
                claim_diag['host_claim_status'] = 'REJECTED'
                claim_diag.update(workspace_binding_stage=binding_stage,
                                  workspace_rejection_reason=workspace_rejection(exc, binding_stage))
                if reason == 'SESSION_WORKSPACE_MISMATCH':
                    claim_diag['session_claim_match'] = False
                elif claim_diag['workspace_claim_match'] is None:
                    claim_diag['workspace_claim_match'] = False
            recovery = None
            if not handler_entered and binding_stage in {'VALIDATING_CONFIGURATION', 'ADMITTING_WORKSPACE'}:
                from .integration_recovery import CONFIGURATION_REASONS, configuration_recovery
                if reason in CONFIGURATION_REASONS:
                    if active_host == 'cursor':
                        recovery = dict(host='cursor', reason_code=reason,
                            message='请查看 Cursor 全局连接状态并处理配置冲突；现有用户配置已保留。')
                    else:
                        try:
                            recovery = configuration_recovery(pool.integration, claim or root, reason=reason)
                        except (ValueError, OSError, TypeError, RecursionError):
                            pass
            if (name == 'handle_stop_event' and active_host == 'codex'
                    and arguments.get('turn_id')
                    and binding_stage in {'VALIDATING_CONFIGURATION', 'ADMITTING_WORKSPACE', 'FORWARDING_TOOL'}
                    and root in pool.children
                    and pool.sessions.get(identity(arguments['session_id'])) == root):
                # Only a previously bound owner and this actual editing turn
                # can recover a failed handoff. This does not admit a workspace,
                # bypass configuration checks, or run/retry a scanner.
                from .development_stop import interrupted_notice
                from .tasks.ownership import session_owner
                try:
                    notice = interrupted_notice(pool.children[root][1].store, root,
                        session_owner(active_host, arguments['session_id']),
                        turn_id=arguments.get('turn_id'), reason='STOP_CLOSEOUT_FAILED')
                except Exception:
                    notice = None
                if notice:
                    return CallToolResult(structuredContent={**claim_diag, **notice},
                        content=[TextContent(type='text', text=json.dumps(
                            dict(decision='block', reason=notice['reason']), ensure_ascii=False))])
            return _advisory(reason if reason in allowed else 'WORKSPACE_OR_REFERENCE_REJECTED', claims=claim_diag,
                             recovery=recovery)

    # Preserve the public FastMCP helpers for deterministic local tests as well
    # as the actual low-level stdio handlers. Project registry remains untouched.
    routed_call = call
    gap_notices = OrderedDict()
    gap_notice_lock = threading.Lock()
    def gap_key(arguments, event):
        return tuple(identity(str(value)) for value in (
            arguments['workspace_path'], arguments['session_id'],
            arguments.get('turn_id') if event == 'PostToolUse' else 'SessionStart'))

    async def quiet_stop_call(name, arguments):
        if name == 'handle_stop_event':
            from .build_identity import stop_identity_session
            with stop_identity_session():
                result = await routed_call(name, arguments)
        else:
            result = await routed_call(name, arguments)
        data = (result.structuredContent or {}) if isinstance(result, CallToolResult) else {}
        if (name == 'handle_hook_event' and data.get('host_claim_status') == 'VALID'
                and data.get('workspace_mutation_observed') is True and data.get('scanner_run') is True
                and data.get('status') == 'SCANNED' and data.get('coverage') in {'FULL', 'SCOPED'}):
            key = gap_key(arguments, 'PostToolUse')
            with gap_notice_lock:
                resolved = key in gap_notices
                gap_notices.pop(key, None)
            if resolved:
                data['previous_check_gap_resolved'] = True
                payload = json.loads(result.content[0].text)
                context = payload.setdefault('hookSpecificOutput', {'hookEventName': 'PostToolUse'})
                context['additionalContext'] = context.get('additionalContext', '') + (
                    '\n同轮此前的未启动提示已被本次检查结果取代，最终总结只保留当前检查状态；保留具体风险提示。')
                result.content = [TextContent(type='text', text=json.dumps(payload))]
        if name in {'handle_hook_event', 'handle_readiness_event'}:
            # Native Hosts consume additionalContext as model instructions.
            # systemMessage alone can be invisible to the agent, hiding a real
            # missed check behind a successful file edit. Keep gaps explicit;
            # this presentation never grants repair or manual-scan authority.
            if ((name == 'handle_readiness_event' and data.get('status') not in {'READY', 'CONNECTED'}) or
                    (data.get('status') in {'INCONCLUSIVE', 'BUSY', 'FAILED', 'PARTIAL'}
                     and data.get('scanner_run') is False
                     and (not data.get('user_feedback') or data.get('feedback_kind') == 'CHECK_GAP'))):
                payload = json.loads(result.content[0].text)
                message = payload.get('systemMessage')
                if message:
                    event = 'SessionStart' if name == 'handle_readiness_event' else 'PostToolUse'
                    # A failed readiness/configuration check is not evidence
                    # that a file changed. Keep diagnostics, but do not turn
                    # read-only or malformed events into chat warnings.
                    valid = host_adapter.validate_claims(arguments,
                        'SessionStart' if event == 'SessionStart' else 'PostToolUse', schemas.get(name))
                    operation = data.get('normalized_operation_class')
                    if event == 'PostToolUse' and operation is None and valid['host_claim_status'] == 'VALID':
                        from .codex_event_adapter import classify_bash_command
                        operation = (classify_bash_command(arguments.get('tool_input'))
                            if arguments.get('tool_name') == 'Bash' else OperationClass.DIRECT_FILE_MUTATION.value)
                    if (name not in schemas or valid['host_claim_status'] != 'VALID' or
                            event == 'PostToolUse' and (operation == OperationClass.READ_ONLY.value
                            or data.get('workspace_mutation_observed') is False)):
                        data.pop('user_feedback', None)
                        data.pop('reply_plan', None)
                        return CallToolResult(structuredContent=data,
                            content=[TextContent(type='text', text='{}')])
                    # One generic gap per turn, not one per tool invocation.
                    # A later editing turn must still be able to report its own
                    # gap. Real risk/repair feedback never enters this cache.
                    key = gap_key(arguments, event)
                    with gap_notice_lock:
                        duplicate = key in gap_notices
                        gap_notices[key] = None
                        gap_notices.move_to_end(key)
                        while len(gap_notices) > 512:
                            gap_notices.popitem(last=False)
                    if duplicate:
                        data.pop('user_feedback', None)
                        data.pop('reply_plan', None)
                        return CallToolResult(structuredContent=data,
                            content=[TextContent(type='text', text='{}')])
                    if event == 'PostToolUse':
                        if data.get('reason_code') in {'WORKSPACE_INITIALIZING', 'WORKSPACE_DEGRADED', 'WORKSPACE_ERROR'}:
                            if (operation == OperationClass.DIRECT_FILE_MUTATION.value
                                    or data.get('workspace_mutation_observed') is True):
                                message += '本次修改尚未检查。'
                            else:
                                message += '尚不能确认本次操作是否改动了项目文件；如有改动，其检查尚未完成。'
                    from .hook_user_feedback import check_gap_feedback
                    from .hook_reply_context import CHECK_OPERATION_BOUNDARIES
                    data['user_feedback'] = check_gap_feedback(message)
                    data['reply_plan'] = data['user_feedback']['reply_plan']
                    message = data['user_feedback']['message']
                    presentation = (
                        '仅当本轮实际修改了源代码或配置，且该改动的检查在总结时仍未完成，'
                        '才在正常开发总结中简要说明一次本轮检查缺口，不能称检查通过。'
                        '普通聊天、只读操作和未改动文件的操作不展示此提示；'
                        '后续检查完成时不保留旧的未完成提示，其他轮次不重复沿用。'
                        '这只是检查状态，不是发现了漏洞；没有具体诊断时不要推断连接或配置有误。')
                    payload['systemMessage'] = message
                    previous_context = payload.get('hookSpecificOutput', {}).get('additionalContext', '')
                    payload['hookSpecificOutput'] = {'hookEventName': event, 'additionalContext':
                        (previous_context + '\n' if previous_context else '') +
                        '用户提示\n' + message + '\n\n呈现要求\n'
                        + presentation +
                        '检查未完成不代表文件编辑失败，不要重复编辑、撤销或自行修复。'
                        + CHECK_OPERATION_BOUNDARIES +
                        '本提示只说明项目初始检查或本次Hook的状态，不取消当前开发任务核查。'
                        '实际开发任务仍在首次编辑前用本会话路由保存任务记录；已有任务沿用原引用'
                        '在结束时完成检查，无需用户另发继续。已经编辑而缺少原记录时如实说明缺口。'}
                    result.structuredContent = data
                    result.content = [TextContent(type='text', text=json.dumps(payload))]
        if (name == 'handle_stop_event' and (result.structuredContent or {}).get('decision') != 'block'
                and (result.structuredContent or {}).get('status') not in {'STOP_FALLBACK_INCOMPLETE', 'STOP_FALLBACK_UNAVAILABLE', 'STOP_RESULT_NOTICE'}):
            # Validation/admission failures are diagnostics too. A broken or
            # unready connection must not add a warning to every ordinary chat.
            return CallToolResult(structuredContent=result.structuredContent,
                                  content=[TextContent(type='text', text='{}')])
        return result
    call = quiet_stop_call
    from .recent_hooks import instrument
    call = instrument(call, routed_stop=True, schemas={name: tool.parameters for name, tool in infos.items()},
                      resolve_root=lambda arguments: pool.root(arguments.get('workspace_path'))
                      if isinstance(arguments, dict) else None)
    operation_call = call

    async def grouped_call(name, arguments):
        if name == '_runtime_proxy_restore':
            import secrets
            from .workspace_binding_status import restore_proxy_binding
            restored = False
            if (proxy_key and isinstance(arguments, dict) and
                    set(arguments) == {'key', 'workspace_path', 'session_ref'} and
                    all(isinstance(value, str) for value in arguments.values()) and
                    secrets.compare_digest(proxy_key, arguments['key'])):
                try:
                    restored = restore_proxy_binding(pool, arguments['workspace_path'], arguments['session_ref'])
                except (OSError, ValueError, TypeError, KeyError):
                    pass
            data = dict(routing_binding_confirmed=restored)
            return CallToolResult(isError=not restored, structuredContent=data,
                                  content=[TextContent(type='text', text=json.dumps(data))])
        invalid_legacy = False
        if group_validators and name in MERGED_GROUPS:
            # The old envelope accepts only its original operation subset.
            operation, _ = original_call(name, arguments)
            invalid_legacy = operation == name
            name = MERGED_GROUPS[name]
        if name in group_validators:
            if invalid_legacy or not group_validators[name].is_valid(arguments):
                data = dict(status='INCONCLUSIVE', reason_code='TOOL_GROUP_INPUT_INVALID',
                            scanner_run=False, source_modified=False)
                return CallToolResult(isError=True, structuredContent=data,
                    content=[TextContent(type='text', text=json.dumps(data))])
            name, arguments = arguments['operation'], arguments['arguments']
        return await operation_call(name, arguments)

    from .connection_lifecycle import CURRENT
    async def diagnosed_call(name, arguments):
        return await CURRENT.call(grouped_call, name, arguments)
    registry.install_router(listed, diagnosed_call if CURRENT else grouped_call)
    registry.close_with(lambda: pool.close())
    registry.observe_context_cost()
    from .performance_trace import observe_mcp
    observe_mcp(registry)
    return server
