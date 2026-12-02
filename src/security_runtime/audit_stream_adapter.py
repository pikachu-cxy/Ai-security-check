"""Dedicated delegated audit boundary; a capability never authorizes other tools."""
from pathlib import Path


def input_failure(errors, *, planner=False):
    """Field names only: never echo a capability or arbitrary invalid input."""
    fields = []
    def leaf_errors(error):
        if error.context:
            detailed = [e for e in error.context if not (e.validator == 'type' and
                        e.validator_value == 'null' and e.instance is not None)]
            for child in detailed:
                yield from leaf_errors(child)
        else:
            yield error
    known = {'check_ref', 'workspace_path', 'session_ref', 'agent_ref', 'audit_token', 'action',
             'start_line', 'end_line', 'related',
             'batch_id', 'request_id', 'observations', 'business_reviews', 'windows', 'task_result',
             'conclusion', 'gaps', 'hypotheses', 'resolves', 'evidence_refs',
             'direction', 'question', 'acceptance', 'priority', 'asset_ids', 'depends_on',
             'paths', 'evidence_windows', 'board_entries', 'after_seq', 'summary',
             'task_id', 'receipt_id', 'decision', 'reason', 'host_parallel', 'related_paths', 'tasks'}
    from .development_risks import Observation, BusinessReview
    from .development_report import ReportContent
    known.update(Observation.model_fields)
    known.update(BusinessReview.model_fields)
    known.update(ReportContent.model_fields)
    for error in (leaf for parent in errors for leaf in leaf_errors(parent)):
        path = '.'.join(str(p) if isinstance(p, int) or p in known else 'field'
                        for p in error.absolute_path) or 'arguments'
        if error.validator == 'required' and isinstance(error.instance, dict):
            fields.extend(dict(field=name if path == 'arguments' else path+'.'+name, code='REQUIRED') for name in error.validator_value
                          if name not in error.instance)
        elif error.validator == 'additionalProperties':
            fields.append(dict(field=path, code='UNKNOWN_FIELDS',
                               allowed_fields=list(error.schema.get('properties', {}))))
        elif error.validator == 'enum':
            fields.append(dict(field=path, code='INVALID', allowed_values=error.validator_value))
        else:
            fields.append(dict(field=path, code='INVALID'))
    unique = list({(f['field'], f['code']): f for f in fields}.values())[:20]
    message = ('深度审计计划未保存。按 deep_prepare 返回的 plan_task_schema 修正列出的字段，'
               '保留原检查及会话引用，在同一轮重试一次。' if planner else
               '审计请求参数不完整或无效。使用父会话登记 Worker 后返回的 child_call 保留身份字段；'
               '按 claim 返回的 submission_contract 构造 read/submit；标准取 batch.batch_id，深度取 task.batch_id。'
               '仅修正列出的字段后重试一次，保留原批次、证据和判断。不要猜测身份或重新扫描。')
    return dict(status='INPUT_INVALID',
        reason_code='DEVELOPMENT_CHECK_REQUEST_INVALID' if planner else 'AUDIT_REQUEST_INVALID',
        field_errors=unique, recoverable=True, review_saved=False, scanner_run=False, message=message)


def delegated_risks(application, workspace_path, check_ref, audit_token, agent_ref):
    from .development_check import DevelopmentCheckStore, DevelopmentCheckService, REF
    from .development_risks import DevelopmentRisks, require
    from .audit_stream_service import authenticate
    require(isinstance(check_ref, str) and REF.fullmatch(check_ref), 'AUDIT_CAPABILITY_INVALID')
    root = Path(application.bound_path(workspace_path))
    checks = DevelopmentCheckStore(application.hooks, root)
    # SignedRecords verifies workspace binding and MAC before capability lookup.
    check = checks.read(check_ref)
    require(check is not None, 'AUDIT_CAPABILITY_INVALID')
    authenticate(check, audit_token, agent_ref)
    service = DevelopmentCheckService(application.runtime_provider, application.hooks,
        owner=check['owner'], scan_path_provider=application.scan_path_provider)
    return DevelopmentRisks(service, root, check_ref)
