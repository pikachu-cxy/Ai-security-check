"""Real SDK transport exercises delegated capability boundary, without scanners."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session
from security_runtime.mcp_contracts import MCPRegistry
from security_runtime.mcp_tools.development_check import register
from security_runtime.global_mcp import create_global_server
from test_development_risks import sample


def decode(result):
    if result.structuredContent is not None:
        return result.structuredContent
    return json.loads(result.content[0].text)


@pytest.fixture
def endpoint(sample, monkeypatch):
    root, service, ref, risks = sample
    calls=[]
    def parent_service(check_ref, session_ref, workspace_path):
        calls.append(session_ref)
        if session_ref != 'parent-owner':
            raise ValueError('PARENT_SESSION_REQUIRED')
        return service
    child=FastMCP('audit-boundary')
    register(child,MCPRegistry(child),application=SimpleNamespace(
        development_service=parent_service, bound_path=lambda path:Path(path), hooks=service.hooks,
        runtime_provider=service.runtime_provider, scan_path_provider=service.scan_path_provider))
    pool=SimpleNamespace(host='codex',task_audit_mode=True,root=lambda path,**kw:Path(path),
                         validate_layers=lambda path:None,admit=lambda root:(child,None),close=lambda:None)
    server=create_global_server(workspaces=pool)
    yield server,root,ref,risks,calls
    server.global_workspaces.close()


async def parent(client,root,ref,action,**extra):
    result=await client.call_tool('development_review',{'operation':'manage_development_audit',
        'arguments':dict(workspace_path=str(root),session_ref='parent-owner',check_ref=ref,action=action,**extra)})
    assert not result.isError, result
    return decode(result)


async def setup(client,root,ref):
    prepared=await parent(client,root,ref,'stream_prepare')
    token=prepared['audit_token']
    again=await parent(client,root,ref,'stream_prepare')
    assert 'audit_token' not in again and token not in json.dumps(again)
    await parent(client,root,ref,'stream_started',agent_ref='real-child')
    return dict(workspace_path=str(root),check_ref=ref,audit_token=token,agent_ref='real-child')


async def call_child(client,args,action,**extra):
    return await client.call_tool('development_review',{'operation':'process_development_audit',
        'arguments':dict(args,action=action,**extra)})


def test_child_claim_read_submit_without_parent_session(endpoint):
    server,root,ref,risks,calls=endpoint
    async def run():
        async with create_connected_server_and_client_session(server) as client:
            args=await setup(client,root,ref)
            parent_calls=len(calls)
            claim=decode(await call_child(client,args,'claim'))
            batch=claim['batch']['batch_id']
            assert claim['batch']['versions']=={'query.py':1}
            assert args['audit_token'] not in json.dumps(claim)
            read=decode(await call_child(client,args,'read',batch_id=batch,
                windows=[dict(file_path='query.py',start_line=1,end_line=2)]))
            assert not read['errors']
            evidence=[v['evidence_ref'] for v in read['evidence']]
            reviews=[dict(file_path='query.py',rationale='Reviewed supplied query fixture and bounded input evidence.',
                          evidence_refs=evidence,coverage='COMPLETE',limitations=[])]
            result=await call_child(client,args,'submit',batch_id=batch,request_id='mcp-request-0001',
                                    business_reviews=reviews)
            assert not result.isError, result
            saved=decode(result)
            assert saved.get('review_saved') or saved.get('received'), saved
            replay=decode(await call_child(client,args,'submit',batch_id=batch,request_id='mcp-request-0001',
                                           business_reviews=reviews))
            assert replay['repeated']
            assert len(calls)==parent_calls, 'child must not resolve the parent session'
            assert len(risks.load()['reviews'])==1
    asyncio.run(run())


@pytest.mark.parametrize('change',['token','workspace','check','agent'])
def test_capability_is_bound_to_workspace_check_and_executor(endpoint,tmp_path,change):
    server,root,ref,risks,calls=endpoint
    async def run():
        async with create_connected_server_and_client_session(server) as client:
            args=await setup(client,root,ref)
            if change=='token': args['audit_token']='x'*68
            if change=='workspace':
                other=tmp_path/'other';other.mkdir();args['workspace_path']=str(other)
            if change=='check':args['check_ref']='dc1-'+'f'*32
            if change=='agent':args['agent_ref']='different-child'
            result=await call_child(client,args,'claim')
            assert result.isError or decode(result).get('status')=='INCONCLUSIVE', result
            assert not risks.current_check()['audit_stream']['batches']
    asyncio.run(run())


def test_child_capability_cannot_be_used_for_other_operations_or_unknown_parameters(endpoint):
    server,root,ref,risks,calls=endpoint
    async def run():
        async with create_connected_server_and_client_session(server) as client:
            args=await setup(client,root,ref)
            listed=await client.list_tools()
            schema=next(t.inputSchema for t in listed.tools if t.name=='development_review')
            branch=next(b for b in schema['oneOf'] if b['properties']['operation']['const']=='process_development_audit')
            arguments_schema=branch['properties']['arguments']
            if '$ref' in arguments_schema:
                arguments_schema=schema['$defs'][arguments_schema['$ref'].rsplit('/',1)[1]]
            assert 'session_ref' not in arguments_schema['properties']
            assert {'audit_token','agent_ref','workspace_path','check_ref','action'} <= set(arguments_schema['required'])
            assert arguments_schema['additionalProperties'] is False
            result=await call_child(client,args,'claim',unexpected='not-allowed')
            assert result.isError or decode(result).get('field_errors') or decode(result).get('status')=='INCONCLUSIVE'
            for group,operation,extra in [
                ('development_review','set_development_risk_disposition',dict(risk_id='not-real',decision='DEFER',user_requested=True)),
                ('scan','scan_files',dict(files=['query.py']))]:
                result=await client.call_tool(group,dict(operation=operation,
                    arguments=dict(workspace_path=str(root),audit_token=args['audit_token'],**extra)))
                assert result.isError or decode(result).get('status')=='INCONCLUSIVE' or decode(result).get('field_errors'),result
            assert not risks.current_check()['audit_stream']['batches']
    asyncio.run(run())


def test_missing_child_identity_returns_named_fields_without_token(endpoint):
    server, root, ref, risks, calls = endpoint
    async def run():
        async with create_connected_server_and_client_session(server) as client:
            args = await setup(client, root, ref)
            result = await client.call_tool('development_review', dict(operation='process_development_audit',
                arguments=dict(workspace_path=str(root), audit_token=args['audit_token'], action='claim')))
            value = decode(result)
            assert result.isError
            assert {e['field'] for e in value['field_errors']} == {'check_ref', 'agent_ref'}
            assert args['audit_token'] not in json.dumps(value)
            assert not risks.current_check()['audit_stream']['batches']
    asyncio.run(run())


def test_child_read_scope_and_revocation_are_enforced(endpoint):
    server,root,ref,risks,calls=endpoint
    (root/'private.py').write_text('do_not_disclose = True\n')
    async def run():
        async with create_connected_server_and_client_session(server) as client:
            args=await setup(client,root,ref)
            batch=decode(await call_child(client,args,'claim'))['batch']['batch_id']
            denied=decode(await call_child(client,args,'read',batch_id=batch,
                windows=[dict(file_path='private.py',start_line=1,end_line=1)]))
            assert denied['error']=='AUDIT_RELATED_AUTHORIZATION_REQUIRED'
            assert 'do_not_disclose' not in json.dumps(denied)
            await parent(client,root,ref,'stream_cancel')
            result=await call_child(client,args,'read',batch_id=batch,
                windows=[dict(file_path='query.py',start_line=1,end_line=2)])
            assert result.isError or decode(result).get('status')=='INCONCLUSIVE'
            assert args['audit_token'] not in json.dumps(result.model_dump())
    asyncio.run(run())


def test_nested_observation_errors_identify_fields_without_echoing_values(endpoint):
    server, root, ref, risks, calls = endpoint
    async def run():
        async with create_connected_server_and_client_session(server) as client:
            args = await setup(client, root, ref)
            claimed = decode(await call_child(client, args, 'claim'))
            assert 'description' in claimed['submission_contract']['observation_required']
            result = await call_child(client, args, 'submit', batch_id=claimed['batch']['batch_id'],
                request_id='invalid-nested', observations=[dict(kind='private-input-value',
                    title='private-input-value', evidence_refs=[])])
            value = decode(result)
            assert result.isError
            fields = {e['field']: e for e in value['field_errors']}
            assert fields['observations.0.description']['code'] == 'REQUIRED'
            assert fields['observations.0']['code'] == 'UNKNOWN_FIELDS'
            assert 'kind' not in fields['observations.0']['allowed_fields']
            assert 'private-input-value' not in json.dumps(value)
            assert not risks.load()['reviews']
    asyncio.run(run())


def test_deep_round_exposes_board_and_reserves_acceptance_for_the_parent(endpoint):
    server, root, ref, risks, calls = endpoint
    async def run():
        async with create_connected_server_and_client_session(server) as client:
            with risks.checks.transaction() as db:
                row = risks.checks._get(db, ref)
                row['effective_config']['values']['development']['business_audit_mode'] = 'deep'
                risks.checks._put(db, ref, row)
            prepared = await parent(client, root, ref, 'deep_prepare', host_parallel=True)
            assert prepared['execution_mode'] == 'deep'
            assert prepared['first_package'] == []
            region, = prepared['asset_graph']['nodes']
            assert region['kind'] == 'FILE' and region['line_count'] == 2
            assert 'evidence_ref' not in region
            target, = prepared['coverage']['pending']
            assert (target['file_path'], target['line_start'], target['state']) == ('query.py', None, 'UNASSIGNED')
            from security_runtime.deep_audit import AuditTask
            assert prepared['plan_task_schema'] == AuditTask.model_json_schema()
            rejected = await client.call_tool('development_review', dict(operation='manage_development_audit',
                arguments=dict(workspace_path=str(root), session_ref='parent-owner', check_ref=ref,
                    action='deep_plan', tasks=[dict(direction='查询', question='核对输入', acceptance='指出绑定位置',
                        priority='HIGH', asset_id=region['id'], evidence_scope=['query.py'], dependencies=[])])))
            error = decode(rejected)
            assert rejected.isError and error['recoverable'] and not error['review_saved']
            assert error['reason_code'] == 'DEVELOPMENT_CHECK_REQUEST_INVALID'
            fields = {entry['field']: entry for entry in error['field_errors']}
            assert fields['tasks.0.asset_ids']['code'] == 'REQUIRED'
            assert fields['tasks.0.priority']['code'] == 'INVALID'
            assert {'asset_ids', 'paths', 'depends_on'} <= set(fields['tasks.0']['allowed_fields'])
            assert 'HIGH' not in json.dumps(error)
            assert (await parent(client, root, ref, 'deep_status'))['stage'] == 'PLANNING'
            await parent(client, root, ref, 'deep_plan', tasks=[dict(
                direction='查询绑定', question='输入是否绑定到参数？', priority=5,
                acceptance='指出绑定位置并说明输入是否仍可控', asset_ids=[region['id']])])
            first = await parent(client, root, ref, 'deep_started', agent_ref='deep-child-a')
            await parent(client, root, ref, 'deep_started', agent_ref='deep-child-b')
            child = dict(workspace_path=str(root), check_ref=ref, agent_ref='deep-child-a',
                         audit_token=first['child_call']['arguments']['audit_token'])
            claimed = decode(await call_child(client, child, 'claim'))
            assert claimed['task']['acceptance'] and claimed['task']['planner_decision'] == 'PENDING'
            assert claimed['required_coverage'][0]['id'] == target['id']
            batch = claimed['task']['batch_id']
            read = decode(await call_child(client, child, 'read', batch_id=batch,
                windows=[dict(file_path='query.py', start_line=1, end_line=2)]))
            proof = read['evidence'][0]['evidence_ref']
            published = decode(await call_child(client, child, 'board', batch_id=batch,
                request_id='mcp-board-0001',
                board_entries=[dict(summary='输入直接进入查询', evidence_refs=[proof])]))
            assert published['seq'] == 1 and published['repeated'] is False
            assert published['entries'][0]['worker'] == 'deep-child-a'
            assert published['entries'][0]['task_id'] == claimed['task']['id']
            status = await parent(client, root, ref, 'deep_status')
            assert status['stage'] == 'WORKING' and status['board']['entries'][0]['seq'] == 1
            denied = await client.call_tool('development_review', dict(operation='manage_development_audit',
                arguments=dict(workspace_path=str(root), check_ref=ref, action='deep_decide_task',
                               task_id=claimed['task']['id'], receipt_id='mcp-board-0001',
                               decision='ACCEPTED', reason='child tries to accept')))
            assert denied.isError
            observation = dict(issue_key='audit-coverage-example', file_path='query.py',
                line_start=2, line_end=2, category='business_logic', title='需核对调用约定',
                description='该任务需核对调用方约定', impact='调用约定尚未核实',
                fix_advice='核对调用约定', severity='UNRATED', decision='INCONCLUSIVE',
                rationale='当前仅有函数证据', evidence_refs=[proof],
                report_content=dict(title='查询调用约定待核对', problem='当前仅有查询函数证据'))
            review = dict(file_path='query.py', rationale='已审阅本文件', evidence_refs=[proof], coverage='COMPLETE')
            conclusion = dict(conclusion='已审阅查询函数', evidence_refs=[proof], gaps=['未检查线上部署'])
            rejected = await call_child(client, child, 'submit', batch_id=batch,
                request_id='mcp-deep-0001', observations=[observation], business_reviews=[], task_result=conclusion)
            assert rejected.isError and decode(rejected)['reason_code'] == 'AUDIT_FINDING_WITHOUT_COVERAGE'
            assert 'business_reviews' in decode(rejected)['message']
            rejected = await call_child(client, child, 'submit', batch_id=batch,
                request_id='mcp-deep-0001', observations=[dict(observation, line_end=3)],
                business_reviews=[review], task_result=conclusion)
            assert rejected.isError and decode(rejected)['reason_code'] == 'DEVELOPMENT_RISK_LOCATION_UNREAD'
            assert 'report_content' in decode(rejected)['message']
            submitted = decode(await call_child(client, child, 'submit', batch_id=batch,
                request_id='mcp-deep-0001', task_result=conclusion,
                observations=[observation], business_reviews=[review]))
            assert submitted['status'] == 'VERIFIED'
            status = await parent(client, root, ref, 'deep_status')
            gap, = status['conclusions'][0]['gap_items']
            decided = await parent(client, root, ref, 'deep_decide_task',
                task_id=claimed['task']['id'], receipt_id='mcp-deep-0001',
                decision='ACCEPTED', reason='线上部署超出本轮查询绑定范围',
                gap_decisions=[dict(gap_id=gap['id'], scope='OUT_OF_SCOPE')])
            assert decided['task']['planner_decision'] == 'ACCEPTED'
            finished = await parent(client, root, ref, 'deep_finish', reason='计划内任务已接受')
            assert finished['stage'] == 'COMPLETE'
            assert finished['coverage']['pending_count'] == 0
            assert finished['limitations'] == ['未检查线上部署', 'query.py 未定位到变更行，结论限实际审阅范围']
            assessment = next(iter(risks.load()['risks'].values()))['assessments'][-1]
            assert assessment['report_content']['title'] == '查询调用约定待核对'
    asyncio.run(run())
