"""Product-owned Chinese risk reports from saved, version-checked facts."""
from pathlib import Path
from urllib.parse import quote
from pydantic import BaseModel, ConfigDict, Field
from .dashboard_presentation import present, section, chinese
from .redactor import SecretRedactor
from .findings import dependency_remediation_evidence
from .triage_models import dependency_groups


SEVERITY = {'CRITICAL':'严重', 'HIGH':'高危', 'MEDIUM':'中危', 'LOW':'低危', 'INFO':'提示', 'UNRATED':'未评级'}


class ReportContent(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    title: str = Field(default='', max_length=200)
    problem: str = Field(default='', max_length=2000)
    impact: str = Field(default='', max_length=2000)
    advice: str = Field(default='', max_length=2000)
    unknowns: str = Field(default='', max_length=2000)
    function_name: str = Field(default='', max_length=200)


def render_risk(item, workspace, *, reviewed):
    finding, assessment = item['finding'], item.get('assessment') or {}
    content = assessment.get('report_content') or {} if reviewed else {}
    legacy = assessment.get('report_text', '') if reviewed else ''
    display = dict(finding, advice=finding.get('fix_advice', ''), report_text=legacy)
    for field, target in [('title','title'), ('problem','description'), ('impact','impact'), ('advice','advice')]:
        if content.get(field):
            display[target] = content[field]
    # Structured fields take precedence over legacy prose, without changing saved facts.
    if content:
        display['report_text'] = ''
    p = present(display)['presentation']
    redact = SecretRedactor().redact
    details = finding.get('technical_details') or {}
    metadata = []
    for label, value in [('依赖', details.get('package')), ('版本', details.get('package_version') or details.get('installed_version')),
                         ('漏洞编号', details.get('vulnerability_id') or details.get('canonical_vulnerability_id')),
                         ('修复版本', details.get('fixed_version_text') or ', '.join(details.get('fixed_versions') or []))]:
        if value:
            metadata.append(f'{label}：{redact(str(value))[:500]}')
    severity = SEVERITY.get(finding.get('severity'), '未评级')
    state = review_label(item, reviewed)
    path, line = finding['file_path'], finding['line_start']
    location = quote(str(Path(workspace) / path), safe='/:')
    label = path.replace('[', '\\[').replace(']', '\\]')
    function = content.get('function_name', '')
    parts = [f"### **{p['title_zh']}**", f'{severity} · {state} · 风险编号 {item["id"]}',
             f'位置：[{label}:{line}]({location}:{line})' + (f' · 函数：{redact(function)}' if function else '')]
    if metadata:
        parts.append('；'.join(metadata))
    parts.extend([f"**问题**\n{p['technical_explanation_zh']}", f"**可能影响**\n{p['plain_impact_zh']}",
                  f"**建议修复**\n{p['advice_zh']}"])
    unknowns = content.get('unknowns') or section(legacy, '尚未确认')
    if reviewed and item['decision'] == 'INCONCLUSIVE':
        unknowns = assessment.get('rationale') or unknowns or '证据不足，尚未形成确定结论。'
    if unknowns:
        parts.append('**尚未确认**\n' + (redact(unknowns) if chinese(unknowns) else '存在待确认事项；原始说明保存在漏洞详情。'))
    return '\n\n'.join(parts)


def review_label(item, reviewed):
    if not reviewed:
        return '扫描发现，未经 Agent 确认'
    return 'Agent 已确认' if item['decision'] == 'CONFIRMED' else 'Agent 复核后待确认'


def render_sections(items, workspace):
    """Group visible advisory records without changing their risk identities."""
    by_id = {item['id']: (item, reviewed) for item, reviewed in items}
    findings = [dict(item['finding'], id=item['id']) for item, _ in items]
    grouped = {}
    for group in dependency_groups(findings):
        if not all(group[key] for key in ('ecosystem', 'package', 'version', 'manifest')):
            continue
        for risk_id in group['finding_ids']:
            grouped[risk_id] = group
    sections = []
    emitted = set()
    for item, reviewed in items:
        risk_id = item['id']
        if risk_id in emitted:
            continue
        group = grouped.get(risk_id)
        if group:
            sections.append(render_dependency_group(group, by_id, workspace))
            emitted.update(group['finding_ids'])
        else:
            sections.append(render_risk(item, workspace, reviewed=reviewed))
    return sections


def render_dependency_group(group, by_id, workspace):
    redact = SecretRedactor().redact

    def inline(value):
        return redact(' '.join(str(value).split()))[:400].replace('<', '&lt;').replace('>', '&gt;').replace('`', '')

    path = group['manifest']
    location = quote(str(Path(workspace) / path), safe='/:')
    label = path.replace('[', '\\[').replace(']', '\\]')
    count = len(group['finding_ids'])
    highest = SEVERITY.get(group['highest_severity'], '未评级')
    parts = [f"### **`{inline(group['package'])} {inline(group['version'])}` 依赖漏洞**",
             f'最高评级 {highest} · {count} 条公告 · [{label}]({location})']
    rows = []
    for risk_id in group['finding_ids']:
        item, reviewed = by_id[risk_id]
        finding = item['finding']
        details = finding.get('technical_details') or {}
        advisory = details.get('canonical_vulnerability_id') or details.get('vulnerability_id') or '公告编号未知'
        versions = sorted({version for evidence in dependency_remediation_evidence(finding)
                           for version in evidence['fixed_versions']})
        severity = SEVERITY.get(finding.get('severity'), '未评级')
        assessment = item.get('assessment') or {}
        content = (assessment.get('report_content') or {}) if reviewed else {}
        legacy = assessment.get('report_text', '') if reviewed else ''
        impact = (content.get('impact') or section(legacy, '可能影响')
                  or finding.get('description') or finding.get('title') or '影响待核实')
        fixes = '修复版本 ' + '、'.join(map(inline, versions)) if versions else '修复版本待核实'
        sources = '、'.join(map(inline, finding.get('scanner_sources') or []))
        source = f' · {sources}' if sources else ''
        rows.append(f'- **{inline(advisory)}** · {severity} · {review_label(item, reviewed)}{source}'
                    f' · 风险编号 {inline(risk_id)}。{inline(impact)} · {fixes}。')
    parts.append('\n'.join(rows))
    parts.append('公告按清单中的版本匹配。请核对实际调用条件和兼容版本，选择覆盖适用公告的升级版本后复查。')
    return '\n\n'.join(parts)


def business_coverage(review):
    """Legacy limitations are retained as unknown coverage, not unreviewed work."""
    if review.get('uncovered'):
        return 'PARTIAL'
    return review.get('coverage') or ('UNKNOWN' if review.get('limitations') else 'COMPLETE')
