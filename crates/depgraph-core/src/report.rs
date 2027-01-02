//! 解析済みの結果を、ファイルやネットワークにアクセスせずに変換する。

use std::fmt::Write;

use depgraph_store::NodeRecord;
use serde_json::{Value, json};

use crate::{
    ChangedSetImpactResult, HealthAuditResult, HealthFinding, ImpactDiagnostic, ImpactResult,
    PolicyResult, PolicySeverity, PolicyUnevaluatedReference, PolicyViolation, Severity,
    UnmappedChange, health::audit::is_degraded_comparison, query::PathStep,
};

// ホスト OS にかかわらず Windows のドライブ名や UNC も拒否する。
// 入力は URI ではなくファイル名なので、既存の % も必ず符号化する。
fn artifact_uri(path: &str) -> Option<String> {
    if path.starts_with(['/', '\\']) || path.chars().any(char::is_control) {
        return None;
    }
    let mut uri = String::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => continue,
            ".." => return None,
            _ => {}
        }
        if uri.is_empty() {
            if part.as_bytes().get(1) == Some(&b':') || part.ends_with(':') {
                return None;
            }
        } else {
            uri.push('/');
        }
        for byte in part.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                uri.push(char::from(byte));
            } else {
                write!(uri, "%{byte:02X}").unwrap();
            }
        }
    }
    (!uri.is_empty()).then_some(uri)
}

fn location(
    path: &str,
    start: Option<u64>,
    column: Option<u64>,
    end: Option<u64>,
    last: Option<u64>,
) -> Option<Value> {
    let mut physical = json!({"artifactLocation": {"uri": artifact_uri(path)?}});
    // 行・列は元から 1 始まり。ファイル単位の指摘に架空の範囲を補わない。
    if let Some(line) = start.filter(|&n| n > 0) {
        let mut region = json!({"startLine": line});
        if let Some(col) = column.filter(|&n| n > 0) {
            region["startColumn"] = json!(col);
        }
        if let Some(end) = end.filter(|&n| n >= line) {
            region["endLine"] = json!(end);
        }
        if let Some(last) = last.filter(|&n| {
            n > 0
                && (end.unwrap_or(line) > line
                    || (end.unwrap_or(line) == line && n >= column.unwrap_or(1)))
        }) {
            region["endColumn"] = json!(last);
        }
        physical["region"] = region;
    }
    Some(json!({"physicalLocation": physical}))
}

struct Alert<'a> {
    rule: &'a str,
    id: &'a str,
    level: &'static str,
    message: &'a str,
    location: Option<Value>,
}

fn sarif(mut alerts: Vec<Alert<'_>>, notifications: Vec<Value>) -> Value {
    alerts.sort_unstable_by_key(|a| (a.rule, a.id));
    let mut rules = Vec::new();
    let mut results = Vec::with_capacity(alerts.len());
    let mut previous = None;
    for alert in alerts {
        if previous != Some(alert.rule) {
            rules.push(json!({"id": alert.rule}));
            previous = Some(alert.rule);
        }
        let mut result = json!({
            "ruleId": alert.rule, "ruleIndex": rules.len() - 1, "level": alert.level,
            "message": {"text": alert.message},
            "partialFingerprints": {"depgraphId/v1": alert.id}
        });
        if let Some(location) = alert.location {
            result["locations"] = Value::Array(vec![location]);
        }
        results.push(result);
    }
    let mut run = json!({
        "tool": {"driver": {"name": "depgraph", "version": env!("CARGO_PKG_VERSION"), "rules": rules}},
        "results": results
    });
    if !notifications.is_empty() {
        run["invocations"] = json!([{
            "executionSuccessful": true, "toolExecutionNotifications": notifications
        }]);
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run]
    })
}

fn policy_level(severity: PolicySeverity) -> &'static str {
    match severity {
        PolicySeverity::Error => "error",
        PolicySeverity::Warning => "warning",
    }
}

/// GitHub 注釈と同様、抑制済みの違反を除く。最初の安全な根拠を主位置とする。
#[must_use]
pub fn render_policy_sarif(result: &PolicyResult) -> Value {
    sarif(
        result
            .violations
            .iter()
            .filter(|v| v.suppression.is_none())
            .map(|v| Alert {
                rule: &v.rule_id,
                id: &v.id,
                message: &v.message,
                level: policy_level(v.severity),
                location: v.evidence.iter().find_map(|e| {
                    location(
                        &e.path,
                        Some(e.start_line.into()),
                        Some(e.start_column.into()),
                        Some(e.end_line.into()),
                        Some(e.end_column.into()),
                    )
                }),
            })
            .collect(),
        Vec::new(),
    )
}

/// 監査で得た指摘を SARIF 2.1.0 に変換する。
#[must_use]
pub fn render_health_sarif(audit: &HealthAuditResult) -> Value {
    render_health_findings_sarif(audit.findings())
}

/// 位置が不明なら根拠のファイルを使う。安全なパスがなければ位置を省く。
/// 比較元がなく調べられなかったという知らせは、指摘ではなく実行の通知にする。
#[must_use]
pub fn render_health_findings_sarif(findings: &[HealthFinding]) -> Value {
    let (degraded, findings): (Vec<_>, Vec<_>) = findings
        .iter()
        .partition(|finding| is_degraded_comparison(finding));
    sarif(
        findings
            .into_iter()
            .map(|f| Alert {
                rule: f.kind.as_str(),
                id: &f.id,
                message: &f.reason,
                level: match f.severity {
                    Severity::Info => "note",
                    Severity::Warning => "warning",
                    Severity::Error => "error",
                },
                location: f
                    .location
                    .as_ref()
                    .and_then(|l| {
                        location(
                            &l.path,
                            l.start_line,
                            l.start_column,
                            l.end_line,
                            l.end_column,
                        )
                    })
                    .or_else(|| {
                        f.evidence
                            .iter()
                            .find_map(|e| location(&e.path, None, None, None, None))
                    }),
            })
            .collect(),
        degraded
            .into_iter()
            .map(|f| {
                json!({
                    "descriptor": {"id": f.subject_id}, "level": "warning",
                    "message": {"text": format!("{}: {}", f.kind.as_str(), f.reason)}
                })
            })
            .collect(),
    )
}

const HTML: &str = r#"<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>depgraph</title>
<style>
body{margin:2rem auto;padding:0 4%;max-width:76rem;color:#18283d;background:#fff;font:1rem/1.6 system-ui,sans-serif;overflow-wrap:anywhere}
h1{border-bottom:3px solid #087568}h2,summary{color:#065c53}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.55rem;border-bottom:1px solid #ccd9df}
th,details{background:#edf5f6}details{margin:.7rem 0;padding:.7rem 1rem;border-radius:.4rem}
summary{cursor:pointer;font-weight:600}li{margin:.4rem 0}
</style></head><body>
"#;

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Html,
    Markdown,
}

impl Format {
    // 可変文字列は常にテキストとして挿入し、属性や URL の値には使わない。
    fn escape(self, value: &str) -> String {
        let mut out = String::new();
        for (i, c) in value.char_indices() {
            // push で必ず省略される巨大なセルを最後まで展開しない。
            if self == Self::Markdown && out.len() > MAX_MARKDOWN_BYTES {
                break;
            }
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => out.push(' '),
                // PR Action と同じく GFM の自動リンク、メンション、表の区切りも防ぐ。
                '.' if self == Self::Markdown
                    && value.as_bytes()[..i]
                        .last_chunk::<3>()
                        .is_some_and(|s| s.eq_ignore_ascii_case(b"www")) =>
                {
                    out.push_str("&#46;")
                }
                c if self == Self::Markdown
                    && c.is_ascii_punctuation()
                    && !matches!(c, '.' | '/' | '-') =>
                {
                    write!(out, "&#{};", u32::from(c)).unwrap();
                }
                _ => out.push(c),
            }
        }
        out
    }
}

const MAX_MARKDOWN_BYTES: usize = 60_000;
const OMITTED: &str = "\n\n**サイズ上限のため、以降の項目を省略しました。**\n";
const CLOSE: &str = "\n</details>\n\n";

struct Report {
    format: Format,
    body: String,
    truncated: bool,
}

impl Report {
    fn new(format: Format, title: &str) -> Self {
        let body = match format {
            Format::Html => format!("{HTML}<h1>depgraph · {title}</h1>\n"),
            Format::Markdown => format!("## depgraph · {title}\n\n"),
        };
        Self {
            format,
            body,
            truncated: false,
        }
    }

    // 1 行または 1 要素ごとに採否を決め、閉じタグと省略通知の領域を常に残す。
    fn push(&mut self, block: &str) -> bool {
        if self.format == Format::Markdown
            && self.body.len() + block.len() + CLOSE.len() + OMITTED.len() > MAX_MARKDOWN_BYTES
        {
            self.truncated = true;
        }
        if !self.truncated {
            self.body.push_str(block);
        }
        !self.truncated
    }

    fn paragraph(&mut self, text: &str) {
        let text = self.format.escape(text);
        match self.format {
            Format::Html => self.push(&format!("<p>{text}</p>\n")),
            Format::Markdown => self.push(&format!("{text}\n\n")),
        };
    }

    fn table(&mut self, title: &str, columns: &[&str]) {
        match self.format {
            Format::Html => self.push(&format!(
                "<h2>{title}</h2><table><thead><tr><th>{}</th></tr></thead><tbody>\n",
                columns.join("</th><th>")
            )),
            Format::Markdown => self.push(&format!(
                "### {title}\n\n| {} |\n|{}\n",
                columns.join(" | "),
                " --- |".repeat(columns.len())
            )),
        };
    }

    fn row(&mut self, cells: &[&str]) -> bool {
        let cells = cells
            .iter()
            .map(|s| self.format.escape(s))
            .collect::<Vec<_>>();
        match self.format {
            Format::Html => self.push(&format!("<tr><td>{}</td></tr>\n", cells.join("</td><td>"))),
            Format::Markdown => self.push(&format!("| {} |\n", cells.join(" | "))),
        }
    }

    fn end_table(&mut self) {
        self.push(match self.format {
            Format::Html => "</tbody></table>\n",
            Format::Markdown => "\n",
        });
    }

    fn details(&mut self, label: &str, content: impl FnOnce(&mut Self)) {
        let label = self.format.escape(label);
        if self.push(&format!("<details>\n<summary>{label}</summary>\n\n")) {
            if self.format == Format::Html {
                self.body.push_str("<ul>");
            }
            content(self);
            if self.format == Format::Html {
                self.body.push_str("</ul>");
            }
            self.body.push_str(CLOSE);
        }
    }

    fn item(&mut self, text: &str) -> bool {
        let text = self.format.escape(text);
        match self.format {
            Format::Html => self.push(&format!("<li>{text}</li>\n")),
            Format::Markdown => self.push(&format!("- {text}\n")),
        }
    }

    fn finish(mut self) -> String {
        if self.truncated {
            self.body.push_str(OMITTED);
        }
        if self.format == Format::Html {
            self.body.push_str("</body></html>\n");
        }
        self.body
    }
}

/// PR レポートに渡せる 2 種類の解析結果。
#[derive(Clone, Copy)]
pub enum PrImpact<'a> {
    Root(&'a ImpactResult),
    ChangedSet(&'a ChangedSetImpactResult),
}

impl<'a> From<&'a ImpactResult> for PrImpact<'a> {
    fn from(value: &'a ImpactResult) -> Self {
        Self::Root(value)
    }
}

impl<'a> From<&'a ChangedSetImpactResult> for PrImpact<'a> {
    fn from(value: &'a ChangedSetImpactResult) -> Self {
        Self::ChangedSet(value)
    }
}

struct ImpactRow<'a> {
    node: &'a NodeRecord,
    depth: usize,
    changed_id: &'a str,
    paths: &'a [String],
    steps: &'a [PathStep],
}

impl ImpactRow<'_> {
    fn order(&self) -> u8 {
        match self.node.kind.as_str() {
            "route" => 0,
            "package_instance" | "package" => 1,
            _ => 2,
        }
    }

    fn evidence(&self, report: &mut Report) {
        report.details(
            &format!("依存経路・根拠 — {}", self.node.display_name),
            |r| {
                if !r.item(&format!("変更ノード {}", self.changed_id)) {
                    return;
                }
                for step in self.steps {
                    let edge = &step.edge;
                    if !r.item(&format!(
                        "{} → {}（{}、{}、{}）",
                        edge.source, edge.target, edge.kind, edge.profile_id, step.condition_text
                    )) {
                        return;
                    }
                    for span in &step.evidence {
                        if !r.item(&format!(
                            "{} {}:{}:{}–{}:{}",
                            span.kind,
                            span.path,
                            span.start_line,
                            span.start_column,
                            span.end_line,
                            span.end_column
                        )) {
                            return;
                        }
                    }
                }
            },
        );
    }
}

fn diagnostics(report: &mut Report, unmapped: &[UnmappedChange], messages: &[ImpactDiagnostic]) {
    if !unmapped.is_empty() {
        report.table("未対応ファイル", &["変更", "変更前", "変更後", "理由"]);
        for u in unmapped {
            if !report.row(&[
                &u.status,
                u.old_path.as_deref().unwrap_or("—"),
                u.new_path.as_deref().unwrap_or("—"),
                &u.reason,
            ]) {
                return;
            }
        }
        report.end_table();
    }
    if !messages.is_empty() {
        report.table("診断", &["コード", "内容"]);
        for d in messages {
            if !report.row(&[&d.code, &d.message]) {
                return;
            }
        }
        report.end_table();
    }
}

fn impact_report(input: PrImpact<'_>, format: Format) -> String {
    let mut report = Report::new(format, "影響範囲");
    let mut rows = Vec::new();
    let (complete, changed, unmapped, messages) = match input {
        PrImpact::Root(result) => {
            rows.extend(result.impacts.iter().map(|i| ImpactRow {
                node: &i.node,
                depth: i.depth,
                changed_id: &i.changed_node_id,
                paths: &[],
                steps: &i.dependency_path,
            }));
            (
                result.complete,
                result.changed_nodes.len(),
                &[][..],
                &result.diagnostics,
            )
        }
        PrImpact::ChangedSet(result) => {
            rows.extend(result.impacts.iter().map(|i| ImpactRow {
                node: &i.node,
                depth: i.depth,
                changed_id: &i.changed_node_id,
                paths: &i.changed_paths,
                steps: &i.dependency_path,
            }));
            (
                result.complete,
                result.changed_nodes.len(),
                result.unmapped.as_slice(),
                &result.diagnostics,
            )
        }
    };
    rows.sort_by_key(ImpactRow::order);
    let routes = rows.partition_point(|i| i.order() == 0);
    let packages = rows.partition_point(|i| i.order() <= 1) - routes;
    let status = if complete {
        "探索完了"
    } else {
        "部分結果"
    };
    report.paragraph(&format!("{status} · 変更ノード {changed} 件 · 影響ノード {} 件（ルート {routes} 件、パッケージ {packages} 件）", rows.len()));
    if let PrImpact::Root(result) = input {
        let status = if result.root_impacted {
            "影響あり"
        } else if result.complete {
            "影響なし"
        } else {
            "未確定"
        };
        report.paragraph(&format!(
            "起点 {}（{}） · {status}",
            result.root.display_name, result.root.locator
        ));
    }
    diagnostics(&mut report, unmapped, messages);
    if report.truncated {
        return report.finish();
    }
    if !rows.is_empty() {
        report.table("影響ノード", &["種別", "名前", "位置", "深さ", "変更元"]);
        for row in &rows {
            let source = if row.paths.is_empty() {
                row.changed_id.to_owned()
            } else {
                row.paths.join(", ")
            };
            if !report.row(&[
                &row.node.kind,
                &row.node.display_name,
                &row.node.locator,
                &row.depth.to_string(),
                &source,
            ]) {
                return report.finish();
            }
        }
        report.end_table();
        for row in &rows {
            row.evidence(&mut report);
            if report.truncated {
                break;
            }
        }
    }
    report.finish()
}

/// 単一起点の影響を自己完結 HTML に変換する。
#[must_use]
pub fn render_impact_html(result: &ImpactResult) -> String {
    impact_report(result.into(), Format::Html)
}

/// 変更集合全体の影響を自己完結 HTML に変換する。
#[must_use]
pub fn render_changed_set_impact_html(result: &ChangedSetImpactResult) -> String {
    impact_report(result.into(), Format::Html)
}

/// 単一起点または変更集合の結果を、最大 60,000 バイトの PR コメントにする。
#[must_use]
pub fn render_pr_impact_markdown<'a>(result: impl Into<PrImpact<'a>>) -> String {
    impact_report(result.into(), Format::Markdown)
}

fn policy_report(result: &PolicyResult, format: Format) -> String {
    let mut report = Report::new(format, "ポリシー違反");
    let summary = &result.summary;
    report.paragraph(&format!(
        "エラー {} 件 · 警告 {} 件 · 抑制済み {} 件",
        summary.errors, summary.warnings, summary.suppressed
    ));
    let listed = result.unevaluated_references.len();
    if listed > 0 {
        report.paragraph(&format!(
            "参照先のファイルが決まらず、評価できなかった参照が {listed} 件あります。違反には数えません。"
        ));
    }
    if result.unevaluated_references_incomplete {
        report.paragraph(
            "評価できなかった参照の一覧には、載っていない参照やパスがあるかもしれません。",
        );
    }
    violation_sections(&mut report, &result.violations);
    unevaluated_reference_table(&mut report, &result.unevaluated_references);
    report.finish()
}

fn violation_sections(report: &mut Report, violations: &[PolicyViolation]) {
    if violations.is_empty() {
        return;
    }
    report.table(
        "違反一覧",
        &[
            "重大度",
            "ルール",
            "依存元",
            "依存先",
            "メッセージ",
            "抑制理由",
        ],
    );
    for v in violations {
        if !report.row(&[
            policy_level(v.severity),
            &v.rule_id,
            &v.source.locator,
            &v.target.locator,
            &v.message,
            v.suppression.as_ref().map_or("—", |s| &s.reason),
        ]) {
            return;
        }
    }
    report.end_table();
    for v in violations {
        report.details(&format!("根拠 — {}（{}）", v.rule_id, v.id), |r| {
            for step in &v.dependency_path {
                if !r.item(&format!(
                    "{} → {}（{}）",
                    step.source_id, step.target_id, step.edge_id
                )) {
                    return;
                }
            }
            for span in &v.evidence {
                if !r.item(&format!(
                    "{}:{}:{}–{}:{}",
                    span.path, span.start_line, span.start_column, span.end_line, span.end_column
                )) {
                    return;
                }
            }
        });
        if report.truncated {
            return;
        }
    }
}

fn unevaluated_reference_table(report: &mut Report, references: &[PolicyUnevaluatedReference]) {
    if references.is_empty() {
        return;
    }
    report.table(
        "評価できなかった参照",
        &[
            "ルール",
            "依存元",
            "参照",
            "パッケージ",
            "理由",
            "見つからなかったパス",
        ],
    );
    for r in references {
        let (paths, more) = r.leading_missing_paths();
        let mut missing_paths = paths.join(", ");
        if more > 0 {
            missing_paths.push_str(&format!(" ほか {more} 件"));
        }
        if !report.row(&[
            &r.rule_id,
            &r.source.locator,
            &r.specifier,
            &r.target_package.locator,
            &r.reason,
            &missing_paths,
        ]) {
            return;
        }
    }
    report.end_table();
}

/// 抑制理由を含む違反一覧と根拠を自己完結 HTML に変換する。
#[must_use]
pub fn render_policy_html(result: &PolicyResult) -> String {
    policy_report(result, Format::Html)
}

/// 抑制理由を含む違反一覧と根拠を最大 60,000 バイトの PR コメントにする。
#[must_use]
pub fn render_policy_markdown(result: &PolicyResult) -> String {
    policy_report(result, Format::Markdown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AppliedPolicySuppression, ChangedSetImpactNode, FindingIdentity, FindingKind,
        GitChangedSet, ImpactFilters, ImpactNode, PolicyEntity, PolicyEvidenceSpan, PolicyPathStep,
        PolicySelectorKind, SourceLocation, health::finish_finding,
    };
    use depgraph_protocol::EvidenceKind;

    const ATTACK: &str = "\"'><img onerror=x>&<script>bad()</script></details>\n| [link](https://evil) @team #42 WWW.example";
    const ESCAPED: &str = "&quot;&#39;&gt;&lt;img onerror=x&gt;&amp;&lt;script&gt;";

    fn violation(rule: &str, target: &str) -> PolicyViolation {
        let entity = |id: &str| PolicyEntity {
            id: id.into(),
            kind: PolicySelectorKind::File,
            locator: id.into(),
        };
        let path = vec![PolicyPathStep {
            source_id: "src".into(),
            edge_id: "edge".into(),
            target_id: target.into(),
        }];
        PolicyViolation {
            id: PolicyViolation::stable_id(rule, "src", target, None, &path),
            rule_id: rule.into(),
            severity: PolicySeverity::Error,
            message: "引用 \"a\"\n改行".into(),
            source: entity("src"),
            target: entity(target),
            dependency_path: path,
            profile_id: None,
            condition: Default::default(),
            evidence: vec![PolicyEvidenceSpan {
                kind: EvidenceKind::Source,
                path: "src/あ #?%.ts".into(),
                start_line: 1,
                start_column: 4,
                end_line: 2,
                end_column: 3,
            }],
            change_id: None,
            suppression: None,
        }
    }

    #[test]
    fn policy_sarif_orders_rules_and_active_results_and_preserves_positions() {
        let mut suppressed = violation("hidden", "x");
        suppressed.suppression = Some(AppliedPolicySuppression {
            id: "s".into(),
            reason: "known".into(),
        });
        let mut warning = violation("b", "z");
        warning.severity = PolicySeverity::Warning;
        let mut policy = PolicyResult::new(
            "snapshot",
            vec![
                suppressed,
                violation("a", "x"),
                violation("a", "y"),
                warning.clone(),
            ],
        );
        let log = render_policy_sarif(&policy);
        policy.violations.reverse();
        assert_eq!(log, render_policy_sarif(&policy));
        assert_eq!(log["version"], "2.1.0");
        assert_eq!(
            log["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
        assert_eq!(log["runs"].as_array().unwrap().len(), 1);
        let run = &log["runs"][0];
        let driver = &run["tool"]["driver"];
        assert_eq!(driver["name"], "depgraph");
        assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(driver["rules"], json!([{"id":"a"},{"id":"b"}]));
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[2]["ruleId"], "b");
        assert_eq!(results[2]["ruleIndex"], 1);
        assert_eq!(results[2]["level"], "warning");
        assert_eq!(results[2]["message"]["text"], warning.message);
        assert_eq!(
            results[2]["partialFingerprints"]["depgraphId/v1"],
            warning.id
        );
        assert_eq!(
            results[2]["locations"][0]["physicalLocation"],
            json!({
                "artifactLocation":{"uri":"src/%E3%81%82%20%23%3F%25.ts"},
                "region":{"startLine":1,"startColumn":4,"endLine":2,"endColumn":3}
            })
        );
    }

    #[test]
    fn unsafe_paths_never_become_artifact_locations() {
        for bad in [
            "",
            ".",
            "..",
            "src/../x",
            "/abs",
            r"C:\x",
            r"\\host\share",
            r".\D:/x",
            "file:///x",
            "src/\0x",
            r"a\..\b",
        ] {
            assert_eq!(artifact_uri(bad), None, "{bad:?}");
        }
        assert_eq!(
            artifact_uri(r"./src//a\b%2F").as_deref(),
            Some("src/a/b%252F")
        );
        let mut v = violation("a", "x");
        v.evidence[0].path = "/private/secret".into();
        let log = render_policy_sarif(&PolicyResult::new("s", vec![v]));
        assert!(!log.to_string().contains("secret"));
        assert!(log["runs"][0]["results"][0].get("locations").is_none());
        assert_eq!(log["runs"][0]["results"][0]["ruleId"], "a");
    }

    fn finding(kind: FindingKind, severity: Severity) -> HealthFinding {
        let mut finding = finish_finding(
            FindingIdentity {
                kind,
                subject_id: "a".into(),
                profile_scope: None,
                witness_key: Value::Null,
            },
            "file",
            Some(SourceLocation {
                path: "lib.rs".into(),
                start_line: Some(7),
                start_column: Some(1),
                end_line: Some(7),
                end_column: Some(5),
            }),
            "理由",
            vec![],
            vec![],
            vec![],
            vec![],
            false,
            true,
        );
        finding.severity = severity;
        finding
    }

    #[test]
    fn health_sarif_maps_kind_severity_and_optional_location() {
        let note = finding(FindingKind::Hotspot, Severity::Info);
        let mut warning = finding(FindingKind::UnusedFile, Severity::Warning);
        warning.location = None;
        let mut error = finding(FindingKind::NewCycle, Severity::Error);
        error.location.as_mut().unwrap().start_line = None;
        let mut findings = [warning, error, note.clone()];
        let log = render_health_findings_sarif(&findings);
        findings.reverse();
        assert_eq!(log, render_health_findings_sarif(&findings));
        let results = log["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["ruleId"], "hotspot");
        assert_eq!(results[0]["level"], "note");
        assert_eq!(results[0]["message"]["text"], "理由");
        assert_eq!(results[0]["partialFingerprints"]["depgraphId/v1"], note.id);
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"],
            json!({
                "startLine":7,"startColumn":1,"endLine":7,"endColumn":5
            })
        );
        assert_eq!(results[1]["level"], "error");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"],
            json!({"artifactLocation":{"uri":"lib.rs"}})
        );
        assert_eq!(results[2]["level"], "warning");
        assert!(results[2].get("locations").is_none());
    }

    #[test]
    fn missing_comparisons_are_sarif_notifications() {
        let mut degraded = finding(FindingKind::NewCycle, Severity::Error);
        degraded.subject_id = "degraded:new-cycle".into();
        let blast = finding(FindingKind::WideBlastRadius, Severity::Warning);
        let log = render_health_findings_sarif(&[degraded, blast]);
        let run = &log["runs"][0];
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "wide-blast-radius");
        assert_eq!(
            run["invocations"],
            json!([{
                "executionSuccessful": true,
                "toolExecutionNotifications": [{
                    "descriptor": {"id": "degraded:new-cycle"}, "level": "warning",
                    "message": {"text": "new-cycle: 理由"}
                }]
            }])
        );
        let clean = render_health_findings_sarif(&[]);
        assert!(clean["runs"][0].get("invocations").is_none());
    }

    fn node(kind: &str) -> NodeRecord {
        NodeRecord {
            id: kind.into(),
            kind: kind.into(),
            display_name: format!("名前{ATTACK}"),
            locator: format!("位置{ATTACK}"),
            properties: Value::Null,
        }
    }

    fn impact() -> ImpactResult {
        let step = serde_json::from_value(json!({
            "edge": {"id":"edge","source":"route","target":"file","kind":ATTACK,
                "phase":"build","environment":"local","profile_id":"p","resolution_status":"resolved",
                "precision":"exact","condition":null,"generated":false},
            "condition_text":ATTACK,"observed_difference_reasons":[],"phase_coverage":{},
            "evidence":[{"owner_type":"edge","owner_id":"edge","ordinal":0,"kind":"source",
                "extractor":"test","extractor_version":"1","path":format!("根拠{ATTACK}"),
                "start_line":1,"start_column":2,"end_line":3,"end_column":4,"properties":{}}]
        })).unwrap();
        ImpactResult {
            root: node("file"),
            root_impacted: true,
            complete: false,
            filters: ImpactFilters::new(None, vec![], vec![], 10, 10).unwrap(),
            changed_set: None,
            mappings: vec![],
            changed_nodes: vec![node("file")],
            impacts: vec![ImpactNode {
                node: node("route"),
                depth: 1,
                changed_node_id: "file".into(),
                dependency_path: vec![step],
            }],
            diagnostics: vec![ImpactDiagnostic {
                code: "limit".into(),
                message: format!("診断{ATTACK}"),
            }],
        }
    }

    fn changed_set() -> ChangedSetImpactResult {
        let root = impact();
        ChangedSetImpactResult {
            mode: crate::CHANGED_SET_IMPACT_MODE.into(),
            complete: true,
            filters: root.filters,
            changed_set: GitChangedSet {
                requested_ref: "main".into(),
                resolved_ref: "a".into(),
                merge_base: "b".into(),
                head: "c".into(),
                repository_prefix: String::new(),
                changes: vec![],
            },
            mappings: vec![],
            changed_nodes: root.changed_nodes,
            unmapped: vec![UnmappedChange {
                status: "deleted".into(),
                old_path: Some(format!("削除{ATTACK}")),
                new_path: None,
                reason: "deleted".into(),
            }],
            impacts: vec![ChangedSetImpactNode {
                node: node("package_instance"),
                depth: 1,
                changed_node_id: "file".into(),
                changed_paths: vec![format!("変更{ATTACK}")],
                dependency_path: root.impacts[0].dependency_path.clone(),
            }],
            diagnostics: root.diagnostics,
        }
    }

    fn hostile_policy() -> PolicyResult {
        let mut v = violation(ATTACK, ATTACK);
        v.message = format!("内容{ATTACK}");
        v.evidence[0].path = format!("根拠{ATTACK}");
        v.suppression = Some(AppliedPolicySuppression {
            id: "s".into(),
            reason: format!("理由{ATTACK}"),
        });
        let entity = PolicyEntity {
            id: "e".into(),
            kind: PolicySelectorKind::File,
            locator: format!("参照元{ATTACK}"),
        };
        PolicyResult {
            unevaluated_references: vec![PolicyUnevaluatedReference {
                rule_id: "active".into(),
                site_id: "site".into(),
                severity: PolicySeverity::Error,
                source: entity.clone(),
                specifier: format!("参照{ATTACK}"),
                reason: "package_export_target_not_found".into(),
                target_package: entity,
                missing_paths: (1..=5).map(|i| format!("dist/{i}{ATTACK}")).collect(),
                profile_id: "p".into(),
                evidence: vec![],
            }],
            unevaluated_references_incomplete: true,
            ..PolicyResult::new("snapshot", vec![v, violation("active", "target")])
        }
    }

    fn assert_safe_html(html: &str) {
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.ends_with("</html>\n"));
        assert!(html.contains("<table>"));
        assert!(html.contains("<details>"));
        assert_eq!(
            html.matches("<details>").count(),
            html.matches("</details>").count()
        );
        assert!(!html.contains("<script"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<link"));
        assert!(html.contains(&format!("根拠{ESCAPED}")));
    }

    #[test]
    fn html_encodes_repository_text_in_tables_summaries_and_evidence() {
        let html = render_impact_html(&impact());
        assert_safe_html(&html);
        assert!(html.contains(&format!("名前{ESCAPED}")));
        assert!(html.contains(&format!("位置{ESCAPED}")));
        assert!(html.contains(&format!("診断{ESCAPED}")));
        let changed = render_changed_set_impact_html(&changed_set());
        assert_safe_html(&changed);
        assert!(changed.contains(&format!("変更{ESCAPED}")));
        assert!(changed.contains(&format!("削除{ESCAPED}")));
        let policy = render_policy_html(&hostile_policy());
        assert_safe_html(&policy);
        assert!(policy.contains(&format!("内容{ESCAPED}")));
        assert!(policy.contains(&format!("理由{ESCAPED}")));
        assert!(policy.contains(&format!("根拠 — {ESCAPED}")));
        assert!(policy.contains(&format!("参照{ESCAPED}")));
    }

    fn assert_safe_markdown(md: &str) {
        assert!(md.contains("&lt;script&gt;"));
        assert!(md.contains("&#64;team"));
        assert!(md.contains("&#124;"));
        assert!(md.contains("&#91;link&#93;"));
        assert!(md.contains("<details>"));
        assert_eq!(
            md.matches("<details>").count(),
            md.matches("</details>").count()
        );
        for forbidden in [
            "<script>", "<img", "https://", "WWW.", "[link]", "@team", "#42",
        ] {
            assert!(!md.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn markdown_includes_impact_diagnostics_changes_and_suppression_summary() {
        let md = render_pr_impact_markdown(&impact());
        assert_safe_markdown(&md);
        assert!(md.contains("部分結果"));
        assert!(md.contains("ルート 1 件"));
        assert!(md.contains("依存経路・根拠"));
        assert!(md.contains("### 診断"));
        let changed = render_pr_impact_markdown(&changed_set());
        assert_safe_markdown(&changed);
        assert!(changed.contains("未対応ファイル"));
        assert!(changed.contains("deleted"));
        assert!(changed.contains("パッケージ 1 件"));
        let policy = render_policy_markdown(&hostile_policy());
        assert_safe_markdown(&policy);
        assert!(policy.contains("エラー 1 件 · 警告 0 件 · 抑制済み 1 件"));
        assert!(policy.contains("理由&quot;"));
        assert!(policy.contains("評価できなかった参照が 1 件あります"));
        assert!(policy.contains("載っていない参照やパスがあるかもしれません"));
        assert!(policy.contains("### 評価できなかった参照"));
        assert!(policy.contains(&Format::Markdown.escape("package_export_target_not_found")));
        assert!(policy.contains("ほか 2 件"));
    }

    fn assert_truncated(md: &str) {
        assert!(md.len() <= 60_000);
        assert!(md.contains("<details>"));
        assert!(md.ends_with(&format!("{CLOSE}{OMITTED}")));
        assert_eq!(
            md.matches("<details>").count(),
            md.matches("</details>").count()
        );
    }

    #[test]
    fn truncation_closes_open_details_and_never_splits_multibyte_text_or_entities() {
        let mut result = impact();
        let long = "長い&".repeat(12_000);
        result.impacts[0].dependency_path[0].evidence[0].path = long.clone();
        let md = render_pr_impact_markdown(&result);
        assert_truncated(&md);
        assert!(!md.contains("長い"));
        result.root.display_name = long.clone();
        let md = render_pr_impact_markdown(&result);
        assert!(md.contains("影響ノード 1 件"));
        assert!(md.ends_with(OMITTED));
        let mut policy = hostile_policy();
        policy.violations[0].evidence[0].path = long.clone();
        assert_truncated(&render_policy_markdown(&policy));
        policy.violations[0].message = long;
        let md = render_policy_markdown(&policy);
        assert!(md.len() <= 60_000);
        assert!(md.ends_with(OMITTED));
        assert!(!md.contains("<details>"));
    }

    #[test]
    fn empty_results_keep_summaries_without_empty_tables() {
        let empty = PolicyResult::new("s", vec![]);
        assert_eq!(render_policy_sarif(&empty)["runs"][0]["results"], json!([]));
        assert_eq!(
            render_health_findings_sarif(&[])["runs"][0]["tool"]["driver"]["rules"],
            json!([])
        );
        assert!(!render_policy_html(&empty).contains("<table>"));
        assert!(render_policy_markdown(&empty).contains("エラー 0 件"));
        assert!(!render_policy_markdown(&empty).contains("評価できなかった参照"));
        let mut result = impact();
        result.root_impacted = false;
        result.impacts.clear();
        let md = render_pr_impact_markdown(&result);
        assert!(md.contains("未確定"));
        assert!(md.contains("影響ノード 0 件"));
    }
}
