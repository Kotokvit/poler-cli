//! Четырёхъязычный пакет локализации для человеческого слоя CLI (`uk / ru / en / zh`)
//! и компактный Unicode-рендерер SQL-ответов `POLER-DB` для TTY.

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Uk,
    Ru,
    En,
    Zh,
}

impl Lang {
    pub fn from_tag(tag: &str) -> Option<Self> {
        let low = tag.trim().to_ascii_lowercase();
        if low.starts_with("uk") || low == "ua" {
            Some(Self::Uk)
        } else if low.starts_with("ru") {
            Some(Self::Ru)
        } else if low.starts_with("zh") || low == "cn" {
            Some(Self::Zh)
        } else if low.starts_with("en") {
            Some(Self::En)
        } else {
            None
        }
    }

    pub fn from_env() -> Self {
        for var in ["POLER_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                if let Some(l) = Self::from_tag(&val) {
                    return l;
                }
            }
        }
        Self::Ru
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Uk => "uk",
            Self::Ru => "ru",
            Self::En => "en",
            Self::Zh => "zh",
        }
    }
}

/// Извлечь `--lang <uk|ru|en|zh>` или `--lang=<...>` и вернуть `(Lang, очищенные_аргументы)`.
pub fn parse_lang_and_strip(args: &[String]) -> (Lang, Vec<String>) {
    let mut lang = Lang::from_env();
    let mut clean = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--lang" {
            if let Some(next) = args.get(i + 1) {
                if let Some(l) = Lang::from_tag(next) {
                    lang = l;
                }
                i += 2;
                continue;
            }
        } else if let Some(val) = a.strip_prefix("--lang=") {
            if let Some(l) = Lang::from_tag(val) {
                lang = l;
            }
            i += 1;
            continue;
        }
        clean.push(a.clone());
        i += 1;
    }
    (lang, clean)
}

#[derive(Debug, Clone, Copy)]
pub enum Msg {
    SqlUsageHint,
    StatusTitle,
    DedupTitle,
    EmptyRows,
    ErrorPrefix,
    StatsRows,
    StatsUnits,
    StatsRaw,
    StatsIndex,
    StatsT5db,
    StatsCache,
    StatsTime,
    DedupModeNote,
    DedupClusters,
    DedupSavedBytes,
}

pub fn tr(lang: Lang, key: Msg) -> &'static str {
    match (lang, key) {
        // Ukrainian
        (Lang::Uk, Msg::SqlUsageHint) => "Використання: poler sql \"<ЗАПИТ>\" [КОРІНЬ] [--table|--json] [--lang uk|ru|en|zh]",
        (Lang::Uk, Msg::StatusTitle) => "POLER-DB :: Стан нуль-копійного індексу та конфігурації спанів",
        (Lang::Uk, Msg::DedupTitle) => "POLER-DB :: Неразрушаючий план дедуплікації (DEDUP_PLAN)",
        (Lang::Uk, Msg::EmptyRows) => "(0 рядків)",
        (Lang::Uk, Msg::ErrorPrefix) => "Помилка SQL",
        (Lang::Uk, Msg::StatsRows) => "рядків",
        (Lang::Uk, Msg::StatsUnits) => "секцій",
        (Lang::Uk, Msg::StatsRaw) => "сирих байт",
        (Lang::Uk, Msg::StatsIndex) => "індекс у RAM",
        (Lang::Uk, Msg::StatsT5db) => "файл .t5db",
        (Lang::Uk, Msg::StatsCache) => "кеш",
        (Lang::Uk, Msg::StatsTime) => "час",
        (Lang::Uk, Msg::DedupModeNote) => "Режим DRY_RUN — жоден вихідний файл на диску не змінено.",
        (Lang::Uk, Msg::DedupClusters) => "кластерів дублів",
        (Lang::Uk, Msg::DedupSavedBytes) => "потенційна економія",

        // Russian
        (Lang::Ru, Msg::SqlUsageHint) => "Использование: poler sql \"<ЗАПРОС>\" [КОРЕНЬ] [--table|--json] [--lang uk|ru|en|zh]",
        (Lang::Ru, Msg::StatusTitle) => "POLER-DB :: Состояние нуль-копийного индекса и параметров нарезки",
        (Lang::Ru, Msg::DedupTitle) => "POLER-DB :: Неразрушающий план дедупликации (DEDUP_PLAN)",
        (Lang::Ru, Msg::EmptyRows) => "(0 строк)",
        (Lang::Ru, Msg::ErrorPrefix) => "Ошибка SQL",
        (Lang::Ru, Msg::StatsRows) => "строк",
        (Lang::Ru, Msg::StatsUnits) => "секций",
        (Lang::Ru, Msg::StatsRaw) => "сырых байт",
        (Lang::Ru, Msg::StatsIndex) => "индекс в RAM",
        (Lang::Ru, Msg::StatsT5db) => "файл .t5db",
        (Lang::Ru, Msg::StatsCache) => "кэш",
        (Lang::Ru, Msg::StatsTime) => "время",
        (Lang::Ru, Msg::DedupModeNote) => "Режим DRY_RUN — исходные файлы на диске не изменялись.",
        (Lang::Ru, Msg::DedupClusters) => "кластеров дублей",
        (Lang::Ru, Msg::DedupSavedBytes) => "потенциальная экономия",

        // English
        (Lang::En, Msg::SqlUsageHint) => "Usage: poler sql \"<QUERY>\" [ROOT] [--table|--json] [--lang uk|ru|en|zh]",
        (Lang::En, Msg::StatusTitle) => "POLER-DB :: Zero-Copy Index & Span Configuration Status",
        (Lang::En, Msg::DedupTitle) => "POLER-DB :: Non-Destructive Deduplication Plan (DEDUP_PLAN)",
        (Lang::En, Msg::EmptyRows) => "(0 rows)",
        (Lang::En, Msg::ErrorPrefix) => "SQL Error",
        (Lang::En, Msg::StatsRows) => "rows",
        (Lang::En, Msg::StatsUnits) => "units",
        (Lang::En, Msg::StatsRaw) => "raw bytes",
        (Lang::En, Msg::StatsIndex) => "RAM index",
        (Lang::En, Msg::StatsT5db) => ".t5db file",
        (Lang::En, Msg::StatsCache) => "cache",
        (Lang::En, Msg::StatsTime) => "elapsed",
        (Lang::En, Msg::DedupModeNote) => "DRY_RUN mode — zero source files were modified on disk.",
        (Lang::En, Msg::DedupClusters) => "dup clusters",
        (Lang::En, Msg::DedupSavedBytes) => "reclaimable",

        // Chinese Simplified
        (Lang::Zh, Msg::SqlUsageHint) => "用法: poler sql \"<查询>\" [目录] [--table|--json] [--lang uk|ru|en|zh]",
        (Lang::Zh, Msg::StatusTitle) => "POLER-DB :: 零拷贝索引与切片配置状态",
        (Lang::Zh, Msg::DedupTitle) => "POLER-DB :: 无损去重计划 (DEDUP_PLAN)",
        (Lang::Zh, Msg::EmptyRows) => "(0 行)",
        (Lang::Zh, Msg::ErrorPrefix) => "SQL 错误",
        (Lang::Zh, Msg::StatsRows) => "行",
        (Lang::Zh, Msg::StatsUnits) => "地址单元",
        (Lang::Zh, Msg::StatsRaw) => "原始字节",
        (Lang::Zh, Msg::StatsIndex) => "内存索引",
        (Lang::Zh, Msg::StatsT5db) => ".t5db 文件",
        (Lang::Zh, Msg::StatsCache) => "缓存",
        (Lang::Zh, Msg::StatsTime) => "耗时",
        (Lang::Zh, Msg::DedupModeNote) => "DRY_RUN 模式 — 未修改磁盘上的任何源文件。",
        (Lang::Zh, Msg::DedupClusters) => "重复簇",
        (Lang::Zh, Msg::DedupSavedBytes) => "可节省空间",
    }
}

pub fn human_bytes(b: u64) -> String {
    if b >= 1024 * 1024 {
        format!("{:.2} MiB", b as f64 / (1024.0 * 1024.0))
    } else if b >= 1024 {
        format!("{:.1} KiB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

fn cell_to_compact(v: &Value, max_chars: usize) -> String {
    let raw = match v {
        Value::Null => "—".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if n.is_i64() || n.is_u64() {
                    n.to_string()
                } else {
                    format!("{f:.3}")
                }
            } else {
                n.to_string()
            }
        }
        Value::String(s) => s.replace(['\r', '\n', '\t'], " "),
        other => other.to_string(),
    };
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

fn display_width(s: &str) -> usize {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            if (0x4E00..=0x9FFF).contains(&cp) || (0x3400..=0x4DBF).contains(&cp) || (0xFF00..=0xFFEF).contains(&cp) {
                2
            } else {
                1
            }
        })
        .sum()
}

fn pad_cell(s: &str, target_w: usize) -> String {
    let w = display_width(s);
    if w >= target_w {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(target_w - w))
    }
}

/// Отрендерить результат `poler_sql` в аккуратную Unicode-таблицу для человека (TTY).
pub fn render_sql_table(lang: Lang, resp: &Value) -> String {
    if !resp.get("ok").and_then(|x| x.as_bool()).unwrap_or(true) {
        let err = resp.get("error").and_then(|x| x.as_str()).unwrap_or("unknown error");
        return format!("{}: {err}", tr(lang, Msg::ErrorPrefix));
    }

    let mut out = String::new();
    if let Some(plan_md) = resp.get("plan_markdown").and_then(|x| x.as_str()) {
        out.push_str(plan_md.trim_end());
        out.push('\n');
    }

    let cols: Vec<String> = resp
        .get("columns")
        .and_then(|c| c.as_array())
        .map(|a| a.iter().map(|v| cell_to_compact(v, 36)).collect())
        .unwrap_or_default();
    let rows_val = resp.get("rows").and_then(|r| r.as_array()).cloned().unwrap_or_default();

    if !cols.is_empty() {
        let mut widths: Vec<usize> = cols.iter().map(|c| display_width(c)).collect();
        let mut matrix: Vec<Vec<String>> = Vec::with_capacity(rows_val.len());
        for rv in &rows_val {
            let mut line = Vec::with_capacity(cols.len());
            for (ci, _) in cols.iter().enumerate() {
                let txt = rv
                    .as_array()
                    .and_then(|a| a.get(ci))
                    .map(|v| cell_to_compact(v, 52))
                    .unwrap_or_default();
                let w = display_width(&txt);
                if w > widths[ci] {
                    widths[ci] = w.min(52);
                }
                line.push(txt);
            }
            matrix.push(line);
        }

        let border = |left: char, mid: char, right: char| -> String {
            let mut b = String::new();
            b.push(left);
            for (i, w) in widths.iter().enumerate() {
                for _ in 0..(*w + 2) {
                    b.push('─');
                }
                b.push(if i + 1 == widths.len() { right } else { mid });
            }
            b.push('\n');
            b
        };

        out.push_str(&border('┌', '┬', '┐'));
        out.push('│');
        for (i, h) in cols.iter().enumerate() {
            out.push(' ');
            out.push_str(&pad_cell(h, widths[i]));
            out.push_str(" │");
        }
        out.push('\n');
        out.push_str(&border('├', '┼', '┤'));
        if matrix.is_empty() {
            let total_w: usize = widths.iter().sum::<usize>() + widths.len() * 3 - 1;
            out.push_str(&format!("│ {} │\n", pad_cell(tr(lang, Msg::EmptyRows), total_w.saturating_sub(2))));
        } else {
            for r in &matrix {
                out.push('│');
                for (i, cell) in r.iter().enumerate() {
                    out.push(' ');
                    out.push_str(&pad_cell(cell, widths[i]));
                    out.push_str(" │");
                }
                out.push('\n');
            }
        }
        out.push_str(&border('└', '┴', '┘'));
    }

    if let Some(st) = resp.get("stats").and_then(|s| s.as_object()) {
        let mut parts = vec![format!("{} {}", rows_val.len(), tr(lang, Msg::StatsRows))];
        if let Some(u) = st.get("total_units").and_then(|v| v.as_u64()) {
            parts.push(format!("{}: {u}", tr(lang, Msg::StatsUnits)));
        }
        if let Some(raw) = st.get("raw_bytes").and_then(|v| v.as_u64()) {
            parts.push(format!("{}: {}", tr(lang, Msg::StatsRaw), human_bytes(raw)));
        }
        if let Some(idx) = st.get("index_bytes").and_then(|v| v.as_u64()) {
            parts.push(format!("{}: {}", tr(lang, Msg::StatsIndex), human_bytes(idx)));
        }
        if let Some(t5) = st.get("t5db_bytes").and_then(|v| v.as_u64()) {
            if t5 > 0 {
                parts.push(format!("{}: {}", tr(lang, Msg::StatsT5db), human_bytes(t5)));
            }
        }
        if let Some(dc) = st.get("dup_clusters").and_then(|v| v.as_u64()) {
            parts.push(format!("{}: {dc}", tr(lang, Msg::DedupClusters)));
        }
        if let Some(cb) = st.get("clone_bytes_total").and_then(|v| v.as_u64()) {
            parts.push(format!("{}: {}", tr(lang, Msg::DedupSavedBytes), human_bytes(cb)));
        }
        if let Some(cs) = st.get("cache_source").and_then(|v| v.as_str()) {
            parts.push(format!("{}: {cs}", tr(lang, Msg::StatsCache)));
        }
        if let Some(ms) = st.get("elapsed_ms").and_then(|v| v.as_f64()) {
            parts.push(format!("{}: {:.2} ms", tr(lang, Msg::StatsTime), ms));
        }
        out.push_str(&format!("─ {} ─\n", parts.join(" · ")));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn four_languages_and_unicode_table_work() {
        for (tag, expect_err) in [
            ("uk", "Помилка SQL"),
            ("ru", "Ошибка SQL"),
            ("en", "SQL Error"),
            ("zh", "SQL 错误"),
        ] {
            let l = Lang::from_tag(tag).unwrap();
            let err = render_sql_table(l, &json!({"ok": false, "error": "boom"}));
            assert!(err.contains(expect_err), "{tag}: {err}");
        }

        let tbl = render_sql_table(
            Lang::Uk,
            &json!({
                "ok": true,
                "columns": ["unit_id", "rel_path", "line_start"],
                "rows": [[7, "src/lib.rs", 42]],
                "stats": { "elapsed_ms": 1.25, "cache_source": "mmap_t5db" }
            }),
        );
        assert!(tbl.contains("┌") && tbl.contains("unit_id") && tbl.contains("src/lib.rs"));
        assert!(tbl.contains("кеш: mmap_t5db"));
    }
}
