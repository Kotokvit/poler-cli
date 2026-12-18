//! FST-лексикон (`Kotokvit/fst`) + инвертированные булевы постинги (`Kotokvit/roaring-rs`).
//!
//! Дополняет `.t5a` Кристалл Адресов (`poler search`) двумя новыми возможностями:
//! 1. **Нечёткий поиск по словарю (`--fuzzy 1..2`)**: миллисекундный поиск по расстоянию
//!    Левенштейна прямо поверх `fst::Map` (`mmap`/диск), ловит опечатки и словоформы.
//! 2. **Булевы операции (`--boolean`)**: `AND`, `OR`, `NOT` / `-терм` через побитовые
//!    пересечения `RoaringBitmap` с O(1) десериализацией только нужных постингов.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fst::automaton::Levenshtein;
use fst::{IntoStreamer, Map, MapBuilder, Streamer};
use ignore::{WalkBuilder, WalkState};
use roaring::RoaringBitmap;

const LEX_MAGIC: &[u8; 8] = b"T5LEX\x01\x00\x00";
const MAX_TERM_BYTES: usize = 64;

#[derive(Debug, Clone)]
pub struct LexiconQueryMatch {
    pub candidate_files: Vec<PathBuf>,
    pub positive_terms: Vec<String>,
    pub matched_terms: Vec<String>,
    pub excluded_terms: Vec<String>,
    pub is_warm: bool,
    pub total_indexed_files: usize,
}

#[inline]
pub fn sidecar_path(crystal_path: &Path, scope_key: u64) -> PathBuf {
    let dir = crystal_path.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!("address_lexicon_{scope_key:016x}.t5x"))
}

fn tokenize_alnum_lower(text: &str) -> BTreeSet<String> {
    let mut terms = BTreeSet::new();
    for raw in text.split(|c: char| !c.is_alphanumeric()) {
        if raw.chars().count() < 2 || raw.len() > MAX_TERM_BYTES {
            continue;
        }
        terms.insert(raw.to_lowercase());
    }
    terms
}

/// Построение и сериализация `.t5x` (FST-карта + таблица RoaringBitmap).
pub fn build_and_save_lexicon(
    lpath: &Path,
    scope_key: u64,
    snapshot_fp: u64,
    files: &[PathBuf],
    persist: bool,
) -> Result<Vec<u8>, String> {
    // Собираем уникальные термины каждого файла параллельно (BTreeSet на файл → минимум аллокаций).
    let file_terms: Mutex<Vec<(u32, BTreeSet<String>)>> =
        Mutex::new(Vec::with_capacity(files.len()));

    let n_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 16);
    let chunk_size = (files.len() / n_workers).max(1);
    std::thread::scope(|s| {
        for (chunk_idx, chunk) in files.chunks(chunk_size).enumerate() {
            let base_id = (chunk_idx * chunk_size) as u32;
            let file_terms_ref = &file_terms;
            s.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for (i, p) in chunk.iter().enumerate() {
                    let Ok(bytes) = fs::read(p) else { continue };
                    if bytes.is_empty() || bytes[..bytes.len().min(8192)].contains(&0u8) {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&bytes);
                    let set = tokenize_alnum_lower(&text);
                    if !set.is_empty() {
                        local.push((base_id + i as u32, set));
                    }
                }
                if !local.is_empty() {
                    if let Ok(mut g) = file_terms_ref.lock() {
                        g.extend(local);
                    }
                }
            });
        }
    });

    let mut inverted: BTreeMap<String, RoaringBitmap> = BTreeMap::new();
    for (fid, tset) in file_terms.into_inner().unwrap_or_default() {
        for term in tset {
            inverted.entry(term).or_default().insert(fid);
        }
    }

    let mut fst_builder = MapBuilder::memory();
    let mut postings_blobs: Vec<Vec<u8>> = Vec::with_capacity(inverted.len());
    for (idx, (term, bm)) in inverted.iter().enumerate() {
        fst_builder
            .insert(term.as_bytes(), idx as u64)
            .map_err(|e| format!("fst insert error: {e}"))?;
        let mut blob = Vec::new();
        bm.serialize_into(&mut blob)
            .map_err(|e| format!("roaring serialize error: {e}"))?;
        postings_blobs.push(blob);
    }
    let fst_bytes = fst_builder
        .into_inner()
        .map_err(|e| format!("fst finish error: {e}"))?;

    let mut out = Vec::with_capacity(32 + files.len() * 64 + fst_bytes.len() + postings_blobs.len() * 16);
    out.extend_from_slice(LEX_MAGIC);
    out.extend_from_slice(&scope_key.to_le_bytes());
    out.extend_from_slice(&snapshot_fp.to_le_bytes());
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    out.extend_from_slice(&(fst_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(postings_blobs.len() as u32).to_le_bytes());

    for p in files {
        let s = p.to_string_lossy();
        let b = s.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&fst_bytes);

    // Таблица [offset: u64, len: u32] для O(1) чтения конкретного постинга без разбора остальных.
    let mut cur_off: u64 = 0;
    for blob in &postings_blobs {
        out.extend_from_slice(&cur_off.to_le_bytes());
        out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        cur_off += blob.len() as u64;
    }
    for blob in postings_blobs {
        out.extend_from_slice(&blob);
    }

    if persist {
        if let Some(parent) = lpath.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = lpath.with_extension("t5x.tmp");
        if let Ok(f) = File::create(&tmp) {
            let mut bw = BufWriter::new(f);
            if bw.write_all(&out).is_ok() && bw.flush().is_ok() {
                let _ = fs::rename(&tmp, lpath);
            }
        }
    }

    Ok(out)
}

/// Сбор списка файлов области с теми же фильтрами `.gitignore`/junk/binary, что и в харвестере.
pub fn collect_scope_files(
    roots: &[PathBuf],
    include_hidden: bool,
    no_ignore: bool,
    junk_dirs: &[&str],
    binary_ext: &[&str],
) -> Vec<PathBuf> {
    let mut builder = WalkBuilder::new(&roots[0]);
    for r in &roots[1..] {
        builder.add(r);
    }
    let junk: Vec<String> = junk_dirs.iter().map(|s| (*s).to_string()).collect();
    let bin_ext: Vec<String> = binary_ext.iter().map(|s| (*s).to_string()).collect();
    builder
        .hidden(!include_hidden)
        .git_ignore(!no_ignore)
        .git_global(!no_ignore)
        .git_exclude(!no_ignore)
        .ignore(!no_ignore)
        .parents(!no_ignore)
        .require_git(false)
        .threads(8)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            let Some(ft) = e.file_type() else { return true };
            if ft.is_dir() && !no_ignore {
                let name = e.file_name().to_string_lossy();
                if junk.iter().any(|d| name.eq_ignore_ascii_case(d)) {
                    return false;
                }
            }
            if ft.is_file() {
                if let Some(ext) = e.path().extension().and_then(|s| s.to_str()) {
                    let ext = ext.to_ascii_lowercase();
                    return !bin_ext.iter().any(|x| x == &ext);
                }
            }
            true
        });

    let out: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    builder.build_parallel().run(|| {
        Box::new(|entry| {
            if let Ok(e) = entry {
                if e.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
                    if let Ok(mut g) = out.lock() {
                        g.push(e.into_path());
                    }
                }
            }
            WalkState::Continue
        })
    });
    let mut files = out.into_inner().unwrap_or_default();
    files.sort();
    files
}

fn try_load_lexicon_bytes(lpath: &Path, scope_key: u64, snapshot_fp: u64) -> Option<Vec<u8>> {
    let mut f = File::open(lpath).ok()?;
    let mut hdr = [0u8; 36];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..8] != LEX_MAGIC {
        return None;
    }
    let saved_scope = u64::from_le_bytes(hdr[8..16].try_into().ok()?);
    let saved_fp = u64::from_le_bytes(hdr[16..24].try_into().ok()?);
    if saved_scope != scope_key || saved_fp != snapshot_fp {
        return None;
    }
    let mut buf = Vec::new();
    let _ = f.take(1024 * 1024 * 512).read_to_end(&mut buf).ok()?;
    let mut full = Vec::with_capacity(36 + buf.len());
    full.extend_from_slice(&hdr);
    full.extend_from_slice(&buf);
    Some(full)
}

struct ParsedLexicon<'a> {
    files: Vec<PathBuf>,
    fst_map: Map<&'a [u8]>,
    offsets_table: &'a [u8],
    blobs: &'a [u8],
    num_terms: usize,
}

fn parse_lexicon_blob(data: &[u8]) -> Result<ParsedLexicon<'_>, String> {
    if data.len() < 36 || &data[0..8] != LEX_MAGIC {
        return Err("невалидный заголовок T5LEX".into());
    }
    let num_files = u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize;
    let fst_len = u32::from_le_bytes(data[28..32].try_into().unwrap()) as usize;
    let num_terms = u32::from_le_bytes(data[32..36].try_into().unwrap()) as usize;

    let mut pos = 36usize;
    let mut files = Vec::with_capacity(num_files);
    for _ in 0..num_files {
        if pos + 4 > data.len() {
            return Err("повреждён список файлов T5LEX".into());
        }
        let plen = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + plen > data.len() {
            return Err("повреждён путь T5LEX".into());
        }
        let s = std::str::from_utf8(&data[pos..pos + plen])
            .map_err(|_| "невалидный UTF-8 пути в T5LEX")?;
        files.push(PathBuf::from(s));
        pos += plen;
    }
    if pos + fst_len > data.len() {
        return Err("повреждён блок FST в T5LEX".into());
    }
    let fst_slice = &data[pos..pos + fst_len];
    let fst_map = Map::new(fst_slice).map_err(|e| format!("FST open error: {e}"))?;
    pos += fst_len;

    let tbl_bytes = num_terms.checked_mul(12).ok_or("переполнение таблицы T5LEX")?;
    if pos + tbl_bytes > data.len() {
        return Err("повреждена таблица постингов T5LEX".into());
    }
    let offsets_table = &data[pos..pos + tbl_bytes];
    let blobs = &data[pos + tbl_bytes..];
    Ok(ParsedLexicon {
        files,
        fst_map,
        offsets_table,
        blobs,
        num_terms,
    })
}

impl<'a> ParsedLexicon<'a> {
    fn bitmap_for_id(&self, term_id: u64) -> Option<RoaringBitmap> {
        let idx = term_id as usize;
        if idx >= self.num_terms {
            return None;
        }
        let row = &self.offsets_table[idx * 12..idx * 12 + 12];
        let off = u64::from_le_bytes(row[0..8].try_into().ok()?) as usize;
        let len = u32::from_le_bytes(row[8..12].try_into().ok()?) as usize;
        let slice = self.blobs.get(off..off + len)?;
        RoaringBitmap::deserialize_from(slice).ok()
    }

    fn bitmap_for_term_with_fuzzy(
        &self,
        term: &str,
        fuzzy_dist: u8,
        matched_out: &mut BTreeSet<String>,
    ) -> RoaringBitmap {
        let q = term.to_lowercase();
        let mut bm = RoaringBitmap::new();
        if let Some(tid) = self.fst_map.get(q.as_bytes()) {
            if let Some(b) = self.bitmap_for_id(tid) {
                bm |= b;
            }
            matched_out.insert(q.clone());
        }
        if fuzzy_dist == 0 {
            return bm;
        }
        // Нечёткий поиск через Levenshtein-автомат fst!
        if let Ok(aut) = Levenshtein::new_with_limit(&q, fuzzy_dist as u32, 20_000) {
            let mut stream = self.fst_map.search(&aut).into_stream();
            let mut count = 0usize;
            while let Some((k, tid)) = stream.next() {
                if let Ok(s) = std::str::from_utf8(k) {
                    matched_out.insert(s.to_string());
                }
                if let Some(b) = self.bitmap_for_id(tid) {
                    bm |= b;
                }
                count += 1;
                if count >= 64 {
                    break;
                }
            }
        }
        bm
    }
}

#[derive(Debug, Clone)]
enum BoolToken {
    And,
    Or,
    Not,
    Term(String, bool), // (term, negated)
}

fn parse_boolean_tokens(query: &str) -> Vec<BoolToken> {
    let mut out = Vec::new();
    for tok in query.split_whitespace() {
        let up = tok.to_ascii_uppercase();
        if up == "AND" || tok == "&&" {
            out.push(BoolToken::And);
        } else if up == "OR" || tok == "||" {
            out.push(BoolToken::Or);
        } else if up == "NOT" || tok == "!" {
            out.push(BoolToken::Not);
        } else if let Some(rest) = tok.strip_prefix('-') {
            let clean = rest.trim_matches(|c: char| !c.is_alphanumeric());
            if !clean.is_empty() {
                out.push(BoolToken::Term(clean.to_string(), true));
            }
        } else {
            let clean = tok
                .trim_start_matches('+')
                .trim_matches(|c: char| !c.is_alphanumeric());
            if !clean.is_empty() {
                out.push(BoolToken::Term(clean.to_string(), false));
            }
        }
    }
    out
}

/// Поиск по FST+Roaring сайдкару (создаёт/обновляет `.t5x` при промахе кэша).
pub fn query_lexicon(
    lpath: &Path,
    scope_key: u64,
    snapshot_fp: u64,
    roots: &[PathBuf],
    include_hidden: bool,
    no_ignore: bool,
    no_cache: bool,
    junk_dirs: &[&str],
    binary_ext: &[&str],
    query: &str,
    fuzzy_dist: u8,
    boolean_mode: bool,
) -> Result<LexiconQueryMatch, String> {
    let (blob, is_warm) = if !no_cache {
        if let Some(cached) = try_load_lexicon_bytes(lpath, scope_key, snapshot_fp) {
            (cached, true)
        } else {
            let files = collect_scope_files(roots, include_hidden, no_ignore, junk_dirs, binary_ext);
            let built = build_and_save_lexicon(lpath, scope_key, snapshot_fp, &files, true)?;
            (built, false)
        }
    } else {
        let files = collect_scope_files(roots, include_hidden, no_ignore, junk_dirs, binary_ext);
        let built = build_and_save_lexicon(lpath, scope_key, snapshot_fp, &files, false)?;
        (built, false)
    };

    let lex = parse_lexicon_blob(&blob)?;
    let total_indexed_files = lex.files.len();
    let mut matched_set = BTreeSet::new();
    let mut excluded_terms = Vec::new();
    let mut positive_raw = Vec::new();

    let result_bm = if boolean_mode {
        // ДНФ-вычислитель над RoaringBitmap: OR делит клаузы, внутри клаузы неявный/явный AND и NOT.
        let tokens = parse_boolean_tokens(query);
        let mut clauses: Vec<Option<RoaringBitmap>> = Vec::new();
        let mut cur_bm: Option<RoaringBitmap> = None;
        let mut next_neg = false;
        for tok in tokens {
            match tok {
                BoolToken::Or => {
                    clauses.push(cur_bm.take());
                    next_neg = false;
                }
                BoolToken::And => {
                    next_neg = false;
                }
                BoolToken::Not => {
                    next_neg = true;
                }
                BoolToken::Term(term, prefix_neg) => {
                    let is_neg = next_neg || prefix_neg;
                    next_neg = false;
                    if is_neg {
                        excluded_terms.push(term.clone());
                        let mut dummy = BTreeSet::new();
                        let exc = lex.bitmap_for_term_with_fuzzy(&term, 0, &mut dummy);
                        if let Some(ref mut b) = cur_bm {
                            *b -= &exc;
                        } else {
                            let mut all = RoaringBitmap::new();
                            all.insert_range(0..(lex.files.len() as u32));
                            all -= &exc;
                            cur_bm = Some(all);
                        }
                    } else {
                        positive_raw.push(term.clone());
                        let term_bm =
                            lex.bitmap_for_term_with_fuzzy(&term, fuzzy_dist, &mut matched_set);
                        cur_bm = Some(match cur_bm {
                            Some(b) => b & term_bm,
                            None => term_bm,
                        });
                    }
                }
            }
        }
        clauses.push(cur_bm);
        let mut union_bm = RoaringBitmap::new();
        for c in clauses.into_iter().flatten() {
            union_bm |= c;
        }
        union_bm
    } else {
        // Нечёткий режим: разбиваем фразу на слова и берём пересечение файлов,
        // где встречаются нечётко-расширенные варианты (или объединение для одиночного слова).
        let words: Vec<String> = tokenize_alnum_lower(query).into_iter().collect();
        if words.is_empty() {
            return Err("пустой запрос для FST-лексикона".into());
        }
        let mut combined: Option<RoaringBitmap> = None;
        for w in &words {
            positive_raw.push(w.clone());
            let term_bm = lex.bitmap_for_term_with_fuzzy(w, fuzzy_dist, &mut matched_set);
            combined = Some(match combined {
                Some(prev) => prev & term_bm,
                None => term_bm,
            });
        }
        combined.unwrap_or_default()
    };

    let candidate_files: Vec<PathBuf> = result_bm
        .iter()
        .filter_map(|fid| lex.files.get(fid as usize).cloned())
        .collect();
    let matched_terms: Vec<String> = matched_set.into_iter().collect();

    Ok(LexiconQueryMatch {
        candidate_files,
        positive_terms: positive_raw,
        matched_terms,
        excluded_terms,
        is_warm,
        total_indexed_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fst_fuzzy_and_roaring_boolean_work_end_to_end() {
        let dir = std::env::temp_dir().join(format!("poler_lex_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let f1 = dir.join("spec.md");
        let f2 = dir.join("draft.md");
        let f3 = dir.join("index.md");
        fs::write(&f1, "Криптография и Буфер держат Кристалл без потерь.").unwrap();
        fs::write(&f2, "Черновик: Буфер и Кристалл — удалить потом.").unwrap();
        fs::write(&f3, "Только Кристалл, без остальных ключей.").unwrap();

        let lpath = dir.join("test.t5x");
        // 1) Нечёткий поиск с опечаткой «криптографея» (1 замена и->е) при fuzzy=1
        let m1 = query_lexicon(
            &lpath,
            42,
            100,
            std::slice::from_ref(&dir),
            false,
            false,
            false,
            &[],
            &[],
            "криптографея",
            1,
            false,
        )
        .unwrap();
        assert!(!m1.is_warm);
        assert_eq!(m1.candidate_files, vec![f1.clone()]);
        assert!(m1.matched_terms.iter().any(|t| t == "криптография"));

        // 2) Повторный запрос: тёплый кэш .t5x + булева связка «Буфер AND Кристалл -черновик»
        let m2 = query_lexicon(
            &lpath,
            42,
            100,
            std::slice::from_ref(&dir),
            false,
            false,
            false,
            &[],
            &[],
            "Буфер AND Кристалл -черновик",
            0,
            true,
        )
        .unwrap();
        assert!(m2.is_warm, "второй запрос обязан прийти из тёплого .t5x");
        assert_eq!(m2.candidate_files, vec![f1.clone()], "draft.md отсечён через -черновик");

        let _ = fs::remove_dir_all(&dir);
    }
}
