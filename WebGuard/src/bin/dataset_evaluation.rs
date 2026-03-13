//! Dataset Evaluation Harness for WebGuard
//!
//! Runs WebGuard's analysis pipeline against all log datasets in `datasets/logs/`,
//! producing per-dataset reports, a comparison CSV, and a unified summary report.
//!
//! Features:
//! - Auto-discovers datasets and maps them to the correct LogFormat
//! - Runs cold-pass (fresh PSI) and warm-pass (learned PSI) for learning comparison
//! - Cross-references Suricata alerts with WebGuard threat scores
//! - Outputs: per-dataset JSON reports, comparison CSV, summary markdown

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::Utc;

use webguard::runtime_config::{LogFormat, AuditConfig, ReportFormat};
use webguard::log_parser::{LogParser, ParsedLogEntry, ParseError};
use webguard::semantic_normalizer::SemanticNormalizer;
use webguard::structural_normalizer::StructuralNormalizer;
use webguard::embedding_learner::EmbeddingLearner;
use webguard::memory_engine::psi_index::{PsiIndex, PsiEntry};
use webguard::mesh_cognition::{HostMeshCognition, WebServiceType};

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum DatasetCategory {
    HttpAccess,
    HttpError,
    NetworkIds,
    SystemLog,
    AuditLog,
}

impl std::fmt::Display for DatasetCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DatasetCategory::HttpAccess => write!(f, "HTTP Access"),
            DatasetCategory::HttpError => write!(f, "HTTP Error"),
            DatasetCategory::NetworkIds => write!(f, "Network IDS"),
            DatasetCategory::SystemLog => write!(f, "System Log"),
            DatasetCategory::AuditLog => write!(f, "Audit Log"),
        }
    }
}

#[derive(Debug, Clone)]
struct DatasetSpec {
    name: String,
    paths: Vec<PathBuf>,
    format: LogFormat,
    category: DatasetCategory,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Classification {
    Benign,
    Suspicious,
    LikelyThreat,
    ConfirmedThreat,
    Unknown,
}

impl Classification {
    fn from_score(score: f32, confidence: f32) -> Self {
        if confidence < 0.3 {
            Classification::Unknown
        } else if score < 0.3 {
            Classification::Benign
        } else if score < 0.5 {
            Classification::Suspicious
        } else if score < 0.7 {
            Classification::LikelyThreat
        } else {
            Classification::ConfirmedThreat
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Classification::Benign => "Benign",
            Classification::Suspicious => "Suspicious",
            Classification::LikelyThreat => "LikelyThreat",
            Classification::ConfirmedThreat => "ConfirmedThreat",
            Classification::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Default)]
struct DatasetMetrics {
    name: String,
    category: String,
    // Parse quality
    total_lines: usize,
    parsed_lines: usize,
    skipped_lines: usize,
    failed_lines: usize,
    parse_rate: f32,
    // Timing
    total_duration_ms: f64,
    throughput_lines_per_sec: f64,
    // Classification distribution
    benign_count: usize,
    suspicious_count: usize,
    likely_threat_count: usize,
    confirmed_threat_count: usize,
    unknown_count: usize,
    // Score statistics
    mean_threat_score: f32,
    median_threat_score: f32,
    p95_threat_score: f32,
    max_threat_score: f32,
    // Findings
    unique_ips: usize,
    unique_paths: usize,
    attack_patterns: Vec<(String, usize)>,
    top_threats: Vec<(String, f32)>,
}

struct EntryResult {
    threat_score: f32,
    confidence: f32,
    classification: Classification,
    ip: String,
    uri: String,
    indicators: Vec<String>,
}

// ---------------------------------------------------------------------------
// Dataset discovery
// ---------------------------------------------------------------------------

fn discover_datasets(base_dir: &Path) -> Vec<DatasetSpec> {
    let mut datasets: Vec<DatasetSpec> = Vec::new();

    // Apache2 access logs (cloud, mail, proxy, generic)
    let apache2_dir = base_dir.join("apache2");
    if apache2_dir.exists() {
        // Cloud access logs
        let cloud_access = collect_files(&apache2_dir, "cloud.price.fox.org-access.log");
        if !cloud_access.is_empty() {
            datasets.push(DatasetSpec {
                name: "apache2_cloud_access".to_string(),
                paths: cloud_access,
                format: LogFormat::ApacheCombined,
                category: DatasetCategory::HttpAccess,
            });
        }

        // Mail access logs
        let mail_access = collect_files(&apache2_dir, "mail.price.fox.org-access.log");
        if !mail_access.is_empty() {
            datasets.push(DatasetSpec {
                name: "apache2_mail_access".to_string(),
                paths: mail_access,
                format: LogFormat::ApacheCombined,
                category: DatasetCategory::HttpAccess,
            });
        }

        // Proxy access logs
        let proxy_access = collect_files(&apache2_dir, "proxy-access.log");
        if !proxy_access.is_empty() {
            datasets.push(DatasetSpec {
                name: "apache2_proxy_access".to_string(),
                paths: proxy_access,
                format: LogFormat::ApacheCombined,
                category: DatasetCategory::HttpAccess,
            });
        }

        // Generic access log
        let access = apache2_dir.join("access.log");
        if access.exists() && file_size(&access) > 0 {
            datasets.push(DatasetSpec {
                name: "apache2_access".to_string(),
                paths: vec![access],
                format: LogFormat::ApacheCombined,
                category: DatasetCategory::HttpAccess,
            });
        }

        // Other vhosts access log
        let other = apache2_dir.join("other_vhosts_access.log");
        if other.exists() && file_size(&other) > 0 {
            datasets.push(DatasetSpec {
                name: "apache2_other_vhosts".to_string(),
                paths: vec![other],
                format: LogFormat::ApacheCombined,
                category: DatasetCategory::HttpAccess,
            });
        }

        // Error logs (all)
        let error_logs = collect_files(&apache2_dir, "error.log");
        if !error_logs.is_empty() {
            datasets.push(DatasetSpec {
                name: "apache2_error".to_string(),
                paths: error_logs,
                format: LogFormat::ApacheError,
                category: DatasetCategory::HttpError,
            });
        }

        // Proxy error logs
        let proxy_error = collect_files(&apache2_dir, "proxy-error.log");
        if !proxy_error.is_empty() {
            datasets.push(DatasetSpec {
                name: "apache2_proxy_error".to_string(),
                paths: proxy_error,
                format: LogFormat::ApacheError,
                category: DatasetCategory::HttpError,
            });
        }

        // Vhost-specific error logs
        let cloud_error = apache2_dir.join("cloud.price.fox.org-error.log");
        if cloud_error.exists() && file_size(&cloud_error) > 0 {
            datasets.push(DatasetSpec {
                name: "apache2_cloud_error".to_string(),
                paths: vec![cloud_error],
                format: LogFormat::ApacheError,
                category: DatasetCategory::HttpError,
            });
        }
        let mail_error = apache2_dir.join("mail.price.fox.org-error.log");
        if mail_error.exists() && file_size(&mail_error) > 0 {
            datasets.push(DatasetSpec {
                name: "apache2_mail_error".to_string(),
                paths: vec![mail_error],
                format: LogFormat::ApacheError,
                category: DatasetCategory::HttpError,
            });
        }
    }

    // Suricata
    let suricata_dir = base_dir.join("suricata");
    if suricata_dir.exists() {
        let eve = suricata_dir.join("eve.json");
        if eve.exists() && file_size(&eve) > 0 {
            datasets.push(DatasetSpec {
                name: "suricata_eve".to_string(),
                paths: vec![eve],
                format: LogFormat::SuricataEve,
                category: DatasetCategory::NetworkIds,
            });
        }

        let fast = suricata_dir.join("fast.log");
        if fast.exists() && file_size(&fast) > 0 {
            datasets.push(DatasetSpec {
                name: "suricata_fast".to_string(),
                paths: vec![fast],
                format: LogFormat::SuricataFast,
                category: DatasetCategory::NetworkIds,
            });
        }
    }

    // Auth logs
    let auth_logs = collect_files(base_dir, "auth.log");
    if !auth_logs.is_empty() {
        datasets.push(DatasetSpec {
            name: "auth".to_string(),
            paths: auth_logs,
            format: LogFormat::Syslog,
            category: DatasetCategory::SystemLog,
        });
    }

    // Syslog
    let syslog_logs = collect_files(base_dir, "syslog");
    if !syslog_logs.is_empty() {
        datasets.push(DatasetSpec {
            name: "syslog".to_string(),
            paths: syslog_logs,
            format: LogFormat::Syslog,
            category: DatasetCategory::SystemLog,
        });
    }

    // Audit log
    let audit_dir = base_dir.join("audit");
    if audit_dir.exists() {
        let audit = audit_dir.join("audit.log");
        if audit.exists() && file_size(&audit) > 0 {
            datasets.push(DatasetSpec {
                name: "linux_audit".to_string(),
                paths: vec![audit],
                format: LogFormat::LinuxAudit,
                category: DatasetCategory::AuditLog,
            });
        }
    }

    datasets
}

fn collect_files(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(prefix) && file_size(&entry.path()) > 0 {
                // Skip binary files
                if name.ends_with(".journal") || name.ends_with(".pcap")
                    || name.contains("log.pcap") {
                    continue;
                }
                files.push(entry.path());
            }
        }
    }
    files.sort();
    files
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Analysis engine (lightweight, for the eval binary)
// ---------------------------------------------------------------------------

struct EvalEngine {
    normalizer: SemanticNormalizer,
    structural_normalizer: StructuralNormalizer,
    embedding_learner: EmbeddingLearner,
    psi: Arc<Mutex<PsiIndex>>,
}

impl EvalEngine {
    fn new(psi: Arc<Mutex<PsiIndex>>) -> Self {
        Self {
            normalizer: SemanticNormalizer::new(),
            structural_normalizer: StructuralNormalizer::new(),
            embedding_learner: EmbeddingLearner::new(),
            psi,
        }
    }

    fn analyze(&self, entry: &ParsedLogEntry) -> EntryResult {
        let request_str = entry.to_analysis_string();

        let normalized = self.normalizer.normalize(request_str.as_bytes());
        let normalized_str = String::from_utf8_lossy(&normalized);
        let structurally_cleaned = self.structural_normalizer.normalize(&normalized_str);

        let embedding = self.embedding_learner.embed(&structurally_cleaned);
        let threat_score = self.embedding_learner.threat_score(&embedding);

        let psi_results = if let Ok(psi) = self.psi.try_lock() {
            let mut arr = [0.0f32; 32];
            for i in 0..embedding.len().min(32) {
                arr[i] = embedding[i];
            }
            psi.search(&arr, 3)
                .iter()
                .map(|(e, s)| (e.valence, *s))
                .collect::<Vec<_>>()
        } else {
            vec![]
        };

        let confidence = if psi_results.is_empty() {
            0.3
        } else {
            let max_sim = psi_results.iter().map(|(_, s)| *s).fold(0.0f32, |a, b| a.max(b));
            (max_sim * 0.7 + 0.3).min(1.0)
        };

        let classification = Classification::from_score(threat_score, confidence);

        let mut indicators = Vec::new();
        if request_str.contains("'") || request_str.contains("\"") {
            indicators.push("Quote chars".to_string());
        }
        if request_str.contains("..") {
            indicators.push("Path traversal".to_string());
        }
        if request_str.contains("<") || request_str.contains(">") {
            indicators.push("HTML/script tags".to_string());
        }
        let lower = request_str.to_lowercase();
        if lower.contains("select") && lower.contains("from") {
            indicators.push("SQL keywords".to_string());
        }

        EntryResult {
            threat_score,
            confidence,
            classification,
            ip: entry.remote_addr.clone(),
            uri: entry.uri.clone(),
            indicators,
        }
    }

    fn learn_results(&self, results: &[(ParsedLogEntry, EntryResult)]) -> (usize, usize) {
        let mut threats_learned = 0;
        let mut benign_learned = 0;

        let normalizer = SemanticNormalizer::new();
        let structural = StructuralNormalizer::new();
        let learner = EmbeddingLearner::new();

        for (entry, result) in results {
            if result.confidence < 0.6 {
                continue;
            }

            let request_str = entry.to_analysis_string();
            let normalized = normalizer.normalize(request_str.as_bytes());
            let normalized_str = String::from_utf8_lossy(&normalized);
            let cleaned = structural.normalize(&normalized_str);
            let embedding = learner.embed(&cleaned);

            let mut arr = [0.0f32; 32];
            for i in 0..embedding.len().min(32) {
                arr[i] = embedding[i];
            }

            match result.classification {
                Classification::ConfirmedThreat | Classification::LikelyThreat => {
                    if let Ok(mut psi) = self.psi.lock() {
                        let e = PsiEntry {
                            id: format!("eval_threat_{}", threats_learned),
                            vec: arr,
                            valence: result.threat_score.max(0.7),
                            uses: 1,
                            tags: vec!["eval".to_string(), entry.uri.clone()],
                            last_activation: Utc::now().timestamp() as f64,
                            cumulative_reward: result.threat_score,
                        };
                        psi.one_shot_learn(e, result.threat_score);
                        threats_learned += 1;
                    }
                }
                Classification::Benign => {
                    if let Ok(mut psi) = self.psi.lock() {
                        let e = PsiEntry {
                            id: format!("eval_benign_{}", benign_learned),
                            vec: arr,
                            valence: 0.1,
                            uses: 1,
                            tags: vec!["eval".to_string(), "benign".to_string()],
                            last_activation: Utc::now().timestamp() as f64,
                            cumulative_reward: -0.1,
                        };
                        psi.one_shot_learn(e, -0.1);
                        benign_learned += 1;
                    }
                }
                _ => {}
            }
        }

        (threats_learned, benign_learned)
    }
}

// ---------------------------------------------------------------------------
// Per-dataset evaluation
// ---------------------------------------------------------------------------

fn evaluate_dataset(spec: &DatasetSpec, psi: Arc<Mutex<PsiIndex>>) -> DatasetMetrics {
    let parser = LogParser::new(spec.format.clone());
    let engine = EvalEngine::new(psi);

    let start = Instant::now();
    let mut parsed = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    let mut total_lines = 0usize;

    let mut results: Vec<(ParsedLogEntry, EntryResult)> = Vec::new();
    let mut scores: Vec<f32> = Vec::new();
    let mut ips = std::collections::HashSet::new();
    let mut paths = std::collections::HashSet::new();
    let mut pattern_counts: HashMap<String, usize> = HashMap::new();

    for path in &spec.paths {
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("  Warning: cannot open {:?}: {}", path, e);
                continue;
            }
        };
        let reader = BufReader::new(file);

        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => { failed += 1; continue; }
            };
            total_lines += 1;

            match parser.parse_line(&line) {
                Ok(entry) => {
                    parsed += 1;
                    let result = engine.analyze(&entry);
                    scores.push(result.threat_score);
                    ips.insert(result.ip.clone());
                    paths.insert(result.uri.clone());

                    for ind in &result.indicators {
                        *pattern_counts.entry(ind.clone()).or_insert(0) += 1;
                    }

                    results.push((entry, result));
                }
                Err(ParseError::SkippedEvent) => { skipped += 1; }
                Err(ParseError::EmptyLine) => {}
                Err(_) => { failed += 1; }
            }
        }
    }

    let duration = start.elapsed();
    let duration_ms = duration.as_secs_f64() * 1000.0;

    // Classification counts
    let mut benign = 0; let mut suspicious = 0;
    let mut likely = 0; let mut confirmed = 0; let mut unknown = 0;

    for (_, r) in &results {
        match r.classification {
            Classification::Benign => benign += 1,
            Classification::Suspicious => suspicious += 1,
            Classification::LikelyThreat => likely += 1,
            Classification::ConfirmedThreat => confirmed += 1,
            Classification::Unknown => unknown += 1,
        }
    }

    // Score statistics
    scores.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mean = if scores.is_empty() { 0.0 } else {
        scores.iter().sum::<f32>() / scores.len() as f32
    };
    let median = if scores.is_empty() { 0.0 } else {
        scores[scores.len() / 2]
    };
    let p95 = if scores.is_empty() { 0.0 } else {
        scores[(scores.len() as f64 * 0.95) as usize]
    };
    let max = scores.last().copied().unwrap_or(0.0);

    // Top patterns
    let mut attack_patterns: Vec<(String, usize)> = pattern_counts.into_iter().collect();
    attack_patterns.sort_by(|a, b| b.1.cmp(&a.1));
    attack_patterns.truncate(10);

    // Top threats
    let mut top_threats: Vec<(String, f32)> = results.iter()
        .filter(|(_, r)| r.classification == Classification::ConfirmedThreat
            || r.classification == Classification::LikelyThreat)
        .map(|(e, r)| (e.uri.clone(), r.threat_score))
        .collect();
    top_threats.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    top_threats.truncate(10);

    let parse_rate = if total_lines > 0 {
        (parsed as f32 + skipped as f32) / total_lines as f32
    } else {
        0.0
    };

    let throughput = if duration_ms > 0.0 {
        parsed as f64 / (duration_ms / 1000.0)
    } else {
        0.0
    };

    DatasetMetrics {
        name: spec.name.clone(),
        category: format!("{}", spec.category),
        total_lines,
        parsed_lines: parsed,
        skipped_lines: skipped,
        failed_lines: failed,
        parse_rate,
        total_duration_ms: duration_ms,
        throughput_lines_per_sec: throughput,
        benign_count: benign,
        suspicious_count: suspicious,
        likely_threat_count: likely,
        confirmed_threat_count: confirmed,
        unknown_count: unknown,
        mean_threat_score: mean,
        median_threat_score: median,
        p95_threat_score: p95,
        max_threat_score: max,
        unique_ips: ips.len(),
        unique_paths: paths.len(),
        attack_patterns,
        top_threats,
    }
}

// ---------------------------------------------------------------------------
// Two-pass comparison
// ---------------------------------------------------------------------------

struct PassComparison {
    dataset: String,
    cold_mean: f32,
    warm_mean: f32,
    cold_confirmed: usize,
    warm_confirmed: usize,
    cold_unknown: usize,
    warm_unknown: usize,
    threats_learned: usize,
    benign_learned: usize,
}

fn run_two_pass(spec: &DatasetSpec) -> PassComparison {
    // Cold pass: fresh PSI
    let mesh_cold = HostMeshCognition::new(0.6, 0.3, 0.5);
    let psi_cold = mesh_cold.get_shared_psi();
    let cold = evaluate_dataset(spec, psi_cold.clone());

    // Learn from cold pass
    let parser = LogParser::new(spec.format.clone());
    let engine = EvalEngine::new(psi_cold.clone());
    let mut learn_results: Vec<(ParsedLogEntry, EntryResult)> = Vec::new();

    for path in &spec.paths {
        if let Ok(file) = File::open(path) {
            let reader = BufReader::new(file);
            for line in reader.lines().flatten() {
                if let Ok(entry) = parser.parse_line(&line) {
                    let result = engine.analyze(&entry);
                    learn_results.push((entry, result));
                }
            }
        }
    }

    let (threats_learned, benign_learned) = engine.learn_results(&learn_results);

    // Warm pass: same PSI with learning
    let warm = evaluate_dataset(spec, psi_cold);

    PassComparison {
        dataset: spec.name.clone(),
        cold_mean: cold.mean_threat_score,
        warm_mean: warm.mean_threat_score,
        cold_confirmed: cold.confirmed_threat_count,
        warm_confirmed: warm.confirmed_threat_count,
        cold_unknown: cold.unknown_count,
        warm_unknown: warm.unknown_count,
        threats_learned,
        benign_learned,
    }
}

// ---------------------------------------------------------------------------
// Suricata cross-reference
// ---------------------------------------------------------------------------

struct SuricataAgreement {
    total_alerts: usize,
    webguard_agree: usize,   // Both flag as threat
    webguard_missed: usize,  // Suricata flags, WebGuard doesn't
    webguard_extra: usize,   // WebGuard flags, Suricata doesn't
    agreement_rate: f32,
}

fn suricata_cross_reference(base_dir: &Path) -> Option<SuricataAgreement> {
    let eve_path = base_dir.join("suricata/eve.json");
    if !eve_path.exists() { return None; }

    let file = File::open(&eve_path).ok()?;
    let reader = BufReader::new(file);
    let parser = LogParser::new(LogFormat::SuricataEve);

    let mesh = HostMeshCognition::new(0.6, 0.3, 0.5);
    let psi = mesh.get_shared_psi();
    let engine = EvalEngine::new(psi);

    let mut total_alerts = 0;
    let mut agree = 0;
    let mut missed = 0;
    let mut extra = 0;

    for line in reader.lines().flatten() {
        match parser.parse_line(&line) {
            Ok(entry) => {
                let result = engine.analyze(&entry);
                let is_suricata_alert = entry.extra_fields.get("event_type")
                    .map(|t| t == "alert").unwrap_or(false);
                let is_webguard_threat = result.threat_score >= 0.5;

                if is_suricata_alert {
                    total_alerts += 1;
                    if is_webguard_threat {
                        agree += 1;
                    } else {
                        missed += 1;
                    }
                } else if is_webguard_threat {
                    extra += 1;
                }
            }
            Err(ParseError::SkippedEvent) => {}
            Err(_) => {}
        }
    }

    let agreement_rate = if total_alerts > 0 {
        agree as f32 / total_alerts as f32
    } else {
        0.0
    };

    Some(SuricataAgreement {
        total_alerts,
        webguard_agree: agree,
        webguard_missed: missed,
        webguard_extra: extra,
        agreement_rate,
    })
}

// ---------------------------------------------------------------------------
// Output generation
// ---------------------------------------------------------------------------

fn write_comparison_csv(path: &Path, metrics: &[DatasetMetrics]) -> std::io::Result<()> {
    let mut f = File::create(path)?;
    writeln!(f, "dataset,category,total_lines,parsed_lines,skipped_lines,failed_lines,\
        parse_rate,duration_ms,throughput_lps,benign,suspicious,likely_threat,confirmed_threat,\
        unknown,mean_score,median_score,p95_score,max_score,unique_ips,unique_paths")?;

    for m in metrics {
        writeln!(f, "{},{},{},{},{},{},{:.4},{:.1},{:.0},{},{},{},{},{},{:.4},{:.4},{:.4},{:.4},{},{}",
            m.name, m.category, m.total_lines, m.parsed_lines, m.skipped_lines, m.failed_lines,
            m.parse_rate, m.total_duration_ms, m.throughput_lines_per_sec,
            m.benign_count, m.suspicious_count, m.likely_threat_count, m.confirmed_threat_count,
            m.unknown_count, m.mean_threat_score, m.median_threat_score, m.p95_threat_score,
            m.max_threat_score, m.unique_ips, m.unique_paths
        )?;
    }
    Ok(())
}

fn write_summary_report(
    path: &Path,
    metrics: &[DatasetMetrics],
    comparisons: &[PassComparison],
    suricata: &Option<SuricataAgreement>,
    total_time: f64,
) -> std::io::Result<()> {
    let mut f = File::create(path)?;

    let total_lines: usize = metrics.iter().map(|m| m.total_lines).sum();
    let total_parsed: usize = metrics.iter().map(|m| m.parsed_lines).sum();
    let total_skipped: usize = metrics.iter().map(|m| m.skipped_lines).sum();
    let total_failed: usize = metrics.iter().map(|m| m.failed_lines).sum();
    let total_threats: usize = metrics.iter().map(|m| m.confirmed_threat_count + m.likely_threat_count).sum();

    writeln!(f, "# WebGuard Dataset Evaluation Report\n")?;
    writeln!(f, "Generated: {}\n", Utc::now().to_rfc3339())?;

    // Executive summary
    writeln!(f, "## Executive Summary\n")?;
    writeln!(f, "| Metric | Value |")?;
    writeln!(f, "|--------|-------|")?;
    writeln!(f, "| Datasets evaluated | {} |", metrics.len())?;
    writeln!(f, "| Total lines processed | {} |", total_lines)?;
    writeln!(f, "| Successfully parsed | {} |", total_parsed)?;
    writeln!(f, "| Intentionally skipped | {} |", total_skipped)?;
    writeln!(f, "| Parse failures | {} |", total_failed)?;
    writeln!(f, "| Threats detected | {} |", total_threats)?;
    writeln!(f, "| Total evaluation time | {:.1}s |", total_time)?;
    writeln!(f)?;

    // Dataset coverage table
    writeln!(f, "## Dataset Coverage\n")?;
    writeln!(f, "| Dataset | Category | Total Lines | Parsed | Skipped | Failed | Parse Rate |")?;
    writeln!(f, "|---------|----------|-------------|--------|---------|--------|------------|")?;
    for m in metrics {
        writeln!(f, "| {} | {} | {} | {} | {} | {} | {:.1}% |",
            m.name, m.category, m.total_lines, m.parsed_lines,
            m.skipped_lines, m.failed_lines, m.parse_rate * 100.0
        )?;
    }
    writeln!(f)?;

    // Classification breakdown
    writeln!(f, "## Classification Breakdown\n")?;
    writeln!(f, "| Dataset | Benign | Suspicious | Likely Threat | Confirmed | Unknown | Mean Score |")?;
    writeln!(f, "|---------|--------|------------|---------------|-----------|---------|------------|")?;
    for m in metrics {
        writeln!(f, "| {} | {} | {} | {} | {} | {} | {:.3} |",
            m.name, m.benign_count, m.suspicious_count,
            m.likely_threat_count, m.confirmed_threat_count,
            m.unknown_count, m.mean_threat_score
        )?;
    }
    writeln!(f)?;

    // Top threats across all datasets
    writeln!(f, "## Top Threats Across All Datasets\n")?;
    let mut all_threats: Vec<(&str, &str, f32)> = Vec::new();
    for m in metrics {
        for (uri, score) in &m.top_threats {
            all_threats.push((&m.name, uri, *score));
        }
    }
    all_threats.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    writeln!(f, "| Dataset | URI/Signature | Score |")?;
    writeln!(f, "|---------|---------------|-------|")?;
    for (name, uri, score) in all_threats.iter().take(20) {
        let truncated = if uri.len() > 80 { &uri[..80] } else { uri };
        writeln!(f, "| {} | {} | {:.3} |", name, truncated, score)?;
    }
    writeln!(f)?;

    // Learning progression
    writeln!(f, "## Learning Progression (Cold vs Warm Pass)\n")?;
    writeln!(f, "| Dataset | Cold Mean | Warm Mean | Delta | Cold Confirmed | Warm Confirmed | Cold Unknown | Warm Unknown | Learned |")?;
    writeln!(f, "|---------|-----------|-----------|-------|----------------|----------------|--------------|--------------|---------|")?;
    for c in comparisons {
        let delta = c.warm_mean - c.cold_mean;
        writeln!(f, "| {} | {:.3} | {:.3} | {:+.3} | {} | {} | {} | {} | {}t/{}b |",
            c.dataset, c.cold_mean, c.warm_mean, delta,
            c.cold_confirmed, c.warm_confirmed,
            c.cold_unknown, c.warm_unknown,
            c.threats_learned, c.benign_learned
        )?;
    }
    writeln!(f)?;

    // Suricata agreement
    if let Some(ref sa) = suricata {
        writeln!(f, "## Suricata Agreement Analysis\n")?;
        writeln!(f, "| Metric | Value |")?;
        writeln!(f, "|--------|-------|")?;
        writeln!(f, "| Suricata alerts | {} |", sa.total_alerts)?;
        writeln!(f, "| Both agree (threat) | {} |", sa.webguard_agree)?;
        writeln!(f, "| WebGuard missed | {} |", sa.webguard_missed)?;
        writeln!(f, "| WebGuard extra findings | {} |", sa.webguard_extra)?;
        writeln!(f, "| Agreement rate | {:.1}% |", sa.agreement_rate * 100.0)?;
        writeln!(f)?;
    }

    // System performance
    writeln!(f, "## System Performance\n")?;
    writeln!(f, "| Dataset | Format | Duration (ms) | Throughput (lines/sec) |")?;
    writeln!(f, "|---------|--------|---------------|----------------------|")?;
    for m in metrics {
        writeln!(f, "| {} | {} | {:.0} | {:.0} |",
            m.name, m.category, m.total_duration_ms, m.throughput_lines_per_sec
        )?;
    }
    writeln!(f)?;

    Ok(())
}

fn write_dataset_report(path: &Path, spec: &DatasetSpec, metrics: &DatasetMetrics) -> std::io::Result<()> {
    let json = serde_json::json!({
        "metadata": {
            "generated_at": Utc::now().to_rfc3339(),
            "dataset_name": spec.name,
            "format": format!("{:?}", spec.format),
            "category": format!("{}", spec.category),
            "files": spec.paths.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
        },
        "parse_quality": {
            "total_lines": metrics.total_lines,
            "parsed_lines": metrics.parsed_lines,
            "skipped_lines": metrics.skipped_lines,
            "failed_lines": metrics.failed_lines,
            "parse_rate": metrics.parse_rate,
        },
        "timing": {
            "duration_ms": metrics.total_duration_ms,
            "throughput_lines_per_sec": metrics.throughput_lines_per_sec,
        },
        "classification": {
            "benign": metrics.benign_count,
            "suspicious": metrics.suspicious_count,
            "likely_threat": metrics.likely_threat_count,
            "confirmed_threat": metrics.confirmed_threat_count,
            "unknown": metrics.unknown_count,
        },
        "scores": {
            "mean": metrics.mean_threat_score,
            "median": metrics.median_threat_score,
            "p95": metrics.p95_threat_score,
            "max": metrics.max_threat_score,
        },
        "findings": {
            "unique_ips": metrics.unique_ips,
            "unique_paths": metrics.unique_paths,
            "attack_patterns": metrics.attack_patterns,
            "top_threats": metrics.top_threats,
        }
    });

    let mut f = File::create(path)?;
    f.write_all(serde_json::to_string_pretty(&json).unwrap().as_bytes())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() {
    println!("========================================");
    println!("  WebGuard Dataset Evaluation Harness");
    println!("========================================\n");

    let base_dir = PathBuf::from("datasets/logs");
    if !base_dir.exists() {
        eprintln!("Error: datasets/logs/ directory not found. Run from the WebGuard project root.");
        std::process::exit(1);
    }

    // Create output directories
    let out_dir = PathBuf::from("evaluation_results");
    let datasets_dir = out_dir.join("datasets");
    fs::create_dir_all(&datasets_dir).expect("Failed to create evaluation_results/datasets/");

    // Discover datasets
    let datasets = discover_datasets(&base_dir);
    println!("Discovered {} datasets:\n", datasets.len());
    for ds in &datasets {
        let total_size: u64 = ds.paths.iter().map(|p| file_size(p)).sum();
        println!("  {:30} {:15} {:?} ({} files, {:.1} KB)",
            ds.name, format!("{}", ds.category),
            ds.format, ds.paths.len(), total_size as f64 / 1024.0);
    }
    println!();

    let overall_start = Instant::now();

    // Phase 1: Cold-pass evaluation of each dataset
    println!("--- Phase 1: Cold-pass evaluation ---\n");
    let mut all_metrics: Vec<DatasetMetrics> = Vec::new();

    for spec in &datasets {
        print!("  Evaluating {}...", spec.name);
        std::io::stdout().flush().unwrap();

        let mesh = HostMeshCognition::new(0.6, 0.3, 0.5);
        let psi = mesh.get_shared_psi();
        let metrics = evaluate_dataset(spec, psi);

        println!(" {} lines, {:.0} lps, {} threats ({:.1}% parse rate)",
            metrics.parsed_lines, metrics.throughput_lines_per_sec,
            metrics.confirmed_threat_count + metrics.likely_threat_count,
            metrics.parse_rate * 100.0);

        // Save per-dataset report
        let report_path = datasets_dir.join(format!("{}.json", spec.name));
        if let Err(e) = write_dataset_report(&report_path, spec, &metrics) {
            eprintln!("  Warning: failed to write {}: {}", report_path.display(), e);
        }

        all_metrics.push(metrics);
    }
    println!();

    // Phase 2: Two-pass learning comparison (on smaller datasets to keep eval time reasonable)
    println!("--- Phase 2: Two-pass learning comparison ---\n");
    let mut comparisons: Vec<PassComparison> = Vec::new();

    for spec in &datasets {
        // Skip very large datasets for the two-pass comparison to keep eval practical
        let total_size: u64 = spec.paths.iter().map(|p| file_size(p)).sum();
        if total_size > 50_000_000 {
            println!("  Skipping {} for two-pass (too large: {:.0} MB)", spec.name, total_size as f64 / 1_000_000.0);
            continue;
        }

        print!("  Two-pass {}...", spec.name);
        std::io::stdout().flush().unwrap();

        let comparison = run_two_pass(spec);
        let delta = comparison.warm_mean - comparison.cold_mean;
        println!(" cold={:.3} warm={:.3} delta={:+.3} learned={}t/{}b",
            comparison.cold_mean, comparison.warm_mean, delta,
            comparison.threats_learned, comparison.benign_learned);

        comparisons.push(comparison);
    }
    println!();

    // Phase 3: Suricata cross-reference
    println!("--- Phase 3: Suricata cross-reference ---\n");
    let suricata = suricata_cross_reference(&base_dir);
    if let Some(ref sa) = suricata {
        println!("  Suricata alerts: {}", sa.total_alerts);
        println!("  Both agree:      {}", sa.webguard_agree);
        println!("  WebGuard missed: {}", sa.webguard_missed);
        println!("  WebGuard extra:  {}", sa.webguard_extra);
        println!("  Agreement rate:  {:.1}%", sa.agreement_rate * 100.0);
    } else {
        println!("  (No Suricata EVE data available)");
    }
    println!();

    let total_time = overall_start.elapsed().as_secs_f64();

    // Write outputs
    println!("--- Writing output files ---\n");

    let csv_path = out_dir.join("dataset_comparison.csv");
    if let Err(e) = write_comparison_csv(&csv_path, &all_metrics) {
        eprintln!("  Error writing CSV: {}", e);
    } else {
        println!("  CSV: {}", csv_path.display());
    }

    let report_path = out_dir.join("DATASET_EVALUATION_REPORT.md");
    if let Err(e) = write_summary_report(&report_path, &all_metrics, &comparisons, &suricata, total_time) {
        eprintln!("  Error writing report: {}", e);
    } else {
        println!("  Report: {}", report_path.display());
    }

    // Summary
    println!("\n========================================");
    println!("  Evaluation Complete");
    println!("========================================");
    let total_lines: usize = all_metrics.iter().map(|m| m.total_lines).sum();
    let total_parsed: usize = all_metrics.iter().map(|m| m.parsed_lines).sum();
    let total_threats: usize = all_metrics.iter().map(|m| m.confirmed_threat_count + m.likely_threat_count).sum();
    println!("  Datasets:     {}", all_metrics.len());
    println!("  Total lines:  {}", total_lines);
    println!("  Parsed:       {}", total_parsed);
    println!("  Threats:      {}", total_threats);
    println!("  Time:         {:.1}s", total_time);
    println!("  Output dir:   {}", out_dir.display());
}
