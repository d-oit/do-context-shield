use std::hint::black_box;
#[cfg(unix)]
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use do_context_shield_benchmarks::corpus::{pseudonymization_plan, standard_cases};
use do_context_shield_benchmarks::metadata::print_header;
use do_context_shield_detector_decode::DecodeDetector;
use do_context_shield_detector_entropy::EntropyDetector;
use do_context_shield_detector_extended::ExtendedDetector;
use do_context_shield_detector_hybrid::HybridDetector;
use do_context_shield_detector_regex::RegexDetector;
use do_context_shield_plugin_api::{
    Detector, Entity, Policy, ProcessingContext, ScopeId, Transformer, Vault, resolve_overlaps,
};
#[cfg(unix)]
use do_context_shield_plugin_process::{ProcessCommand, ProcessConfig, ProcessDetector};
use do_context_shield_policy_default::DefaultPolicy;
use do_context_shield_transformer_mask::MaskingTransformer;
use do_context_shield_transformer_pseudonymize::PseudonymizingTransformer;
use do_context_shield_vault_json::JsonVault;
use do_context_shield_vault_memory::MemoryVault;

fn regex_and_hybrid(c: &mut Criterion) {
    let cases = standard_cases();
    print_header("regex-and-hybrid-detection", &cases);
    let regex = RegexDetector;
    let hybrid = HybridDetector::new(Box::new(RegexDetector), Box::new(RegexDetector));
    let extended = ExtendedDetector::new();
    let decode = DecodeDetector::new(Box::new(RegexDetector));
    let entropy = EntropyDetector;
    let mut group = c.benchmark_group("detection");
    for case in &cases {
        group.throughput(Throughput::Bytes(case.text.len() as u64));
        group.bench_with_input(BenchmarkId::new("regex", case.name), case, |b, input| {
            b.iter(|| match regex.detect(black_box(&input.text)) {
                Ok(entities) => black_box(entities),
                Err(error) => panic!("regex benchmark failed: {error}"),
            });
        });
        group.bench_with_input(
            BenchmarkId::new("hybrid-regex-regex", case.name),
            case,
            |b, input| {
                b.iter(|| match hybrid.detect(black_box(&input.text)) {
                    Ok(entities) => black_box(entities),
                    Err(error) => panic!("hybrid benchmark failed: {error}"),
                });
            },
        );
        group.bench_with_input(BenchmarkId::new("extended", case.name), case, |b, input| {
            b.iter(|| match extended.detect(black_box(&input.text)) {
                Ok(entities) => black_box(entities),
                Err(error) => panic!("extended benchmark failed: {error}"),
            });
        });
        group.bench_with_input(BenchmarkId::new("decode", case.name), case, |b, input| {
            b.iter(|| match decode.detect(black_box(&input.text)) {
                Ok(entities) => black_box(entities),
                Err(error) => panic!("decode benchmark failed: {error}"),
            });
        });
        group.bench_with_input(BenchmarkId::new("entropy", case.name), case, |b, input| {
            b.iter(|| match entropy.detect(black_box(&input.text)) {
                Ok(entities) => black_box(entities),
                Err(error) => panic!("entropy benchmark failed: {error}"),
            });
        });
    }
    group.finish();
}

/// Synthetic span shapes for the shared overlap resolution: disjoint spans
/// (the case where a pairwise scan is quadratic), fully nested spans, equal
/// lengths that overlap their neighbours, and partial overlaps.
fn span_shapes(count: usize) -> Vec<(&'static str, Vec<Entity>)> {
    let mut disjoint = Vec::with_capacity(count);
    let mut nested = Vec::with_capacity(count);
    let mut equal = Vec::with_capacity(count);
    let mut partial = Vec::with_capacity(count);
    for index in 0..count {
        let offset = index * 12;
        disjoint.push(entity(offset, offset + 5));
        nested.push(entity(offset, offset + 40));
        equal.push(entity(offset, offset + 5));
        partial.push(entity(offset, offset + 8));
    }
    vec![
        ("disjoint", disjoint),
        ("nested", nested),
        ("equal", equal),
        ("partial", partial),
    ]
}

fn entity(start: usize, end: usize) -> Entity {
    Entity {
        kind: String::from("synthetic_span"),
        start,
        end,
        value: String::from("synthetic"),
        confidence: 1.0,
    }
}

fn span_resolution(c: &mut Criterion) {
    let mut group = c.benchmark_group("spans");
    for count in [16usize, 256, 1_024, 10_000] {
        for (shape, entities) in span_shapes(count) {
            group.throughput(Throughput::Elements(entities.len() as u64));
            group.bench_with_input(BenchmarkId::new(shape, count), &entities, |b, input| {
                // The call consumes its input, so the clone is setup: it stays
                // out of the timing to measure the overlap resolution itself.
                b.iter_batched(
                    || input.clone(),
                    |input| resolve_overlaps(black_box(input)),
                    criterion::BatchSize::SmallInput,
                );
            });
        }
    }
    group.finish();
}

fn policy_planning(c: &mut Criterion) {
    let cases = standard_cases();
    print_header("policy-planning", &cases);
    let policy = DefaultPolicy;
    let context = ProcessingContext::default();
    let mut group = c.benchmark_group("policy-plan");
    for case in &cases {
        group.throughput(Throughput::Elements(case.entities.len() as u64));
        group.bench_with_input(BenchmarkId::new("default", case.name), case, |b, input| {
            b.iter(
                || match policy.plan(black_box(&input.entities), &[], black_box(&context)) {
                    Ok(plan) => black_box(plan),
                    Err(error) => panic!("policy benchmark failed: {error}"),
                },
            );
        });
    }
    group.finish();
}

fn transformation_and_vault(c: &mut Criterion) {
    let cases = standard_cases();
    print_header("transformation-and-vault", &cases);
    let scope = ScopeId("synthetic-benchmark-session".to_owned());
    let pseudonymizer = PseudonymizingTransformer;
    let masker = MaskingTransformer;
    let mut memory = MemoryVault::default();
    let mut group = c.benchmark_group("transformation");
    for case in &cases {
        let plan = pseudonymization_plan(&case.entities);
        group.throughput(Throughput::Bytes(case.text.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("pseudonymize-memory-vault", case.name),
            case,
            |b, input| {
                b.iter(|| {
                    match pseudonymizer.transform(
                        black_box(&input.text),
                        black_box(&plan),
                        &scope,
                        &mut memory,
                    ) {
                        Ok(result) => black_box(result),
                        Err(error) => panic!("transform benchmark failed: {error}"),
                    }
                });
            },
        );
        group.bench_with_input(BenchmarkId::new("mask", case.name), case, |b, input| {
            b.iter(|| {
                match masker.transform(
                    black_box(&input.text),
                    black_box(&plan),
                    &scope,
                    &mut memory,
                ) {
                    Ok(result) => black_box(result),
                    Err(error) => panic!("mask benchmark failed: {error}"),
                }
            });
        });
    }
    group.finish();

    if let Some(case) = cases.first() {
        let entity = &case.entities[0];
        let scope = ScopeId("synthetic-vault-session".to_owned());
        let mut memory = MemoryVault::default();
        let mapping = match memory.get_or_insert(&scope, &entity.kind, &entity.value) {
            Ok(mapping) => mapping,
            Err(error) => panic!("memory vault setup failed: {error}"),
        };
        c.bench_function("vault/memory-get-or-insert", |b| {
            b.iter(|| {
                match memory.get_or_insert(
                    &scope,
                    black_box(&entity.kind),
                    black_box(&entity.value),
                ) {
                    Ok(mapping) => black_box(mapping),
                    Err(error) => panic!("memory vault benchmark failed: {error}"),
                }
            });
        });
        c.bench_function("vault/memory-resolve", |b| {
            b.iter(|| match memory.resolve(&scope, black_box(&mapping.token)) {
                Ok(mapping) => black_box(mapping),
                Err(error) => panic!("memory vault benchmark failed: {error}"),
            });
        });

        let directory = match tempfile::tempdir() {
            Ok(directory) => directory,
            Err(error) => panic!("temporary benchmark directory unavailable: {error}"),
        };
        let path = directory.path().join("synthetic-vault.json");
        let mut json = match JsonVault::open(path) {
            Ok(vault) => vault,
            Err(error) => panic!("JSON vault setup failed: {error}"),
        };
        let json_mapping = match json.get_or_insert(&scope, &entity.kind, &entity.value) {
            Ok(mapping) => mapping,
            Err(error) => panic!("JSON vault setup failed: {error}"),
        };
        c.bench_function("vault/json-get-or-insert", |b| {
            b.iter(|| {
                match json.get_or_insert(&scope, black_box(&entity.kind), black_box(&entity.value))
                {
                    Ok(mapping) => black_box(mapping),
                    Err(error) => panic!("JSON vault benchmark failed: {error}"),
                }
            });
        });
        c.bench_function("vault/json-resolve", |b| {
            b.iter(
                || match json.resolve(&scope, black_box(&json_mapping.token)) {
                    Ok(mapping) => black_box(mapping),
                    Err(error) => panic!("JSON vault benchmark failed: {error}"),
                },
            );
        });
    }
}

#[cfg(unix)]
fn process_overhead(c: &mut Criterion) {
    let cases = standard_cases();
    print_header("process-plugin-overhead", &cases);
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../plugin-process/tests/fixtures/plugin.sh"
    );
    let plugin = ProcessDetector::new(ProcessConfig {
        command: Some(ProcessCommand::new("sh", [fixture, "detect-clean"])),
        timeout: Duration::from_secs(5),
        persistent: false,
    });
    let mut group = c.benchmark_group("process-plugin-detect-clean");
    for case in &cases {
        group.throughput(Throughput::Bytes(case.text.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("spawn-ndjson-roundtrip", case.name),
            case,
            |b, input| {
                b.iter(|| match plugin.detect(black_box(&input.text)) {
                    Ok(entities) => black_box(entities),
                    Err(error) => panic!("process plugin benchmark failed: {error}"),
                });
            },
        );
    }
    group.finish();
}

#[cfg(not(unix))]
fn process_overhead(_c: &mut Criterion) {}

/// Measure the character cost of legacy vs compact tokens across kind lengths,
/// and benchmark vault operations under both formats. The issue #324
/// acceptance criterion asks for measured token characters rather than an
/// assumed percentage improvement.
fn compact_token_sizes(c: &mut Criterion) {
    use do_context_shield_plugin_api::{compact_placeholder_from_entropy, mint_placeholder};

    print_header("compact-token-sizes", &[]);

    // Character-cost table: kind lengths from short (email) to long
    // (document_reference) and beyond, at counter 1 and counter 1000.
    let kinds = [
        "email",
        "full_name",
        "phone_number",
        "document_reference",
        "international_billing_address",
    ];
    eprintln!("\n=== Token character counts (legacy vs compact) ===");
    eprintln!(
        "{:<32} {:>10} {:>12} {:>8} {:>10}",
        "kind", "legacy_c1", "legacy_c1000", "compact", "saving_c1"
    );
    for kind in &kinds {
        let legacy_c1 = match mint_placeholder(kind, 1) {
            Ok(token) => token.len(),
            Err(error) => panic!("mint failed: {error}"),
        };
        let legacy_c1000 = match mint_placeholder(kind, 1000) {
            Ok(token) => token.len(),
            Err(error) => panic!("mint failed: {error}"),
        };
        let compact = compact_placeholder_from_entropy(0xDEAD_BEEF).len();
        eprintln!(
            "{kind:<32} {legacy_c1:>10} {legacy_c1000:>12} {compact:>8} {:>10}",
            legacy_c1 - compact
        );
    }

    // Simulate a representative conversation with repeated multiword
    // pseudonyms and measure total placeholder characters in each family.
    let repeats = 50usize;
    let conversation_kinds = ["document_reference", "full_name", "email"];
    let mut legacy_total = 0usize;
    let mut compact_total = 0usize;
    for (index, kind) in conversation_kinds.iter().cycle().take(repeats).enumerate() {
        let counter = u64::try_from(index + 1).unwrap_or(u64::MAX);
        let legacy = match mint_placeholder(kind, counter) {
            Ok(token) => token,
            Err(error) => panic!("mint failed: {error}"),
        };
        let compact = compact_placeholder_from_entropy(u64::try_from(index).unwrap_or(u64::MAX));
        legacy_total += legacy.len();
        compact_total += compact.len();
    }
    eprintln!("\n=== Representative conversation ({repeats} repeated multiword pseudonyms) ===");
    eprintln!("legacy total:  {legacy_total} chars");
    eprintln!("compact total: {compact_total} chars");
    eprintln!(
        "saved:         {} chars ({:.1}%)",
        legacy_total - compact_total,
        100.0 * (legacy_total - compact_total) as f64 / legacy_total as f64
    );

    // Criterion benchmarks: vault operations under each format.
    let scope = ScopeId("compact-bench".to_owned());
    let mut group = c.benchmark_group("compact-vault");

    let mut legacy_vault = MemoryVault::default();
    let mut compact_vault = MemoryVault::with_compact(true);

    group.bench_function("get_or_insert/legacy", |b| {
        b.iter(|| {
            match legacy_vault.get_or_insert(
                &scope,
                black_box("document_reference"),
                black_box("doc-ref-12345"),
            ) {
                Ok(mapping) => black_box(mapping),
                Err(error) => panic!("benchmark failed: {error}"),
            }
        });
    });
    group.bench_function("get_or_insert/compact", |b| {
        b.iter(|| {
            match compact_vault.get_or_insert(
                &scope,
                black_box("document_reference"),
                black_box("doc-ref-12345"),
            ) {
                Ok(mapping) => black_box(mapping),
                Err(error) => panic!("benchmark failed: {error}"),
            }
        });
    });

    // Resolve benchmarks need a pre-minted token per format.
    let legacy_mapping = match MemoryVault::default().get_or_insert(&scope, "email", "a@b.c") {
        Ok(mapping) => mapping,
        Err(error) => panic!("setup failed: {error}"),
    };
    let compact_mapping =
        match MemoryVault::with_compact(true).get_or_insert(&scope, "email", "a@b.c") {
            Ok(mapping) => mapping,
            Err(error) => panic!("setup failed: {error}"),
        };
    let legacy_resolve_vault = {
        let mut vault = MemoryVault::default();
        match vault.get_or_insert(&scope, "email", "a@b.c") {
            Ok(_) => vault,
            Err(error) => panic!("setup failed: {error}"),
        }
    };
    let compact_resolve_vault = {
        let mut vault = MemoryVault::with_compact(true);
        match vault.get_or_insert(&scope, "email", "a@b.c") {
            Ok(_) => vault,
            Err(error) => panic!("setup failed: {error}"),
        }
    };

    group.bench_function("resolve/legacy", |b| {
        b.iter(
            || match legacy_resolve_vault.resolve(&scope, black_box(&legacy_mapping.token)) {
                Ok(mapping) => black_box(mapping),
                Err(error) => panic!("benchmark failed: {error}"),
            },
        );
    });
    group.bench_function("resolve/compact", |b| {
        b.iter(
            || match compact_resolve_vault.resolve(&scope, black_box(&compact_mapping.token)) {
                Ok(mapping) => black_box(mapping),
                Err(error) => panic!("benchmark failed: {error}"),
            },
        );
    });

    group.finish();
}

criterion_group!(
    benches,
    regex_and_hybrid,
    span_resolution,
    policy_planning,
    transformation_and_vault,
    process_overhead,
    compact_token_sizes
);
criterion_main!(benches);
