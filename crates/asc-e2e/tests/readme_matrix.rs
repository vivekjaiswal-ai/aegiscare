//! Prints and stores a module -> findings coverage matrix for manual review.
//!
//! Run with:
//!
//! ```text
//! cargo test -p asc-e2e --test readme_matrix -- --nocapture
//! ```
//!
//! The matrix is also written to `target/asc-e2e/coverage-matrix.txt`.

mod common;

use std::fmt::Write as _;
use std::fs;

use asc_core::Category;

#[test]
fn coverage_matrix_matches_the_scan_summary() {
    let fixture = common::Fixture::new();
    let summary = common::full_scan(&fixture, false);

    let mut matrix = String::new();
    writeln!(matrix, "# ASC-RS end-to-end coverage matrix").unwrap();
    writeln!(matrix).unwrap();
    writeln!(matrix, "Fixture root: `{}`  ", fixture.root.display()).unwrap();
    writeln!(matrix, "Deep scan: `{}`  ", summary.deep).unwrap();
    writeln!(
        matrix,
        "Totals: {} problems, {} bytes  ",
        summary.total_problems, summary.total_bytes
    )
    .unwrap();
    writeln!(matrix).unwrap();
    writeln!(matrix, "| Module | Key | Category | Found items | Bytes |").unwrap();
    writeln!(matrix, "|---|---|---|---:|---:|").unwrap();
    for result in &summary.results {
        writeln!(
            matrix,
            "| {:?} | `{}` | {:?} | {} | {} |",
            result.module,
            result.module.key(),
            result.module.category(),
            result.problems,
            result.bytes
        )
        .unwrap();
    }
    let (cleaned, optimized, security) = summary.counts();
    writeln!(matrix).unwrap();
    writeln!(
        matrix,
        "CleanedCount({cleaned}) OptimizedCount({optimized}) SecurityCount({security})"
    )
    .unwrap();

    println!("{matrix}");

    let out_dir = common::repo_root().join("target").join("asc-e2e");
    fs::create_dir_all(&out_dir).expect("create coverage output directory");
    let out_file = out_dir.join("coverage-matrix.txt");
    fs::write(&out_file, &matrix).expect("write coverage matrix");
    let written = fs::read_to_string(&out_file).expect("read coverage matrix");
    assert_eq!(written, matrix);

    assert!(
        summary.results.len() >= common::expected_modules().len(),
        "the matrix should list every registered module (got {})",
        summary.results.len()
    );
    assert!(
        summary.total_problems >= 30,
        "the fixture should exercise a meaningful number of findings, got {}",
        summary.total_problems
    );

    for category in [Category::Clean, Category::Optimize, Category::Security] {
        let problems: u64 = summary
            .results
            .iter()
            .filter(|result| result.module.category() == category)
            .map(|result| result.problems)
            .sum();
        assert!(problems > 0, "coverage matrix has no {category:?} findings");
    }

    for module in common::expected_modules() {
        assert!(
            written.contains(module.key()),
            "matrix is missing {}",
            module.key()
        );
        let result = summary
            .results
            .iter()
            .find(|result| result.module == module)
            .unwrap_or_else(|| panic!("matrix is missing module {:?}", module));
        assert_eq!(
            result.problems,
            result
                .items
                .iter()
                .map(|item| item.weight.max(1))
                .sum::<u64>()
        );
    }
}
