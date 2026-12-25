use clap::Parser;
use mldsa_fips204_difftest::differential::{DiffReport, run_fuzz_campaign};
use mldsa_fips204_difftest::params::ParamSet;
use mldsa_fips204_difftest::vectors::{
    generate_default_suite, load_acvp_suite, load_suite, load_wycheproof_suite, save_suite,
    verify_acvp_suite, verify_suite, verify_wycheproof_suite,
};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "mldsa-fips204-difftest",
    version,
    about = "Cross-implementation FIPS 204 (ML-DSA) differential tester and adversarial vector runner"
)]
struct Cli {
    /// Number of randomized differential fuzzing iterations to execute.
    #[arg(short, long, default_value_t = 100)]
    iterations: usize,

    /// Deterministic PRNG seed for reproducible fuzz campaigns.
    #[arg(short, long, default_value_t = 0x4D4C_4453_4132_3034)]
    seed: u64,

    /// Restrict fuzzing to a single parameter set (44, 65, or 87). Defaults to all three.
    #[arg(short, long)]
    param: Option<u8>,

    /// Verify a committed adversarial JSON vector file before running fuzz iterations.
    #[arg(long)]
    verify_vectors: Option<PathBuf>,

    /// Verify a committed C2SP/Wycheproof isolating JSON vector file.
    #[arg(long)]
    verify_wycheproof: Option<PathBuf>,

    /// Verify a committed independent NIST ACVP JSON vector file.
    #[arg(long)]
    verify_acvp: Option<PathBuf>,

    /// Generate the default adversarial JSON vector suite to the given path and exit.
    #[arg(long)]
    generate_vectors: Option<PathBuf>,

    /// Emit the final discrepancy report as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if let Some(out_path) = cli.generate_vectors {
        let suite = generate_default_suite();
        if let Err(err) = save_suite(&suite, &out_path) {
            eprintln!("error: failed to write vector suite: {err}");
            return ExitCode::FAILURE;
        }
        println!(
            "Generated {} ML-DSA vectors across {} groups -> {}",
            suite.number_of_tests,
            suite.test_groups.len(),
            out_path.display()
        );
        return ExitCode::SUCCESS;
    }

    let params = match cli.param {
        None => ParamSet::ALL.to_vec(),
        Some(44) => vec![ParamSet::MlDsa44],
        Some(65) => vec![ParamSet::MlDsa65],
        Some(87) => vec![ParamSet::MlDsa87],
        Some(other) => {
            eprintln!("error: unsupported parameter set {other} (expected 44, 65, or 87)");
            return ExitCode::FAILURE;
        }
    };

    let mut report = DiffReport::default();

    if let Some(vec_path) = cli.verify_vectors {
        match load_suite(&vec_path) {
            Ok(suite) => report.merge(verify_suite(&suite)),
            Err(err) => {
                eprintln!(
                    "error: failed to load vector suite {}: {err}",
                    vec_path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(wyche_path) = cli.verify_wycheproof {
        match load_wycheproof_suite(&wyche_path) {
            Ok(suite) => report.merge(verify_wycheproof_suite(&suite)),
            Err(err) => {
                eprintln!(
                    "error: failed to load Wycheproof suite {}: {err}",
                    wyche_path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(acvp_path) = cli.verify_acvp {
        match load_acvp_suite(&acvp_path) {
            Ok(suite) => report.merge(verify_acvp_suite(&suite)),
            Err(err) => {
                eprintln!(
                    "error: failed to load NIST ACVP suite {}: {err}",
                    acvp_path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    }

    if cli.iterations > 0 {
        let fuzz_report = run_fuzz_campaign(&params, cli.iterations, cli.seed);
        report.merge(fuzz_report);
    }

    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("report serialization")
        );
    } else {
        println!("=== ML-DSA (FIPS 204) Differential Test Report ===");
        println!("Backends           : ml-dsa (RustCrypto) vs fips204");
        println!("Keygen checks      : {}", report.keygen_checks);
        println!("Sign checks        : {}", report.sign_checks);
        println!("Cross-verify checks: {}", report.cross_verify_checks);
        println!("Adversarial checks : {}", report.adversarial_checks);
        println!("Total checks       : {}", report.total_checks());
        println!("Discrepancies      : {}", report.discrepancies.len());
        for d in &report.discrepancies {
            eprintln!("[DISCREPANCY] {} | {} | {}", d.param, d.check, d.detail);
        }
    }

    if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
