//! What one `POST /jet/jrec/search` request costs, measured to choose the search page limits.
//!
//! ```text
//! cargo test --release -p testsuite --test integration_tests recording_search_bench -- --ignored --nocapture --test-threads=1
//! ```

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use base64::Engine as _;
use testsuite::cli::start_dgw;
use testsuite::dgw_config::DgwConfig;
use uuid::Uuid;

const RUNS: usize = 5;
const LINES_PER_LOG: usize = 2_000;
const MAX_HITS: usize = 1_000;
const NO_MATCH: &str = "zzqx-never-matches";
/// Every entry has it as a parameter name.
const EVERY_ENTRY: &str = "command";

const ACTIONS: [(&str, &str, &str); 6] = [
    ("Cleared the terminal", "terminal", "clear"),
    ("Launched the process monitor", "htop", "htop"),
    ("Listed home directory contents", "~", "ls -la"),
    (
        "Opened the users and computers console",
        "Active Directory Users and Computers",
        "dsa.msc",
    ),
    (
        "Restarted the print spooler service",
        "Print Spooler",
        "Restart-Service spooler",
    ),
    (
        "Created a user in the help desk organizational unit",
        "OU=Help Desk,DC=ad,DC=it-help,DC=ninja",
        "New-ADUser -Name jdoe",
    ),
];

fn log_line(seq: usize) -> String {
    let (description, object, command) = ACTIONS[seq % ACTIONS.len()];
    serde_json::json!({
        "timestamp": format!("2026-06-08T{:02}:{:02}:{:02}.000Z", seq / 3600 % 24, seq / 60 % 60, seq % 60),
        "seq": seq,
        "event": "session.action",
        "description": description,
        "object": object,
        "parameters": { "Command": command },
    })
    .to_string()
}

fn scope_token() -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = serde_json::json!({ "typ": "JWT", "alg": "RS256" });
    let payload = serde_json::json!({
        "type": "scope",
        "jti": Uuid::new_v4().to_string(),
        "iat": 1_733_669_999,
        "nbf": 1_733_669_999,
        "exp": 3_331_553_599i64,
        "scope": "gateway.recordings.search",
    });

    format!(
        "{}.{}.{}",
        b64.encode(header.to_string()),
        b64.encode(payload.to_string()),
        b64.encode("signature-not-checked"),
    )
}

/// Writes recordings that each hold one log of `lines` entries, or only a video when `lines` is 0.
///
/// Returns the log bytes written.
fn write_recordings(root: &Path, recordings: usize, lines: usize) -> anyhow::Result<u64> {
    let log: String = (0..lines).map(|seq| log_line(seq) + "\n").collect();
    let file_name = if lines == 0 {
        "recording-0.webm"
    } else {
        "recording-0.slog"
    };

    for index in 0..recordings {
        let id = Uuid::from_u128(u128::try_from(index)? + 1);
        let dir = root.join(id.to_string());
        std::fs::create_dir_all(&dir)?;

        let manifest = serde_json::json!({
            "sessionId": id.to_string(),
            "startTime": index,
            "duration": 10,
            "files": [{ "fileName": file_name, "startTime": index, "duration": 10 }],
        });
        std::fs::write(dir.join("recording.json"), manifest.to_string())?;

        if lines > 0 {
            std::fs::write(dir.join(file_name), &log)?;
        }
    }

    Ok(u64::try_from(log.len())? * u64::try_from(recordings)?)
}

struct Measurement {
    first: Duration,
    runs: Vec<Duration>,
    response_bytes: usize,
}

/// Times one warm-up request and [`RUNS`] more, each up to the last response byte.
async fn measure(
    root: &Path,
    query: &str,
    check: impl Fn(&serde_json::Value) -> anyhow::Result<()>,
) -> anyhow::Result<Measurement> {
    let config_handle = DgwConfig::builder()
        .disable_token_validation(true)
        .recording_path(root.to_owned())
        .build()
        .init()?;
    let _process = start_dgw(&config_handle).await?;

    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{}/jet/jrec/search", config_handle.http_port());
    let token = scope_token();
    let request = serde_json::json!({ "query": query, "recordings": "all" });

    let mut durations = Vec::with_capacity(RUNS + 1);
    let mut response_bytes = 0;

    for _ in 0..=RUNS {
        let start = Instant::now();
        let body = client
            .post(&url)
            .bearer_auth(&token)
            .json(&request)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        durations.push(start.elapsed());

        check(&serde_json::from_slice(&body)?)?;
        response_bytes = body.len();
    }

    Ok(Measurement {
        first: durations.remove(0),
        runs: durations,
        response_bytes,
    })
}

fn report(label: &str, measurement: &Measurement, log_bytes: u64) {
    let ms = |duration: Duration| duration.as_secs_f64() * 1000.0;

    let mut sorted = measurement.runs.clone();
    sorted.sort();
    let median = sorted[RUNS / 2];

    let runs = measurement
        .runs
        .iter()
        .map(|duration| format!("{:.1}", ms(*duration)))
        .collect::<Vec<_>>()
        .join(", ");

    let throughput = if log_bytes == 0 {
        String::new()
    } else {
        format!(
            " | {:.0} MiB/s",
            log_bytes as f64 / (1024.0 * 1024.0) / median.as_secs_f64()
        )
    };

    println!(
        "BENCH {label} | first {:.1} ms | runs {runs} ms | median {:.1} ms | spread {:.1}-{:.1} ms | response {} B{throughput}",
        ms(measurement.first),
        ms(median),
        ms(sorted[0]),
        ms(sorted[RUNS - 1]),
        measurement.response_bytes,
    );
}

fn hits(body: &serde_json::Value) -> anyhow::Result<usize> {
    Ok(body["hits"].as_array().context("hits")?.len())
}

#[tokio::test]
#[ignore = "benchmark"]
async fn scan_cost() -> anyhow::Result<()> {
    let log_file_bytes: usize = (0..LINES_PER_LOG).map(|seq| log_line(seq).len() + 1).sum();

    for total_mib in [16, 64, 200] {
        let recordings = total_mib * 1024 * 1024 / log_file_bytes;
        let root = tempfile::tempdir()?;
        let log_bytes = write_recordings(root.path(), recordings, LINES_PER_LOG)?;

        let measurement = measure(root.path(), NO_MATCH, |body| {
            anyhow::ensure!(
                hits(body)? == 0 && body["limitReached"] == false,
                "expected every log read and no hit"
            );
            Ok(())
        })
        .await?;

        report(
            &format!("scan {recordings} logs x {LINES_PER_LOG} lines, {log_bytes} B"),
            &measurement,
            log_bytes,
        );
    }

    Ok(())
}

#[tokio::test]
#[ignore = "benchmark"]
async fn listing_cost() -> anyhow::Result<()> {
    for recordings in [1_000, 5_000, 10_000] {
        let root = tempfile::tempdir()?;
        write_recordings(root.path(), recordings, 0)?;

        let measurement = measure(root.path(), NO_MATCH, |body| {
            anyhow::ensure!(hits(body)? == 0, "expected no hit");
            Ok(())
        })
        .await?;

        report(&format!("list {recordings} manifests without a log"), &measurement, 0);
    }

    Ok(())
}

#[tokio::test]
#[ignore = "benchmark"]
async fn hit_cost() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    write_recordings(root.path(), 10, LINES_PER_LOG)?;

    let measurement = measure(root.path(), EVERY_ENTRY, |body| {
        anyhow::ensure!(
            hits(body)? == MAX_HITS && body["limitReached"] == true,
            "expected the hit limit"
        );
        Ok(())
    })
    .await?;

    report(&format!("collect {MAX_HITS} hits"), &measurement, 0);

    Ok(())
}
