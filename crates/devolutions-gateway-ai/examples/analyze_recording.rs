//! Analyzes a recorded session folder with a real AI provider, end to end.
//!
//! ```text
//! cargo run -p devolutions-gateway-ai --example analyze_recording -- <session folder> <openai|anthropic> <model> [xmf library]
//! ```
//!
//! The folder holds `recording.json` and its recordings. The API key comes from `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`.
//! The XMF library is only needed for video recordings. The log is left as `.ai-analysis.slog` in the folder.

use std::time::Instant;

use anyhow::Context as _;
use camino::Utf8PathBuf;
use devolutions_gateway_ai::recording_analysis::{RecordingFile, RecordingManifest};
use devolutions_gateway_ai::{AiClient, Provider};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: analyze_recording <session folder> <openai|anthropic> <model> [xmf library]";
    let dir = Utf8PathBuf::from(args.next().context(usage)?);
    let provider = args.next().context(usage)?;
    let model = args.next().context(usage)?;

    if let Some(xmf) = args.next() {
        // SAFETY: The library is XMF, loaded once before any other XMF call.
        unsafe { cadeau::xmf::init(&xmf) }.context("load XMF")?;
    }

    let (provider, key) = match provider.as_str() {
        "openai" => (Provider::OpenAi, "OPENAI_API_KEY"),
        "anthropic" => (Provider::Anthropic, "ANTHROPIC_API_KEY"),
        other => anyhow::bail!("unknown provider {other}"),
    };

    let client = AiClient::builder()
        .provider(provider)
        .model(model)
        .api_key(std::env::var(key).with_context(|| format!("{key} is not set"))?)
        .http_client(reqwest::Client::new())
        .build()?;

    let manifest_path = dir.join("recording.json");
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&manifest_path)?)?;
    let number = |value: &serde_json::Value, name: &str| value[name].as_i64().with_context(|| format!("no {name}"));

    let manifest = RecordingManifest {
        start_time: number(&json, "startTime")?,
        duration: number(&json, "duration")?,
        files: json["files"]
            .as_array()
            .context("no files")?
            .iter()
            .map(|file| {
                Ok(RecordingFile {
                    file_name: file["fileName"].as_str().context("no fileName")?.to_owned(),
                    start_time: number(file, "startTime")?,
                })
            })
            .collect::<anyhow::Result<_>>()?,
    };

    let started = Instant::now();
    let analysis = client
        .analyze_recording(&manifest, &manifest_path)
        .on_progress(|progress| {
            println!(
                "[{:>6.1}s] {}/{} chunks described",
                started.elapsed().as_secs_f64(),
                progress.described_chunks,
                progress.total_chunks
            );
            async {}
        })
        .send()
        .await?;

    println!(
        "done in {:.1}s: {} actions, model {}, prompts {}, usage {:?}",
        started.elapsed().as_secs_f64(),
        analysis.actions,
        analysis.model,
        analysis.prompt_version,
        analysis.usage
    );
    println!("{}", std::fs::read_to_string(&analysis.log_path)?);

    Ok(())
}
