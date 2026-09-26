//! Purpose-level AI helpers for Devolutions Gateway.
//!
//! The provider wire formats are implemented by `rig-core`.
//! No rig type is part of the public API, so a rig upgrade only touches this crate.

use std::collections::BTreeMap;
use std::time::Duration;

use rig_core::client::CompletionClient as _;
use rig_core::completion::{AssistantContent, CompletionError, CompletionModel};
use rig_core::providers::{anthropic, openai};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use tracing::{debug, warn};
use url::Url;

/// Version of the prompt used by [`AiUtility::describe_session_actions`].
///
/// Bump it whenever [`SESSION_ACTIONS_PROMPT`] changes, so readers of the results know which prompt produced them.
pub const PROMPT_VERSION: &str = "session-actions-1";

const SESSION_ACTIONS_PROMPT: &str = r#"You read the transcript of a remote session and list what the user did.

Input: each transcript line starts with the elapsed time since the session started, in seconds, between square brackets. Example: `[12.5] ls -la`.

Output: JSON Lines only. Write one JSON object per line and nothing else: no prose, no Markdown, no code fences.
Each object has these fields:
- "offsetSeconds": number. Elapsed seconds when the action started, taken from the transcript.
- "description": string. A short past-tense sentence naming the action, like "Listed directory contents".
- "object": string, optional. The main thing acted on, like a file path, host, service, or account.
- "parameters": object, optional. Every value is a string. Important details, like the exact command.

Example output line:
{"offsetSeconds":12.5,"description":"Listed directory contents","object":"/var/log","parameters":{"Command":"ls -la /var/log"}}

Rules:
- Write one line per meaningful user action, in time order. Merge the keystrokes of one command into one action.
- Ignore noise, such as prompt redraws, cursor movement, and output that has no user action.
- Never copy passwords, secrets, or tokens. Write "[redacted]" instead.
- If the user did nothing, write nothing."#;

/// Dialect spoken by the AI provider endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireFormat {
    /// OpenAI chat completions (`POST {base_url}/chat/completions`, Bearer key).
    ///
    /// Also spoken by Mistral, Ollama, and the OpenAI-compatible Gemini endpoint.
    OpenAiChat,
    /// Anthropic Messages (`POST {base_url}/v1/messages`, `x-api-key` and `anthropic-version`).
    AnthropicMessages,
}

/// Provider settings used for every call made by an [`AiUtility`].
#[derive(Debug, Clone)]
pub struct AiSettings {
    pub wire_format: WireFormat,
    /// Base URL of the provider, such as `https://api.openai.com/v1/` or `https://api.anthropic.com/v1/`.
    pub base_url: Url,
    /// Model identifier, passed to the provider as is.
    pub model: String,
    pub api_key: SecretString,
    pub max_output_tokens: u32,
}

/// One user action found in a session transcript.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    /// Elapsed time since the start of the session.
    pub offset: Duration,
    pub description: String,
    pub object: Option<String>,
    pub parameters: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The provider request failed; `message` never contains the API key.
    #[error("AI provider request failed: {message}")]
    Request { status: Option<u16>, message: String },
    #[error("AI response has no valid action line ({invalid_lines} invalid lines)")]
    NoValidAction { invalid_lines: usize },
}

/// Runs purpose-level AI requests against one provider.
#[derive(Debug, Clone)]
pub struct AiUtility {
    http_client: reqwest::Client,
    settings: AiSettings,
}

impl AiUtility {
    /// Creates a utility that sends its requests through `http_client`, so the caller's proxy and TLS policy apply.
    pub fn new(http_client: reqwest::Client, settings: AiSettings) -> Self {
        Self { http_client, settings }
    }

    /// Asks the model which actions the user performed in a session transcript.
    ///
    /// Each line of `input` must start with the elapsed time in seconds between square brackets, such as `[12.5] ls`.
    /// Invalid lines in the model answer are skipped with a warning.
    /// It is an error only when the answer has lines but none of them is a valid action.
    pub async fn describe_session_actions(&self, input: &str) -> Result<Vec<Action>, Error> {
        let answer = self.complete(SESSION_ACTIONS_PROMPT, input).await?;
        parse_actions(&answer)
    }

    async fn complete(&self, preamble: &str, input: &str) -> Result<String, Error> {
        let settings = &self.settings;
        let api_key = settings.api_key.expose_secret();

        debug!(
            wire_format = ?settings.wire_format,
            model = %settings.model,
            base_url = %settings.base_url,
            input_len = input.len(),
            "Send AI completion request"
        );

        let result = match settings.wire_format {
            WireFormat::OpenAiChat => {
                let client = openai::CompletionsClient::builder()
                    .api_key(api_key)
                    .base_url(settings.base_url.as_str())
                    .http_client(self.http_client.clone())
                    .build()
                    .map_err(|error| request_error(None, &error, api_key))?;
                complete_with(client.completion_model(&settings.model), preamble, input, settings).await
            }
            WireFormat::AnthropicMessages => {
                let client = anthropic::Client::builder()
                    .api_key(api_key)
                    .base_url(settings.base_url.as_str())
                    .http_client(self.http_client.clone())
                    .build()
                    .map_err(|error| request_error(None, &error, api_key))?;
                complete_with(client.completion_model(&settings.model), preamble, input, settings).await
            }
        };

        result.map_err(|error| {
            request_error(
                error.provider_response_status().map(|status| status.as_u16()),
                &error,
                api_key,
            )
        })
    }
}

async fn complete_with<M: CompletionModel + Clone>(
    model: M,
    preamble: &str,
    input: &str,
    settings: &AiSettings,
) -> Result<String, CompletionError> {
    let response = model
        .completion_request(input)
        .preamble(preamble.to_owned())
        .max_tokens(u64::from(settings.max_output_tokens))
        .send()
        .await?;

    let text = response
        .choice
        .into_iter()
        .filter_map(|content| match content {
            AssistantContent::Text(text) => Some(text.text),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");

    debug!(output_len = text.len(), "Received AI completion");

    Ok(text)
}

fn request_error(status: Option<u16>, error: &dyn std::error::Error, api_key: &str) -> Error {
    Error::Request {
        status,
        message: redact(error.to_string(), api_key),
    }
}

// Provider error bodies may echo the API key back.
fn redact(message: String, api_key: &str) -> String {
    if api_key.is_empty() {
        message
    } else {
        message.replace(api_key, "[REDACTED]")
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActionLine {
    offset_seconds: f64,
    description: String,
    #[serde(default)]
    object: Option<String>,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
}

fn parse_actions(answer: &str) -> Result<Vec<Action>, Error> {
    let mut actions = Vec::new();
    let mut invalid_lines = 0usize;

    for (index, line) in answer.lines().enumerate() {
        let line = line.trim();

        if line.is_empty() || line.starts_with("```") {
            continue;
        }

        match parse_action_line(line) {
            Ok(action) => actions.push(action),
            Err(reason) => {
                invalid_lines += 1;
                warn!(line_number = index + 1, %reason, "Skipped invalid AI action line");
            }
        }
    }

    if actions.is_empty() && invalid_lines > 0 {
        return Err(Error::NoValidAction { invalid_lines });
    }

    Ok(actions)
}

// The reason never quotes the line, because the line may contain session data.
fn parse_action_line(line: &str) -> Result<Action, String> {
    let parsed: ActionLine = serde_json::from_str(line)
        .map_err(|error| format!("{:?} error at column {}", error.classify(), error.column()))?;

    let offset = Duration::try_from_secs_f64(parsed.offset_seconds).map_err(|_| "invalid offsetSeconds".to_owned())?;

    let description = parsed.description.trim();
    if description.is_empty() {
        return Err("empty description".to_owned());
    }

    Ok(Action {
        offset,
        description: description.to_owned(),
        object: parsed
            .object
            .map(|object| object.trim().to_owned())
            .filter(|object| !object.is_empty()),
        parameters: parsed.parameters,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code can panic on errors")]

    use super::*;

    #[test]
    fn parses_valid_lines() {
        let answer = concat!(
            "{\"offsetSeconds\":1.5,\"description\":\"Listed files\",\"object\":\"/var/log\",\"parameters\":{\"Command\":\"ls\"}}\n",
            "\n",
            "{\"offsetSeconds\":3,\"description\":\"Opened a shell\"}\n",
        );

        let actions = parse_actions(answer).unwrap();

        assert_eq!(
            actions,
            vec![
                Action {
                    offset: Duration::from_millis(1500),
                    description: "Listed files".to_owned(),
                    object: Some("/var/log".to_owned()),
                    parameters: BTreeMap::from([("Command".to_owned(), "ls".to_owned())]),
                },
                Action {
                    offset: Duration::from_secs(3),
                    description: "Opened a shell".to_owned(),
                    object: None,
                    parameters: BTreeMap::new(),
                },
            ]
        );
    }

    #[test]
    fn skips_code_fences_and_invalid_lines() {
        let answer = concat!(
            "```jsonl\n",
            "{\"offsetSeconds\":1,\"description\":\"Listed files\"}\n",
            "Here are the actions:\n",
            "{\"offsetSeconds\":-1,\"description\":\"Negative offset\"}\n",
            "{\"offsetSeconds\":2,\"description\":\"  \"}\n",
            "{\"offsetSeconds\":2,\"description\":\"Numeric parameter\",\"parameters\":{\"Count\":5}}\n",
            "```\n",
        );

        let actions = parse_actions(answer).unwrap();

        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].description, "Listed files");
    }

    #[test]
    fn empty_answer_means_no_action() {
        assert_eq!(parse_actions("").unwrap(), Vec::new());
        assert_eq!(parse_actions("\n```\n```\n").unwrap(), Vec::new());
    }

    #[test]
    fn answer_without_valid_line_is_an_error() {
        let error = parse_actions("not json\n{\"description\":\"no offset\"}\n").unwrap_err();

        assert!(matches!(error, Error::NoValidAction { invalid_lines: 2 }));
    }

    #[test]
    fn invalid_line_reason_does_not_quote_the_line() {
        let reason =
            parse_action_line("{\"offsetSeconds\":1,\"description\":\"secret-value\",\"parameters\":{\"a\":1}}")
                .unwrap_err();

        assert!(!reason.contains("secret-value"));
    }

    #[test]
    fn prompt_asks_for_the_parsed_fields() {
        for field in ["offsetSeconds", "description", "object", "parameters", "JSON Lines"] {
            assert!(SESSION_ACTIONS_PROMPT.contains(field), "prompt is missing {field}");
        }
    }

    #[test]
    fn debug_redacts_api_key() {
        let settings = AiSettings {
            wire_format: WireFormat::OpenAiChat,
            base_url: Url::parse("https://api.openai.com/v1/").unwrap(),
            model: "gpt-test".to_owned(),
            api_key: SecretString::from("sk-very-secret"),
            max_output_tokens: 100,
        };

        assert!(!format!("{settings:?}").contains("sk-very-secret"));
    }

    #[test]
    fn error_message_redacts_api_key() {
        let error = std::io::Error::other("invalid key sk-very-secret provided");

        let error = request_error(Some(401), &error, "sk-very-secret");

        assert!(!error.to_string().contains("sk-very-secret"));
        assert!(!format!("{error:?}").contains("sk-very-secret"));
        assert!(error.to_string().contains("[REDACTED]"));
    }
}
