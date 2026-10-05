//! `ai-log` task: describes what the user did in one session and stores the result as a new log of that session.

use secrecy::{ExposeSecret as _, SecretString};
use uuid::Uuid;

use super::ai::AiSettings;
use super::{
    EphemeralParts, EphemeralTask, RetryPolicy, SECRETS_LOST_ERROR, TaskCtx, TaskError, TaskErrorCode, TaskKind,
};
use crate::DgwState;
use crate::token::AiLogPayload;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiLogTarget {
    pub session_id: Uuid,
}

/// Progress of a running `ai-log` task.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "kebab-case", tag = "step")]
pub enum AiLogSubstate {
    #[default]
    Preparing,
}

#[derive(Debug, Serialize)]
pub enum AiLogOutput {}

pub enum AiLogTask {}

impl TaskKind for AiLogTask {
    const KIND: &'static str = "ai-log";
    const RETRY: RetryPolicy = RetryPolicy::JOB_QUEUE;

    type Payload = AiLogPayload;
    type Target = AiLogTarget;
    type Params = AiSettings;
    type Substate = AiLogSubstate;
    type Output = AiLogOutput;

    async fn run(ctx: TaskCtx<Self>) -> Result<AiLogOutput, TaskError> {
        let Some(api_key) = ctx.secrets() else {
            return Err(TaskError::Permanent(SECRETS_LOST_ERROR.to_owned()));
        };

        let _client = ctx.params.client(&ctx.state, api_key)?;

        Err(TaskError::Permanent("ai-log task not implemented yet".to_owned()))
    }
}

impl EphemeralTask for AiLogTask {
    /// API key of the AI provider.
    type Secrets = SecretString;

    fn prepare(
        state: &DgwState,
        payload: AiLogPayload,
        secret: Option<SecretString>,
    ) -> Result<EphemeralParts<Self>, TaskErrorCode> {
        let AiLogPayload {
            session_id,
            provider,
            model,
            base_url,
            max_output_tokens,
            secret_sha256,
        } = payload;

        let api_key = secret.ok_or(TaskErrorCode::MissingSecret)?;

        if !secret_sha256.matches(api_key.expose_secret().as_bytes()) {
            return Err(TaskErrorCode::SecretMismatch);
        }

        if state.recordings.active_recordings.contains(session_id) {
            return Err(TaskErrorCode::RecordingActive);
        }

        let settings = AiSettings {
            provider,
            model,
            base_url,
            max_output_tokens,
        };

        settings.check(state, &api_key)?;

        Ok(EphemeralParts {
            target: AiLogTarget { session_id },
            params: settings,
            secrets: api_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const API_KEY: &str = "sk-ai-log-test-secret";

    const CONFIG: &str = r#"{
        "ProvisionerPublicKeyData": {
            "Value": "mMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4vuqLOkl1pWobt6su1XO9VskgCAwevEGs6kkNjJQBwkGnPKYLmNF1E/af1yCocfVn/OnPf9e4x+lXVyZ6LMDJxFxu+axdgOq3Ld392J1iAEbfvwlyRFnEXFOJNyylqg3bY6LvnWHL/XZczVdMD9xYfq2sO9bg3xjRW4s7r9EEYOFjqVT3VFznH9iWJVtcSEKukmS/3uKoO6lGhacvu0HhjXXdgq0R8zvR4XRJ9Fcnf0f9Ypoc+i6L80NVjrRCeVOH+Ld/2fA9bocpfLarcVqG3RjS+qgOtpyCc0jWVFF4zaGQ7LUDFkEIYILkICeMMn2ll29hmZNzsJzZJ9s6NocgQIDAQAB"
        },
        "Listeners": [{ "InternalUrl": "http://*:7171", "ExternalUrl": "https://*:7171" }],
        "Proxy": { "Mode": "Off" }
    }"#;

    fn payload() -> AiLogPayload {
        use sha2::Digest as _;

        serde_json::from_value(serde_json::json!({
            "session_id": Uuid::new_v4(),
            "provider": "openai",
            "model": "gpt-test",
            "secret_sha256": hex::encode(sha2::Sha256::digest(API_KEY)),
        }))
        .expect("valid payload")
    }

    fn api_key() -> Option<SecretString> {
        Some(SecretString::from(API_KEY))
    }

    #[tokio::test]
    async fn refuses_a_session_that_is_still_recording() {
        let (state, _handles) = DgwState::mock(CONFIG).expect("mock state");
        let payload = payload();
        state.recordings.active_recordings.insert(payload.session_id);

        let error = AiLogTask::prepare(&state, payload, api_key())
            .err()
            .expect("session is busy");

        assert_eq!(error, TaskErrorCode::RecordingActive);
    }

    #[tokio::test]
    async fn persisted_settings_never_hold_the_api_key() {
        let (state, _handles) = DgwState::mock(CONFIG).expect("mock state");
        let payload = payload();
        let session_id = payload.session_id;

        let EphemeralParts {
            target,
            params: settings,
            secrets: api_key,
        } = AiLogTask::prepare(&state, payload, api_key()).expect("valid task");

        assert_eq!(target.session_id, session_id);
        let persisted = serde_json::to_string(&settings).expect("serializable settings");
        assert_eq!(
            persisted,
            r#"{"provider":"openai","model":"gpt-test","baseUrl":null,"maxOutputTokens":null}"#
        );
        assert!(!format!("{settings:?}").contains(API_KEY));
        assert!(!format!("{api_key:?}").contains(API_KEY));
    }

    #[tokio::test]
    async fn refuses_a_missing_secret() {
        let (state, _handles) = DgwState::mock(CONFIG).expect("mock state");

        let error = AiLogTask::prepare(&state, payload(), None).err().expect("no secret");

        assert_eq!(error, TaskErrorCode::MissingSecret);
    }

    #[tokio::test]
    async fn refuses_a_secret_that_the_token_does_not_bind() {
        let (state, _handles) = DgwState::mock(CONFIG).expect("mock state");

        let error = AiLogTask::prepare(&state, payload(), Some(SecretString::from("sk-someone-else")))
            .err()
            .expect("other secret");

        assert_eq!(error, TaskErrorCode::SecretMismatch);
    }

    #[tokio::test]
    async fn invalid_ai_settings_are_refused_with_a_code() {
        let (state, _handles) = DgwState::mock(CONFIG).expect("mock state");
        let mut payload = payload();
        payload.model = " ".to_owned();

        let error = AiLogTask::prepare(&state, payload, api_key())
            .err()
            .expect("empty model");

        assert_eq!(error, TaskErrorCode::MissingModel);
    }
}
