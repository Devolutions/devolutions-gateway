using System.Text.Json.Serialization;

namespace Devolutions.Gateway.Utils;

/// <summary>
/// Payload of an <c>ai-log</c> task.
/// </summary>
/// <remarks>
/// The API key is not part of the token: send it in the <see cref="TaskSecret.HeaderName"/> header of the task request.
/// </remarks>
public class AiLogPayload : TaskPayload
{
    [JsonIgnore]
    public override TaskKind Kind => TaskKind.AiLog;

    /// <summary>
    /// Session to describe.
    /// </summary>
    [JsonPropertyName("session_id")]
    public Guid SessionId { get; }

    [JsonPropertyName("provider")]
    public AiProvider Provider { get; }

    /// <summary>
    /// Model identifier, passed to the provider as is.
    /// </summary>
    [JsonPropertyName("model")]
    public string Model { get; }

    /// <summary>
    /// Overrides the provider default; required for <see cref="AiProvider.OpenAiCompatible"/>.
    /// </summary>
    [JsonPropertyName("base_url")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? BaseUrl { get; init; }

    /// <summary>
    /// Upper bound of tokens in each AI answer.
    /// </summary>
    [JsonPropertyName("max_output_tokens")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public uint? MaxOutputTokens { get; init; }

    [JsonPropertyName("secret_sha256")]
    public string SecretSha256 { get; }

    /// <param name="sessionId">Session to describe.</param>
    /// <param name="provider">AI provider to call.</param>
    /// <param name="model">Model identifier, passed to the provider as is.</param>
    /// <param name="apiKey">API key of the provider; only its digest goes into the token.</param>
    public AiLogPayload(Guid sessionId, AiProvider provider, string model, string apiKey)
    {
        this.SessionId = sessionId;
        this.Provider = provider;
        this.Model = model;
        this.SecretSha256 = TaskSecret.Sha256(apiKey);
    }
}
