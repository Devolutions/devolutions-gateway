using System.Security.Cryptography;
using System.Text;

namespace Devolutions.Gateway.Utils;

/// <summary>
/// The secret of a task, such as the API key of an <c>ai-log</c> task.
/// </summary>
/// <remarks>
/// The secret never goes into the TASK token, which is signed but not encrypted.
/// The token holds the SHA-256 of the secret, and the task request sends the secret itself in the <see cref="HeaderName"/> header.
/// Only use it for high-entropy secrets such as API keys: the digest of a guessable secret can be brute-forced.
/// </remarks>
public static class TaskSecret
{
    public const string HeaderName = "X-Devolutions-Task-Secret";

    /// <summary>
    /// SHA-256 of the UTF-8 bytes of the secret, as lowercase hex.
    /// </summary>
    public static string Sha256(string secret)
    {
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
    }
}
