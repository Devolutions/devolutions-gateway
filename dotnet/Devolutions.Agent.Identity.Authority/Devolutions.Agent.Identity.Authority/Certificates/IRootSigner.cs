using System.Security.Cryptography.X509Certificates;

namespace Devolutions.Agent.Identity.Authority;

/// <summary>
/// The root that issues identity certificates, implemented by the host, which keeps the root's private key.
/// </summary>
public interface IRootSigner
{
    /// <summary>
    /// The root certificate, which must have a subject key identifier,
    /// and fit the chain profile of CONTRACT.agent-identity.md §4: a P-384 key, a signature with ecdsa-with-SHA384,
    /// basicConstraints with cA set, and key usage with keyCertSign.
    /// </summary>
    /// <remarks>
    /// Its subject becomes the issuer of each identity certificate,
    /// and its subject key identifier becomes their authority key identifier.
    /// </remarks>
    X509Certificate2 Certificate { get; }

    /// <summary>
    /// Signs identity certificates with the private key of <see cref="Certificate"/>, with ecdsa-with-SHA384.
    /// </summary>
    X509SignatureGenerator SignatureGenerator { get; }
}
