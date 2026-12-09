using System.Security.Cryptography;

namespace Devolutions.Agent.Identity.Authority;

/// <summary>
/// The signature algorithm of request signatures and channel proofs: ECDSA P-384 over SHA-384, as raw <c>r‖s</c>.
/// </summary>
internal static class EcdsaP384Signature
{
    /// <summary>
    /// The length of a signature: <c>r</c> and <c>s</c>,
    /// each a 48-byte big-endian unsigned integer left-padded with zeros.
    /// </summary>
    public const int Length = 96;

    /// <summary>
    /// Verifies a signature over data, as RFC 9421 §3.3.5 defines for <c>ecdsa-p384-sha384</c>.
    /// </summary>
    /// <param name="publicKey">A P-384 public key.</param>
    /// <param name="data">The signed bytes, which are hashed with SHA-384.</param>
    /// <param name="signature">The signature, which fails unless it is exactly 96 bytes.</param>
    public static bool Verify(ECDsa publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        return signature.Length == Length
            && publicKey.VerifyData(
                data,
                signature,
                HashAlgorithmName.SHA384,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }
}
