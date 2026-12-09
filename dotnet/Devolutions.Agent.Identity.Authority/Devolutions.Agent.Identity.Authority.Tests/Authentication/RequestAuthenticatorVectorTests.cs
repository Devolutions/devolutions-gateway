using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Devolutions.Agent.Identity.Authority.Tests;

/// <summary>
/// The shared request signature vectors, run as their <c>evaluation</c> field says.
/// </summary>
public class RequestAuthenticatorVectorTests
{
    // RFC 6979 Appendix A.2.6: the P-384 public key, and the r and s of each message under SHA-384.
    private const string Rfc6979Ux =
        "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13";

    private const string Rfc6979Uy =
        "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720";

    private const string Rfc6979SampleR =
        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46";

    private const string Rfc6979SampleS =
        "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8";

    private const string Rfc6979TestR =
        "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB";

    private const string Rfc6979TestS =
        "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5";

    private static readonly Dictionary<string, (string R, string S)> Rfc6979Signatures = new()
    {
        ["sample"] = (Rfc6979SampleR, Rfc6979SampleS),
        ["test"] = (Rfc6979TestR, Rfc6979TestS),
    };

    private static HttpSignatureVectors Vectors => TestVectors.Instance.HttpSignature;

    public static TheoryData<string> OkCaseNames =>
        new(Vectors.Cases.Where(c => c.Expected == "ok").Select(c => c.Name));

    public static TheoryData<string> FailingCaseNames =>
        new(Vectors.Cases.Where(c => c.Expected != "ok").Select(c => c.Name));

    public static TheoryData<string> OkSignedRequestCaseNames =>
        new(Vectors.Cases.Where(c => c.Expected == "ok" && c.Endpoint != "connect").Select(c => c.Name));

    // Each case isolates one rule of CONTRACT.agent-identity.md §6 or its precedence,
    // so any outcome but the vector's breaks that rule.
    // oracle: reference docs/agent-identity/test-vectors.json http_signature.cases
    [Theory]
    [MemberData(nameof(VectorData.HttpSignatureCaseNames), MemberType = typeof(VectorData))]
    public async Task CaseReturnsItsExpectedOutcome(string name)
    {
        HttpSignatureCaseVector vector = Vectors.Case(name);
        VectorAuthority authority = new();

        VectorOutcome outcome = await authority.RunAsync(vector);

        Assert.Equal(vector.Expected, outcome.Outcome);
    }

    // test-vectors.json http_signature.sequences, with CONTRACT.agent-identity.md §6 step 6.
    // A replayed nonce must fail, a nonce must survive a request that failed verification,
    // and a nonce accepted for one operation must not authenticate another.
    // oracle: reference docs/agent-identity/test-vectors.json http_signature.sequences
    [Theory]
    [MemberData(nameof(VectorData.HttpSignatureSequenceNames), MemberType = typeof(VectorData))]
    public async Task SequenceReturnsItsExpectedOutcomes(string name)
    {
        HttpSignatureSequenceVector sequence = Vectors.Sequence(name);
        VectorAuthority authority = new();
        List<string> outcomes = [];

        foreach (string step in sequence.Steps)
        {
            outcomes.Add((await authority.RunAsync(Vectors.Case(step))).Outcome);
        }

        Assert.Equal(sequence.Expected, outcomes);
    }

    // test-vectors.json signature_base of each case, as RFC 9421 §2.5 builds it.
    // A signature base that differs from the signed one in any byte fails verification for every agent,
    // and an accepted request does not show which byte the verifier would get wrong in another request.
    // oracle: reference docs/agent-identity/test-vectors.json http_signature.cases
    // oracle: spec RFC 9421 §2.5
    [Theory]
    [MemberData(nameof(OkCaseNames))]
    public void OkCaseSignatureBaseIsTheVectorBase(string name)
    {
        HttpSignatureCaseVector vector = Vectors.Case(name);
        SignedOperation operation = SignedOperation.For(VectorAuthority.Operation(vector.Endpoint));

        Assert.True(
            SignatureFields.TryParse(
                operation,
                VectorAuthority.Lines(vector.Headers.SignatureInput),
                VectorAuthority.Lines(vector.Headers.Signature),
                VectorAuthority.Lines(vector.Headers.ContentDigest),
                out SignatureFields? fields,
                out string? failureDetail),
            failureDetail);
        Assert.True(fields.TryBuildSignatureBase(vector.Method, out byte[]? signatureBase));
        Assert.Equal(Encoding.UTF8.GetBytes(vector.SignatureBase), signatureBase);
    }

    // RFC 6979 Appendix A.2.6 gives P-384 / SHA-384 signatures under its own key, a known answer from outside the
    // project, so the primitive fails it if it hashes with another algorithm or reads another signature layout.
    // oracle: spec RFC 6979 §A.2.6
    [Theory]
    [InlineData("sample", Rfc6979SampleR, Rfc6979SampleS)]
    [InlineData("test", Rfc6979TestR, Rfc6979TestS)]
    public void Rfc6979P384Sha384SignatureVerifies(string message, string r, string s)
    {
        using ECDsa publicKey = Rfc6979PublicKey(Rfc6979Ux, Rfc6979Uy);

        bool valid = EcdsaP384Signature.Verify(
            publicKey,
            Encoding.UTF8.GetBytes(message),
            Convert.FromHexString(r + s));

        Assert.True(valid);
    }

    // The shared file's copy of RFC 6979 Appendix A.2.6 is the RFC's: its key, and for each message its r and s,
    // whose r‖s is its signature, which verifies.
    // oracle: spec RFC 6979 §A.2.6
    // oracle: reference docs/agent-identity/test-vectors.json rfc6979_a_2_6
    [Theory]
    [MemberData(nameof(VectorData.Rfc6979Messages), MemberType = typeof(VectorData))]
    public void Rfc6979VectorHoldsTheRfcValues(string message)
    {
        Rfc6979Vector vector = TestVectors.Instance.Rfc6979A26;
        Rfc6979CaseVector signature = vector.Case(message);
        using ECDsa publicKey = Rfc6979PublicKey(vector.Ux, vector.Uy);

        bool valid = EcdsaP384Signature.Verify(publicKey, Encoding.UTF8.GetBytes(message), signature.Signature);

        Assert.True(valid);
        Assert.Equal(Rfc6979Ux, vector.Ux);
        Assert.Equal(Rfc6979Uy, vector.Uy);
        Assert.Equal(Rfc6979Signatures[message], (signature.R, signature.S));
        Assert.Equal(Convert.FromHexString(signature.R + signature.S), signature.Signature);
    }

    // Nonces are committed only after the signature verifies, so garbage requests cannot burn nonces.
    // With an empty nonce store, every failing case fails before step 6.
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §signatures
    [Theory]
    [MemberData(nameof(FailingCaseNames))]
    public async Task FailingCaseRecordsNoNonce(string name)
    {
        VectorAuthority authority = new();

        await authority.RunAsync(Vectors.Case(name));

        Assert.Empty(authority.Nonces.Calls);
    }

    // The failure detail goes to host logs, so a detail that echoed the request would carry text the sender chose,
    // and a captured signature, into those logs.
    // oracle: intent dotnet/Devolutions.Agent.Identity.Authority/INTENT.md §Failure details
    [Theory]
    [MemberData(nameof(FailingCaseNames))]
    public async Task FailingCaseDetailHoldsNoRequestData(string name)
    {
        HttpSignatureCaseVector vector = Vectors.Case(name);
        VectorAuthority authority = new();

        VectorOutcome outcome = await authority.RunAsync(vector);

        string[] headers =
        [
            .. new[] { vector.Headers.SignatureInput, vector.Headers.Signature, vector.Headers.ContentDigest }
                .OfType<string>(),
        ];
        IEnumerable<string> values = headers
            .SelectMany(header => Regex.Matches(header, "(?:keyid|nonce)=\"([^\"]+)\"|=:([^:]+):"))
            .Select(match => match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value);
        Assert.All(headers.Concat(values), value => Assert.DoesNotContain(value, outcome.FailureDetail));
    }

    // CONTRACT.agent-identity.md §6 step 6 accepts each (keyid, nonce) pair once, and the shared intent keeps each
    // accepted nonce until 60 s after its signature expires, the last instant at which step 3 accepts the signature.
    // The store call follows the last check of the window and may discard the pair once retainUntil has passed,
    // so a copy of the signature accepted at that instant reaches the store after it, and the pair must outlive it.
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §signatures
    // oracle: intent docs/agent-identity/INTENT.agent-identity.md §Request authentication
    [Theory]
    [MemberData(nameof(OkCaseNames))]
    public async Task OkCaseRecordsItsNonceOnceUntilAfterItsWindowCloses(string name)
    {
        HttpSignatureCaseVector vector = Vectors.Case(name);
        VectorAuthority authority = new();

        await authority.RunAsync(vector);

        string signatureInput = vector.Headers.SignatureInput!;
        long expires = long.Parse(Parameter(signatureInput, "expires"), CultureInfo.InvariantCulture);
        DateTimeOffset windowEnd = DateTimeOffset.FromUnixTimeSeconds(expires + 60);
        (string KeyId, string Nonce, DateTimeOffset RetainUntil) call = Assert.Single(authority.Nonces.Calls);
        Assert.Equal(Parameter(signatureInput, "keyid"), call.KeyId);
        Assert.Equal(Parameter(signatureInput, "nonce"), call.Nonce);
        // oracle: mutant a retainUntil whose margin past the window's end is not 60 s, such as one tick
        Assert.Equal(windowEnd.AddSeconds(60), call.RetainUntil);
    }

    // Code that acts for an identity relies on these facts,
    // such as the status that tells confirm whether to promote the certificate.
    // The registered certificates of the vector file state them, in Unix seconds, independently of any time zone.
    // oracle: reference docs/agent-identity/test-vectors.json http_signature.registered
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §signatures
    [Theory]
    [MemberData(nameof(OkSignedRequestCaseNames))]
    public async Task OkCaseIdentityIsThatOfTheSigningCertificate(string name)
    {
        HttpSignatureCaseVector vector = Vectors.Case(name);
        string keyId = Parameter(vector.Headers.SignatureInput!, "keyid");
        RegisteredCertificateVector registered = Vectors.Registered.Single(r => r.KeyId == keyId);
        VectorAuthority authority = new();
        authority.Clock.Now = vector.Now;
        SignedHttpRequest request = new(
            vector.Method,
            VectorAuthority.Lines(vector.Headers.SignatureInput),
            VectorAuthority.Lines(vector.Headers.Signature),
            VectorAuthority.Lines(vector.Headers.ContentDigest),
            vector.BodyBytes);

        AuthenticationResult result = await authority.Authenticator.AuthenticateAsync(
            VectorAuthority.Operation(vector.Endpoint),
            request);

        Assert.True(result.Succeeded);
        AuthenticatedIdentity identity = result.Identity;
        Assert.Equal(registered.IdentityId, identity.IdentityId);
        Assert.Equal(registered.KeyId, identity.CertificateThumbprint);
        Assert.Equal(registered.CertificateStatus, identity.CertificateStatus.ToString().ToLowerInvariant());
        Assert.Equal(registered.NotBefore, identity.CertificateNotBefore);
        Assert.Equal(registered.NotAfter, identity.CertificateNotAfter);
        // A renewal acts only for an identity that a renew request proved, so the identity carries its operation.
        // oracle: intent dotnet/Devolutions.Agent.Identity.Authority/INTENT.md §Authenticated identity
        Assert.Equal(VectorAuthority.Operation(vector.Endpoint), identity.Operation);
    }

    private static ECDsa Rfc6979PublicKey(string ux, string uy)
    {
        return ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = Convert.FromHexString(ux), Y = Convert.FromHexString(uy) },
        });
    }

    // A parameter value, quoted or not, read from the header text by this test rather than by the library.
    private static string Parameter(string signatureInput, string name)
    {
        return Regex.Match(signatureInput, $";{name}=\"?([^\";]+)").Groups[1].Value;
    }
}
