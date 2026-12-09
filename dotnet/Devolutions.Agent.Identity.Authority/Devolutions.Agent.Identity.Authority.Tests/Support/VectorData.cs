namespace Devolutions.Agent.Identity.Authority.Tests;

/// <summary>
/// Theory data that yields one row per vector name, so that each vector runs and reports as its own test.
/// </summary>
public static class VectorData
{
    public static TheoryData<string> CsrNames =>
        new(TestVectors.Instance.Csr.Keys);

    public static TheoryData<string> HttpSignatureCaseNames =>
        new(TestVectors.Instance.HttpSignature.Cases.Select(c => c.Name));

    public static TheoryData<string> HttpSignatureSequenceNames =>
        new(TestVectors.Instance.HttpSignature.Sequences.Select(sequence => sequence.Name));

    public static TheoryData<string> ChannelProofCaseNames =>
        new(TestVectors.Instance.ChannelProof.Cases.Select(c => c.Name));

    public static TheoryData<string> ChannelProofCaseWithOwnChallengeNames =>
        new(TestVectors.Instance.ChannelProof.Cases.Where(c => c.Challenge is not null).Select(c => c.Name));

    public static TheoryData<string> Rfc6979Messages =>
        new(TestVectors.Instance.Rfc6979A26.Cases.Select(c => c.Message));
}
