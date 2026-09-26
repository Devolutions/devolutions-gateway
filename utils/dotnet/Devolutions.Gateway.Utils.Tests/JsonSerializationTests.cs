using System.Text.Json;

namespace Devolutions.Gateway.Utils.Tests;

public class JsonSerializationTests
{
    static readonly Guid gatewayId = new Guid("ccbaad3f-4627-4666-8bb5-cb6a1a7db815");
    static readonly Guid sessionId = new Guid("3e7c1854-f1eb-42d2-b9cb-9303036e50da");

    [Fact]
    public void KdcClaims()
    {
        const string EXPECTED = """{"krb_kdc":"tcp://hello.world:88","krb_realm":"my.realm.com","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new KdcClaims(gatewayId, "tcp://hello.world:88", "MY.REALM.COM");
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void KdcClaimsForCredentialInjection()
    {
        const string EXPECTED = """{"jet_cred_id":"2dd6fb87-5340-4a85-9e96-d383ebef8a41","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = Devolutions.Gateway.Utils.KdcClaims.ForCredentialInjection(gatewayId, Guid.Parse("2dd6fb87-5340-4a85-9e96-d383ebef8a41"));
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaims()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","jet_ap":"rdp","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new JmuxClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaimsWithOptionalParameters()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","jet_ap":"rdp","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815","jet_ttl":3,"jet_rec":"stream"}""";

        var claims = new JmuxClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId, new SessionTtl(3), RecordingPolicy.Stream);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaimsWithExplicitAgent()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","jet_ap":"rdp","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815","jet_agent_id":"4f6c4e0a-2b8e-4d49-9a51-2a8b0d9c7e11"}""";

        var claims = new JmuxClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId);
        claims.AgentId = Guid.Parse("4f6c4e0a-2b8e-4d49-9a51-2a8b0d9c7e11");
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaimsWithAdditionalDestinations()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","dst_addl":["udp://farewell","tcp://and-yet-another-one"],"jet_ap":"rdp","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new JmuxClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId);
        claims.AdditionalDestinations = new List<TargetAddr> { "udp://farewell", "and-yet-another-one" };
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaimsHttpExpanded()
    {
        const string EXPECTED = """{"dst_hst":"http://hello.world:80","dst_addl":["https://hello.world:443","http://www.hello.world:80","https://www.hello.world:443"],"jet_ap":"http","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new JmuxClaims(gatewayId, "http://hello.world", ApplicationProtocol.Http, sessionId);
        claims.HttpExpandAdditionals();
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaimsHttpsExpanded()
    {
        const string EXPECTED = """{"dst_hst":"https://hello.world:443","dst_addl":["udp://farewell","tcp://and-yet-another-one","https://www.hello.world:443"],"jet_ap":"https","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new JmuxClaims(gatewayId, "https://hello.world", ApplicationProtocol.Https, sessionId);
        claims.AdditionalDestinations = new List<TargetAddr> { "udp://farewell", "and-yet-another-one" };
        claims.HttpExpandAdditionals();
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaimsHttpAllowAnyAdditional()
    {
        const string EXPECTED = """{"dst_hst":"http://hello.world:80","dst_addl":["http://*:80","https://*:443"],"jet_ap":"http","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new JmuxClaims(gatewayId, "http://hello.world", ApplicationProtocol.Http, sessionId);
        claims.HttpAllowAnyAdditional();
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaimsHttpAllowAnyPort()
    {
        const string EXPECTED = """{"dst_hst":"http://hello.world:0","dst_addl":["https://example.com:0","tcp://test.com:0"],"jet_ap":"http","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new JmuxClaims(gatewayId, "http://hello.world:80", ApplicationProtocol.Http, sessionId);
        claims.AdditionalDestinations = new List<TargetAddr> { "https://example.com:443", "tcp://test.com:8080" };
        claims.HttpAllowAnyPort();
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JmuxClaimsHttpAllowAnything()
    {
        const string EXPECTED = """{"dst_hst":"http://hello.world:80","dst_addl":["http://*:0","https://*:0"],"jet_ap":"http","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new JmuxClaims(gatewayId, "http://hello.world", ApplicationProtocol.Http, sessionId);
        claims.HttpAllowAnything();
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void AssociationClaims()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","jet_ap":"rdp","jet_cm":"fwd","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new AssociationClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void AssociationClaimsWithOptionalParameters()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","jet_ap":"rdp","jet_cm":"fwd","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815","jet_ttl":120,"jet_rec":"proxy","jet_reuse":0}""";

        var claims = new AssociationClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId, new SessionTtl(120), RecordingPolicy.Proxy, ReusePolicy.Disallow);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void AssociationClaimsWithUnlimitedTtl()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","jet_ap":"rdp","jet_cm":"fwd","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815","jet_ttl":0}""";

        var claims = new AssociationClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId, SessionTtl.Unlimited);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void AssociationClaimsWithExplicitAgent()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","jet_ap":"rdp","jet_cm":"fwd","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815","jet_agent_id":"4f6c4e0a-2b8e-4d49-9a51-2a8b0d9c7e11"}""";

        var claims = new AssociationClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId);
        claims.AgentId = Guid.Parse("4f6c4e0a-2b8e-4d49-9a51-2a8b0d9c7e11");
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void AssociationClaimsWithAlternateDestinations()
    {
        const string EXPECTED = """{"dst_hst":"tcp://hello.world","dst_alt":["tcp://another-host:4222"],"jet_ap":"rdp","jet_cm":"fwd","jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new AssociationClaims(gatewayId, "hello.world", ApplicationProtocol.Rdp, sessionId);
        claims.AlternateDestinations = new List<TargetAddr> { "another-host:4222" };
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void ScopeClaims()
    {
        const string EXPECTED = """{"scope":"*","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new ScopeClaims(gatewayId, AccessScope.Star);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void ScopeClaimsAgentDelete()
    {
        const string EXPECTED = """{"scope":"gateway.agent.delete","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new ScopeClaims(gatewayId, AccessScope.GatewayAgentDelete);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void ScopeClaimsAgentRead()
    {
        const string EXPECTED = """{"scope":"gateway.agent.read","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new ScopeClaims(gatewayId, AccessScope.GatewayAgentRead);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void ScopeClaimsTasksRead()
    {
        const string EXPECTED = """{"scope":"gateway.tasks.read","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new ScopeClaims(gatewayId, AccessScope.GatewayTasksRead);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void TaskClaimsForAiLog()
    {
        const string EXPECTED = """{"jet_task":{"kind":"ai-log","payload":{"session_id":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","provider":"openai","model":"gpt-5-mini","secret_sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}},"jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var payload = new AiLogPayload(sessionId, AiProvider.OpenAi, "gpt-5-mini", "abc");
        var claims = TaskClaims.ForAiLog(gatewayId, payload);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
        Assert.Equal("TASK", claims.GetContentType());
    }

    [Fact]
    public void TaskClaimsForAiLogAllFields()
    {
        const string EXPECTED = """{"jet_task":{"kind":"ai-log","payload":{"session_id":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","provider":"openai-compatible","model":"llama3","base_url":"http://localhost:11434/v1","max_output_tokens":16000,"secret_sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}},"jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var payload = new AiLogPayload(sessionId, AiProvider.OpenAiCompatible, "llama3", "abc")
        {
            BaseUrl = "http://localhost:11434/v1",
            MaxOutputTokens = 16000,
        };
        var claims = TaskClaims.ForAiLog(gatewayId, payload);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void TaskSecretSha256()
    {
        // FIPS 180-2 test vector.
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", TaskSecret.Sha256("abc"));
        Assert.Equal("X-Devolutions-Task-Secret", TaskSecret.HeaderName);
    }

    [Fact]
    public void EnrollmentClaimsAllFields()
    {
        const string EXPECTED = """{"jet_gw_url":"http://gw.example.com:7777","jet_agent_name":"site-a"}""";

        var claims = new EnrollmentClaims("http://gw.example.com:7777", "site-a");
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void NetScanClaims()
    {
        const string EXPECTED = """{"jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new NetScanClaims(gatewayId);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void JrlClaims()
    {
        const string EXPECTED = """{"jrl":{"jti":["2dd6fb87-5340-4a85-9e96-d383ebef8a41","01f2b129-bfbf-44fb-8b6e-5cbaf7a71300"]},"jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        IEnumerable<Guid> revokedJtiValues = new List<Guid>() { Guid.Parse("2dd6fb87-5340-4a85-9e96-d383ebef8a41"), Guid.Parse("01f2b129-bfbf-44fb-8b6e-5cbaf7a71300") };
        RevocationList revocationList = new(revokedJtiValues);
        var claims = new JrlClaims(gatewayId, revocationList);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void RecordingClaims()
    {
        const string EXPECTED = """{"jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_rop":"push","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815"}""";

        var claims = new RecordingClaims(gatewayId, sessionId, RecordingOperation.Push);
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }

    [Fact]
    public void RecordingClaimsWithLongerReuse()
    {
        const string EXPECTED = """{"jet_aid":"3e7c1854-f1eb-42d2-b9cb-9303036e50da","jet_rop":"push","jet_gw_id":"ccbaad3f-4627-4666-8bb5-cb6a1a7db815","jet_reuse":300}""";

        var claims = new RecordingClaims(gatewayId, sessionId, RecordingOperation.Push, ReusePolicy.Allowed(300));
        string result = JsonSerializer.Serialize(claims);
        Assert.Equal(EXPECTED, result);
    }
}
