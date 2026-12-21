//! CredSSP client for the target-side leg, backed by Windows SSPI.
//!
//! Outbound Kerberos uses it when the `CredSspUseWindowsSspi` setting is enabled.
//! The operating system runs the security package, so the host's Kerberos policy applies.
//! This includes FAST armoring, which needs a domain-joined host with armoring enabled by policy.
//! The KDC is located by Windows, so a provisioned `krb_kdc` does not apply on this path.
//!
//! The CredSSP exchange follows [MS-CSSP] section 3.1.5 and produces the same messages as the
//! sspi-rs client used on the built-in path.
//!
//! [MS-CSSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cssp/85f57821-40bb-46aa-bfcb-ba9590b8fc30

use std::{io, ptr};

use anyhow::Context as _;
use ironrdp_connector::sspi;
use ironrdp_connector::sspi::credssp::{CredSspMode, EarlyUserAuthResult, TsRequest};
use ironrdp_pdu::nego;
use secrecy::ExposeSecret as _;
use sha2::{Digest as _, Sha256};
use windows_sys::Win32::Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, DecryptMessage, DeleteSecurityContext, EncryptMessage, FreeContextBuffer,
    FreeCredentialsHandle, ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_CONFIDENTIALITY, ISC_REQ_FLAGS, ISC_REQ_INTEGRITY,
    ISC_REQ_MUTUAL_AUTH, ISC_RET_CONFIDENTIALITY, ISC_RET_MUTUAL_AUTH, InitializeSecurityContextW,
    QueryContextAttributesW, SEC_WINNT_AUTH_IDENTITY_EXW, SEC_WINNT_AUTH_IDENTITY_VERSION, SECBUFFER_DATA,
    SECBUFFER_PADDING, SECBUFFER_STREAM, SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR_SIZES, SECPKG_CRED_OUTBOUND,
    SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc, SecPkgContext_Sizes,
};
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::System::Rpc::SEC_WINNT_AUTH_IDENTITY_UNICODE;
use zeroize::Zeroizing;

use crate::credential::AppCredential;

const CLIENT_SERVER_HASH_MAGIC: &[u8] = b"CredSSP Client-To-Server Binding Hash\0";
const SERVER_CLIENT_HASH_MAGIC: &[u8] = b"CredSSP Server-To-Client Binding Hash\0";

/// First TSRequest version that binds the public key through a SHA-256 hash rather than an echo.
const HASH_BINDING_VERSION: u32 = 5;

const NONCE_SIZE: usize = 32;

const EARLY_USER_AUTH_RESULT_SIZE: usize = 4 /* authzResult */;

const CONTEXT_REQUIREMENTS: ISC_REQ_FLAGS =
    ISC_REQ_MUTUAL_AUTH | ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_ALLOCATE_MEMORY;

/// Security package the Windows SSPI client negotiates with the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Package {
    /// SPNEGO restricted to Kerberos, as on the built-in Kerberos leg.
    ///
    /// Excluding NTLM makes a Kerberos failure, such as a FAST policy violation, fail the
    /// connection instead of silently downgrading it.
    Kerberos,
    /// Raw NTLM messages, which exercise the CredSSP exchange without a domain controller.
    #[cfg(test)]
    Ntlm,
}

/// Authenticate to the target as a CredSSP client through Windows SSPI and delegate `credential`.
#[instrument(name = "server_credssp_windows_sspi", level = "debug", ret, skip_all, fields(?package))]
pub(super) async fn perform_credssp_as_client<S>(
    framed: &mut ironrdp_tokio::Framed<S>,
    server_name: String,
    server_public_key: Vec<u8>,
    security_protocol: nego::SecurityProtocol,
    credential: &AppCredential,
    package: Package,
) -> anyhow::Result<()>
where
    S: ironrdp_tokio::FramedRead + ironrdp_tokio::FramedWrite,
{
    let (username, password) = credential.decrypt_password().context("failed to decrypt credentials")?;
    let username = sspi::Username::parse(&username).context("invalid username")?;
    let upn = (username.format() == sspi::UserNameFormat::UserPrincipalName).then(|| username.inner().to_owned());
    // A plaintext copy of the password remains in `identity` until it drops (downstream API limitation).
    let mut identity = sspi::AuthIdentityBuffers::from(sspi::AuthIdentity {
        username,
        password: password.expose_secret().to_owned().into(),
    });
    // The conversion splits a UPN into account and suffix, but an alternate UPN suffix is not the
    // account's domain, so a UPN stays whole with an empty domain, as mstsc sends it.
    if let Some(upn) = upn {
        identity.user = upn.as_str().into();
        identity.domain = sspi::Utf16String::new();
    }

    let target_name = format!(
        "TERMSRV/{}",
        ironrdp_connector::ServerName::new(server_name).into_inner()
    );
    let mut context = SecurityContext::acquire(&identity, package, &target_name)?;
    let client_nonce: [u8; NONCE_SIZE] = rand::random();

    // Security token exchange.
    let mut input_token = None;
    let mut server_version = None;
    let peer_version = loop {
        // InitializeSecurityContextW may contact the KDC, so it runs off the async runtime.
        let (returned, step) = tokio::task::spawn_blocking(move || {
            let step = context.step(input_token.as_deref());
            (context, step)
        })
        .await
        .context("security context task failed")?;
        context = returned;
        let step = step?;

        let mut request = TsRequest {
            nego_tokens: (!step.token.is_empty()).then_some(step.token),
            ..TsRequest::default()
        };

        if step.complete {
            let peer_version =
                server_version.context("security context completed before the server sent a TSRequest")?;
            request.pub_key_auth = Some(encrypt_public_key(
                &mut context,
                &server_public_key,
                &client_nonce,
                peer_version,
            )?);
            request.client_nonce = Some(client_nonce);
            send_ts_request(framed, &request).await?;
            break peer_version;
        }

        send_ts_request(framed, &request).await?;
        let mut response = read_ts_request(framed, &mut server_version).await?;
        input_token = Some(
            response
                .nego_tokens
                .take()
                .context("server TSRequest has no security token")?,
        );
    };

    // Public key binding check.
    let response = read_ts_request(framed, &mut server_version).await?;
    let pub_key_auth = response
        .pub_key_auth
        .context("server TSRequest has no public key binding")?;
    // UNTESTED: a server whose binding does not match `server_public_key` must be rejected here,
    // because this check is what detects a man-in-the-middle on the TLS channel.
    // When changing this code, verify against a server presenting a different TLS key.
    verify_server_public_key(
        &mut context,
        &server_public_key,
        &client_nonce,
        peer_version,
        &pub_key_auth,
    )?;

    // Credential delegation.
    let ts_credentials = Zeroizing::new(
        sspi::credssp::write_ts_credentials(
            &sspi::CredentialsBuffers::AuthIdentity(identity),
            CredSspMode::WithCredentials,
        )
        .context("encode TSCredentials")?,
    );
    let request = TsRequest {
        auth_info: Some(context.encrypt(&ts_credentials).context("encrypt TSCredentials")?),
        ..TsRequest::default()
    };
    send_ts_request(framed, &request).await?;

    if security_protocol.intersects(nego::SecurityProtocol::HYBRID_EX) {
        let pdu = framed
            .read_by_hint(&EarlyUserAuthResultHint)
            .await
            .context("read early user authorization result")?;
        match EarlyUserAuthResult::from_buffer(pdu.as_ref()).context("decode early user authorization result")? {
            EarlyUserAuthResult::Success => {}
            EarlyUserAuthResult::AccessDenied => anyhow::bail!("target denied access to the delegated credentials"),
        }
    }

    debug!("CredSSP with Windows SSPI completed");

    Ok(())
}

async fn send_ts_request<S>(framed: &mut ironrdp_tokio::Framed<S>, request: &TsRequest) -> anyhow::Result<()>
where
    S: ironrdp_tokio::FramedWrite,
{
    use ironrdp_tokio::FramedWrite as _;

    let mut buf = Vec::with_capacity(usize::from(request.buffer_len().context("compute TSRequest length")?));
    request.encode_ts_request(&mut buf).context("encode TSRequest")?;
    framed.write_all(&buf).await.context("write TSRequest")?;
    Ok(())
}

/// Read a TSRequest, fail on a server error status, and pin the server's protocol version.
async fn read_ts_request<S>(
    framed: &mut ironrdp_tokio::Framed<S>,
    peer_version: &mut Option<u32>,
) -> anyhow::Result<TsRequest>
where
    S: ironrdp_tokio::FramedRead,
{
    let pdu = framed.read_by_hint(&TsRequestHint).await.context("read TSRequest")?;
    let request = TsRequest::from_buffer(pdu.as_ref()).context("decode TSRequest")?;
    request.check_error().context("server rejected CredSSP")?;

    match *peer_version {
        None => *peer_version = Some(request.version),
        Some(version) if version == request.version => {}
        Some(version) => anyhow::bail!("server changed CredSSP version from {version} to {}", request.version),
    }

    Ok(request)
}

fn encrypt_public_key(
    context: &mut SecurityContext,
    public_key: &[u8],
    client_nonce: &[u8; NONCE_SIZE],
    peer_version: u32,
) -> anyhow::Result<Vec<u8>> {
    let encrypted = if peer_version < HASH_BINDING_VERSION {
        context.encrypt(public_key)
    } else {
        context.encrypt(&binding_hash(CLIENT_SERVER_HASH_MAGIC, client_nonce, public_key))
    };
    encrypted.context("encrypt public key binding")
}

fn verify_server_public_key(
    context: &mut SecurityContext,
    public_key: &[u8],
    client_nonce: &[u8; NONCE_SIZE],
    peer_version: u32,
    pub_key_auth: &[u8],
) -> anyhow::Result<()> {
    let decrypted = context
        .decrypt(pub_key_auth)
        .context("decrypt server public key binding")?;

    let matches = if peer_version < HASH_BINDING_VERSION {
        // Before version 5 the server echoes the public key incremented as a little-endian integer.
        let mut expected = public_key.to_vec();
        increment_le(&mut expected);
        decrypted == expected
    } else {
        decrypted == binding_hash(SERVER_CLIENT_HASH_MAGIC, client_nonce, public_key)
    };

    anyhow::ensure!(matches, "server public key binding does not match the TLS public key");

    Ok(())
}

fn binding_hash(magic: &[u8], client_nonce: &[u8; NONCE_SIZE], public_key: &[u8]) -> Vec<u8> {
    Sha256::new()
        .chain_update(magic)
        .chain_update(client_nonce)
        .chain_update(public_key)
        .finalize()
        .to_vec()
}

fn increment_le(buffer: &mut [u8]) {
    for byte in buffer {
        let (value, overflow) = byte.overflowing_add(1);
        *byte = value;
        if !overflow {
            break;
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct TsRequestHint;

impl ironrdp_pdu::PduHint for TsRequestHint {
    fn find_size(&self, bytes: &[u8]) -> ironrdp_core::DecodeResult<Option<(bool, usize)>> {
        match TsRequest::read_length(bytes) {
            Ok(length) => Ok(Some((true, length))),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(error) => Err(ironrdp_core::other_err!("TsRequestHint", source: error)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct EarlyUserAuthResultHint;

impl ironrdp_pdu::PduHint for EarlyUserAuthResultHint {
    fn find_size(&self, _: &[u8]) -> ironrdp_core::DecodeResult<Option<(bool, usize)>> {
        Ok(Some((true, EARLY_USER_AUTH_RESULT_SIZE)))
    }
}

struct Step {
    token: Vec<u8>,
    complete: bool,
}

/// Client credentials and security context, released on drop.
struct SecurityContext {
    package: Package,
    credentials: SecHandle,
    /// INVARIANT: `Some` once `InitializeSecurityContextW` has created the context.
    context: Option<SecHandle>,
    /// Nul-terminated service principal name.
    target_name: Vec<u16>,
    /// INVARIANT: `Some` once the context is complete.
    message_sizes: Option<MessageSizes>,
}

/// Buffer sizes `EncryptMessage` needs, from `SECPKG_ATTR_SIZES`.
#[derive(Clone, Copy)]
struct MessageSizes {
    security_trailer: usize,
    block: usize,
}

impl SecurityContext {
    fn acquire(identity: &sspi::AuthIdentityBuffers, package: Package, target_name: &str) -> anyhow::Result<Self> {
        let mut user = identity.user.as_slice().to_vec();
        let mut domain = identity.domain.as_slice().to_vec();
        let mut password = Zeroizing::new(identity.password.expose_secret().0.as_slice().to_vec());
        let (package_name, mut package_list) = match package {
            Package::Kerberos => ("Negotiate", wide("Kerberos")),
            #[cfg(test)]
            Package::Ntlm => ("NTLM", Vec::new()),
        };
        let package_name = wide_nul(package_name);

        let (user_ptr, user_len) = wide_field(&mut user)?;
        let (domain_ptr, domain_len) = wide_field(&mut domain)?;
        let (password_ptr, password_len) = wide_field(&mut password)?;
        let (package_list_ptr, package_list_len) = wide_field(&mut package_list)?;
        let auth_data = SEC_WINNT_AUTH_IDENTITY_EXW {
            Version: SEC_WINNT_AUTH_IDENTITY_VERSION,
            Length: u32::try_from(size_of::<SEC_WINNT_AUTH_IDENTITY_EXW>()).context("auth identity size")?,
            User: user_ptr,
            UserLength: user_len,
            Domain: domain_ptr,
            DomainLength: domain_len,
            Password: password_ptr,
            PasswordLength: password_len,
            Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
            PackageList: package_list_ptr,
            PackageListLength: package_list_len,
        };

        let mut credentials = SecHandle::default();
        let mut expiry = 0i64;
        // SAFETY: `package_name` is nul-terminated, `auth_data` and the buffers it points into
        // outlive the call, and the output pointers are valid for writes.
        let status = unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package_name.as_ptr(),
                SECPKG_CRED_OUTBOUND,
                ptr::null(),
                ptr::from_ref(&auth_data).cast(),
                None,
                ptr::null(),
                &mut credentials,
                &mut expiry,
            )
        };
        check_status(status).context("AcquireCredentialsHandleW")?;

        Ok(Self {
            package,
            credentials,
            context: None,
            target_name: wide_nul(target_name),
            message_sizes: None,
        })
    }

    /// Run one `InitializeSecurityContextW` round with the server's token, if any.
    fn step(&mut self, input: Option<&[u8]>) -> anyhow::Result<Step> {
        let mut input = input.map(<[u8]>::to_vec).unwrap_or_default();
        let mut input_buffer = SecBuffer {
            cbBuffer: u32::try_from(input.len()).context("security token too large")?,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: input.as_mut_ptr().cast(),
        };
        let input_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut input_buffer,
        };
        let input_desc_ptr = if self.context.is_some() {
            ptr::from_ref(&input_desc)
        } else {
            ptr::null()
        };

        let mut output_buffer = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: ptr::null_mut(),
        };
        let mut output_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output_buffer,
        };

        let context_ptr = self.context.as_ref().map_or(ptr::null(), ptr::from_ref);
        let mut new_context = self.context.unwrap_or_default();
        let mut attributes = 0u32;
        let mut expiry = 0i64;
        // SAFETY: the handles are live, `target_name` is nul-terminated, the descriptors point to
        // buffers that outlive the call, and the output pointers are valid for writes.
        let status = unsafe {
            InitializeSecurityContextW(
                &self.credentials,
                context_ptr,
                self.target_name.as_ptr(),
                CONTEXT_REQUIREMENTS,
                0,
                SECURITY_NATIVE_DREP,
                input_desc_ptr,
                0,
                &mut new_context,
                &mut output_desc,
                &mut attributes,
                &mut expiry,
            )
        };
        let token = take_allocated_buffer(&output_buffer);

        let complete = match status {
            SEC_E_OK => true,
            SEC_I_CONTINUE_NEEDED => false,
            _ => return Err(io::Error::from_raw_os_error(status)).context("InitializeSecurityContextW"),
        };
        self.context = Some(new_context);
        let token = token?;

        if complete {
            anyhow::ensure!(
                attributes & ISC_RET_CONFIDENTIALITY != 0,
                "security context does not provide confidentiality"
            );
            if self.package == Package::Kerberos {
                anyhow::ensure!(
                    attributes & ISC_RET_MUTUAL_AUTH != 0,
                    "Kerberos security context did not authenticate the server"
                );
            }
            self.message_sizes = Some(self.query_message_sizes()?);
        }

        Ok(Step { token, complete })
    }

    fn query_message_sizes(&self) -> anyhow::Result<MessageSizes> {
        let context = self.context.as_ref().context("security context is not initialized")?;
        let mut sizes = SecPkgContext_Sizes::default();
        // SAFETY: the context is live and `sizes` is the structure SECPKG_ATTR_SIZES writes.
        let status = unsafe { QueryContextAttributesW(context, SECPKG_ATTR_SIZES, ptr::from_mut(&mut sizes).cast()) };
        check_status(status).context("QueryContextAttributesW")?;
        Ok(MessageSizes {
            security_trailer: usize::try_from(sizes.cbSecurityTrailer).context("security trailer size")?,
            block: usize::try_from(sizes.cbBlockSize).context("block size")?,
        })
    }

    /// Encrypt `data` into the CredSSP layout: the security token, the ciphertext, then any padding.
    fn encrypt(&mut self, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (context, sizes) = self.complete_context()?;
        let mut token = vec![0u8; sizes.security_trailer];
        // The data is encrypted in place, and may hold delegated credentials until then.
        let mut data = Zeroizing::new(data.to_vec());
        let mut padding = vec![0u8; sizes.block];
        let mut buffers = [
            SecBuffer {
                cbBuffer: u32::try_from(token.len()).context("security trailer too large")?,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: token.as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: u32::try_from(data.len()).context("message too large")?,
                BufferType: SECBUFFER_DATA,
                pvBuffer: data.as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: u32::try_from(padding.len()).context("block size too large")?,
                BufferType: SECBUFFER_PADDING,
                pvBuffer: padding.as_mut_ptr().cast(),
            },
        ];
        let desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 3,
            pBuffers: buffers.as_mut_ptr(),
        };
        // SAFETY: the context is complete and the descriptor points to buffers that outlive the call.
        let status = unsafe { EncryptMessage(&context, 0, &desc, 0) };
        check_status(status).context("EncryptMessage")?;

        let token_len = usize::try_from(buffers[0].cbBuffer).context("security token length")?;
        let data_len = usize::try_from(buffers[1].cbBuffer).context("ciphertext length")?;
        let padding_len = usize::try_from(buffers[2].cbBuffer).context("padding length")?;
        anyhow::ensure!(
            token_len <= token.len() && data_len <= data.len() && padding_len <= padding.len(),
            "EncryptMessage grew its buffers"
        );
        token.truncate(token_len);
        token.extend_from_slice(&data[..data_len]);
        token.extend_from_slice(&padding[..padding_len]);
        Ok(token)
    }

    /// Decrypt a message in the CredSSP layout: the security token followed by the ciphertext.
    ///
    /// The token length depends on the package and the encryption type, and may differ from the
    /// queried trailer size, so SSPI splits the message itself from a stream buffer.
    fn decrypt(&mut self, message: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (context, _) = self.complete_context()?;
        let mut message = message.to_vec();
        let mut buffers = [
            SecBuffer {
                cbBuffer: u32::try_from(message.len()).context("message too large")?,
                BufferType: SECBUFFER_STREAM,
                pvBuffer: message.as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_DATA,
                pvBuffer: ptr::null_mut(),
            },
        ];
        let desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 2,
            pBuffers: buffers.as_mut_ptr(),
        };
        let mut quality_of_protection = 0u32;
        // SAFETY: the context is complete and the descriptor points to buffers that outlive the call.
        let status = unsafe { DecryptMessage(&context, &desc, 0, &mut quality_of_protection) };
        check_status(status).context("DecryptMessage")?;

        // SSPI decrypts in place and points the data buffer at the plaintext within `message`.
        let plaintext_len = usize::try_from(buffers[1].cbBuffer).context("plaintext length")?;
        let plaintext = buffers[1]
            .pvBuffer
            .addr()
            .checked_sub(message.as_ptr().addr())
            .and_then(|offset| message.get(offset..offset.checked_add(plaintext_len)?))
            .context("DecryptMessage returned plaintext outside the message")?;
        Ok(plaintext.to_vec())
    }

    fn complete_context(&self) -> anyhow::Result<(SecHandle, MessageSizes)> {
        match (self.context, self.message_sizes) {
            (Some(context), Some(sizes)) => Ok((context, sizes)),
            _ => anyhow::bail!("security context is not complete"),
        }
    }
}

impl Drop for SecurityContext {
    fn drop(&mut self) {
        if let Some(context) = &self.context {
            // SAFETY: the context handle is live and is not used after this call.
            unsafe { DeleteSecurityContext(context) };
        }
        // SAFETY: the credentials handle is live and is not used after this call.
        unsafe { FreeCredentialsHandle(&self.credentials) };
    }
}

/// Copy a buffer that SSPI allocated for `ISC_REQ_ALLOCATE_MEMORY`, then free it.
fn take_allocated_buffer(buffer: &SecBuffer) -> anyhow::Result<Vec<u8>> {
    if buffer.pvBuffer.is_null() {
        return Ok(Vec::new());
    }

    let copied = usize::try_from(buffer.cbBuffer).map(|len| {
        // SAFETY: SSPI allocated `cbBuffer` readable bytes at `pvBuffer`.
        let token = unsafe { std::slice::from_raw_parts(buffer.pvBuffer.cast::<u8>(), len) };
        token.to_vec()
    });
    // SAFETY: SSPI allocated `pvBuffer`, and it is not used after this call.
    unsafe { FreeContextBuffer(buffer.pvBuffer) };

    copied.context("security token length")
}

fn check_status(status: windows_sys::core::HRESULT) -> io::Result<()> {
    if status == SEC_E_OK {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().collect()
}

fn wide_nul(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Pointer and length for a `SEC_WINNT_AUTH_IDENTITY_EXW` string field, null when empty.
fn wide_field(value: &mut [u16]) -> anyhow::Result<(*mut u16, u32)> {
    let len = u32::try_from(value.len()).context("auth identity field too long")?;
    let ptr = if value.is_empty() {
        ptr::null_mut()
    } else {
        value.as_mut_ptr()
    };
    Ok((ptr, len))
}
