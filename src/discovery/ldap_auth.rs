use super::{DiscoveryError, DiscoveryResult};
use crate::auth::{AuthConfig, AuthMode, send_network_request};
use ldap3::{Ldap, SaslLayer};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sspi::generator::GeneratorState;
use sspi::{
    BufferType, ClientRequestFlags, CredentialUse, CredentialsBuffers, DataRepresentation,
    EncryptionFlags, Negotiate, SecurityBuffer, SecurityBufferRef, SecurityStatus, Sspi, SspiImpl,
};
use std::{fmt, io, path::Path, sync::Arc};
use x509_parser::{
    prelude::{FromDer, X509Certificate},
    signature_algorithm::SignatureAlgorithm,
};

/// Construct a per-connection RustCrypto TLS configuration without changing the
/// process-global rustls provider (important for embedding the library).
pub(super) fn native_tls_config(ca: Option<&Path>) -> DiscoveryResult<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for certificate in native.certs {
        roots
            .add(certificate)
            .map_err(|error| DiscoveryError::Tls(error.to_string()))?;
    }
    if let Some(path) = ca {
        let bytes = std::fs::read(path)?;
        let mut reader = &bytes[..];
        let certificates = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
        if certificates.is_empty() {
            roots
                .add(rustls::pki_types::CertificateDer::from(bytes))
                .map_err(|error| DiscoveryError::Tls(error.to_string()))?;
        } else {
            for certificate in certificates {
                roots
                    .add(certificate)
                    .map_err(|error| DiscoveryError::Tls(error.to_string()))?;
            }
        }
    }
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|error| DiscoveryError::Tls(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(Arc::new(config))
}

pub(super) async fn bind(ldap: &mut Ldap, host: &str, auth: &AuthConfig) -> DiscoveryResult<()> {
    auth.validate()
        .map_err(|error| DiscoveryError::Auth(error.to_string()))?;
    if auth.mode == AuthMode::Anonymous {
        ldap.simple_bind("", "").await?.success()?;
        return Ok(());
    }
    let protected_by_tls = ldap.has_tls();
    let channel_bindings = if protected_by_tls {
        let certificate = ldap.get_peer_certificate().await?.ok_or_else(|| {
            DiscoveryError::Tls("TLS peer did not provide a certificate for channel binding".into())
        })?;
        Some(tls_channel_bindings(&certificate)?)
    } else {
        None
    };
    let credentials = auth
        .credentials()
        .map_err(|error| DiscoveryError::Auth(error.to_string()))?;
    let config = auth
        .negotiate_config()
        .map_err(|error| DiscoveryError::Auth(error.to_string()))?;
    if protected_by_tls
        && config
            .protocol_config
            .new_instance()
            .map_err(auth_error)?
            .is_ntlm()
    {
        return bind_ntlm_tls(ldap, &credentials, channel_bindings.as_deref().unwrap()).await;
    }
    let mut context = Negotiate::new_client(config).map_err(auth_error)?;
    let mut acquired = context
        .acquire_credentials_handle()
        .with_credential_use(CredentialUse::Outbound)
        .with_auth_data(&credentials)
        .execute(&mut context)
        .map_err(auth_error)?;
    let mut flags = ClientRequestFlags::ALLOCATE_MEMORY | ClientRequestFlags::MUTUAL_AUTH;
    if !protected_by_tls {
        flags |= ClientRequestFlags::CONFIDENTIALITY
            | ClientRequestFlags::INTEGRITY
            | ClientRequestFlags::REPLAY_DETECT
            | ClientRequestFlags::SEQUENCE_DETECT;
    }
    let service = format!("ldap/{host}");
    let mut server_token = Vec::new();
    for _ in 0..16 {
        let (token, status) = step(
            &mut context,
            &mut acquired.credentials_handle,
            &service,
            flags,
            &server_token,
            channel_bindings.as_deref(),
        )
        .await?;
        let (result, response_token) = ldap.sasl_bind_step("GSS-SPNEGO", Some(&token)).await?;
        match result.rc {
            0 => {
                if let Some(server_final) = response_token.filter(|value| !value.is_empty()) {
                    let (output, final_status) = step(
                        &mut context,
                        &mut acquired.credentials_handle,
                        &service,
                        flags,
                        &server_final,
                        channel_bindings.as_deref(),
                    )
                    .await?;
                    if !output.is_empty()
                        || !matches!(
                            final_status,
                            SecurityStatus::Ok | SecurityStatus::CompleteNeeded
                        )
                    {
                        if protected_by_tls
                            && output.is_empty()
                            && matches!(
                                context
                                    .query_context_negotiation_package()
                                    .map_err(auth_error)?
                                    .name,
                                sspi::SecurityPackageType::Ntlm
                            )
                        {
                            // Some servers omit an NTLM mechListMIC when TLS
                            // protects the exchange. Rebind with raw NTLMSSP,
                            // the same mechanism used by ldap3's NTLM API.
                            return bind_ntlm_tls(
                                ldap,
                                &credentials,
                                channel_bindings.as_deref().unwrap(),
                            )
                            .await;
                        }
                        return Err(DiscoveryError::Auth(format!(
                            "server completed LDAP bind before SPNEGO completed (status {final_status:?}, output length {})",
                            output.len()
                        )));
                    }
                } else if !matches!(status, SecurityStatus::Ok | SecurityStatus::CompleteNeeded) {
                    return Err(DiscoveryError::Auth(
                        "LDAP success did not complete the negotiated authentication context"
                            .into(),
                    ));
                }
                if !protected_by_tls {
                    // The directory driver owns the security context only after
                    // the final unprotected bind response has been consumed.
                    context.query_context_sizes().map_err(auth_error)?;
                    ldap.set_sasl_layer(Box::new(NativeSaslLayer { context }))?;
                }
                return Ok(());
            }
            14 => {
                server_token = response_token
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        DiscoveryError::Auth(
                            "LDAP SASL bind in progress without a server token".into(),
                        )
                    })?;
            }
            _ => {
                result.success()?;
                unreachable!();
            }
        }
    }
    Err(DiscoveryError::Auth(
        "SASL bind exceeded 16 exchanges".into(),
    ))
}

// Active Directory accepts raw NTLMSSP in GSS-SPNEGO SASL. On TLS there
// must be no NTLM sign/seal layer; TLS authenticates the server and the NTLM
// channel-binding AV pair ties the inner authentication to that certificate.
async fn bind_ntlm_tls(
    ldap: &mut Ldap,
    credentials: &sspi::Credentials,
    bindings: &[u8],
) -> DiscoveryResult<()> {
    let sspi::Credentials::AuthIdentity(identity) = credentials else {
        return Err(DiscoveryError::Auth(
            "NTLM needs password or hash credentials".into(),
        ));
    };
    let mut ntlm = sspi::Ntlm::new();
    let mut acquired = ntlm
        .acquire_credentials_handle()
        .with_credential_use(CredentialUse::Outbound)
        .with_auth_data(identity)
        .execute(&mut ntlm)
        .map_err(auth_error)?;
    let mut token = Vec::new();
    for _ in 0..3 {
        let mut input = [
            SecurityBuffer::new(token, BufferType::Token),
            SecurityBuffer::new(bindings.to_vec(), BufferType::ChannelBindings),
        ];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = ntlm
            .initialize_security_context()
            .with_credentials_handle(&mut acquired.credentials_handle)
            .with_context_requirements(ClientRequestFlags::ALLOCATE_MEMORY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        let status = ntlm
            .initialize_security_context_impl(&mut builder)
            .map_err(auth_error)?
            .resolve_to_result()
            .map_err(auth_error)?
            .status;
        if matches!(
            status,
            SecurityStatus::CompleteNeeded | SecurityStatus::CompleteAndContinue
        ) {
            ntlm.complete_auth_token(&mut output).map_err(auth_error)?;
        }
        let (result, challenge) = ldap
            .sasl_bind_step("GSS-SPNEGO", Some(&output[0].buffer))
            .await?;
        if result.rc == 0 {
            if !matches!(status, SecurityStatus::Ok | SecurityStatus::CompleteNeeded) {
                return Err(DiscoveryError::Auth(
                    "server accepted NTLM before challenge authentication".into(),
                ));
            }
            return Ok(());
        }
        if result.rc != 14 {
            result.success()?;
        }
        token = challenge
            .filter(|token| !token.is_empty())
            .ok_or_else(|| DiscoveryError::Auth("LDAP did not return an NTLM challenge".into()))?;
    }
    Err(DiscoveryError::Auth(
        "NTLM bind exceeded its exchange limit".into(),
    ))
}

async fn step(
    context: &mut Negotiate,
    credentials: &mut Option<CredentialsBuffers>,
    service: &str,
    flags: ClientRequestFlags,
    token: &[u8],
    channel_bindings: Option<&[u8]>,
) -> DiscoveryResult<(Vec<u8>, SecurityStatus)> {
    let mut input = vec![SecurityBuffer::new(token.to_vec(), BufferType::Token)];
    if let Some(bindings) = channel_bindings {
        input.push(SecurityBuffer::new(
            bindings.to_vec(),
            BufferType::ChannelBindings,
        ));
    }
    let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
    let mut builder = context
        .initialize_security_context()
        .with_credentials_handle(credentials)
        .with_context_requirements(flags)
        .with_target_data_representation(DataRepresentation::Native)
        .with_target_name(service)
        .with_output(&mut output);
    if !input.is_empty() {
        builder = builder.with_input(&mut input);
    }
    let result = {
        let mut generator = context
            .initialize_security_context_impl(&mut builder)
            .map_err(auth_error)?;
        let mut state = generator.start();
        loop {
            match state {
                GeneratorState::Suspended(request) => {
                    state = generator.resume(send_network_request(&request).await);
                }
                GeneratorState::Completed(result) => break result.map_err(auth_error)?,
            }
        }
    };
    if matches!(
        result.status,
        SecurityStatus::CompleteNeeded | SecurityStatus::CompleteAndContinue
    ) {
        context
            .complete_auth_token(&mut output)
            .map_err(auth_error)?;
    }
    Ok((std::mem::take(&mut output[0].buffer), result.status))
}
fn auth_error(error: sspi::Error) -> DiscoveryError {
    DiscoveryError::Auth(error.to_string())
}

struct NativeSaslLayer {
    context: Negotiate,
}
impl fmt::Debug for NativeSaslLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeSaslLayer { context: [REDACTED] }")
    }
}
impl SaslLayer for NativeSaslLayer {
    fn wrap(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let sizes = self
            .context
            .query_context_sizes()
            .map_err(io::Error::other)?;
        let mut token = vec![0; sizes.security_trailer as usize];
        let mut data = plaintext.to_vec();
        let mut padding = vec![0; sizes.block as usize];
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut token),
            SecurityBufferRef::data_buf(&mut data),
            SecurityBufferRef::padding_buf(&mut padding),
        ];
        self.context
            .encrypt_message(EncryptionFlags::empty(), &mut buffers)
            .map_err(io::Error::other)?;
        // SSPI encrypt_message adjusts each view to the actual length.
        // NTLM and Kerberos do not use a separate padding buffer.
        let mut wrapped = buffers[0].data().to_vec();
        wrapped.extend_from_slice(buffers[1].data());
        Ok(wrapped)
    }
    fn unwrap(&mut self, ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let mut stream = ciphertext.to_vec();
        let mut empty = [];
        let mut buffers = [
            SecurityBufferRef::stream_buf(&mut stream),
            SecurityBufferRef::data_buf(&mut empty),
        ];
        self.context
            .decrypt_message(&mut buffers)
            .map_err(io::Error::other)?;
        Ok(buffers[1].data().to_vec())
    }
}

fn tls_channel_bindings(der: &[u8]) -> DiscoveryResult<Vec<u8>> {
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|error| DiscoveryError::Tls(format!("invalid peer certificate: {error}")))?;
    let signature = &certificate.signature_algorithm;
    let mut oid = signature.algorithm.to_id_string();
    if oid == "1.2.840.113549.1.1.10"
        && let SignatureAlgorithm::RSASSA_PSS(parameters) = SignatureAlgorithm::try_from(signature)
            .map_err(|error| DiscoveryError::Tls(error.to_string()))?
    {
        oid = parameters.hash_algorithm_oid().to_id_string();
    }
    // RFC 5929: MD5 and SHA-1 signatures use SHA-256 for tls-server-end-point.
    let digest = match oid.as_str() {
        "1.2.840.113549.1.1.4"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.10045.4.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10040.4.3"
        | "1.3.14.3.2.26"
        | "2.16.840.1.101.3.4.2.1" => Sha256::digest(der).to_vec(),
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" | "2.16.840.1.101.3.4.2.2" => {
            Sha384::digest(der).to_vec()
        }
        "1.2.840.113549.1.1.13"
        | "1.2.840.10045.4.3.4"
        | "2.16.840.1.101.3.4.2.3"
        | "1.3.101.112" => Sha512::digest(der).to_vec(),
        _ => {
            return Err(DiscoveryError::Tls(format!(
                "unsupported certificate signature hash for channel binding: {oid}"
            )));
        }
    };
    let mut application = b"tls-server-end-point:".to_vec();
    application.extend(digest);
    let mut bindings = vec![0; 32];
    bindings[24..28].copy_from_slice(&(application.len() as u32).to_le_bytes());
    bindings[28..32].copy_from_slice(&32u32.to_le_bytes());
    bindings.extend(application);
    Ok(bindings)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_certificate_cannot_silently_disable_binding() {
        assert!(tls_channel_bindings(b"not a certificate").is_err());
    }
    #[test]
    fn native_tls_builder_does_not_install_global_provider() {
        let before = rustls::crypto::CryptoProvider::get_default().is_some();
        native_tls_config(None).unwrap();
        assert_eq!(
            rustls::crypto::CryptoProvider::get_default().is_some(),
            before
        );
    }
}
