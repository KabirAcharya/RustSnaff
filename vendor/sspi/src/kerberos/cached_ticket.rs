//! Explicit, portable ticket-cache credentials. No platform credential store is accessed.

use picky_asn1::wrapper::{Asn1SequenceOf, GeneralStringAsn1, IntegerAsn1, OctetStringAsn1};
use picky_krb::{crypto::CipherSuite, data_types::{EncryptedData, PrincipalName, Ticket}, messages::KdcRep};
use secrecy::SecretSlice;

use crate::{Error, ErrorKind, Result};

/// A ticket and its client-side session key imported from a FILE credential cache.
#[derive(Clone)]
pub struct CachedTicket {
    pub client_name_type: u32,
    pub client_name: Vec<String>,
    pub client_realm: String,
    pub service_name: Vec<String>,
    pub service_realm: String,
    pub ticket: Vec<u8>,
    pub session_key: SecretSlice<u8>,
    pub key_type: CipherSuite,
    pub start_time: u32,
    pub end_time: u32,
}

impl std::fmt::Debug for CachedTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedTicket")
            .field("client_name", &self.client_name)
            .field("client_realm", &self.client_realm)
            .field("service_name", &self.service_name)
            .field("service_realm", &self.service_realm)
            .field("key_type", &self.key_type)
            .field("end_time", &self.end_time)
            .finish_non_exhaustive()
    }
}

impl CachedTicket {
    pub(crate) fn is_tgt(&self) -> bool {
        self.service_name.len() == 2 && self.service_name[0].eq_ignore_ascii_case("krbtgt")
    }

    pub(crate) fn is_valid_at(&self, now: i64) -> bool {
        self.end_time as i64 > now && (self.start_time == 0 || self.start_time as i64 <= now + 300)
    }

    /// Build the public part of a KDC reply for the shared TGS/AP exchange code.
    /// The encrypted reply body is deliberately empty; cache import never processes it.
    pub(crate) fn kdc_rep(&self) -> Result<KdcRep> {
        let ticket: Ticket = picky_asn1_der::from_bytes(&self.ticket)?;
        if !ticket.0.realm.0.to_string().eq_ignore_ascii_case(&self.service_realm)
            || ticket.0.sname.0.name_string.0.0.iter().map(|s|s.0.to_string()).collect::<Vec<_>>() != self.service_name
        {
            return Err(Error::new(ErrorKind::InvalidToken, "cache service principal does not match ticket"));
        }
        let string = |value: &str| -> Result<GeneralStringAsn1> {
            Ok(GeneralStringAsn1::from(picky_asn1::restricted_string::Ia5String::from_string(value.to_owned())
                .map_err(|_| Error::new(ErrorKind::InvalidToken, "invalid cache principal"))?))
        };
        let cname = PrincipalName {
            name_type: IntegerAsn1::from_bytes_be_unsigned(self.client_name_type.to_be_bytes().to_vec()).into(),
            name_string: Asn1SequenceOf(self.client_name.iter().map(|s| string(s)).collect::<Result<Vec<_>>>()?).into(),
        };
        Ok(KdcRep {
            pvno: IntegerAsn1::from(vec![5]).into(),
            msg_type: IntegerAsn1::from(vec![13]).into(),
            padata: None.into(),
            crealm: string(&self.client_realm)?.into(),
            cname: cname.into(),
            ticket: ticket.into(),
            enc_part: EncryptedData {
                etype: IntegerAsn1::from(vec![0]).into(),
                kvno: None.into(),
                cipher: OctetStringAsn1::from(Vec::<u8>::new()).into(),
            }.into(),
        })
    }
}
