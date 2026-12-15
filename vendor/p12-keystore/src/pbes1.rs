use cbc::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit,
    block_padding::Pkcs7,
};
use der::oid::ObjectIdentifier;
use des::TdesEde3;
use pkcs12::kdf;
use rc2::Rc2;
use sha1::Sha1;

use crate::{Result, codec::Password, error::Error, oid};

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum PbeMode {
    Encrypt,
    Decrypt,
}

pub struct Pbes1<'a> {
    alg_oid: ObjectIdentifier,
    salt: &'a [u8],
    iterations: i32,
    mode: PbeMode,
}

impl<'a> Pbes1<'a> {
    pub fn new(alg_oid: ObjectIdentifier, salt: &'a [u8], iterations: i32, mode: PbeMode) -> Self {
        Self {
            alg_oid,
            salt,
            iterations,
            mode,
        }
    }

    fn cbc<T>(
        &self,
        data: &[u8],
        password: Password<'_>,
        size: usize,
        control: &mut dyn crate::DecodeControl,
    ) -> Result<Vec<u8>>
    where
        T: KeyInit + BlockCipherDecrypt + BlockCipherEncrypt,
    {
        let rounds = u32::try_from(self.iterations).map_err(|_| Error::InvalidParameters)?;
        control.check(crate::control::repeated_hash_work(
            rounds,
            size.div_ceil(20),
            self.salt.len(),
            password.as_utf8().len().saturating_mul(2),
        ))?;
        let key = password.derive_key::<Sha1>(self.salt, kdf::Pkcs12KeyType::EncryptionKey, self.iterations, size)?;

        control.check(crate::control::repeated_hash_work(
            rounds,
            1,
            self.salt.len(),
            password.as_utf8().len().saturating_mul(2),
        ))?;
        let iv = password.derive_key::<Sha1>(self.salt, kdf::Pkcs12KeyType::Iv, self.iterations, 8)?;

        control.check(0)?;
        if self.mode == PbeMode::Encrypt {
            let cipher = cbc::Encryptor::<T>::new_from_slices(&key, &iv).map_err(|_| Error::InvalidLength)?;
            Ok(cipher.encrypt_padded_vec::<Pkcs7>(data))
        } else {
            let cipher = cbc::Decryptor::<T>::new_from_slices(&key, &iv).map_err(|_| Error::InvalidLength)?;
            Ok(cipher
                .decrypt_padded_vec::<Pkcs7>(data)
                .map_err(|_| Error::UnpadError)?)
        }
    }

    pub fn encrypt_decrypt(&self, data: &[u8], password: Password<'_>) -> Result<Vec<u8>> {
        self.encrypt_decrypt_controlled(data, password, &mut crate::control::Uncontrolled)
    }

    pub fn encrypt_decrypt_controlled(
        &self,
        data: &[u8],
        password: Password<'_>,
        control: &mut dyn crate::DecodeControl,
    ) -> Result<Vec<u8>> {
        match self.alg_oid {
            oid::PBE_WITH_SHA_AND3_KEY_TRIPLE_DES_CBC_OID => self.cbc::<TdesEde3>(data, password, 24, control),
            oid::PBE_WITH_SHA_AND_40BIT_RC2_CBC_OID => self.cbc::<Rc2>(data, password, 5, control),
            _ => Err(Error::UnsupportedEncryptionScheme),
        }
    }
}
