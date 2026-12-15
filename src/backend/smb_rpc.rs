//! NDR32 srvsvc share enumeration over an authenticated SMB named pipe.
//!
//! NDR32 is supported by Windows and Samba. The upstream SMB crate's NDR64
//! client rejects Samba, so this small adapter provides the interoperable wire
//! format and bounds fragmented responses, strings, pages, and array counts.

use crate::{
    backend::Share,
    error::{Error, Result},
};
use smb::{Client, Pipe};

const SRVSVC: [u8; 16] = [
    0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
];
const NDR32: [u8; 16] = [
    0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
];
const MAX_RESPONSE: usize = 16 * 1024 * 1024;

fn invalid(message: &str) -> Error {
    Error::Backend(format!("srvsvc RPC: {message}"))
}
fn put16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn pad(b: &mut Vec<u8>) {
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
}
fn string(b: &mut Vec<u8>, s: &str) {
    let units = s.encode_utf16().chain([0]).collect::<Vec<_>>();
    put32(b, units.len() as u32);
    put32(b, 0);
    put32(b, units.len() as u32);
    for u in units {
        put16(b, u);
    }
    pad(b);
}
fn pdu(kind: u8, id: u32, body: &[u8]) -> Result<Vec<u8>> {
    let len =
        u16::try_from(body.len() + 16).map_err(|_| invalid("request exceeds fragment limit"))?;
    let mut b = vec![5, 0, kind, 3, 0x10, 0, 0, 0];
    put16(&mut b, len);
    put16(&mut b, 0);
    put32(&mut b, id);
    b.extend_from_slice(body);
    Ok(b)
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .p
            .checked_add(n)
            .ok_or_else(|| invalid("length overflow"))?;
        let b = self
            .b
            .get(self.p..end)
            .ok_or_else(|| invalid("truncated response"))?;
        self.p = end;
        Ok(b)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn align(&mut self) -> Result<()> {
        let n = (4 - self.p % 4) % 4;
        self.take(n)?;
        Ok(())
    }
    fn string(&mut self) -> Result<String> {
        let max = self.u32()? as usize;
        let offset = self.u32()? as usize;
        let count = self.u32()? as usize;
        if count > 1_000_000 || offset.checked_add(count).is_none_or(|v| v > max) {
            return Err(invalid("invalid string bounds"));
        }
        let b = self.take(count * 2)?;
        let mut units = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|v| u16::from_le_bytes([v[0], v[1]]))
            .collect::<Vec<_>>();
        if units.last() == Some(&0) {
            units.pop();
        }
        self.align()?;
        String::from_utf16(&units).map_err(|_| invalid("invalid UTF-16 share string"))
    }
}

struct Rpc<'a> {
    pipe: &'a Pipe,
    pending: Vec<u8>,
    call: u32,
}
impl<'a> Rpc<'a> {
    async fn frame(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.pending.len() >= 16 {
                if self.pending[..2] != [5, 0] || self.pending[4..8] != [0x10, 0, 0, 0] {
                    return Err(invalid("unexpected RPC version or byte order"));
                }
                let len = u16::from_le_bytes([self.pending[8], self.pending[9]]) as usize;
                if len < 16 {
                    return Err(invalid("invalid fragment length"));
                }
                if self.pending.len() >= len {
                    return Ok(self.pending.drain(..len).collect());
                }
            }
            let bytes = self.pipe.read_bytes().await.map_err(super::smb_error)?;
            if bytes.is_empty() {
                return Err(invalid("named pipe closed during response"));
            }
            if self.pending.len() + bytes.len() > MAX_RESPONSE {
                return Err(invalid("response exceeds 16 MiB"));
            }
            self.pending.extend(bytes);
        }
    }
    async fn bind(&mut self) -> Result<()> {
        let mut b = Vec::new();
        put16(&mut b, 4280);
        put16(&mut b, 4280);
        put32(&mut b, 0);
        b.extend_from_slice(&[1, 0, 0, 0]);
        put16(&mut b, 0);
        b.extend_from_slice(&[1, 0]);
        b.extend_from_slice(&SRVSVC);
        put32(&mut b, 3);
        b.extend_from_slice(&NDR32);
        put32(&mut b, 2);
        self.pipe
            .write_bytes(&pdu(11, self.call, &b)?)
            .await
            .map_err(super::smb_error)?;
        let frame = self.frame().await?;
        if frame[2] != 12
            || frame[3] & 3 != 3
            || u32::from_le_bytes(frame[12..16].try_into().unwrap()) != self.call
        {
            return Err(invalid("expected matching bind acknowledgement"));
        }
        let mut r = Reader::new(&frame);
        r.take(24)?;
        let len = r.u16()? as usize;
        r.take(len)?;
        r.align()?;
        let count = r.take(4)?[0];
        if count != 1 || r.u16()? != 0 {
            return Err(invalid("server rejected NDR32 srvsvc binding"));
        }
        r.u16()?;
        if r.take(16)? != NDR32 || r.u32()? != 2 {
            return Err(invalid("unexpected transfer syntax"));
        }
        Ok(())
    }
    async fn call(&mut self, stub: &[u8]) -> Result<Vec<u8>> {
        self.call = self
            .call
            .checked_add(1)
            .ok_or_else(|| invalid("call ID overflow"))?;
        let mut b = Vec::new();
        put32(&mut b, stub.len() as u32);
        put16(&mut b, 0);
        put16(&mut b, 15);
        b.extend_from_slice(stub);
        self.pipe
            .write_bytes(&pdu(0, self.call, &b)?)
            .await
            .map_err(super::smb_error)?;
        let mut out = Vec::new();
        let mut first = true;
        loop {
            let frame = self.frame().await?;
            if frame[2] == 3 {
                return Err(invalid("server returned an RPC fault"));
            }
            if frame[2] != 2
                || frame.len() < 24
                || u32::from_le_bytes(frame[12..16].try_into().unwrap()) != self.call
                || frame[10..12] != [0, 0]
                || frame[20..22] != [0, 0]
            {
                return Err(invalid("invalid RPC response header"));
            }
            if (frame[3] & 1 != 0) != first {
                return Err(invalid("invalid RPC fragment sequence"));
            }
            first = false;
            if out.len() + frame.len() - 24 > MAX_RESPONSE {
                return Err(invalid("response exceeds 16 MiB"));
            }
            out.extend_from_slice(&frame[24..]);
            if frame[3] & 2 != 0 {
                return Ok(out);
            }
        }
    }
}

fn request(host: &str, resume: u32) -> Vec<u8> {
    let mut b = Vec::new();
    put32(&mut b, 0x20000);
    string(&mut b, &format!("\\\\{host}"));
    put32(&mut b, 1);
    put32(&mut b, 1);
    put32(&mut b, 0x20004);
    put32(&mut b, 0);
    put32(&mut b, 0);
    put32(&mut b, 16384);
    put32(&mut b, 0x20008);
    put32(&mut b, resume);
    b
}

fn response(host: &str, bytes: &[u8]) -> Result<(Vec<Share>, Option<u32>)> {
    let mut r = Reader::new(bytes);
    if r.u32()? != 1 || r.u32()? != 1 {
        return Err(invalid("unexpected share information level"));
    }
    let container = r.u32()?;
    let mut shares = Vec::new();
    if container != 0 {
        let count = r.u32()? as usize;
        let array = r.u32()?;
        if count > 100_000 {
            return Err(invalid("share count exceeds limit"));
        }
        if array != 0 {
            let max = r.u32()? as usize;
            if max != count {
                return Err(invalid("share array count mismatch"));
            }
            let mut pointers = Vec::with_capacity(count);
            for _ in 0..count {
                pointers.push((r.u32()?, r.u32()?, r.u32()?));
            }
            for (nameptr, kind, remarkptr) in pointers {
                let name = if nameptr != 0 {
                    r.string()?
                } else {
                    String::new()
                };
                let remark = if remarkptr != 0 {
                    r.string()?
                } else {
                    String::new()
                };
                if !name.is_empty() {
                    shares.push(Share {
                        host: host.into(),
                        name,
                        remark,
                        kind,
                    });
                }
            }
        } else if count != 0 {
            return Err(invalid("nonempty share list has a null buffer"));
        }
    }
    r.u32()?;
    let resume = if r.u32()? != 0 { Some(r.u32()?) } else { None };
    let status = r.u32()?;
    match status {
        0 => Ok((shares, None)),
        234 => Ok((
            shares,
            Some(resume.ok_or_else(|| invalid("pagination response has no resume handle"))?),
        )),
        _ => Err(invalid(&format!("NetShareEnum returned error {status}"))),
    }
}

pub(super) async fn list_shares(client: &Client, host: &str) -> Result<Vec<Share>> {
    let pipe = client
        .open_pipe(host, "srvsvc")
        .await
        .map_err(super::smb_error)?;
    let result = async {
        let mut rpc = Rpc {
            pipe: &pipe,
            pending: Vec::new(),
            call: 1,
        };
        rpc.bind().await?;
        let mut all = Vec::new();
        let mut resume = 0;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..4096 {
            let raw = rpc.call(&request(host, resume)).await?;
            let (shares, next) = response(host, &raw)?;
            all.extend(shares);
            match next {
                None => return Ok(all),
                Some(value) => {
                    if !seen.insert(value) {
                        return Err(invalid("server repeated resume handle"));
                    }
                    resume = value;
                }
            }
        }
        Err(invalid("share enumeration exceeded page limit"))
    }
    .await;
    let close = pipe.close().await.map_err(super::smb_error);
    match (result, close) {
        (Ok(shares), Ok(())) => Ok(shares),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decode_unicode_share() {
        let mut b = Vec::new();
        for v in [1, 1, 1, 1, 1, 1, 1, 0, 1] {
            put32(&mut b, v);
        }
        string(&mut b, "資料");
        string(&mut b, "résumé");
        for v in [1, 0, 0] {
            put32(&mut b, v);
        }
        let (shares, next) = response("host", &b).unwrap();
        assert_eq!(shares[0].name, "資料");
        assert_eq!(shares[0].remark, "résumé");
        assert!(next.is_none());
    }
    #[test]
    fn reject_all_truncated_headers() {
        for n in 0..24 {
            assert!(response("host", &vec![0; n]).is_err());
        }
    }
}
