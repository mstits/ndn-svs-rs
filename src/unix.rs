//! Feature-gated client and exact-match responder for a trusted local forwarder.
//! One consumer socket per request makes cancellation drop the entire exchange.
use super::{MAX_BYTES, Result, packet};
use bytes::Bytes;
use ndn_tlv::{TlvReader, TlvWriter, read_varu64};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

const LIFETIME_MS: u32 = 1500;
const MAX_FRAME: usize = MAX_BYTES + 128;

#[derive(Debug)]
pub struct VerifiedData {
    pub wire: Bytes,
    pub content: Bytes,
}

/// Read a bounded frame and retain the opaque PIT token for producer replies.
pub async fn read_frame(
    socket: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<(Bytes, Option<Bytes>)> {
    let mut buf = [0u8; MAX_FRAME];
    socket
        .read_exact(&mut buf[..2])
        .await
        .map_err(|_| "missing response")?;
    if !matches!(buf[0], 5 | 6 | 100) {
        return Err("expected Interest, Data or LP packet");
    }
    let header = match buf[1] {
        253 => 4,
        254 | 255 => return Err("oversized frame"),
        _ => 2,
    };
    socket
        .read_exact(&mut buf[2..header])
        .await
        .map_err(|_| "incomplete header")?;
    let (len, _) = read_varu64(&buf[1..header]).map_err(|_| "bad TLV length")?;
    let end = header + len as usize;
    if end > MAX_FRAME {
        return Err("oversized frame");
    }
    socket
        .read_exact(&mut buf[header..end])
        .await
        .map_err(|_| "incomplete frame")?;
    if buf[0] != 100 {
        return Ok((Bytes::copy_from_slice(&buf[..end]), None));
    }
    // This profile accepts exactly one LP Fragment and no reassembly.
    let mut lp = TlvReader::new(Bytes::copy_from_slice(&buf[header..end]));
    let mut token = None;
    while !lp.is_empty() {
        let (tag, field) = lp.read_tlv().map_err(|_| "invalid LP field")?;
        match tag {
            80 if lp.is_empty() && field.len() <= MAX_BYTES => return Ok((field, token)),
            98 if token.is_none() && (1..=32).contains(&field.len()) => token = Some(field),
            832 => {
                super::number(field)?;
            } // congestion mark
            800 => return Err("network Nack"),
            _ => return Err("unsupported LP field"),
        }
    }
    Err("missing LP Fragment")
}

async fn read_data(socket: &mut UnixStream) -> Result<Bytes> {
    let (wire, _) = read_frame(socket).await?;
    if wire.first() != Some(&6) || wire.len() > MAX_BYTES {
        return Err("expected Data");
    }
    Ok(wire)
}

/// Serve prevalidated, immutable Data on an operator-routed local face.
/// No application parameters, prefix matches or signed Interests in this profile.
pub async fn respond_once(
    socket: &mut UnixStream,
    objects: &std::collections::HashMap<Vec<u8>, Vec<u8>>,
) -> Result<bool> {
    let (wire, token) = read_frame(socket).await?;
    let Some(name) = packet::exact_interest_name(&wire) else {
        return Ok(false);
    };
    let Some(data) = objects.get(name.as_ref()) else {
        return Ok(false);
    };
    reply(socket, token, data).await?;
    Ok(true)
}

/// Echo the original opaque LP token on an exact Data reply.
pub async fn reply(
    socket: &mut (impl tokio::io::AsyncWrite + Unpin),
    token: Option<Bytes>,
    data: &[u8],
) -> Result<()> {
    if data.len() > MAX_BYTES {
        return Err("oversized Data");
    }
    let mut response = TlvWriter::new();
    if let Some(token) = token {
        response.write_nested(100, |lp| {
            lp.write_tlv(98, &token);
            lp.write_tlv(80, data);
        });
    } else {
        response.write_raw(data);
    }
    socket
        .write_all(&response.finish())
        .await
        .map_err(|_| "failed to respond")?;
    Ok(())
}

/// Ask for an exact object, validate its original signed wire and return provenance.
pub async fn fetch_verified(
    socket: &Path,
    name: &[u8],
    key: &[u8],
    pin: &[u8],
) -> Result<VerifiedData> {
    let wire = fetch_wire(socket, name).await?;
    let content = packet::verify_data(&wire, name, key, pin)?;
    Ok(VerifiedData { wire, content })
}

/// Fetch one bounded Data packet. Callers must authenticate the packet
/// against a trusted name and signer before using any part of it.
pub async fn fetch_wire(socket: &Path, name: &[u8]) -> Result<Bytes> {
    let interest = packet::interest(name, LIFETIME_MS)?;
    exchange_wire(socket, &interest).await
}

/// Exchange a pre-encoded Interest with a local forwarder. Authenticate the
/// reply against the exact requested name and trusted key before consuming it.
pub async fn exchange_wire(socket: &Path, interest: &[u8]) -> Result<Bytes> {
    exchange_wire_with_timeout(socket, interest, Duration::from_millis(LIFETIME_MS.into())).await
}

/// Use a waiting period consistent with the supplied Interest lifetime.
pub async fn exchange_wire_with_timeout(
    socket: &Path,
    interest: &[u8],
    wait: Duration,
) -> Result<Bytes> {
    packet::interest_name(interest)?;
    let exchange = async {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|_| "forwarder unavailable")?;
        stream
            .write_all(interest)
            .await
            .map_err(|_| "failed to send Interest")?;
        read_data(&mut stream).await
    };
    timeout(wait, exchange)
        .await
        .map_err(|_| "Interest timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::runtime::Builder;

    #[test]
    fn stream_frames_are_bounded_and_unambiguous() {
        Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                async fn read(wire: &[u8]) -> Result<Bytes> {
                    let (mut a, mut b) = UnixStream::pair().unwrap();
                    a.write_all(wire).await.unwrap();
                    a.shutdown().await.unwrap();
                    read_data(&mut b).await
                }
                // This is only framing. Signature verification follows in fetch_verified.
                assert_eq!(read(&[6, 1, 3]).await.unwrap()[..], [6, 1, 3]);
                assert_eq!(
                    read(&[100, 8, 98, 1, 42, 80, 3, 6, 1, 3]).await.unwrap()[..],
                    [6, 1, 3]
                );
                for wire in [
                    "06fdffff",
                    "06fd0001",
                    "060212",
                    "05ff",
                    "640450005000",
                    "6404fd032000",
                    "6400",
                ] {
                    assert!(read(&hex::decode(wire).unwrap()).await.is_err(), "{wire}");
                }
            });
    }
}
