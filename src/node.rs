//! Tiny HTTP client for a local Bitcoin Core node: REST (`rest=1`) for blocks,
//! JSON-RPC with cookie auth for pausing the network.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

pub struct Node {
    addr: String,
    cookie: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct ChainInfo {
    pub blocks: u32,
    #[serde(default)]
    pub headers: u32,
    #[serde(default)]
    pub initialblockdownload: bool,
    pub pruneheight: Option<u32>,
    /// False when the node runs with `prune=1` (prunes only on request).
    pub automatic_pruning: Option<bool>,
}

pub enum Fetch<T> {
    Ok(T),
    NotFound,
}

impl Node {
    pub fn new(addr: String, datadir: PathBuf) -> Self {
        Self {
            addr,
            cookie: datadir.join(".cookie"),
        }
    }

    fn request(&self, method: &str, path: &str, body: &[u8], auth: bool) -> Result<(u16, Vec<u8>)> {
        let mut s = TcpStream::connect(&self.addr)
            .with_context(|| format!("connecting to bitcoind at {}", self.addr))?;
        s.set_read_timeout(Some(Duration::from_secs(120)))?;
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.addr,
            body.len()
        );
        if auth {
            let cookie = std::fs::read_to_string(&self.cookie)
                .with_context(|| format!("reading {}", self.cookie.display()))?;
            req += &format!(
                "Authorization: Basic {}\r\n",
                base64(cookie.trim().as_bytes())
            );
            req += "Content-Type: application/json\r\n";
        }
        req += "\r\n";
        s.write_all(req.as_bytes())?;
        s.write_all(body)?;

        // Read the headers, then exactly Content-Length bytes: bitcoind may
        // keep the connection open after answering.
        let mut resp = Vec::with_capacity(1 << 16);
        let mut buf = vec![0u8; 1 << 16];
        let split = loop {
            if let Some(p) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            let n = s.read(&mut buf)?;
            if n == 0 {
                bail!("connection closed before HTTP headers ended");
            }
            resp.extend_from_slice(&buf[..n]);
        };
        let head = std::str::from_utf8(&resp[..split])?.to_ascii_lowercase();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .context("missing HTTP status")?;
        if head.contains("transfer-encoding: chunked") {
            bail!("chunked responses are not supported");
        }
        let mut body = resp.split_off(split + 4);
        match head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map(|v| v.trim().parse::<usize>())
        {
            Some(len) => {
                let len = len.context("bad Content-Length")?;
                if body.len() < len {
                    let have = body.len();
                    body.resize(len, 0);
                    s.read_exact(&mut body[have..])?;
                }
                body.truncate(len);
            }
            None => {
                s.read_to_end(&mut body)?;
            }
        }
        Ok((status, body))
    }

    fn rest(&self, path: &str) -> Result<Fetch<Vec<u8>>> {
        let (status, body) = self.request("GET", path, &[], false)?;
        match status {
            200 => Ok(Fetch::Ok(body)),
            404 => Ok(Fetch::NotFound),
            // Node still starting up: treat like "not reachable yet".
            503 => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!("{path}: node is warming up"),
            )
            .into()),
            _ => bail!(
                "{path}: HTTP {status}: {}",
                String::from_utf8_lossy(&body).trim()
            ),
        }
    }

    pub fn chain_info(&self) -> Result<ChainInfo> {
        match self.rest("/rest/chaininfo.json")? {
            Fetch::Ok(b) => Ok(serde_json::from_slice(&b)?),
            Fetch::NotFound => {
                bail!("REST is disabled: add `rest=1` to bitcoin.conf and restart bitcoind")
            }
        }
    }

    /// Block hash at `height` on the active chain, internal byte order.
    pub fn block_hash(&self, height: u32) -> Result<Fetch<[u8; 32]>> {
        Ok(
            match self.rest(&format!("/rest/blockhashbyheight/{height}.bin"))? {
                Fetch::Ok(b) => {
                    Fetch::Ok(b.as_slice().try_into().context("bad block hash length")?)
                }
                Fetch::NotFound => Fetch::NotFound,
            },
        )
    }

    /// Raw block; `NotFound` if it was pruned.
    pub fn block(&self, display_hash: &str) -> Result<Fetch<Vec<u8>>> {
        self.rest(&format!("/rest/block/{display_hash}.bin"))
    }

    /// Outputs spent by the block's transactions (`rest=1`, Bitcoin Core 30+).
    pub fn spent_txouts(&self, display_hash: &str) -> Result<Fetch<Vec<u8>>> {
        self.rest(&format!("/rest/spenttxouts/{display_hash}.bin"))
    }

    /// Transaction ids of a block, in block order.
    pub fn block_txids(&self, display_hash: &str) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct B {
            tx: Vec<String>,
        }
        match self.rest(&format!("/rest/block/notxdetails/{display_hash}.json"))? {
            Fetch::Ok(b) => Ok(serde_json::from_slice::<B>(&b)?.tx),
            Fetch::NotFound => bail!("block {display_hash} not found"),
        }
    }

    pub fn set_network_active(&self, active: bool) -> Result<()> {
        self.rpc("setnetworkactive", &active.to_string())
            .map(|_| ())
    }

    /// Lets a manually pruned node (`prune=1`) delete blocks below `height`.
    pub fn prune_blockchain(&self, height: u32) -> Result<()> {
        self.rpc("pruneblockchain", &height.to_string()).map(|_| ())
    }

    fn rpc(&self, method: &str, param: &str) -> Result<Vec<u8>> {
        let body =
            format!(r#"{{"jsonrpc":"1.0","id":"qscan","method":"{method}","params":[{param}]}}"#);
        let (status, resp) = self.request("POST", "/", body.as_bytes(), true)?;
        if status != 200 {
            bail!(
                "{method}: HTTP {status}: {}",
                String::from_utf8_lossy(&resp)
            );
        }
        Ok(resp)
    }
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::base64;

    #[test]
    fn base64_rfc4648() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }
}
