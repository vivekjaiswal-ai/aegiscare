//! Minimal blocking plain-HTTP fetcher enabled by the `http` feature.
//!
//! The clean-room build intentionally avoids a TLS dependency, so `https://`
//! URLs return a clear [`UpdaterError::UnsupportedUrl`]. Callers that need
//! HTTPS can inject their own [`Fetcher`]. This keeps the default crate build
//! network-free and dependency-light.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::download::{FetchOutcome, Fetcher};
use crate::error::{Result, UpdaterError};

/// Plain-HTTP implementation of [`Fetcher`] with `Range` resume support.
#[derive(Debug, Clone)]
pub struct HttpFetcher {
    pub timeout: Duration,
    pub max_redirects: u8,
    pub user_agent: String,
}

impl Default for HttpFetcher {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_redirects: 5,
            user_agent: format!("ASC-RS-Updater/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

impl HttpFetcher {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Fetcher for HttpFetcher {
    fn fetch(&self, url: &str, start_at: u64, sink: &mut dyn Write) -> Result<FetchOutcome> {
        self.fetch_redirect(url, start_at, sink, 0)
    }
}

impl HttpFetcher {
    fn fetch_redirect(
        &self,
        url: &str,
        start_at: u64,
        sink: &mut dyn Write,
        redirects: u8,
    ) -> Result<FetchOutcome> {
        let parsed = parse_http_url(url)?;
        let mut stream = connect(&parsed, self.timeout)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| net("setting read timeout", e))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| net("setting write timeout", e))?;

        let host_header = if parsed.port == 80 {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let mut request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n",
            parsed.target, host_header, self.user_agent
        );
        if start_at > 0 {
            request.push_str(&format!("Range: bytes={start_at}-\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|e| net("sending request", e))?;

        let mut reader = BufReader::new(stream);
        let status_line = read_header_line(&mut reader)?;
        let status = parse_status(&status_line)?;
        let mut headers = BTreeMap::new();
        for _ in 0..200 {
            let line = read_header_line(&mut reader)?;
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirects >= self.max_redirects {
                return Err(UpdaterError::Download(format!(
                    "too many redirects fetching {url}"
                )));
            }
            let location = headers.get("location").ok_or_else(|| {
                UpdaterError::Download(format!("redirect without Location from {url}"))
            })?;
            let next = resolve_url(url, location);
            return self.fetch_redirect(&next, start_at, sink, redirects + 1);
        }

        let content_length = headers
            .get("content-length")
            .and_then(|value| value.trim().parse::<u64>().ok());
        let chunked = headers
            .get("transfer-encoding")
            .map(|value| value.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);

        match status {
            200 => {
                if start_at > 0 {
                    // The server ignored Range. Report that so the downloader
                    // can truncate and request the object from zero.
                    return Ok(FetchOutcome {
                        bytes_written: 0,
                        total_size: content_length,
                        resumed: false,
                    });
                }
                let written = read_body(&mut reader, sink, chunked, content_length)?;
                Ok(FetchOutcome {
                    bytes_written: written,
                    total_size: content_length,
                    resumed: false,
                })
            }
            206 => {
                let total_size = headers
                    .get("content-range")
                    .and_then(|value| parse_content_range_total(value))
                    .or_else(|| content_length.map(|len| len + start_at));
                let written = read_body(&mut reader, sink, chunked, content_length)?;
                Ok(FetchOutcome {
                    bytes_written: written,
                    total_size,
                    resumed: start_at > 0,
                })
            }
            other => Err(UpdaterError::Download(format!(
                "HTTP {other} fetching {url}"
            ))),
        }
    }
}

struct HttpUrl {
    host: String,
    port: u16,
    target: String,
}

fn parse_http_url(url: &str) -> Result<HttpUrl> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        if url.starts_with("https://") {
            UpdaterError::UnsupportedUrl(
                "HTTPS requires a TLS backend; inject a custom Fetcher".into(),
            )
        } else {
            UpdaterError::UnsupportedUrl(url.to_string())
        }
    })?;
    let (authority, target) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return Err(UpdaterError::UnsupportedUrl(url.to_string()));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| UpdaterError::UnsupportedUrl(url.to_string()))?;
        let host = &stripped[..end];
        let port = stripped[end + 1..]
            .strip_prefix(':')
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(80);
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| UpdaterError::UnsupportedUrl(url.to_string()))?,
            )
        } else {
            (authority.to_string(), 80)
        }
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(UpdaterError::UnsupportedUrl(url.to_string()));
    }
    let target = target.split('#').next().unwrap_or(target);
    let target = if target.is_empty() { "/" } else { target };
    Ok(HttpUrl {
        host,
        port,
        target: target.to_string(),
    })
}

fn connect(url: &HttpUrl, timeout: Duration) -> Result<TcpStream> {
    let addresses: Vec<SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| net("resolving host", e))?
        .collect();
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(match last_error {
        Some(error) => net("connecting", error),
        None => UpdaterError::Download(format!("no addresses for {}", url.host)),
    })
}

fn read_header_line(reader: &mut impl BufRead) -> Result<String> {
    let mut line = Vec::new();
    let read = reader
        .read_until(b'\n', &mut line)
        .map_err(|e| net("reading response", e))?;
    if read == 0 {
        return Err(UpdaterError::Download(
            "connection closed before response headers".into(),
        ));
    }
    if line.len() > 64 * 1024 {
        return Err(UpdaterError::Download("response header too large".into()));
    }
    while line
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        line.pop();
    }
    String::from_utf8(line)
        .map_err(|_| UpdaterError::Download("response header is not UTF-8".into()))
}

fn parse_status(line: &str) -> Result<u16> {
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(UpdaterError::Download(format!(
            "invalid HTTP status line: {line:?}"
        )));
    }
    parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| UpdaterError::Download(format!("invalid HTTP status: {line:?}")))
}

fn parse_content_range_total(value: &str) -> Option<u64> {
    value.rsplit('/').next()?.trim().parse::<u64>().ok()
}

fn read_body(
    reader: &mut impl BufRead,
    sink: &mut dyn Write,
    chunked: bool,
    content_length: Option<u64>,
) -> Result<u64> {
    if chunked {
        return read_chunked(reader, sink).map_err(|e| net("reading chunked body", e));
    }
    let mut remaining = content_length;
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let limit = remaining
            .map(|left| left.min(buffer.len() as u64) as usize)
            .unwrap_or(buffer.len());
        if limit == 0 {
            break;
        }
        let read = reader
            .read(&mut buffer[..limit])
            .map_err(|e| net("reading body", e))?;
        if read == 0 {
            break;
        }
        sink.write_all(&buffer[..read])
            .map_err(|e| UpdaterError::Download(e.to_string()))?;
        total += read as u64;
        if let Some(left) = remaining.as_mut() {
            *left -= read as u64;
        }
    }
    Ok(total)
}

fn read_chunked(reader: &mut impl BufRead, sink: &mut dyn Write) -> std::io::Result<u64> {
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line)?;
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(&line);
        let size_text = line.trim().split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(size_text, 16)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))?;
        if size == 0 {
            // Consume optional trailers up to the blank line.
            loop {
                let mut trailer = Vec::new();
                reader.read_until(b'\n', &mut trailer)?;
                if trailer.iter().all(|b| *b == b'\r' || *b == b'\n') {
                    break;
                }
            }
            break;
        }
        let mut remaining = size;
        while remaining > 0 {
            let limit = remaining.min(buffer.len() as u64) as usize;
            let read = reader.read(&mut buffer[..limit])?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated chunk",
                ));
            }
            sink.write_all(&buffer[..read])?;
            remaining -= read as u64;
            total += read as u64;
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
    Ok(total)
}

fn resolve_url(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_string();
    }
    if let Some(rest) = location.strip_prefix("//") {
        return format!("http://{rest}");
    }
    let (origin, path) = split_origin(base);
    if location.starts_with('/') {
        return format!("{origin}{location}");
    }
    let directory = match path.rfind('/') {
        Some(index) => &path[..=index],
        None => "/",
    };
    format!("{origin}{directory}{location}")
}

fn split_origin(url: &str) -> (&str, &str) {
    let Some(scheme) = url.find("://") else {
        return ("", "/");
    };
    let rest = &url[scheme + 3..];
    match rest.find('/') {
        Some(index) => (&url[..scheme + 3 + index], &rest[index..]),
        None => (url, "/"),
    }
}

fn net(context: &str, error: std::io::Error) -> UpdaterError {
    UpdaterError::Download(format!("{context}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_http_urls_and_rejects_https() {
        let url = parse_http_url("http://example.invalid:8080/a/b.exe?x=1#frag").expect("url");
        assert_eq!(url.host, "example.invalid");
        assert_eq!(url.port, 8080);
        assert_eq!(url.target, "/a/b.exe?x=1");

        let url = parse_http_url("http://example.invalid").expect("url");
        assert_eq!(url.target, "/");
        assert_eq!(url.port, 80);

        assert!(matches!(
            parse_http_url("https://example.invalid/x"),
            Err(UpdaterError::UnsupportedUrl(_))
        ));
    }

    #[test]
    fn resolves_redirect_locations() {
        assert_eq!(
            resolve_url("http://example.invalid/a/b", "/c"),
            "http://example.invalid/c"
        );
        assert_eq!(
            resolve_url("http://example.invalid/a/b", "c"),
            "http://example.invalid/a/c"
        );
        assert_eq!(
            resolve_url("http://example.invalid/a/b", "//other.invalid/x"),
            "http://other.invalid/x"
        );
    }
}
