// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The answer to an HTTP/1.1 request, read whole: as long as it says, or
//! until the server closes.  A request is written out by the technique that
//! sends it, byte for byte.  A status line is the server's own text: it is
//! shown with its control characters written out, as it reaches the console
//! and the log.

use super::flow::Call;
use super::wire::Wire;

/// The most of an answer's head and of its body.
const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 64 * 1024;

/// An answer: its status line and its body.
pub struct Page {
    pub status: String,
    pub body: Vec<u8>,
}

/// The status line of an answer that has no body (a proxy's to CONNECT).
pub async fn head<W: Wire>(call: &mut Call<'_, W>) -> Result<String, String> {
    Ok(lines(call).await?.swap_remove(0))
}

/// A whole answer, its body as long as its Content-Length says.
pub async fn page<W: Wire>(call: &mut Call<'_, W>) -> Result<Page, String> {
    let mut lines = lines(call).await?;
    let mut sizes = lines.iter().filter_map(|line| -> Option<usize> {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") { value.trim().parse().ok() } else { None }
    });
    let size = match (sizes.next(), sizes.next()) {
        (Some(n), None) if n <= MAX_BODY => n,
        _ => return Err(format!("an HTTP answer without one Content-Length of at most {MAX_BODY}: {:?}", lines[0])),
    };
    let body = call.read(size).await?;
    call.got("the page", &body);
    Ok(Page { status: lines.swap_remove(0), body })
}

/// A whole answer to a request with "Connection: close", all that comes until
/// the server closes: its status line, to be shown, and what follows it
/// (headers and body).
pub async fn to_close<W: Wire>(call: &mut Call<'_, W>) -> Result<(String, String), String> {
    let answer = call.read_to_close(MAX_HEAD + MAX_BODY).await?;
    if answer.is_empty() {
        return Err("the connection was closed without an answer (a blocking firewall looks the same)".to_string());
    }
    let text = String::from_utf8_lossy(&answer);
    let parts = text.split_once("\r\n\r\n").filter(|_| text.starts_with("HTTP/1."));
    let Some((head, body)) = parts else {
        return Err(format!("the answer is not HTTP: {}", hex::encode(&answer[..answer.len().min(40)])));
    };
    let (status, headers) = head.split_once("\r\n").unwrap_or((head, ""));
    let status = status.escape_debug().to_string();
    call.got(&status, &answer);
    let size: Option<usize> = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") { value.trim().parse().ok() } else { None }
    });
    match size {
        Some(size) if size != body.len() => Err(format!("{status}: {} bytes of the {size} it says it has", body.len())),
        _ => Ok((status, format!("{headers}\r\n\r\n{body}"))),
    }
}

/// An answer's head, line by line: the first is its status line.
async fn lines<W: Wire>(call: &mut Call<'_, W>) -> Result<Vec<String>, String> {
    let head = call.read_until(b"\r\n\r\n", MAX_HEAD).await?;
    let text = String::from_utf8_lossy(&head[..head.len() - 4]).into_owned();
    if !text.starts_with("HTTP/1.") {
        return Err(format!("the answer is not HTTP: {}", hex::encode(&head[..head.len().min(40)])));
    }
    call.got(&text.lines().next().unwrap_or_default().escape_debug().to_string(), &head);
    Ok(text.split("\r\n").map(str::to_string).collect())
}
