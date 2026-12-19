//! Convert a repository-relative artifact URI to an unambiguous path.

fn hex(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid URI escape".into()),
    }
}

pub(crate) fn path(uri: &str) -> Result<String, String> {
    if uri.contains(['?', '#']) {
        return Err("encode literal ? and # in artifact URIs".into());
    }
    let mut raw = uri.bytes();
    let mut bytes = Vec::with_capacity(uri.len());
    while let Some(byte) = raw.next() {
        match byte {
            b'%' => {
                let hi = hex(raw.next().ok_or("truncated URI escape")?)?;
                let lo = hex(raw.next().ok_or("truncated URI escape")?)?;
                let decoded = hi * 16 + lo;
                if matches!(decoded, b'/' | b'\\') {
                    return Err("encoded path separator".into());
                }
                bytes.push(decoded);
            }
            b'\\' => bytes.push(b'/'),
            _ => bytes.push(byte),
        }
    }
    let path = String::from_utf8(bytes).map_err(|_| "artifact URI is not UTF-8")?;
    let path = path.trim_start_matches("./");
    if path.contains(':')
        || path.chars().any(char::is_control)
        || path.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err("expected a repository-relative path without traversal".into());
    }
    Ok(path.into())
}
