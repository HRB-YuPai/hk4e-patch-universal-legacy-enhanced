use crate::config::{CONFIG, ENDPOINTS};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use rsa::pkcs1::{DecodeRsaPublicKey, EncodeRsaPublicKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::BigUint;
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use std::fs;
use std::path::{Path, PathBuf};
use url::Url;

pub const CONFIG_FILE_NAME: &str = "winhttp_gi_patch_config.txt";
const DEFAULT_SDK_PUBLIC_KEY_XML: &str = include_str!("../sdk_public_key.xml");
const DEFAULT_GC_PUBLIC_KEY_XML: &str = include_str!("../gc_public_key.xml");
pub const LEGACY_CONFIG_FILE_NAME: &str = "gi_winhttp_patch_config.txt";

struct ParsedConfig {
    redirect: Option<Url>,
    dispatch: Option<Url>,
    sdk: Option<Url>,
    log_level: Option<String>,
    sdk_public_key: Option<String>,
    gc_public_key: Option<String>,
    server_public_key: Option<Vec<u8>>,
    sdk_public_key_source: Option<String>,
    gc_public_key_source: Option<String>,
    server_public_key_source: Option<String>,
}

struct LoadedValue {
    bytes: Vec<u8>,
    source: String,
}

fn parse_http_url(input: &str) -> Result<Url, String> {
    let mut u = Url::parse(input)
        .or_else(|_| Url::parse(&format!("http://{input}")))
        .map_err(|e| format!("invalid URL `{input}`: {e}"))?;

    match u.scheme() {
        "http" | "https" => {}
        s => return Err(format!("unsupported scheme `{s}` (only http/https)")),
    }
    if u.host().is_none() {
        return Err("missing host".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("credentials in URL are not allowed".into());
    }
    u.set_fragment(None);
    Ok(u)
}

fn is_likely_file_source(raw_value: &str) -> bool {
    raw_value.starts_with('@')
        || raw_value.starts_with("file://")
        || raw_value.contains('\\')
        || raw_value.contains('/')
        || raw_value.starts_with('.')
        || raw_value.chars().nth(1) == Some(':')
}

fn extract_tag_value<'a>(xml: &'a str, tag: &str) -> Result<&'a str> {
    let start_tag = format!("<{tag}>");
    let end_tag = format!("</{tag}>");

    let start = xml
        .find(&start_tag)
        .ok_or_else(|| anyhow!("missing <{tag}> tag"))?;
    let after_start = start + start_tag.len();
    let end_rel = xml[after_start..]
        .find(&end_tag)
        .ok_or_else(|| anyhow!("missing </{tag}> tag"))?;
    let end = after_start + end_rel;

    let value = xml[after_start..end].trim();
    if value.is_empty() {
        return Err(anyhow!("empty <{tag}> value"));
    }

    if xml[end + end_tag.len()..].contains(&start_tag) {
        return Err(anyhow!("duplicate <{tag}> tag"));
    }

    Ok(value)
}

fn is_valid_base64_value(value: &str) -> bool {
    if value.is_empty() || value.len() % 4 != 0 {
        return false;
    }

    let mut seen_padding = false;
    for c in value.chars() {
        match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' if !seen_padding => {}
            '=' => seen_padding = true,
            _ => return false,
        }
    }

    let pad_count = value.chars().rev().take_while(|c| *c == '=').count();
    if pad_count > 2 {
        return false;
    }

    true
}

fn validate_rsa_xml(key_name: &str, xml: &str) -> Result<()> {
    let compact = xml.trim();

    if !compact.contains("<RSAKeyValue>") || !compact.contains("</RSAKeyValue>") {
        return Err(anyhow!(
            "{} format error: missing <RSAKeyValue> root",
            key_name
        ));
    }

    let modulus = extract_tag_value(compact, "Modulus")
        .with_context(|| format!("{} format error", key_name))?;
    let exponent = extract_tag_value(compact, "Exponent")
        .with_context(|| format!("{} format error", key_name))?;

    if !is_valid_base64_value(modulus) {
        return Err(anyhow!("{} format error: Modulus is not valid base64", key_name));
    }

    if !is_valid_base64_value(exponent) {
        return Err(anyhow!("{} format error: Exponent is not valid base64", key_name));
    }

    Ok(())
}

fn strip_ascii_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn rsa_public_key_from_xml(key_name: &str, xml: &str) -> Result<RsaPublicKey> {
    let compact = xml.trim();
    validate_rsa_xml(key_name, compact)?;

    let modulus = extract_tag_value(compact, "Modulus")?;
    let exponent = extract_tag_value(compact, "Exponent")?;

    let modulus_bytes = BASE64_STANDARD
        .decode(strip_ascii_whitespace(modulus).as_bytes())
        .with_context(|| format!("{} format error: failed to decode Modulus", key_name))?;
    let exponent_bytes = BASE64_STANDARD
        .decode(strip_ascii_whitespace(exponent).as_bytes())
        .with_context(|| format!("{} format error: failed to decode Exponent", key_name))?;

    RsaPublicKey::new(
        BigUint::from_bytes_be(&modulus_bytes),
        BigUint::from_bytes_be(&exponent_bytes),
    )
    .with_context(|| format!("{} format error: invalid RSA key parameters", key_name))
}

fn try_parse_rsa_public_key_from_bytes(key_name: &str, material: &[u8]) -> Option<RsaPublicKey> {
    if let Ok(key) = RsaPublicKey::from_public_key_der(material) {
        return Some(key);
    }
    if let Ok(key) = RsaPublicKey::from_pkcs1_der(material) {
        return Some(key);
    }

    let text = std::str::from_utf8(material).ok()?.trim().to_string();

    if text.contains("<RSAKeyValue>") {
        if let Ok(key) = rsa_public_key_from_xml(key_name, &text) {
            return Some(key);
        }
    }

    let pem_like = text.replace("\\n", "\n");
    if let Ok(key) = RsaPublicKey::from_public_key_pem(&pem_like) {
        return Some(key);
    }
    if let Ok(key) = RsaPublicKey::from_pkcs1_pem(&pem_like) {
        return Some(key);
    }

    let compact_b64 = strip_ascii_whitespace(&text);
    if let Ok(decoded) = BASE64_STANDARD.decode(compact_b64.as_bytes()) {
        if let Ok(key) = RsaPublicKey::from_public_key_der(&decoded) {
            return Some(key);
        }
        if let Ok(key) = RsaPublicKey::from_pkcs1_der(&decoded) {
            return Some(key);
        }
    }

    None
}

fn rsa_public_key_to_xml(key: &RsaPublicKey) -> String {
    let modulus_b64 = BASE64_STANDARD.encode(key.n().to_bytes_be());
    let exponent_b64 = BASE64_STANDARD.encode(key.e().to_bytes_be());
    format!(
        "<RSAKeyValue><Modulus>{}</Modulus><Exponent>{}</Exponent></RSAKeyValue>",
        modulus_b64, exponent_b64
    )
}

fn parse_rsa_public_key_material(key_name: &str, material: &[u8]) -> Result<String> {
    let material_text = std::str::from_utf8(material).ok();
    let trimmed = material_text.map(|s| s.trim()).unwrap_or("");

    // Backward-compatible path: already RSAKeyValue XML.
    if trimmed.contains("<RSAKeyValue>") {
        validate_rsa_xml(key_name, trimmed)?;
        return Ok(trimmed.to_string());
    }

    if let Some(key) = try_parse_rsa_public_key_from_bytes(key_name, material) {
        return Ok(rsa_public_key_to_xml(&key));
    }

    Err(anyhow!(
        "{} format error: unsupported key format (supported: RSAKeyValue XML, PEM public key, PKCS#1/SPKI DER, base64 DER)",
        key_name
    ))
}

fn fetch_http_source_bytes(key_name: &str, source_url: &str, line_no: usize) -> Result<Vec<u8>> {
    let response = minreq::get(source_url)
        .send()
        .map_err(|e| anyhow!("{} read error at line {}: HTTP request failed: {}", key_name, line_no, e))?;

    if response.status_code < 200 || response.status_code >= 300 {
        return Err(anyhow!(
            "{} read error at line {}: HTTP {} when downloading {}",
            key_name,
            line_no,
            response.status_code,
            source_url
        ));
    }

    Ok(response.as_bytes().to_vec())
}

fn resolve_path_from_config(config_path: &Path, raw_path: &str) -> PathBuf {
    if Path::new(raw_path).is_absolute() {
        Path::new(raw_path).to_path_buf()
    } else {
        let base_dir = config_path.parent().unwrap_or(Path::new("."));
        base_dir.join(raw_path)
    }
}

fn read_value_source_bytes(
    config_path: &Path,
    key_name: &str,
    raw_value: &str,
    line_no: usize,
) -> Result<LoadedValue> {
    if raw_value.is_empty() {
        return Err(anyhow!("{} must not be empty (line {})", key_name, line_no));
    }

    // @path: explicit local file reference.
    if let Some(path_text) = raw_value.strip_prefix('@') {
        let key_path = resolve_path_from_config(config_path, path_text);
        let bytes = fs::read(&key_path).with_context(|| {
            format!(
                "{} read error at line {}: failed to read key file {}",
                key_name,
                line_no,
                key_path.display()
            )
        })?;

        return Ok(LoadedValue {
            bytes,
            source: format!("path:{}", key_path.display()),
        });
    }

    // URL source: http(s)://... or file://...
    if raw_value.starts_with("http://") || raw_value.starts_with("https://") {
        let bytes = fetch_http_source_bytes(key_name, raw_value, line_no)?;
        return Ok(LoadedValue {
            bytes,
            source: format!("url:{}", raw_value),
        });
    }
    if raw_value.starts_with("file://") {
        let parsed = Url::parse(raw_value)
            .map_err(|e| anyhow!("{} parse error at line {}: invalid file URL: {}", key_name, line_no, e))?;
        let file_path = parsed
            .to_file_path()
            .map_err(|_| anyhow!("{} parse error at line {}: invalid file URL path", key_name, line_no))?;
        let bytes = fs::read(&file_path).with_context(|| {
            format!(
                "{} read error at line {}: failed to read key file {}",
                key_name,
                line_no,
                file_path.display()
            )
        })?;

        return Ok(LoadedValue {
            bytes,
            source: format!("file-url:{}", file_path.display()),
        });
    }

    // Implicit path source: if a matching file exists, treat value as path.
    let maybe_path = resolve_path_from_config(config_path, raw_value);
    if maybe_path.exists() {
        let bytes = fs::read(&maybe_path).with_context(|| {
            format!(
                "{} read error at line {}: failed to read key file {}",
                key_name,
                line_no,
                maybe_path.display()
            )
        })?;

        return Ok(LoadedValue {
            bytes,
            source: format!("path:{}", maybe_path.display()),
        });
    }

    // Otherwise, treat as inline key material.
    Ok(LoadedValue {
        bytes: raw_value.as_bytes().to_vec(),
        source: "inline".to_string(),
    })
}

fn resolve_rsa_key_value(
    config_path: &Path,
    key_name: &str,
    raw_value: &str,
    line_no: usize,
) -> Result<(String, String)> {
    let material = read_value_source_bytes(config_path, key_name, raw_value, line_no)?;
    let source = material.source;

    Ok((
        parse_rsa_public_key_material(key_name, &material.bytes)?,
        source,
    ))
}

fn resolve_server_public_key_value(
    config_path: &Path,
    key_name: &str,
    raw_value: &str,
    line_no: usize,
) -> Result<(Vec<u8>, String)> {
    let material = read_value_source_bytes(config_path, key_name, raw_value, line_no)?;
    let source = material.source;

    if let Some(key) = try_parse_rsa_public_key_from_bytes(key_name, &material.bytes) {
        return Ok((
            key.to_pkcs1_der()
                .map_err(|e| anyhow!("{} format error: failed to encode PKCS#1 DER: {}", key_name, e))?
                .as_bytes()
                .to_vec(),
            source,
        ));
    }

    // If input is already binary game-compatible key data, keep it as-is.
    if material.bytes.is_empty() {
        return Err(anyhow!("{} must not be empty (line {})", key_name, line_no));
    }

    println!(
        "{} source {} treated as raw binary server key data",
        key_name, source
    );

    Ok((material.bytes, source))
}

fn parse_value_as_url(field: &str, value: &str, line_no: usize) -> Result<Option<Url>> {
    if value.is_empty() {
        return Ok(None);
    }

    let parsed = parse_http_url(value)
        .map_err(|err| anyhow!("{} parse error at line {}: {}", field, line_no, err))?;

    Ok(Some(parsed))
}

fn parse_config_file(path: &Path) -> Result<ParsedConfig> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read config file: {}", path.display()))?;

    let mut redirect: Option<Url> = None;
    let mut dispatch: Option<Url> = None;
    let mut sdk: Option<Url> = None;
    let mut log_level: Option<String> = None;
    let mut sdk_public_key: Option<String> = None;
    let mut gc_public_key: Option<String> = None;
    let mut server_public_key: Option<Vec<u8>> = None;
    let mut sdk_public_key_source: Option<String> = None;
    let mut gc_public_key_source: Option<String> = None;
    let mut server_public_key_source: Option<String> = None;

    for (index, raw_line) in content.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim();

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let (raw_key, raw_value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("config parse error at line {}: expected key=value", line_no))?;

        let key = raw_key.trim().to_ascii_lowercase();
        let value = raw_value.trim();

        match key.as_str() {
            "redirect" => {
                redirect = parse_value_as_url("redirect", value, line_no)?;
            }
            "dispatch" => {
                dispatch = parse_value_as_url("dispatch", value, line_no)?;
            }
            "sdk" => {
                sdk = parse_value_as_url("sdk", value, line_no)?;
            }
            "log_level" => {
                if value.is_empty() {
                    log_level = None;
                } else {
                    log_level = Some(value.to_ascii_lowercase());
                }
            }
            "sdk_public_key" => {
                if value.is_empty() {
                    sdk_public_key = None;
                } else {
                    match resolve_rsa_key_value(path, "sdk_public_key", value, line_no) {
                        Ok((resolved, source)) => {
                            sdk_public_key = Some(resolved);
                            sdk_public_key_source = Some(source);
                        }
                        Err(error) if is_likely_file_source(value) => {
                            println!(
                                "sdk_public_key source error: {}. Falling back to built-in sdk_public_key.xml.",
                                error
                            );
                            sdk_public_key = None;
                            sdk_public_key_source = None;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            "gc_public_key" => {
                if value.is_empty() {
                    gc_public_key = None;
                } else {
                    match resolve_rsa_key_value(path, "gc_public_key", value, line_no) {
                        Ok((resolved, source)) => {
                            gc_public_key = Some(resolved);
                            gc_public_key_source = Some(source);
                        }
                        Err(error) if is_likely_file_source(value) => {
                            println!(
                                "gc_public_key source error: {}. Falling back to built-in gc_public_key.xml.",
                                error
                            );
                            gc_public_key = None;
                            gc_public_key_source = None;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            "server_public_key" => {
                if !value.is_empty() {
                    match resolve_server_public_key_value(path, "server_public_key", value, line_no) {
                        Ok((resolved, source)) => {
                            server_public_key = Some(resolved);
                            server_public_key_source = Some(source);
                        }
                        Err(error) if is_likely_file_source(value) => {
                            println!(
                                "server_public_key source error: {}. Falling back to built-in server_public_key.bin.",
                                error
                            );
                            server_public_key = None;
                            server_public_key_source = None;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            _ => {
                return Err(anyhow!("unknown config key at line {}: {}", line_no, key));
            }
        }
    }

    Ok(ParsedConfig {
        redirect,
        dispatch,
        sdk,
        log_level,
        sdk_public_key,
        gc_public_key,
        server_public_key,
        sdk_public_key_source,
        gc_public_key_source,
        server_public_key_source,
    })
}

pub unsafe fn parse_parameters(base_dir: &Path) -> Result<()> {
    // OLD LOGIC KEPT FOR REFERENCE ONLY (disabled by request):
    // ---------------------------------------------------------
    // #[derive(Parser, Debug)]
    // #[command(author, version, about)]
    // struct Cli {
    //     #[arg(long, env = "REDIRECT", value_parser = parse_http_url)]
    //     redirect: Option<Url>,
    //     #[arg(long, env = "DISPATCH_URL", value_parser = parse_http_url)]
    //     dispatch: Option<Url>,
    //     #[arg(long, env = "SDK_URL", value_parser = parse_http_url)]
    //     sdk: Option<Url>,
    //     #[arg(long, env = "SDK_URL", value_parser = parse_http_url)]
    //     file_log: Option<bool>,
    // }
    // let cli = Cli::parse();
    // if let Some(redirect) = cli.redirect {
    //     ENDPOINTS.dispatch = Some(redirect.origin().unicode_serialization());
    //     ENDPOINTS.sdk = Some(redirect.origin().unicode_serialization());
    //     CONFIG.usesRedirect = true;
    // }
    // if let Some(dispatch) = cli.dispatch {
    //     ENDPOINTS.dispatch = Some(dispatch.origin().unicode_serialization());
    //     CONFIG.usesRedirect = true;
    // }
    // if let Some(sdk) = cli.sdk {
    //     ENDPOINTS.sdk = Some(sdk.origin().unicode_serialization());
    //     CONFIG.usesRedirect = true;
    // }

    // New runtime behavior:
    // 1) Load config from winhttp_gi_patch_config.txt in the same directory as the patch DLL.
    // 2) sdk_public_key and gc_public_key can come from config or built-in fallback files.
    //    Any provided value still must pass strict format checks.
    // 3) Enable proxy only when redirect/dispatch/sdk has at least one effective value.
    let config_path = base_dir.join(CONFIG_FILE_NAME);
    let legacy_path = base_dir.join(LEGACY_CONFIG_FILE_NAME);
    let config_source_path = if config_path.exists() {
        Some(config_path)
    } else if legacy_path.exists() {
        Some(legacy_path)
    } else {
        None
    };

    let parsed = if let Some(path) = config_source_path.as_ref() {
        println!("Config file detected: {}", path.display());
        parse_config_file(path.as_path())?
    } else {
        println!(
            "Config file not found ({}). Using full built-in defaults.",
            CONFIG_FILE_NAME
        );
        ParsedConfig {
            redirect: None,
            dispatch: None,
            sdk: None,
            log_level: None,
            sdk_public_key: None,
            gc_public_key: None,
            server_public_key: None,
            sdk_public_key_source: None,
            gc_public_key_source: None,
            server_public_key_source: None,
        }
    };

    let mut final_dispatch = parsed
        .redirect
        .as_ref()
        .map(|u| u.origin().unicode_serialization());
    let mut final_sdk = parsed
        .redirect
        .as_ref()
        .map(|u| u.origin().unicode_serialization());

    if let Some(dispatch) = parsed.dispatch.as_ref() {
        final_dispatch = Some(dispatch.origin().unicode_serialization());
    }

    if let Some(sdk) = parsed.sdk.as_ref() {
        final_sdk = Some(sdk.origin().unicode_serialization());
    }

    ENDPOINTS.dispatch = final_dispatch;
    ENDPOINTS.sdk = final_sdk;
    CONFIG.usesRedirect = ENDPOINTS.dispatch.is_some() || ENDPOINTS.sdk.is_some();
    CONFIG.logLevel = parsed.log_level.clone();

    let using_default_sdk_key = parsed.sdk_public_key.is_none();
    let using_default_gc_key = parsed.gc_public_key.is_none();

    let sdk_key = match parsed.sdk_public_key {
        Some(key) => key,
        None => parse_rsa_public_key_material("sdk_public_key(default)", DEFAULT_SDK_PUBLIC_KEY_XML.as_bytes())?,
    };
    let gc_key = match parsed.gc_public_key {
        Some(key) => key,
        None => parse_rsa_public_key_material("gc_public_key(default)", DEFAULT_GC_PUBLIC_KEY_XML.as_bytes())?,
    };

    CONFIG.sdkPublicKey = Some(sdk_key);
    CONFIG.gcPublicKey = Some(gc_key);
    CONFIG.serverPublicKey = parsed.server_public_key;

    if CONFIG.usesRedirect {
        println!(
            "Proxy redirect enabled"
        );
    } else {
        println!("Proxy redirect disabled (redirect/dispatch/sdk all unavailable).");
    }

    println!(
        "Endpoint sources: redirect={}, dispatch={}, sdk={}",
        if parsed.redirect.is_some() { "config" } else { "none" },
        if parsed.dispatch.is_some() {
            "config"
        } else if parsed.redirect.is_some() {
            "derived-from-redirect"
        } else {
            "none"
        },
        if parsed.sdk.is_some() {
            "config"
        } else if parsed.redirect.is_some() {
            "derived-from-redirect"
        } else {
            "none"
        }
    );

    if using_default_sdk_key {
        println!("sdk_public_key source: built-in sdk_public_key.xml");
    } else {
        println!(
            "sdk_public_key source: {}",
            parsed
                .sdk_public_key_source
                .as_deref()
                .unwrap_or("config")
        );
    }
    if using_default_gc_key {
        println!("gc_public_key source: built-in gc_public_key.xml");
    } else {
        println!(
            "gc_public_key source: {}",
            parsed
                .gc_public_key_source
                .as_deref()
                .unwrap_or("config")
        );
    }

    if let Some(server_key) = &CONFIG.serverPublicKey {
        println!(
            "server_public_key source: {} ({} bytes)",
            parsed
                .server_public_key_source
                .as_deref()
                .unwrap_or("config"),
            server_key.len()
        );
    } else {
        println!("server_public_key source: built-in server_public_key.bin");
    }

    if let Some(level) = &parsed.log_level {
        println!("log_level source: config ({})", level);
    } else {
        println!("log_level source: default (debug)");
    }

    Ok(())
}
