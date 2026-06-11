pub mod error;
mod extract;
mod extract_deobf;
mod visitor;

use std::sync::Arc;

use crate::error::{DeobfExtractionError, DeobfuscationError};
use crate::extract_deobf::{DEOBF_NSIG_FUNC_NAME, DEOBF_SIG_FUNC_NAME, extract_deobf_fn};
use rand::RngExt;
use regex::Regex;
use rquickjs::{CatchResultExt, Context, Runtime};

pub struct Deobfuscator {
    ctx: Context,
}

#[derive(Debug)]
pub struct ExtractedDeobfData {
    pub js_url: String,
    pub script: String,
    pub sts: String,
}

impl ExtractedDeobfData {
    /// Extract deobfuscation data from YouTube player JS code
    pub fn extract_fns(js_url: &str, player_js: Arc<String>) -> Result<Self, DeobfExtractionError> {
        let sts = get_sts(&player_js)?;
        let script = extract_deobf_fn(player_js)?;

        Ok(Self {
            js_url: js_url.to_owned(),
            script,
            sts,
        })
    }
}

fn get_sts(player_js: &str) -> Result<String, DeobfExtractionError> {
    let sts_pattern = Regex::new("signatureTimestamp[=:](\\d+)").unwrap();

    Ok(sts_pattern
        .captures(player_js)
        .ok_or(DeobfExtractionError::NotFound("sts"))?[1]
        .to_owned())
}

impl Deobfuscator {
    /// Instantiate a new deobfuscator with the given data
    pub fn new(script: &str) -> Result<Self, DeobfuscationError> {
        let rt = Runtime::new()?;
        let ctx = Context::full(&rt)?;
        ctx.with(|ctx| {
            let mut opts = rquickjs::context::EvalOptions::default();
            opts.strict = false;
            ctx.eval_with_options::<(), _>(script.as_bytes(), opts)
                .catch(&ctx)
                .map_err(DeobfuscationError::from)
        })?;
        let deobf = Self { ctx };
        deobf.verify()?;
        Ok(deobf)
    }

    /// Verify if the deobfuscator successfully processes a random input string
    fn verify(&self) -> Result<(), DeobfuscationError> {
        let testinp = generate_content_playback_nonce();

        let res = self.deobfuscate_sig(&testinp)?;
        if res.is_empty() {
            return Err(DeobfuscationError::Other(
                "sig fn returned empty string".into(),
            ));
        }
        if res.starts_with("enhanced_except_") || res.ends_with(&testinp) {
            return Err(DeobfuscationError::Other(
                "sig fn returned an exception".into(),
            ));
        }

        let res = self.deobfuscate_nsig(&testinp)?;
        if res.is_empty() {
            return Err(DeobfuscationError::Other(
                "nsig fn returned empty string".into(),
            ));
        }
        if res.starts_with("enhanced_except_") || res.ends_with(&testinp) {
            return Err(DeobfuscationError::Other(
                "nsig fn returned an exception".into(),
            ));
        }

        Ok(())
    }

    /// Deobfuscate the `s` parameter from the `signature_cipher` field
    pub fn deobfuscate_sig(&self, sig: &str) -> Result<String, DeobfuscationError> {
        let res = self.ctx.with(|ctx| {
            call_fn(&ctx, DEOBF_SIG_FUNC_NAME, sig)
                .catch(&ctx)
                .map_err(DeobfuscationError::from)
        })?;
        log::trace!("deobf sig: {sig} -> {res}");
        Ok(res)
    }

    /// Deobfuscate the `n` stream URL parameter to circumvent throttling
    pub fn deobfuscate_nsig(&self, nsig: &str) -> Result<String, DeobfuscationError> {
        let res = self.ctx.with(|ctx| {
            call_fn(&ctx, DEOBF_NSIG_FUNC_NAME, nsig)
                .catch(&ctx)
                .map_err(DeobfuscationError::from)
        })?;
        log::trace!("deobf nsig: {nsig} -> {res}");
        if res.starts_with("enhanced_except_") || res.ends_with(nsig) {
            return Err(DeobfuscationError::Other(
                "nsig fn returned an exception".into(),
            ));
        }
        Ok(res)
    }
}

fn call_fn(ctx: &rquickjs::Ctx, fn_name: &str, arg: &str) -> Result<String, rquickjs::Error> {
    let f: rquickjs::Function = ctx.globals().get(fn_name)?;
    f.call((arg,))
}

/// Generate a random string with given length and byte charset.
fn random_string(charset: &[u8], length: usize) -> String {
    let mut result = String::with_capacity(length);
    let mut rng = rand::rng();

    for _ in 0..length {
        result.push(char::from(charset[rng.random_range(0..charset.len())]));
    }

    result
}

fn generate_content_playback_nonce() -> String {
    const CONTENT_PLAYBACK_NONCE_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    random_string(CONTENT_PLAYBACK_NONCE_ALPHABET, 16)
}
