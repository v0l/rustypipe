pub mod error;
mod extract;
mod extract_deobf;
mod visitor;

use crate::error::DeobfuscationError;
use crate::extract_deobf::{DEOBF_NSIG_FUNC_NAME, DEOBF_SIG_FUNC_NAME};
use rand::RngExt;
use rquickjs::{CatchResultExt, Context, Runtime};

pub use extract_deobf::extract_deobf_fn;

pub struct Deobfuscator {
    ctx: Context,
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
