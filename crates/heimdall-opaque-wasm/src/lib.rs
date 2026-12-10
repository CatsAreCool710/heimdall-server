//! The OPAQUE password client, compiled to WebAssembly for the three web
//! pages that handle passwords: log in, sign up and change password. It is
//! the same Rust code the apps use ([`heimdall_opaque`]), so the browser
//! sends the server what an app would: never the password, only OPAQUE
//! messages.
//!
//! Messages go in and out as base64url text, as in the protocol. Build it
//! with `scripts/build-wasm.sh`, which puts the `.wasm` file and its
//! JavaScript glue in `heimdall-web`'s assets.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use wasm_bindgen::prelude::*;

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(text: &str) -> Result<Vec<u8>, JsError> {
    // With or without padding, as the protocol accepts.
    URL_SAFE_NO_PAD
        .decode(text.trim().trim_end_matches('='))
        .map_err(|_| JsError::new("the server's answer is not valid"))
}

fn error(e: heimdall_opaque::Error) -> JsError {
    JsError::new(&e.to_string())
}

/// Why `password` will not do as a new password, or nothing if it will.
#[wasm_bindgen(js_name = newPasswordProblem)]
pub fn new_password_problem(password: &str) -> Option<String> {
    heimdall_opaque::check_new_password(password).err()
}

/// A password login under way: send `request`, then give `finish` the
/// server's answer.
#[wasm_bindgen]
pub struct PasswordLogin {
    inner: Option<heimdall_opaque::ClientLogin>,
    request: String,
}

#[wasm_bindgen]
impl PasswordLogin {
    #[wasm_bindgen(constructor)]
    pub fn new(password: &str) -> Result<PasswordLogin, JsError> {
        let (inner, request) = heimdall_opaque::login_start(password).map_err(error)?;
        Ok(PasswordLogin {
            inner: Some(inner),
            request: encode(&request),
        })
    }

    /// The first message, for the server.
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> String {
        self.request.clone()
    }

    /// The last message, for the server, from its answer; an error saying
    /// "wrong username or password" if the password is not right (or the
    /// account does not exist: the two look the same).
    pub fn finish(&mut self, password: &str, response: &str) -> Result<String, JsError> {
        let inner = self
            .inner
            .take()
            .ok_or_else(|| JsError::new("this login is finished already"))?;
        let response = decode(response)?;
        inner
            .finish(password, &response)
            .map(|f| encode(&f))
            .map_err(error)
    }
}

/// Setting a new password: send `request`, then give `finish` the
/// server's answer, and send the record it makes.
#[wasm_bindgen]
pub struct PasswordSetup {
    inner: Option<heimdall_opaque::ClientRegistration>,
    request: String,
}

#[wasm_bindgen]
impl PasswordSetup {
    #[wasm_bindgen(constructor)]
    pub fn new(password: &str) -> Result<PasswordSetup, JsError> {
        heimdall_opaque::check_new_password(password).map_err(|e| JsError::new(&e))?;
        let (inner, request) = heimdall_opaque::register_start(password).map_err(error)?;
        Ok(PasswordSetup {
            inner: Some(inner),
            request: encode(&request),
        })
    }

    /// The first message, for the server.
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> String {
        self.request.clone()
    }

    /// The record of the password, for the server to keep.
    pub fn finish(&mut self, password: &str, response: &str) -> Result<String, JsError> {
        let inner = self
            .inner
            .take()
            .ok_or_else(|| JsError::new("this password is set already"))?;
        let response = decode(response)?;
        inner
            .finish(password, &response)
            .map(|r| encode(&r))
            .map_err(error)
    }
}

/// Base64url text (as in WebAuthn's JSON) as bytes, for the browser's
/// passkey calls; so the page needs no hand-written decoding.
#[wasm_bindgen(js_name = fromBase64url)]
pub fn from_base64url(text: &str) -> Result<Vec<u8>, JsError> {
    decode(text)
}

/// Bytes as base64url text without padding, as WebAuthn's JSON has them.
#[wasm_bindgen(js_name = toBase64url)]
pub fn to_base64url(bytes: &[u8]) -> String {
    encode(bytes)
}
