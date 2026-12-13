//! Signing requests to other servers and checking theirs: HTTP Message
//! Signatures (RFC 9421) and `content-digest` (RFC 9530), both done by
//! `httpsig-hyper`. This module only says what Heimdall covers and
//! requires; `docs/federation.md` in the protocol repository has the
//! rules.

use bytes::Bytes;
use heimdall_proto::federation::{
    MAX_SIGNATURE_AGE, MAX_SIGNATURE_AHEAD, ORIGIN_HEADER, SIGNATURE_TAG, federation_domain,
    refusal,
};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::Full;
use httpsig_hyper::prelude::message_component::HttpMessageComponentId;
use httpsig_hyper::prelude::{AlgorithmName, HttpSignatureParams, PublicKey};
use httpsig_hyper::{
    ContentDigestType, MessageSignature, MessageSignatureReqSync, MessageSignatureResSync,
    RequestContentDigest, ResponseContentDigest,
};

use super::keys::Signer;

/// The name the signature goes under in `Signature-Input`. Receivers go
/// by the `tag`, not by this.
const SIGNATURE_NAME: &str = "heimdall";

/// What every signature covers.
const COVERED: [&str; 5] = ["@method", "@authority", "@path", "@query", ORIGIN_HEADER];

/// What a signature of a request with a body covers too.
const DIGEST: &str = "content-digest";

/// A nonce's length in characters, at least and at most: senders use 16
/// random bytes in base64url.
const NONCE_CHARS: std::ops::RangeInclusive<usize> = 16..=128;

/// How a request is signed. [`Signing::now`] is how every real one is;
/// tests change one thing at a time to play a faulty or hostile server.
pub(crate) struct Signing {
    pub(crate) created: i64,
    pub(crate) nonce: String,
    pub(crate) tag: &'static str,
    /// Whether `content-digest` is set and covered for a body.
    pub(crate) digest: bool,
}

impl Signing {
    pub(crate) fn now() -> Signing {
        Signing {
            created: crate::history::now(),
            nonce: heimdall_proto::to_b64(&rand::random::<[u8; 16]>()),
            tag: SIGNATURE_TAG,
            digest: true,
        }
    }
}

/// The headers of a signed `POST` of `body` to `url` from the server of
/// domain `origin`: the origin, the content type, the digest and the
/// signature.
pub(crate) async fn sign(
    signer: &Signer,
    origin: &str,
    url: &url::Url,
    body: &Bytes,
    how: &Signing,
) -> anyhow::Result<HeaderMap> {
    let request = Request::builder()
        .method(Method::POST)
        .uri(url.as_str())
        .header(ORIGIN_HEADER, origin)
        .header(http::header::CONTENT_TYPE, "application/json");
    sign_request(signer, request, body, how).await
}

/// The headers of a signed `GET` of `url` from the server of domain
/// `origin`: the origin and the signature. For the live link's upgrade.
pub(crate) async fn sign_get(
    signer: &Signer,
    origin: &str,
    url: &url::Url,
    how: &Signing,
) -> anyhow::Result<HeaderMap> {
    let request = Request::builder()
        .method(Method::GET)
        .uri(url.as_str())
        .header(ORIGIN_HEADER, origin);
    sign_request(signer, request, &Bytes::new(), how).await
}

async fn sign_request(
    signer: &Signer,
    request: http::request::Builder,
    body: &Bytes,
    how: &Signing,
) -> anyhow::Result<HeaderMap> {
    let request = request.body(Full::new(body.clone()))?;
    let mut covered = COVERED.to_vec();
    let parts = if !body.is_empty() && how.digest {
        covered.push(DIGEST);
        request
            .set_content_digest(&ContentDigestType::Sha256)
            .await
            .map_err(|e| anyhow::anyhow!("setting the content digest: {e}"))?
            .into_parts()
            .0
    } else {
        request.into_parts().0
    };
    let mut request = Request::from_parts(parts, ());
    let covered = covered
        .into_iter()
        .map(HttpMessageComponentId::try_from)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("naming what the signature covers: {e}"))?;
    let mut params = HttpSignatureParams::try_new(&covered)
        .map_err(|e| anyhow::anyhow!("making the signature's parameters: {e}"))?;
    params
        .set_keyid(&signer.id)
        .set_alg(&AlgorithmName::Ed25519)
        .set_tag(how.tag)
        .set_created(u64::try_from(how.created).unwrap_or(0))
        .set_nonce(&how.nonce);
    request
        .set_message_signature_sync(&params, &signer.secret, Some(SIGNATURE_NAME))
        .map_err(|e| anyhow::anyhow!("signing the request: {e}"))?;
    Ok(request.into_parts().0.headers)
}

/// What the signature of a signed answer covers.
const ANSWER_COVERED: [&str; 2] = ["@status", DIGEST];

/// The headers of a signed answer with `status` and `body`: the content
/// type, the digest and the signature. Only the answer to a pairing
/// request is signed.
pub(crate) async fn sign_answer(
    signer: &Signer,
    status: StatusCode,
    body: &Bytes,
    how: &Signing,
) -> anyhow::Result<HeaderMap> {
    let response = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(body.clone()))?;
    let parts = response
        .set_content_digest(&ContentDigestType::Sha256)
        .await
        .map_err(|e| anyhow::anyhow!("setting the content digest: {e}"))?
        .into_parts()
        .0;
    let mut response = Response::from_parts(parts, ());
    let covered = ANSWER_COVERED
        .into_iter()
        .map(HttpMessageComponentId::try_from)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("naming what the signature covers: {e}"))?;
    let mut params = HttpSignatureParams::try_new(&covered)
        .map_err(|e| anyhow::anyhow!("making the signature's parameters: {e}"))?;
    params
        .set_keyid(&signer.id)
        .set_alg(&AlgorithmName::Ed25519)
        .set_tag(how.tag)
        .set_created(u64::try_from(how.created).unwrap_or(0))
        .set_nonce(&how.nonce);
    response
        .set_message_signature_sync(
            &params,
            &signer.secret,
            Some(SIGNATURE_NAME),
            None::<&Request<()>>,
        )
        .map_err(|e| anyhow::anyhow!("signing the answer: {e}"))?;
    Ok(response.into_parts().0.headers)
}

/// What a signed answer says of its signature, before it is checked.
#[derive(Debug)]
pub(crate) struct AnswerClaim {
    name: String,
    pub(crate) key_id: String,
    pub(crate) created: i64,
}

/// An answer's status and headers, as the signature library reads them.
fn answer(status: StatusCode, headers: &HeaderMap) -> Response<()> {
    let mut response = Response::new(());
    *response.status_mut() = status;
    *response.headers_mut() = headers.clone();
    response
}

/// Reads how an answer is signed: its signature with `tag`. A refusal
/// is one of [`refusal`]'s reasons.
pub(crate) fn answer_claim(
    status: StatusCode,
    headers: &HeaderMap,
    tag: &str,
) -> Result<AnswerClaim, &'static str> {
    let (name, params) = answer(status, headers)
        .get_signature_params()
        .map_err(|_| refusal::UNSIGNED)?
        .into_iter()
        .find(|(_, params)| params.tag.as_deref() == Some(tag))
        .ok_or(refusal::UNSIGNED)?;
    if params
        .alg
        .as_deref()
        .is_some_and(|alg| alg != AlgorithmName::Ed25519.as_str())
    {
        return Err(refusal::BAD_SIGNATURE);
    }
    // Compared as the parsed thing it is: a component with parameters
    // is another component, however the two are written.
    let covers = |component: &str| {
        HttpMessageComponentId::try_from(component)
            .is_ok_and(|id| params.covered_components.contains(&id))
    };
    if !ANSWER_COVERED.into_iter().all(covers) {
        return Err(refusal::BAD_SIGNATURE);
    }
    Ok(AnswerClaim {
        name,
        key_id: params.keyid.ok_or(refusal::BAD_SIGNATURE)?,
        created: params
            .created
            .and_then(|c| i64::try_from(c).ok())
            .ok_or(refusal::BAD_SIGNATURE)?,
    })
}

/// Checks the signature `claim` names on an answer against `key`, the
/// answering server's Ed25519 public key with that id, and the answer's
/// `content-digest` against its body.
pub(crate) async fn verify_answer(
    status: StatusCode,
    headers: &HeaderMap,
    body: &Bytes,
    claim: &AnswerClaim,
    key: &[u8],
) -> Result<(), &'static str> {
    let key =
        PublicKey::from_bytes(&AlgorithmName::Ed25519, key).map_err(|_| refusal::UNKNOWN_KEY)?;
    let signed = answer(status, headers)
        .verify_message_signature_sync(&key, Some(&claim.key_id), None::<&Request<()>>)
        .is_ok_and(|name| name == claim.name);
    if !signed {
        return Err(refusal::BAD_SIGNATURE);
    }
    let mut response = Response::new(Full::new(body.clone()));
    *response.status_mut() = status;
    *response.headers_mut() = headers.clone();
    response
        .verify_content_digest()
        .await
        .map(|_| ())
        .map_err(|_| refusal::BAD_DIGEST)
}

/// A request as it came in.
pub(crate) struct Received<'a> {
    pub(crate) method: &'a Method,
    /// The path and query, as sent.
    pub(crate) target: &'a str,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) body: &'a Bytes,
}

/// What a request says of itself, before any of it is checked.
#[derive(Debug)]
pub(crate) struct Claim {
    /// The domain it says it is from.
    pub(crate) origin: String,
    /// The name of its Heimdall signature in `Signature-Input`.
    name: String,
    pub(crate) key_id: String,
    pub(crate) created: i64,
    pub(crate) nonce: String,
}

/// The request with a full URL for `authority`, as the signature library
/// reads it: what arrives has only the path.
fn rebuilt(received: &Received, authority: &str) -> Option<Request<()>> {
    let mut request = Request::builder()
        .method(received.method.clone())
        .uri(format!("https://{authority}{}", received.target))
        .body(())
        .ok()?;
    *request.headers_mut() = received.headers.clone();
    Some(request)
}

/// Reads who a request says it is from and how it is signed. A refusal
/// is one of [`refusal`]'s reasons.
pub(crate) fn claim(received: &Received) -> Result<Claim, &'static str> {
    let origin = received
        .headers
        .get(ORIGIN_HEADER)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| federation_domain(h).ok())
        .ok_or(refusal::UNSIGNED)?;
    // The authority plays no part in reading the parameters.
    let request = rebuilt(received, "heimdall.invalid").ok_or(refusal::UNSIGNED)?;
    let (name, params) = request
        .get_signature_params()
        .map_err(|_| refusal::UNSIGNED)?
        .into_iter()
        .find(|(_, params)| params.tag.as_deref() == Some(SIGNATURE_TAG))
        .ok_or(refusal::UNSIGNED)?;
    if params
        .alg
        .as_deref()
        .is_some_and(|alg| alg != AlgorithmName::Ed25519.as_str())
    {
        return Err(refusal::BAD_SIGNATURE);
    }
    // Compared as the parsed thing it is: a component with parameters
    // is another component, however the two are written.
    let covers = |component: &str| {
        HttpMessageComponentId::try_from(component)
            .is_ok_and(|id| params.covered_components.contains(&id))
    };
    if !COVERED.into_iter().all(covers) || (!received.body.is_empty() && !covers(DIGEST)) {
        return Err(refusal::BAD_SIGNATURE);
    }
    let created = params
        .created
        .and_then(|c| i64::try_from(c).ok())
        .ok_or(refusal::BAD_SIGNATURE)?;
    let nonce = params
        .nonce
        .filter(|n| NONCE_CHARS.contains(&n.len()))
        .ok_or(refusal::BAD_SIGNATURE)?;
    Ok(Claim {
        origin,
        name,
        key_id: params.keyid.ok_or(refusal::BAD_SIGNATURE)?,
        created,
        nonce,
    })
}

/// Checks the signature `claim` names against `key`, the sender's
/// Ed25519 public key with that id. `names` are this server's own
/// authorities: the signature must be for one of them.
pub(crate) fn verify(
    received: &Received,
    claim: &Claim,
    key: &[u8],
    names: &[String],
) -> Result<(), &'static str> {
    let key =
        PublicKey::from_bytes(&AlgorithmName::Ed25519, key).map_err(|_| refusal::UNKNOWN_KEY)?;
    let signed_for = |authority: &str| {
        rebuilt(received, authority).is_some_and(|request| {
            request
                .verify_message_signature_sync(&key, Some(&claim.key_id))
                .is_ok_and(|name| name == claim.name)
        })
    };
    if names.iter().any(|name| signed_for(name)) {
        return Ok(());
    }
    // Only to say why: a good signature for the host the request was
    // sent to, which is not one of this server's names, is still refused.
    let host = received
        .headers
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok());
    match host {
        Some(host) if signed_for(host) => Err(refusal::WRONG_HOST),
        _ => Err(refusal::BAD_SIGNATURE),
    }
}

/// Whether a signature made at `created` is neither too old nor from the
/// future at `now`.
pub(crate) fn check_age(created: i64, now: i64) -> Result<(), &'static str> {
    if created < now - MAX_SIGNATURE_AGE {
        Err(refusal::TOO_OLD)
    } else if created > now + MAX_SIGNATURE_AHEAD {
        Err(refusal::TOO_NEW)
    } else {
        Ok(())
    }
}

/// Checks `content-digest` against the body. A request without a body
/// needs none.
pub(crate) async fn check_digest(received: &Received<'_>) -> Result<(), &'static str> {
    if received.body.is_empty() && !received.headers.contains_key(DIGEST) {
        return Ok(());
    }
    let mut request = Request::new(Full::new(received.body.clone()));
    *request.headers_mut() = received.headers.clone();
    request
        .verify_content_digest()
        .await
        .map(|_| ())
        .map_err(|_| refusal::BAD_DIGEST)
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpsig_hyper::prelude::SecretKey;

    fn signer(seed: u8) -> (Signer, Vec<u8>) {
        let secret = SecretKey::from_bytes(&AlgorithmName::Ed25519, &[seed; 32]).unwrap();
        let PublicKey::Ed25519(public) = secret.public_key() else {
            unreachable!()
        };
        let public = public.to_vec();
        (
            Signer {
                id: heimdall_proto::federation::key_id(&public),
                secret,
            },
            public,
        )
    }

    const ORIGIN: &str = "example.net";
    const TARGET: &str = "/s2s/1/ping";

    fn names() -> Vec<String> {
        vec!["heimdall.example.org".into(), "example.org".into()]
    }

    async fn signed(how: &Signing, host: &str, body: &Bytes) -> (HeaderMap, Vec<u8>) {
        let (signer, public) = signer(1);
        let url = url::Url::parse(&format!("https://{host}{TARGET}")).unwrap();
        let mut headers = sign(&signer, ORIGIN, &url, body, how).await.unwrap();
        headers.insert(http::header::HOST, host.parse().unwrap());
        (headers, public)
    }

    fn received<'a>(headers: &'a HeaderMap, body: &'a Bytes) -> Received<'a> {
        Received {
            method: &Method::POST,
            target: TARGET,
            headers,
            body,
        }
    }

    #[tokio::test]
    async fn a_signed_request_checks_out_under_either_of_the_servers_names() {
        let body = Bytes::from_static(b"{\"nonce\":\"AAAA\"}");
        for host in ["heimdall.example.org", "example.org"] {
            let (headers, public) = signed(&Signing::now(), host, &body).await;
            let received = received(&headers, &body);
            let claim = claim(&received).unwrap();
            assert_eq!(claim.origin, ORIGIN);
            assert_eq!(claim.key_id, heimdall_proto::federation::key_id(&public));
            assert_eq!(claim.nonce.len(), 22);
            assert_eq!(verify(&received, &claim, &public, &names()), Ok(()));
            assert_eq!(check_age(claim.created, crate::history::now()), Ok(()));
            assert_eq!(check_digest(&received).await, Ok(()));
        }
        // And one without a body, which has no digest to cover.
        let empty = Bytes::new();
        let (headers, public) = signed(&Signing::now(), "example.org", &empty).await;
        assert!(!headers.contains_key(DIGEST));
        let received = received(&headers, &empty);
        let claim = claim(&received).unwrap();
        assert_eq!(verify(&received, &claim, &public, &names()), Ok(()));
        assert_eq!(check_digest(&received).await, Ok(()));
    }

    #[tokio::test]
    async fn what_was_not_signed_as_required_is_refused() {
        let body = Bytes::from_static(b"{}");
        let (headers, public) = signed(&Signing::now(), "example.org", &body).await;

        // Another key, even one with the same id claimed.
        let (_, other) = signer(2);
        let got = received(&headers, &body);
        let claimed = claim(&got).unwrap();
        assert_eq!(
            verify(&got, &claimed, &other, &names()),
            Err(refusal::BAD_SIGNATURE)
        );

        // Another path, method or origin than was signed.
        let moved = Received {
            target: "/s2s/1/keys-changed",
            ..received(&headers, &body)
        };
        assert_eq!(
            verify(&moved, &claimed, &public, &names()),
            Err(refusal::BAD_SIGNATURE)
        );
        let queried = Received {
            target: "/s2s/1/ping?as=admin",
            ..received(&headers, &body)
        };
        assert_eq!(
            verify(&queried, &claimed, &public, &names()),
            Err(refusal::BAD_SIGNATURE)
        );
        let got_get = Received {
            method: &Method::GET,
            ..received(&headers, &body)
        };
        assert_eq!(
            verify(&got_get, &claimed, &public, &names()),
            Err(refusal::BAD_SIGNATURE)
        );
        let mut renamed = headers.clone();
        renamed.insert(ORIGIN_HEADER, "example.com".parse().unwrap());
        let got = received(&renamed, &body);
        let as_other = claim(&got).unwrap();
        assert_eq!(as_other.origin, "example.com");
        assert_eq!(
            verify(&got, &as_other, &public, &names()),
            Err(refusal::BAD_SIGNATURE)
        );

        // A body other than the one whose digest was signed: the
        // signature holds, the digest does not.
        let swapped = Bytes::from_static(b"{\"x\":1}");
        let got = received(&headers, &swapped);
        assert_eq!(verify(&got, &claimed, &public, &names()), Ok(()));
        assert_eq!(check_digest(&got).await, Err(refusal::BAD_DIGEST));
        // A digest changed to match the new body: the signature breaks.
        let (redone, _) = signed(&Signing::now(), "example.org", &swapped).await;
        let mut forged = headers.clone();
        forged.insert(DIGEST, redone[DIGEST].clone());
        let got = received(&forged, &swapped);
        assert_eq!(check_digest(&got).await, Ok(()));
        assert_eq!(
            verify(&got, &claim(&got).unwrap(), &public, &names()),
            Err(refusal::BAD_SIGNATURE)
        );
    }

    #[tokio::test]
    async fn a_signature_for_another_host_is_refused_as_such() {
        let body = Bytes::from_static(b"{}");
        let (headers, public) = signed(&Signing::now(), "heimdall.example.com", &body).await;
        let got = received(&headers, &body);
        assert_eq!(
            verify(&got, &claim(&got).unwrap(), &public, &names()),
            Err(refusal::WRONG_HOST)
        );
    }

    #[tokio::test]
    async fn requests_without_what_heimdall_requires_are_not_read_as_signed() {
        let body = Bytes::from_static(b"{}");
        // No signature at all, or no origin.
        let mut bare = HeaderMap::new();
        assert_eq!(
            claim(&received(&bare, &body)).unwrap_err(),
            refusal::UNSIGNED
        );
        bare.insert(ORIGIN_HEADER, ORIGIN.parse().unwrap());
        assert_eq!(
            claim(&received(&bare, &body)).unwrap_err(),
            refusal::UNSIGNED
        );
        let (mut headers, _) = signed(&Signing::now(), "example.org", &body).await;
        headers.remove(ORIGIN_HEADER);
        assert_eq!(
            claim(&received(&headers, &body)).unwrap_err(),
            refusal::UNSIGNED
        );
        // An origin that is no domain.
        let (mut headers, _) = signed(&Signing::now(), "example.org", &body).await;
        headers.insert(ORIGIN_HEADER, "192.0.2.1".parse().unwrap());
        assert_eq!(
            claim(&received(&headers, &body)).unwrap_err(),
            refusal::UNSIGNED
        );
        // A signature made for something else.
        let other_tag = Signing {
            tag: "something-else",
            ..Signing::now()
        };
        let (headers, _) = signed(&other_tag, "example.org", &body).await;
        assert_eq!(
            claim(&received(&headers, &body)).unwrap_err(),
            refusal::UNSIGNED
        );
        // A body the signature does not cover.
        let no_digest = Signing {
            digest: false,
            ..Signing::now()
        };
        let (headers, _) = signed(&no_digest, "example.org", &body).await;
        assert_eq!(
            claim(&received(&headers, &body)).unwrap_err(),
            refusal::BAD_SIGNATURE
        );
        // A nonce too short to be one.
        let short = Signing {
            nonce: "abc".into(),
            ..Signing::now()
        };
        let (headers, _) = signed(&short, "example.org", &body).await;
        assert_eq!(
            claim(&received(&headers, &body)).unwrap_err(),
            refusal::BAD_SIGNATURE
        );
    }

    #[test]
    fn old_and_future_signatures_are_refused() {
        let now = 1_000_000;
        assert_eq!(check_age(now, now), Ok(()));
        assert_eq!(check_age(now - MAX_SIGNATURE_AGE, now), Ok(()));
        assert_eq!(
            check_age(now - MAX_SIGNATURE_AGE - 1, now),
            Err(refusal::TOO_OLD)
        );
        assert_eq!(check_age(now + MAX_SIGNATURE_AHEAD, now), Ok(()));
        assert_eq!(
            check_age(now + MAX_SIGNATURE_AHEAD + 1, now),
            Err(refusal::TOO_NEW)
        );
    }
}
