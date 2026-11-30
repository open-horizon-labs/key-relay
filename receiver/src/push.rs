//! Wake-up notifications through Apple's push service (APNs).
//!
//! When the browser asks and no phone is armed, the receiver sends one generic
//! notification ("Sign-in waiting") to the token the phone gave in its last hello.
//! The notification carries no site name or request data: it passes through Apple.
//!
//! Authentication is APNs token auth: an ES256 JWT signed with a .p8 key from the
//! Apple Developer account. Sending runs on its own thread so the event loop never
//! waits on the network.

use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde::Deserialize;
use serde_json::json;

/// APNs allows a provider token to be reused for up to an hour and refuses
/// refreshing it more often than every 20 minutes.
const JWT_LIFETIME: Duration = Duration::from_secs(50 * 60);
/// A notification older than this is useless: the browser has given up.
const NOTIFICATION_TTL_SECS: u64 = 90;

#[derive(Deserialize, Clone)]
pub struct ApnsConfig {
    /// Path to the AuthKey_XXXXXXXXXX.p8 file from the Apple Developer account.
    pub key_file: String,
    /// The key's 10-character Key ID.
    pub key_id: String,
    /// The 10-character Team ID.
    pub team_id: String,
    /// The phone app's bundle ID.
    pub topic: String,
    /// true for development builds (Xcode-installed), false for TestFlight/App Store.
    #[serde(default)]
    pub sandbox: bool,
    /// Where the receiver keeps the phone's latest push token across restarts.
    pub token_file: String,
}

pub struct Jwt {
    key: SigningKey,
    key_id: String,
    team_id: String,
}

impl Jwt {
    pub fn from_pem(pem: &str, key_id: &str, team_id: &str) -> Result<Self, String> {
        let key = SigningKey::from_pkcs8_pem(pem).map_err(|e| format!("not a P-256 PKCS#8 key: {e}"))?;
        Ok(Jwt { key, key_id: key_id.to_owned(), team_id: team_id.to_owned() })
    }

    /// `<header>.<claims>.<signature>`, signature as raw r||s (JWS ES256).
    pub fn token(&self, issued_at: u64) -> String {
        let header = B64.encode(json!({"alg": "ES256", "kid": self.key_id}).to_string());
        let claims = B64.encode(json!({"iss": self.team_id, "iat": issued_at}).to_string());
        let input = format!("{header}.{claims}");
        let signature: Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", B64.encode(signature.to_bytes()))
    }
}

/// The phone's push token: lowercase hex, as iOS gives it (32 bytes today; Apple
/// says not to assume a fixed length).
pub fn valid_token(token: &str) -> bool {
    (32..=200).contains(&token.len()) && token.len() % 2 == 0 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn notification_body() -> String {
    json!({
        "aps": {
            "alert": {"title": "KeyRelay", "body": "Sign-in waiting. Tap to approve."},
            "sound": "default",
        }
    })
    .to_string()
}

/// Sends notifications on a background thread; `wake` never blocks.
pub struct Pusher {
    tx: Sender<String>,
}

impl Pusher {
    pub fn start(config: &ApnsConfig, log: fn(&str)) -> Result<Self, String> {
        let pem = std::fs::read_to_string(&config.key_file).map_err(|e| format!("cannot read {}: {e}", config.key_file))?;
        let jwt = Jwt::from_pem(&pem, &config.key_id, &config.team_id)?;
        let host = if config.sandbox { "api.sandbox.push.apple.com" } else { "api.push.apple.com" };
        let topic = config.topic.clone();
        let client = reqwest::blocking::Client::builder()
            .http2_prior_knowledge()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| format!("HTTP client: {e}"))?;
        let (tx, rx) = mpsc::channel::<String>();
        thread::spawn(move || {
            let mut cached: Option<(String, Instant)> = None;
            for token in rx {
                let bearer = match &cached {
                    Some((value, made)) if made.elapsed() < JWT_LIFETIME => value.clone(),
                    _ => {
                        let value = jwt.token(unix_now());
                        cached = Some((value.clone(), Instant::now()));
                        value
                    }
                };
                let started = Instant::now();
                let result = client
                    .post(format!("https://{host}/3/device/{token}"))
                    .header("authorization", format!("bearer {bearer}"))
                    .header("apns-topic", &topic)
                    .header("apns-push-type", "alert")
                    .header("apns-priority", "10")
                    .header("apns-expiration", (unix_now() + NOTIFICATION_TTL_SECS).to_string())
                    .header("apns-collapse-id", "keyrelay-sign-in")
                    .body(notification_body())
                    .send();
                let ms = started.elapsed().as_millis();
                match result {
                    Ok(response) if response.status().is_success() => log(&format!("push sent in {ms} ms")),
                    Ok(response) => {
                        let status = response.status().as_u16();
                        let reason = response
                            .bytes()
                            .ok()
                            .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
                            .and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(str::to_owned))
                            .unwrap_or_default();
                        if reason == "ExpiredProviderToken" {
                            cached = None; // other 403s are setup errors: a new JWT would not help
                        }
                        log(&format!("push refused: HTTP {status} {reason}"));
                    }
                    // without_url: the URL contains the device token, which stays out of logs.
                    Err(e) => log(&format!("push failed: {}", e.without_url())),
                }
            }
        });
        Ok(Pusher { tx })
    }

    pub fn wake(&self, token: &str) {
        let _ = self.tx.send(token.to_owned());
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};

    #[test]
    fn jwt_is_es256_and_verifies() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let jwt = Jwt::from_pem(&pem, "ABC123DEFG", "TEAM123456").unwrap();
        let token = jwt.token(1_700_000_000);
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: serde_json::Value = serde_json::from_slice(&B64.decode(parts[0]).unwrap()).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(header, json!({"alg": "ES256", "kid": "ABC123DEFG"}));
        assert_eq!(claims, json!({"iss": "TEAM123456", "iat": 1_700_000_000u64}));
        let signature = B64.decode(parts[2]).unwrap();
        assert_eq!(signature.len(), 64, "JWS ES256 is raw r||s, not DER");
        let signature = Signature::from_slice(&signature).unwrap();
        let input = format!("{}.{}", parts[0], parts[1]);
        VerifyingKey::from(&key).verify(input.as_bytes(), &signature).unwrap();
    }

    #[test]
    fn rejects_a_key_that_is_not_pkcs8_p256() {
        assert!(Jwt::from_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "k", "t").is_err());
    }

    #[test]
    fn token_validation() {
        assert!(valid_token(&"ab".repeat(32)));
        assert!(!valid_token(&"ab".repeat(8)));
        assert!(!valid_token(&"zz".repeat(32)));
        assert!(!valid_token(&format!("{}a", "ab".repeat(32))));
        assert!(!valid_token(&"ab".repeat(101)));
    }

    #[test]
    fn notification_names_no_site() {
        let body = notification_body();
        assert!(body.contains("Sign-in waiting"));
        assert!(!body.contains("rp"), "no request data in the payload");
    }
}
