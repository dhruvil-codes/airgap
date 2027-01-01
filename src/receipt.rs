//! SHA-256 integrity receipts with optional ed25519 signatures.

use std::io::Read;

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERIFY_HELP: &str = "Usage: airgap verify-receipt --file PATH [--public-key KEY]\n\nChecks a receipt JSON file: its SHA-256 digest and, when present, its ed25519 signature.\n--public-key is the base64 or hex ed25519 PUBLIC key to require, as shown in a signed\nreceipt's signer field. Do not pass the private seed from AIRGAP_RECEIPT_KEY.\nAn unsigned receipt passes the digest check and prints Signature unsigned.";

pub fn fingerprint(value: &impl Serialize) -> Result<String> {
    let digest = Sha256::digest(serde_json::to_vec(value)?);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{:02x}", b);
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Receipt {
    pub schema_version: u8,
    /// What did the work: the sandbox backend, `gmi` for a model review, or `none` when a
    /// check stopped before any sandbox started. Receipts from before 0.5.0 always say `gmi`.
    pub provider: String,
    pub created_at: String,
    pub input_sha256: String,
    pub output_sha256: String,
    pub duration_ms: u64,
    pub provider_token_usage: Option<serde_json::Value>,
    /// Stable id of the failing output, see `tools::failure::failure_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_id: Option<String>,
    /// True when repeated runs disagreed on pass or fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flaky: Option<bool>,
    /// Fix-proof verdict, e.g. `PROVEN_FIX`, see `tools::proof::Verdict`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    /// Estimated sandbox cost of the run in USD; absent when no sandbox ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub est_cost_usd: Option<f64>,
    pub sha256: String,
    /// Base64 ed25519 public key that produced `signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Base64 ed25519 signature over the `sha256` digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Verification outcome recorded in a receipt next to the input and output digests.
#[derive(Default)]
pub struct Outcome {
    pub failure_id: Option<String>,
    pub flaky: Option<bool>,
    pub verdict: Option<String>,
}

impl Receipt {
    pub fn new(
        provider: &str,
        input: &impl Serialize,
        output: &impl Serialize,
        duration_ms: u64,
        usage: Option<serde_json::Value>,
    ) -> Result<Self> {
        Self::from_input_hash(provider, fingerprint(input)?, output, duration_ms, usage)
    }

    pub fn from_input_hash(
        provider: &str,
        input_sha256: String,
        output: &impl Serialize,
        duration_ms: u64,
        usage: Option<serde_json::Value>,
    ) -> Result<Self> {
        ensure!(
            input_sha256.len() == 64 && input_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid input fingerprint"
        );
        let mut receipt = Self {
            schema_version: 1,
            provider: provider.into(),
            created_at: chrono::Utc::now().to_rfc3339(),
            input_sha256,
            output_sha256: fingerprint(output)?,
            duration_ms,
            provider_token_usage: usage,
            failure_id: None,
            flaky: None,
            verdict: None,
            est_cost_usd: None,
            sha256: String::new(),
            signer: None,
            signature: None,
        };
        receipt.sha256 = fingerprint(&receipt)?;
        if let Some(key) = signing_key()? {
            receipt.sign_with(&key)?;
        }
        Ok(receipt)
    }

    /// Adds outcome labels and recomputes the digest and signature over them. Receipts that
    /// carry an outcome use schema_version 2; one without any outcome is returned unchanged.
    pub fn with_outcome(mut self, outcome: Outcome) -> Result<Self> {
        if outcome.failure_id.is_none() && outcome.flaky.is_none() && outcome.verdict.is_none() {
            return Ok(self);
        }
        self.failure_id = outcome.failure_id;
        self.flaky = outcome.flaky;
        self.verdict = outcome.verdict;
        self.schema_version = 2;
        self.sha256 = fingerprint(&self.unsigned()?)?;
        self.signer = None;
        self.signature = None;
        if let Some(key) = signing_key()? {
            self.sign_with(&key)?;
        }
        Ok(self)
    }

    /// Adds the run's cost estimate, then recomputes the digest and signature to cover it.
    /// Receipts extended past the launch layout, by outcome or cost, use schema_version 2.
    pub fn with_cost(mut self, est_cost_usd: Option<f64>) -> Result<Self> {
        if est_cost_usd.is_none() {
            return Ok(self);
        }
        self.est_cost_usd = est_cost_usd;
        self.schema_version = 2;
        self.sha256 = fingerprint(&self.unsigned()?)?;
        self.signer = None;
        self.signature = None;
        if let Some(key) = signing_key()? {
            self.sign_with(&key)?;
        }
        Ok(self)
    }

    fn sign_with(&mut self, key: &SigningKey) -> Result<()> {
        ensure!(!self.sha256.is_empty(), "receipt digest is missing");
        let signature = key.sign(self.sha256.as_bytes());
        self.signer = Some(STANDARD.encode(key.verifying_key().to_bytes()));
        self.signature = Some(STANDARD.encode(signature.to_bytes()));
        Ok(())
    }

    pub fn verify(&self) -> Result<bool> {
        Ok(fingerprint(&self.unsigned()?)? == self.sha256)
    }

    /// The receipt without its signature fields, in the layout the digest covers.
    fn unsigned(&self) -> Result<Self> {
        let mut value = serde_json::to_value(self)?;
        value["sha256"] = "".into();
        if let Some(object) = value.as_object_mut() {
            object.remove("signer");
            object.remove("signature");
        }
        Ok(serde_json::from_value(value)?)
    }

    /// Verifies the ed25519 signature over the digest. Returns the signer key, or `None`
    /// for an unsigned receipt. `expected_public_key` pins a specific signer when set.
    pub fn verify_signature(&self, expected_public_key: Option<&str>) -> Result<Option<String>> {
        ensure!(self.verify()?, "receipt digest does not match its contents");
        let (Some(signer), Some(signature)) = (&self.signer, &self.signature) else {
            ensure!(
                self.signer.is_none() && self.signature.is_none(),
                "receipt has only one signature field"
            );
            ensure!(
                expected_public_key.is_none(),
                "receipt is unsigned; omit --public-key or verify a signed receipt"
            );
            return Ok(None);
        };
        let public = decode_key(signer).context("invalid signer key in receipt")?;
        if let Some(expected) = expected_public_key {
            ensure!(
                decode_key(expected).context("invalid --public-key")? == public,
                "receipt was signed by a different key"
            );
        }
        let verifying = VerifyingKey::from_bytes(&public)
            .map_err(|_| anyhow!("invalid signer key in receipt"))?;
        let bytes = STANDARD
            .decode(signature)
            .map_err(|_| anyhow!("invalid signature encoding"))?;
        let signature =
            Signature::from_slice(&bytes).map_err(|_| anyhow!("invalid signature length"))?;
        verifying
            .verify_strict(self.sha256.as_bytes(), &signature)
            .map_err(|_| anyhow!("receipt signature does not match its digest"))?;
        Ok(Some(STANDARD.encode(public)))
    }
}

/// Reads `AIRGAP_RECEIPT_KEY` from the process environment only; workspace `.env` files are
/// never loaded into it.
pub(crate) fn signing_key() -> Result<Option<SigningKey>> {
    let Ok(raw) = std::env::var("AIRGAP_RECEIPT_KEY") else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let seed = decode_key(&raw)
        .context("AIRGAP_RECEIPT_KEY must be a 32-byte ed25519 key in hex or base64")?;
    Ok(Some(SigningKey::from_bytes(&seed)))
}

pub(crate) fn validate_signing_key(raw: &str) -> Result<()> {
    decode_key(raw)
        .map(|_| ())
        .context("AIRGAP_RECEIPT_KEY must be a 32-byte ed25519 key in hex or base64")
}

pub(crate) fn decode_key(raw: &str) -> Result<[u8; 32]> {
    let raw = raw.trim();
    let bytes = if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        (0..32)
            .map(|index| u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16))
            .collect::<std::result::Result<Vec<u8>, _>>()
            .map_err(|_| anyhow!("invalid hex key"))?
    } else {
        STANDARD
            .decode(raw)
            .map_err(|_| anyhow!("key must be 32 bytes in hex or base64"))?
    };
    bytes
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes in hex or base64"))
}

/// CLI entry point for `airgap verify-receipt`.
pub fn run(args: &[String]) -> Result<()> {
    let mut file = None;
    let mut public_key = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--file" => {
                file = Some(args.get(index + 1).context("--file needs a path")?.clone());
                index += 2;
            }
            "--public-key" => {
                public_key = Some(
                    args.get(index + 1)
                        .context("--public-key needs a key")?
                        .clone(),
                );
                index += 2;
            }
            "--help" | "-h" => {
                println!("{VERIFY_HELP}");
                return Ok(());
            }
            other => bail!("unknown argument '{other}'; run airgap verify-receipt --help"),
        }
    }
    let file = file.context("--file is required")?;
    let handle = std::fs::File::open(&file).with_context(|| format!("cannot read {file}"))?;
    let mut raw = String::new();
    handle
        .take(crate::MAX_TEXT_BYTES as u64 + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("cannot read {file}"))?;
    ensure!(
        raw.len() <= crate::MAX_TEXT_BYTES,
        "receipt exceeds the 2 MiB limit"
    );
    let receipt: Receipt = serde_json::from_str(&raw).context("invalid receipt JSON")?;
    ensure!(
        receipt.verify()?,
        "receipt digest does not match its contents"
    );
    let signer = receipt.verify_signature(public_key.as_deref())?;
    println!("File       {file}");
    println!("Digest     verified");
    match signer {
        Some(signer) => println!("Signature  verified (ed25519 {signer})"),
        None => println!("Signature  unsigned"),
    }
    println!("Provider   {}", receipt.provider);
    println!("Created    {}", receipt.created_at);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn sample() -> Receipt {
        let mut receipt = Receipt {
            schema_version: 1,
            provider: "gmi".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            input_sha256: "a".repeat(64),
            output_sha256: "b".repeat(64),
            duration_ms: 12,
            provider_token_usage: None,
            failure_id: None,
            flaky: None,
            verdict: None,
            est_cost_usd: None,
            sha256: String::new(),
            signer: None,
            signature: None,
        };
        receipt.sha256 = fingerprint(&receipt).unwrap();
        receipt
    }

    #[test]
    fn unsigned_receipts_keep_the_old_layout() {
        let receipt = sample();
        let value = serde_json::to_value(&receipt).unwrap();
        assert!(value.get("signer").is_none());
        assert!(value.get("signature").is_none());
        assert_eq!(value.as_object().unwrap().len(), 8);
        assert!(receipt.verify().unwrap());
        assert_eq!(receipt.verify_signature(None).unwrap(), None);
        let parsed: Receipt = serde_json::from_str(&serde_json::to_string(&receipt).unwrap())
            .expect("old receipts deserialize");
        assert!(parsed.verify().unwrap());
    }

    #[test]
    fn signed_receipts_verify_and_pin_the_key() {
        let mut receipt = sample();
        receipt.sign_with(&key()).unwrap();
        assert!(receipt.verify().unwrap());
        let signer = receipt.verify_signature(None).unwrap().unwrap();
        assert_eq!(signer, STANDARD.encode(key().verifying_key().to_bytes()));
        assert!(receipt.verify_signature(Some(&signer)).is_ok());
        assert!(receipt
            .verify_signature(Some(&STANDARD.encode([9u8; 32])))
            .is_err());

        let mut tampered = receipt.clone();
        tampered.provider = "other".into();
        assert!(!tampered.verify().unwrap());
        assert!(tampered.verify_signature(None).is_err());
    }

    #[test]
    fn parses_hex_and_base64_keys() {
        let seed = [7u8; 32];
        let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(decode_key(&hex).unwrap(), seed);
        assert_eq!(decode_key(&STANDARD.encode(seed)).unwrap(), seed);
        assert!(decode_key("short").is_err());
        assert!(decode_key(&"z".repeat(64)).is_err());
    }

    #[test]
    fn outcomes_are_covered_by_the_digest_and_signature() {
        let receipt = sample();
        let same = receipt.clone().with_outcome(Outcome::default()).unwrap();
        assert_eq!(same.sha256, receipt.sha256);
        assert_eq!(same.schema_version, 1);

        let mut labelled = receipt
            .with_outcome(Outcome {
                failure_id: Some("fail_0123456789abcdef".into()),
                flaky: Some(true),
                verdict: Some("PROVEN_FIX".into()),
            })
            .unwrap();
        assert_eq!(labelled.schema_version, 2);
        assert!(labelled.verify().unwrap());
        let value = serde_json::to_value(&labelled).unwrap();
        assert_eq!(value["failure_id"], "fail_0123456789abcdef");
        assert_eq!(value["flaky"], true);
        assert_eq!(value["verdict"], "PROVEN_FIX");
        labelled.sign_with(&key()).unwrap();
        assert!(labelled.verify_signature(None).unwrap().is_some());

        let mut tampered = labelled.clone();
        tampered.failure_id = Some("fail_ffffffffffffffff".into());
        assert!(!tampered.verify().unwrap());
        assert!(tampered.verify_signature(None).is_err());
    }

    #[test]
    fn cost_is_covered_by_the_digest_and_signature() {
        let receipt = sample().with_cost(None).unwrap();
        assert!(receipt.est_cost_usd.is_none());
        assert_eq!(receipt.schema_version, 1);
        let priced = sample().with_cost(Some(0.0028)).unwrap();
        assert_eq!(priced.est_cost_usd, Some(0.0028));
        assert_eq!(priced.schema_version, 2);
        assert_ne!(priced.sha256, sample().sha256);
        assert!(priced.verify().unwrap());
        let mut signed = priced.clone();
        signed.sign_with(&key()).unwrap();
        assert!(signed.verify_signature(None).unwrap().is_some());
        let mut tampered = signed.clone();
        tampered.est_cost_usd = Some(0.0);
        assert!(!tampered.verify().unwrap());
        let parsed: Receipt =
            serde_json::from_str(&serde_json::to_string(&signed).unwrap()).unwrap();
        assert!(parsed.verify_signature(None).unwrap().is_some());
    }

    #[test]
    fn an_unsigned_receipt_rejects_a_pinned_key() {
        let receipt = sample();
        assert!(receipt.verify_signature(Some("not-a-key")).is_err());
    }
}
