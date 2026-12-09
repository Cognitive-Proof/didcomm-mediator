//! Out-of-Band 2.0 invitations.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const INVITATION_TYPE: &str = "https://didcomm.org/out-of-band/2.0/invitation";

/// The plaintext OOB 2.0 invitation message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invitation {
    #[serde(rename = "type")]
    pub type_: String,
    pub id: String,
    pub from: String,
    pub body: Value,
}

impl Invitation {
    /// `<base>?_oob=<base64url(json)>`.
    pub fn to_url(&self, base: &str) -> String {
        let json = serde_json::to_string(self).expect("invitation serializes");
        format!("{base}?_oob={}", B64URL.encode(json))
    }

    /// Parses an invitation URL (any scheme/host) carrying `_oob=`.
    pub fn from_url(url: &str) -> Result<Self> {
        let query = url
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| anyhow!("invitation URL has no query"))?;
        let value = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("_oob="))
            .ok_or_else(|| anyhow!("invitation URL has no _oob parameter"))?;
        // Accept padded or unpadded base64url.
        let bytes = B64URL
            .decode(value.trim_end_matches('='))
            .context("_oob is not base64url")?;
        let invitation: Invitation =
            serde_json::from_slice(&bytes).context("_oob is not an invitation")?;
        if invitation.type_ != INVITATION_TYPE {
            bail!("unexpected invitation type {}", invitation.type_);
        }
        Ok(invitation)
    }
}
