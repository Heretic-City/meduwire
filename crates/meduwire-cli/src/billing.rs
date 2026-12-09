//! Stripe Pro ($7.99/mo SaaS) billing client helpers for MeduWire CLI and GUI.

use serde::{Deserialize, Serialize};

pub const DEFAULT_BILLING_URL: &str = "https://meduwire-billing.meduwire.workers.dev";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProEntitlement {
    pub routing_id: String,
    pub active: bool,
    pub plan: String,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct CheckoutResponse {
    checkout_url: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PortalResponse {
    portal_url: Option<String>,
    error: Option<String>,
}

fn billing_endpoint(base_url: &str, path: &str) -> Result<reqwest::Url, String> {
    let url = format!("{}{}", base_url.trim().trim_end_matches('/'), path);
    reqwest::Url::parse(&url).map_err(|e| format!("Invalid billing URL '{url}': {e}"))
}

pub async fn fetch_pro_entitlement(
    billing_url: &str,
    routing_id_hex: &str,
) -> Result<ProEntitlement, String> {
    let endpoint = billing_endpoint(
        billing_url,
        &format!("/v1/entitlement?routing_id={}", routing_id_hex.trim()),
    )?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(endpoint)
        .send()
        .await
        .map_err(|e| format!("Billing check failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Billing check HTTP {}", resp.status()));
    }
    resp.json::<ProEntitlement>()
        .await
        .map_err(|e| format!("Invalid entitlement response: {e}"))
}

pub async fn create_pro_checkout_url(
    billing_url: &str,
    routing_id_hex: &str,
) -> Result<String, String> {
    let endpoint = billing_endpoint(billing_url, "/v1/checkout")?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(endpoint)
        .json(&serde_json::json!({ "routing_id": routing_id_hex.trim() }))
        .send()
        .await
        .map_err(|e| format!("Checkout request failed: {e}"))?;
    let parsed: CheckoutResponse = resp
        .json()
        .await
        .map_err(|e| format!("Invalid checkout response: {e}"))?;
    if let Some(url) = parsed.checkout_url {
        return Ok(url);
    }
    Err(parsed
        .error
        .unwrap_or_else(|| "Checkout URL missing".to_string()))
}

pub async fn create_pro_portal_url(
    billing_url: &str,
    routing_id_hex: &str,
) -> Result<String, String> {
    let endpoint = billing_endpoint(billing_url, "/v1/portal")?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(endpoint)
        .json(&serde_json::json!({ "routing_id": routing_id_hex.trim() }))
        .send()
        .await
        .map_err(|e| format!("Portal request failed: {e}"))?;
    let parsed: PortalResponse = resp
        .json()
        .await
        .map_err(|e| format!("Invalid portal response: {e}"))?;
    if let Some(url) = parsed.portal_url {
        return Ok(url);
    }
    Err(parsed
        .error
        .unwrap_or_else(|| "Billing portal URL missing".to_string()))
}
