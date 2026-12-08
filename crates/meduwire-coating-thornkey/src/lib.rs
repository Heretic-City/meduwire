//! `meduwire-coating-thornkey` — Localhost JSON-RPC client for `@heretic-city/thornkey-loopback`.

use meduwire_crypto::{
    build_snip12_typed_data_json, parse_starknet_felt_be, DeviceCert, AUTH_TYPE_STARKNET,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const THORNKEY_COATING_ID: &str = "meduwire-coating-thornkey";

const EMBEDDED_RUNNER_TS: &str = include_str!("../../../deploy/thornkey-loopback-runner.ts");

/// Locates `deploy/thornkey-loopback-runner.ts` (via `THORNKEY_RUNNER_SCRIPT`, CWD, or walking up
/// from the executable), or materializes the embedded copy into `~/.meduwire/thornkey-loopback-runner.ts`.
pub fn resolve_or_write_runner_script() -> Result<std::path::PathBuf, String> {
    if let Ok(p) = std::env::var("THORNKEY_RUNNER_SCRIPT") {
        let pb = std::path::PathBuf::from(p.trim());
        if pb.is_file() {
            return Ok(pb);
        }
    }
    let rel = std::path::Path::new("deploy").join("thornkey-loopback-runner.ts");
    if rel.is_file() {
        return Ok(rel);
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent();
        while let Some(d) = dir {
            let candidate = d.join(&rel);
            if candidate.is_file() {
                return Ok(candidate);
            }
            dir = d.parent();
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .ok_or_else(|| "cannot locate home directory for ThornKey runner script".to_string())?;
    let out = std::path::PathBuf::from(home)
        .join(".meduwire")
        .join("thornkey-loopback-runner.ts");
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    std::fs::write(&out, EMBEDDED_RUNNER_TS)
        .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
    Ok(out)
}

/// Spawns `@heretic-city/thornkey-loopback` in a dedicated terminal window with a fresh
/// random bearer token and free `127.0.0.1` port, returning `(base_url, bearer_token)`.
pub fn spawn_loopback_terminal(
    runner_script: &std::path::Path,
    thornkey_repo: &std::path::Path,
) -> Result<(String, String), String> {
    use rand::RngCore;
    if !runner_script.is_file() {
        return Err(format!(
            "ThornKey runner script not found at {}",
            runner_script.display()
        ));
    }
    if !thornkey_repo.is_dir() {
        return Err(format!(
            "ThornKey repo directory not found at {}",
            thornkey_repo.display()
        ));
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to allocate loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("failed to read loopback port: {e}"))?
        .port();
    drop(listener);

    let mut tok_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut tok_bytes);
    let token: String = tok_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let base_url = format!("http://127.0.0.1:{port}");

    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new("cmd");
        cmd.args([
            "/C",
            "start",
            "ThornKey Wallet",
            "bun",
            "run",
            &runner_script.to_string_lossy(),
        ])
        .env("THORNKEY_PORT", port.to_string())
        .env("THORNKEY_TOKEN", &token)
        .env("THORNKEY_REPO", thornkey_repo);
        cmd.spawn()
            .map_err(|e| format!("failed to launch ThornKey terminal (is bun installed?): {e}"))?;
    }

    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new("bun")
            .arg("run")
            .arg(runner_script)
            .env("THORNKEY_PORT", port.to_string())
            .env("THORNKEY_TOKEN", &token)
            .env("THORNKEY_REPO", thornkey_repo)
            .spawn()
            .map_err(|e| format!("failed to launch ThornKey loopback (is bun installed?): {e}"))?;
    }

    Ok((base_url, token))
}

/// Spawns ThornKey loopback silently in the background (`THORNKEY_GUI_MANAGED=1`, no console window)
/// for `meduwire-gui`, returning `(base_url, bearer_token, child_process)`.
pub fn spawn_silent_loopback_daemon(
    runner_script: &std::path::Path,
    thornkey_repo: &std::path::Path,
) -> Result<(String, String, std::process::Child), String> {
    use rand::RngCore;
    use std::process::Stdio;

    if !runner_script.is_file() {
        return Err(format!(
            "ThornKey runner script not found at {}",
            runner_script.display()
        ));
    }
    if !thornkey_repo.is_dir() {
        return Err(format!(
            "ThornKey repo directory not found at {}",
            thornkey_repo.display()
        ));
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to allocate loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("failed to read loopback port: {e}"))?
        .port();
    drop(listener);

    let mut tok_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut tok_bytes);
    let token: String = tok_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let base_url = format!("http://127.0.0.1:{port}");

    #[cfg(target_os = "windows")]
    let child = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", "bun", "run", &runner_script.to_string_lossy()])
            .env("THORNKEY_PORT", port.to_string())
            .env("THORNKEY_TOKEN", &token)
            .env("THORNKEY_REPO", thornkey_repo)
            .env("THORNKEY_GUI_MANAGED", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()
            .map_err(|e| format!("failed to start silent ThornKey daemon (is bun installed?): {e}"))?
    };

    #[cfg(not(target_os = "windows"))]
    let child = {
        std::process::Command::new("bun")
            .arg("run")
            .arg(runner_script)
            .env("THORNKEY_PORT", port.to_string())
            .env("THORNKEY_TOKEN", &token)
            .env("THORNKEY_REPO", thornkey_repo)
            .env("THORNKEY_GUI_MANAGED", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to start silent ThornKey daemon (is bun installed?): {e}"))?
    };

    Ok((base_url, token, child))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThornKeyStatus {
    pub has_vault: bool,
    pub unlocked: bool,
    #[serde(default)]
    pub deployed: bool,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub vault_file: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployAccountResult {
    pub transaction_hash: String,
    pub contract_address: String,
    pub already_deployed: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TokenBalance {
    pub symbol: String,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub formatted: Option<String>,
    #[serde(default)]
    pub balance: Option<Value>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HereticBalances {
    pub address: String,
    #[serde(default)]
    pub tokens: Vec<TokenBalance>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteCallsResult {
    pub transaction_hash: String,
    pub sponsored: bool,
}

#[derive(Debug, Deserialize)]
struct HealthResponse {
    coating: String,
    ok: bool,
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse {
    result: Option<Value>,
    error: Option<JsonRpcError>,
}

/// Validates that the ThornKey loopback URL points strictly to localhost (`127.0.0.1` / `localhost` / `[::1]`).
pub fn validate_loopback_url(raw: &str) -> Result<String, String> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| format!("invalid ThornKey URL: {e}"))?;
    if parsed.scheme() != "http" {
        return Err("ThornKey loopback URL must use http:// on localhost".to_string());
    }
    match parsed.host_str() {
        Some("127.0.0.1") | Some("localhost") | Some("[::1]") => {}
        _ => return Err("ThornKey loopback URL must bind to 127.0.0.1 or localhost".to_string()),
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

#[derive(Clone)]
pub struct ThornKeyLoopbackClient {
    base_url: String,
    bearer_token: String,
    http: reqwest::Client,
}

impl ThornKeyLoopbackClient {
    pub fn new(base_url: &str, bearer_token: &str) -> Result<Self, String> {
        let base_url = validate_loopback_url(base_url)?;
        let bearer_token = bearer_token.trim().to_string();
        if bearer_token.is_empty() {
            return Err("ThornKey bearer token is required".to_string());
        }
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .map_err(|e| format!("failed to build HTTP client: {e}"))?;
        Ok(Self {
            base_url,
            bearer_token,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn health(&self) -> Result<bool, String> {
        let url = format!("{}/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("ThornKey loopback unreachable: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("ThornKey /health HTTP {}", resp.status()));
        }
        let body: HealthResponse = resp
            .json()
            .await
            .map_err(|e| format!("invalid /health JSON: {e}"))?;
        Ok(body.ok && body.coating == THORNKEY_COATING_ID)
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, String> {
        let url = format!("{}/rpc", self.base_url);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.bearer_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("ThornKey RPC '{method}' failed: {e}"))?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err("ThornKey loopback rejected bearer token (401 Unauthorized)".to_string());
        }
        if !status.is_success() {
            return Err(format!("ThornKey RPC '{method}' HTTP {status}"));
        }
        let rpc: JsonRpcResponse = resp
            .json()
            .await
            .map_err(|e| format!("invalid JSON-RPC response for '{method}': {e}"))?;
        if let Some(err) = rpc.error {
            return Err(format!("ThornKey error ({}): {}", err.code, err.message));
        }
        rpc.result
            .ok_or_else(|| format!("ThornKey RPC '{method}' returned empty result"))
    }

    pub async fn status(&self) -> Result<ThornKeyStatus, String> {
        let val = self.rpc_call("thornkey_status", json!({})).await?;
        serde_json::from_value(val).map_err(|e| format!("invalid status payload: {e}"))
    }

    pub async fn create_vault(&self, passphrase: &str) -> Result<String, String> {
        let val = self
            .rpc_call(
                "thornkey_createVault",
                json!({ "passphrase": passphrase, "label": "MeduWire" }),
            )
            .await?;
        val.get("address")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "thornkey_createVault did not return address".to_string())
    }

    pub async fn import_private_key(
        &self,
        private_key: &str,
        passphrase: &str,
    ) -> Result<String, String> {
        let val = self
            .rpc_call(
                "thornkey_importPrivateKey",
                json!({ "privateKey": private_key, "passphrase": passphrase, "label": "MeduWire" }),
            )
            .await?;
        val.get("address")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "thornkey_importPrivateKey did not return address".to_string())
    }

    pub async fn unlock(&self, passphrase: &str) -> Result<String, String> {
        let val = self
            .rpc_call("thornkey_unlock", json!({ "passphrase": passphrase }))
            .await?;
        val.get("address")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "thornkey_unlock did not return address".to_string())
    }

    pub async fn lock(&self) -> Result<(), String> {
        let _ = self.rpc_call("thornkey_lock", json!({})).await?;
        Ok(())
    }

    pub async fn export_backup(&self, backup_passphrase: &str) -> Result<String, String> {
        let val = self
            .rpc_call(
                "thornkey_exportBackup",
                json!({ "backupPassphrase": backup_passphrase }),
            )
            .await?;
        val.as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "thornkey_exportBackup did not return string".to_string())
    }

    pub async fn is_deployed(&self) -> Result<bool, String> {
        let val = self.rpc_call("thornkey_isDeployed", json!({})).await?;
        val.as_bool()
            .ok_or_else(|| "thornkey_isDeployed did not return boolean".to_string())
    }

    pub async fn deploy_account(
        &self,
        wait_for_acceptance: bool,
    ) -> Result<DeployAccountResult, String> {
        let val = self
            .rpc_call(
                "thornkey_deployAccount",
                json!({ "waitForAcceptance": wait_for_acceptance }),
            )
            .await?;
        serde_json::from_value(val).map_err(|e| format!("invalid deployAccount result: {e}"))
    }

    pub async fn get_address(&self) -> Result<String, String> {
        let val = self.rpc_call("thornkey_getAddress", json!({})).await?;
        val.as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "thornkey_getAddress did not return a string".to_string())
    }

    pub async fn get_balances(&self) -> Result<HereticBalances, String> {
        let val = self.rpc_call("thornkey_getBalances", json!({})).await?;
        serde_json::from_value(val).map_err(|e| format!("invalid balances payload: {e}"))
    }

    pub async fn sign_snip12(
        &self,
        typed_data: &Value,
        chain_id: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let params = match chain_id {
            Some(cid) => json!({ "typedData": typed_data, "chainId": cid }),
            None => json!({ "typedData": typed_data }),
        };
        let val = self.rpc_call("thornkey_signSnip12", params).await?;
        parse_signature_strings(&val)
    }

    pub async fn execute_calls(
        &self,
        calls: Value,
        options: Option<Value>,
    ) -> Result<ExecuteCallsResult, String> {
        let params = match options {
            Some(opts) => json!({ "calls": calls, "options": opts }),
            None => json!({ "calls": calls }),
        };
        let val = self.rpc_call("thornkey_executeCalls", params).await?;
        serde_json::from_value(val).map_err(|e| format!("invalid executeCalls result: {e}"))
    }

    /// Sign a MeduWire `0x02` `DeviceCert` via `thornkey_signSnip12`.
    pub async fn sign_device_cert(&self, cert: &mut DeviceCert) -> Result<(), String> {
        cert.auth_type = AUTH_TYPE_STARKNET;
        let typed_data = build_snip12_typed_data_json(cert);
        let sig_strs = self.sign_snip12(&typed_data, None).await?;
        let mut felts = Vec::with_capacity(sig_strs.len());
        for s in &sig_strs {
            felts.push(parse_starknet_felt_be(s)?);
        }
        if felts.is_empty() {
            return Err("ThornKey returned empty signature".to_string());
        }
        cert.wallet_signature = felts;
        Ok(())
    }
}

fn parse_signature_strings(val: &Value) -> Result<Vec<String>, String> {
    if let Some(arr) = val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| "signature array element must be string".to_string())?;
            out.push(s.to_string());
        }
        return Ok(out);
    }
    if let (Some(r), Some(s)) = (
        val.get("r").and_then(|v| v.as_str()),
        val.get("s").and_then(|v| v.as_str()),
    ) {
        return Ok(vec![r.to_string(), s.to_string()]);
    }
    Err("unexpected StarkSignature shape from ThornKey".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn rejects_non_loopback_url() {
        assert!(validate_loopback_url("https://evil.example.com").is_err());
        assert!(validate_loopback_url("http://192.168.1.50:8787").is_err());
        assert!(validate_loopback_url("http://127.0.0.1:4312/").is_ok());
        assert!(validate_loopback_url("http://localhost:4312").is_ok());
    }

    #[tokio::test]
    async fn loopback_rpc_roundtrip_with_bearer_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_token = "test-secret-token";

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body_str = if req.starts_with("GET /health") {
                    json!({ "coating": THORNKEY_COATING_ID, "ok": true }).to_string()
                } else {
                    assert!(req.contains("Authorization: Bearer test-secret-token") || req.contains("authorization: Bearer test-secret-token"));
                    let json_start = req.find("\r\n\r\n").unwrap() + 4;
                    let rpc: Value = serde_json::from_str(&req[json_start..]).unwrap();
                    let result = match rpc["method"].as_str().unwrap() {
                        "thornkey_getAddress" => json!("0x0123456789abcdef"),
                        "thornkey_getBalances" => json!({
                            "address": "0x0123456789abcdef",
                            "tokens": [{ "symbol": "sXRP", "formatted": "42.0" }]
                        }),
                        "thornkey_signSnip12" => json!(["0x1111", "0x2222"]),
                        other => panic!("unexpected method {other}"),
                    };
                    json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_str.len(),
                    body_str
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client =
            ThornKeyLoopbackClient::new(&format!("http://127.0.0.1:{}", addr.port()), expected_token)
                .unwrap();
        assert!(client.health().await.unwrap());
        assert_eq!(client.get_address().await.unwrap(), "0x0123456789abcdef");
        let bals = client.get_balances().await.unwrap();
        assert_eq!(bals.tokens[0].symbol, "sXRP");
        let sig = client.sign_snip12(&json!({ "primaryType": "DeviceCert" }), Some("SN_MAIN")).await.unwrap();
        assert_eq!(sig, vec!["0x1111", "0x2222"]);

        server.await.unwrap();
    }
}
