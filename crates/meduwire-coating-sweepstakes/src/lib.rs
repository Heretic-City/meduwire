//! `meduwire-coating-sweepstakes` — Starknet Sweepstakes & Game of Shai coating (`0.50 sXRP` per lot).

use meduwire_coating_thornkey::{ExecuteCallsResult, ThornKeyLoopbackClient};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SWEEPSTAKES_COATING_ID: &str = "meduwire-coating-sweepstakes";
pub const SXRP_TOKEN_ADDRESS: &str =
    "0x05483f80138a35ee902febe115e831ab3fe3126ce54c272c809cabd2984d530c";
pub const HXT_TOKEN_ADDRESS: &str =
    "0x05fc519eb3EA97146c47550707c2D8473E7373b80AFE41f89596870f2118181c";
pub const TICKET_PRICE_SXRP_WEI: u128 = 500_000_000_000_000_000; // 0.50 sXRP (18 decimals)
pub const DEFAULT_STARKNET_RPC: &str = "https://rpc.starknet.lava.build";

// Precomputed sn_keccak selectors matching Cairo 2 #[starknet::interface]
const SEL_APPROVE: &str = "0x219209e083275171774dab1df80982e9df2096516f06319c5c6d71ae0a8480c";
const SEL_BUY_LOTS: &str = "buy_lots";
const SEL_GET_TICKETS_REMAINING: &str = "get_tickets_remaining";
const SEL_GET_OWNED_LOT_COUNT: &str = "get_owned_lot_count";
const SEL_GET_FREE_LOTS: &str = "get_free_lots";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SweepstakesStatus {
    pub tickets_remaining: u64,
    pub owned_lots: u64,
    pub free_lots: u64,
}

fn starknet_keccak_selector(name: &str) -> String {
    use sha3::{Digest, Keccak256};
    let mut hash: [u8; 32] = Keccak256::digest(name.as_bytes()).into();
    hash[0] &= 0x03; // mask to 250-bit Starknet selector
    let hex_full: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    let trimmed = hex_full.trim_start_matches('0');
    if trimmed.is_empty() {
        "0x0".to_string()
    } else {
        format!("0x{trimmed}")
    }
}

/// Builds the Starknet `approve(sXRP -> sweepstakes)` + `buy_lots(count)` calls for `0.50 sXRP * count`.
pub fn build_buy_lots_calls(sweepstakes_contract: &str, count: u64) -> Result<Value, String> {
    if count == 0 {
        return Err("Lot count must be > 0".to_string());
    }
    let sw = sweepstakes_contract.trim();
    if !sw.starts_with("0x") {
        return Err("Sweepstakes contract address must start with 0x".to_string());
    }
    let total_wei = TICKET_PRICE_SXRP_WEI
        .checked_mul(count as u128)
        .ok_or_else(|| "Ticket total overflow".to_string())?;
    let low_hex = format!("{total_wei:#x}");

    Ok(json!([
        {
            "contractAddress": SXRP_TOKEN_ADDRESS,
            "entrypoint": "approve",
            "calldata": [sw, low_hex, "0x0"]
        },
        {
            "contractAddress": sw,
            "entrypoint": SEL_BUY_LOTS,
            "calldata": [format!("{count:#x}")]
        }
    ]))
}

async fn starknet_view_u64(
    http: &reqwest::Client,
    rpc_url: &str,
    contract: &str,
    fn_name: &str,
    calldata: Vec<String>,
) -> Result<u64, String> {
    let selector = starknet_keccak_selector(fn_name);
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "starknet_call",
        "params": [
            {
                "contract_address": contract.trim(),
                "entry_point_selector": selector,
                "calldata": calldata
            },
            "latest"
        ]
    });
    let resp = http
        .post(rpc_url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Starknet RPC call '{fn_name}' failed: {e}"))?;
    let val: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid RPC JSON for '{fn_name}': {e}"))?;
    if let Some(err) = val.get("error") {
        return Err(format!("RPC error in '{fn_name}': {err}"));
    }
    let first = val
        .get("result")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("Empty result from '{fn_name}'"))?;
    let hex_str = first.strip_prefix("0x").unwrap_or(first);
    u64::from_str_radix(hex_str, 16)
        .map_err(|e| format!("Invalid u64 felt '{first}': {e}"))
}

pub async fn fetch_sweepstakes_status(
    rpc_url: &str,
    sweepstakes_contract: &str,
    game_contract: Option<&str>,
    player_address: &str,
) -> Result<SweepstakesStatus, String> {
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| e.to_string())?;
    let tickets_remaining = starknet_view_u64(
        &http,
        rpc_url,
        sweepstakes_contract,
        SEL_GET_TICKETS_REMAINING,
        vec![],
    )
    .await?;
    let owned_lots = starknet_view_u64(
        &http,
        rpc_url,
        sweepstakes_contract,
        SEL_GET_OWNED_LOT_COUNT,
        vec![player_address.trim().to_string()],
    )
    .await?;
    let free_lots = if let Some(game) = game_contract.map(str::trim).filter(|s| !s.is_empty()) {
        starknet_view_u64(
            &http,
            rpc_url,
            game,
            SEL_GET_FREE_LOTS,
            vec![player_address.trim().to_string()],
        )
        .await
        .unwrap_or(0)
    } else {
        0
    };
    Ok(SweepstakesStatus {
        tickets_remaining,
        owned_lots,
        free_lots,
    })
}

pub async fn buy_lots_via_thornkey(
    tk: &ThornKeyLoopbackClient,
    sweepstakes_contract: &str,
    count: u64,
) -> Result<ExecuteCallsResult, String> {
    let _ = SEL_APPROVE; // kept as reference constant
    let calls = build_buy_lots_calls(sweepstakes_contract, count)?;
    tk.execute_calls(calls, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_050_sxrp_buy_lots_multicall() {
        let calls = build_buy_lots_calls("0x012345", 3).unwrap();
        let arr = calls.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["contractAddress"], SXRP_TOKEN_ADDRESS);
        assert_eq!(arr[0]["entrypoint"], "approve");
        // 3 * 0.50 sXRP = 1.50 sXRP = 1_500_000_000_000_000_000 = 0x14d1120d7b160000
        assert_eq!(arr[0]["calldata"][1], "0x14d1120d7b160000");
        assert_eq!(arr[1]["contractAddress"], "0x012345");
        assert_eq!(arr[1]["entrypoint"], "buy_lots");
        assert_eq!(arr[1]["calldata"][0], "0x3");
    }

    #[test]
    fn rejects_zero_lots() {
        assert!(build_buy_lots_calls("0x012345", 0).is_err());
    }
}
