//! Behavioural website risk assessment.
//!
//! This is deliberately **not** a phishing classifier. It looks at what a page
//! does: obfuscated execution, hidden frames, forced navigation, drive-by
//! downloads, crypto-mining and connections to raw IPs. Credential forms,
//! brand names and login-page similarity are not features here.
//!
//! The AI half is the existing `av-scan` script model, unchanged. It is used as
//! one signal over inline scripts, not as a page classifier. Deterministic rules
//! carry the behaviours the script model was not trained for.

use serde::{Deserialize, Serialize};

/// A frame as observed by the content script.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FrameFeature {
    #[serde(default)]
    pub src: String,
    #[serde(default)]
    pub hidden: bool,
}

/// Features the extension sends to the native host. Every field is optional so
/// an older extension still parses on a newer host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PageFeatures {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub scripts: Vec<String>,
    #[serde(default)]
    pub script_srcs: Vec<String>,
    #[serde(default)]
    pub iframes: Vec<FrameFeature>,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub downloads: Vec<String>,
    /// Set only by a content script that can distinguish an ordinary link from
    /// an automatic navigation to an executable. The old `downloads` vector is
    /// retained for diagnostics but cannot trigger a warning by itself.
    #[serde(default)]
    pub auto_download: bool,
    #[serde(default)]
    pub meta_refresh: Option<String>,
    #[serde(default)]
    pub popup_count: u32,
    #[serde(default)]
    pub eval_atob: u32,
    #[serde(default)]
    pub document_write_unescape: u32,
    #[serde(default)]
    pub hidden_iframes: u32,
    /// Hidden frames whose src is a different origin from the page. Google's
    /// hidden first-party frames are not evidence of exfiltration by
    /// themselves; a cross-origin hidden frame plus a public raw IP is.
    #[serde(default)]
    pub hidden_cross_origin: u32,
    #[serde(default)]
    pub raw_ip_connections: u32,
    /// Dynamic fetch/XHR/WebSocket destinations observed in the MAIN world.
    #[serde(default)]
    pub network_raw_ip: u32,
    #[serde(default)]
    pub network_raw_urls: Vec<String>,
    /// Raw destinations in reserved/documentation ranges (TEST-NET, 0/8,
    /// multicast, broadcast). Ordinary sites do not use these.
    #[serde(default)]
    pub network_reserved_ip: u32,
    #[serde(default)]
    pub websocket_connections: u32,
    #[serde(default)]
    pub clipboard_reads: u32,
    #[serde(default)]
    pub crypto_mining: u32,
    /// Strong miner evidence: a runtime constructor or a known miner host.
    /// Mere discussion of `coinhive` in an article is not a signal.
    #[serde(default)]
    pub miner_runtime: bool,
    #[serde(default)]
    pub miner_hosts: u32,
    #[serde(default)]
    pub websocket_urls: Vec<String>,
    #[serde(default)]
    pub redirects: u32,
}

/// Presence-novelty page model exported by `tools/export_page_ai_runtime.py`.
///
/// Values are quantized to presence on both sides. The model contains only
/// benign single/pair combinations, so it has no malicious labels and no
/// pretrained malicious prior to leak.
#[derive(Debug, Clone, Deserialize)]
pub struct PageAiModel {
    #[serde(default = "default_page_ai_threshold")]
    pub threshold: f32,
    /// Feature indices whose novelty is risk-relevant. Ordinary layout variance
    /// (scripts, iframes, redirects) is excluded from the single-feature score.
    #[serde(default)]
    pub risk_indices: Vec<usize>,
    /// For each of the 20 features, the presence values seen in benign pages.
    #[serde(default)]
    pub single_seen: Vec<Vec<u8>>,
    #[serde(default)]
    pub pairs: Vec<PageAiPair>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PageAiPair {
    pub left: usize,
    pub right: usize,
    #[serde(default)]
    pub seen: Vec<u8>,
}

fn default_page_ai_threshold() -> f32 {
    1.0
}

impl PageAiModel {
    /// Score one page. A feature value not seen on a benign page contributes
    /// 1; a pair not seen contributes 0.5. Threshold 1.0 means one very rare
    /// feature or two rare pairs is enough.
    pub fn score(&self, features: &PageFeatures, script_score: f32) -> f32 {
        let values = page_ai_values(features, script_score);
        let presence: Vec<u8> = values
            .iter()
            .map(|value| u8::from(*value > 0.0))
            .collect();
        let mut single = 0.0;
        for (index, value) in presence.iter().enumerate() {
            if !self.risk_indices.is_empty() && !self.risk_indices.contains(&index) {
                continue;
            }
            if self
                .single_seen
                .get(index)
                .is_some_and(|seen| !seen.contains(value))
            {
                single += 1.0;
            }
        }
        // Presence quantization loses magnitude. A popup burst is high-risk
        // even when "a popup happened" was seen on a benign page, so the count
        // threshold remains part of the AI signal.
        let mut high_risk = if features.popup_count >= 5 { 1.0 } else { 0.0 };
        if features.eval_atob > 0
            && features.document_write_unescape > 0
            && features.hidden_cross_origin > 0
        {
            high_risk += 1.0;
        }
        let mut pair = 0.0;
        for item in &self.pairs {
            if item.left >= presence.len() || item.right >= presence.len() {
                continue;
            }
            let code = presence[item.left] * 2 + presence[item.right];
            if !item.seen.contains(&code) {
                pair += 1.0;
            }
        }
        single + 0.5 * pair + high_risk
    }
}

/// The exact 20-value vector used by `tools/page_ai.py::vector`.
fn page_ai_values(features: &PageFeatures, script_score: f32) -> [f32; 20] {
    let script_chars = features.scripts.iter().map(String::len).sum::<usize>();
    [
        features.scripts.len() as f32,
        (script_chars as f32 + 1.0).ln(),
        features.iframes.len() as f32,
        features.hidden_iframes as f32,
        features.hidden_cross_origin as f32,
        features.eval_atob as f32,
        features.document_write_unescape as f32,
        features.raw_ip_connections as f32,
        features.network_raw_ip as f32,
        features.network_reserved_ip as f32,
        features.websocket_connections as f32,
        features.clipboard_reads as f32,
        features.crypto_mining as f32,
        f32::from(u8::from(features.miner_runtime)),
        features.miner_hosts as f32,
        f32::from(u8::from(features.auto_download)),
        features.downloads.len() as f32,
        features.popup_count as f32,
        features.redirects as f32,
        script_score,
    ]
}

/// One deterministic reason for a score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reason {
    pub rule: String,
    pub detail: String,
    pub weight: f32,
}

/// The host's answer. `verdict` is intentionally only `malicious` or `clean`;
/// `suspicious` is a reporting band the UI can use later, but the current
/// product shows the interstitial only for `malicious`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assessment {
    pub verdict: String,
    pub score: f32,
    pub reasons: Vec<Reason>,
    pub script_score: Option<f32>,
    #[serde(default)]
    pub ai_score: Option<f32>,
    /// True when at least one deterministic hard rule fired. Authority trust
    /// must never downgrade this.
    pub hard: bool,
}

/// What the UI is allowed to do with an assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Clean,
    Report,
    Warning,
}

/// The narrow certificate contract. The fields must be filled by an
/// Authenticode verification path, never by a browser extension or a TLS
/// certificate. A valid signature does not prove the download is benign, so
/// this token can only downgrade an AI-only warning to report; it can never
/// turn a warning into clean and it can never override `hard`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityTrust {
    pub pinned_spki: bool,
    pub microsoft_root: bool,
    pub code_signing_eku: bool,
    pub timestamp_valid: bool,
    pub revoked: bool,
}

impl AuthorityTrust {
    pub fn is_trusted(&self) -> bool {
        self.pinned_spki
            && self.microsoft_root
            && self.code_signing_eku
            && self.timestamp_valid
            && !self.revoked
    }
}

/// The release policy. Hard rules are unconditional. Authority trust is
/// deliberately restricted to the AI-only band and downgrades it to a report;
/// a report still records the detection, so it is not a clean result.
pub fn decide(assessment: &Assessment, authority: Option<&AuthorityTrust>) -> Decision {
    if assessment.verdict != "malicious" {
        return Decision::Clean;
    }
    if assessment.hard {
        return Decision::Warning;
    }
    if authority.is_some_and(AuthorityTrust::is_trusted) {
        return Decision::Report;
    }
    Decision::Warning
}

const WARNING_THRESHOLD: f32 = 0.86;

/// Assess a page. The contract is conservative: a high score needs either a
/// hard behavioural signal, or several independent weak ones. One string in a
/// normal site must not produce the interstitial.
pub fn assess(features: &PageFeatures) -> Assessment {
    assess_with_model(features, None)
}

/// Assess with an optional page-novelty model. Existing callers and tests keep
/// the old behavior by passing `None`; the native host loads the profile and
/// passes `Some`.
pub fn assess_with_model(
    features: &PageFeatures,
    model: Option<&PageAiModel>,
) -> Assessment {
    let mut reasons: Vec<Reason> = Vec::new();
    let mut hard = false;
    let mut add = |rule: &str, detail: String, weight: f32| {
        reasons.push(Reason {
            rule: rule.to_string(),
            detail,
            weight,
        });
    };

    if features.eval_atob > 0 {
        add(
            "WEB-EVAL-ATOB",
            format!("{} eval/atob obfuscation call(s)", features.eval_atob),
            0.55,
        );
    }
    if features.document_write_unescape > 0 {
        add(
            "WEB-WRITE-UNESCAPE",
            format!(
                "{} document.write/unescape call(s)",
                features.document_write_unescape
            ),
            0.50,
        );
    }
    if features.hidden_iframes > 0 {
        add(
            "WEB-HIDDEN-IFRAME",
            format!("{} hidden frame(s)", features.hidden_iframes),
            0.55,
        );
    }
    if features.popup_count >= 5 {
        hard = true;
        add(
            "WEB-POPUP-BURST",
            format!("{} automatic popup(s)", features.popup_count),
            0.55,
        );
    }
    if features.eval_atob > 0
        && features.document_write_unescape > 0
        && features.hidden_cross_origin > 0
    {
        hard = true;
        add(
            "WEB-EVAL-HIDDEN-CROSS",
            "obfuscated execution plus a cross-origin hidden frame".to_string(),
            0.65,
        );
    }
    if features.raw_ip_connections > 0 {
        add(
            "WEB-RAW-IP",
            format!(
                "{} connection(s) to a raw IP",
                features.raw_ip_connections
            ),
            0.45,
        );
    }
    if features.network_raw_ip > 0 {
        // A single direct IP fetch is common on ordinary sites (GitLab's
        // marketing site did it). It is supporting context unless paired with
        // clipboard or WebSocket exfiltration below.
        add(
            "WEB-RAW-NETWORK",
            format!(
                "{} dynamic connection(s) to a public raw IP",
                features.network_raw_ip
            ),
            0.35,
        );
    }
    if features.network_reserved_ip > 0 {
        hard = true;
        add(
            "WEB-RESERVED-NETWORK",
            format!(
                "{} dynamic connection(s) to a reserved IP range",
                features.network_reserved_ip
            ),
            0.90,
        );
    }
    if features.clipboard_reads > 0 && features.network_raw_ip > 0 {
        hard = true;
        add(
            "WEB-CLIPBOARD-EXFIL",
            "clipboard read followed by traffic to a raw IP".to_string(),
            0.85,
        );
    }
    if features.websocket_connections > 0 && features.network_raw_ip > 0 {
        hard = true;
        add(
            "WEB-WEBSOCKET-RAW-IP",
            "WebSocket traffic to a raw public IP".to_string(),
            0.80,
        );
    }
    let script_miner_runtime = features
        .scripts
        .iter()
        .any(|script| script_has_miner_runtime(script));
    if features.miner_runtime || script_miner_runtime {
        hard = true;
        add(
            "WEB-MINER-RUNTIME",
            "miner runtime constructor found".to_string(),
            0.90,
        );
    }
    if features.miner_hosts > 0 {
        hard = true;
        add(
            "WEB-MINER-HOST",
            format!("{} known miner host(s)", features.miner_hosts),
            0.90,
        );
    }
    if features.crypto_mining > 0 && !script_miner_runtime && !features.miner_runtime && features.miner_hosts == 0 {
        // A documentation page or a security article can mention these words.
        // It is supporting context, not a hard signal.
        add(
            "WEB-MINER-KEYWORDS",
            "mining-related keywords without runtime/host evidence".to_string(),
            0.25,
        );
    }
    if let Some(target) = features
        .meta_refresh
        .as_deref()
        .filter(|target| !target.trim().is_empty())
    {
        add(
            "WEB-META-REFRESH",
            format!("forced refresh to {target}"),
            0.35,
        );
    }
    if features.redirects >= 3 {
        add(
            "WEB-REDIRECT-CHAIN",
            format!("{} redirects", features.redirects),
            0.30,
        );
    }
    if features.auto_download {
        hard = true;
        add(
            "WEB-DRIVE-BY-DOWNLOAD",
            "automatic navigation to an executable".to_string(),
            0.90,
        );
    }
    if features.hidden_cross_origin > 0 && features.raw_ip_connections > 0 {
        hard = true;
        add(
            "WEB-HIDDEN-RAW-IP",
            "cross-origin hidden frame talking to a public raw IP".to_string(),
            0.60,
        );
    }

    // The unchanged script model scores each inline script; the page takes the
    // strongest score. This keeps one benign minified library from dominating.
    let script_score = features
        .scripts
        .iter()
        .filter(|script| script.len() >= 16)
        .filter_map(|script| av_scan::script_model::score(script.as_bytes()))
        .reduce(f32::max);
    if let Some(score) = script_score {
        if score >= av_scan::script_model::MALICIOUS_THRESHOLD {
            add(
                "WEB-SCRIPT-AI",
                format!("script AI score {score:.3}"),
                0.85,
            );
        }
    }

    let ai_score = model.map(|model| model.score(features, script_score.unwrap_or(0.0)));
    let ai_malicious = ai_score
        .zip(model)
        .is_some_and(|(score, model)| score >= model.threshold);
    if ai_malicious {
        add(
            "WEB-PAGE-AI-NOVELTY",
            format!(
                "page AI found an unseen benign feature combination (score {:.2})",
                ai_score.unwrap_or(0.0)
            ),
            0.90,
        );
    }

    let combined = 1.0
        - reasons
            .iter()
            .map(|reason| 1.0 - reason.weight.clamp(0.0, 1.0))
            .product::<f32>();
    // A high script-model score and a couple of hidden frames are normal on
    // large first-party sites such as Google Search. A hard rule still needs
    // the score band, while the page AI is allowed to convict on its own; the
    // authority policy later decides whether that AI-only warning is reported.
    let malicious = (combined >= WARNING_THRESHOLD && hard) || ai_malicious;

    Assessment {
        verdict: if malicious {
            "malicious".to_string()
        } else {
            "clean".to_string()
        },
        score: combined,
        reasons,
        script_score,
        ai_score,
        hard,
    }
}

/// Strong miner evidence that can be read from inline source alone. This is the
/// fallback for an extension that predates the explicit `miner_runtime` field;
/// it intentionally requires a constructor/start pattern, not the word
/// "coinhive" on its own.
fn script_has_miner_runtime(script: &str) -> bool {
    let lower = script.to_ascii_lowercase();
    lower.contains("new coinhive.anonymous")
        || lower.contains("cryptonightwasm")
        || (lower.contains("coinhive") && lower.contains("miner.start"))
        || (lower.contains("cryptonight") && lower.contains("miner.start"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn features() -> PageFeatures {
        PageFeatures::default()
    }

    #[test]
    fn authority_cannot_downgrade_a_hard_rule() {
        let mut page = features();
        page.miner_runtime = true;
        let assessment = assess(&page);
        let trust = AuthorityTrust {
            pinned_spki: true,
            microsoft_root: true,
            code_signing_eku: true,
            timestamp_valid: true,
            revoked: false,
        };
        assert_eq!(decide(&assessment, Some(&trust)), Decision::Warning);
    }

    #[test]
    fn page_ai_can_convict_without_a_hard_rule() {
        let mut page = features();
        page.crypto_mining = 1;
        let model = PageAiModel {
            threshold: 1.0,
            risk_indices: vec![],
            single_seen: vec![vec![0]; 20],
            pairs: vec![],
        };
        let assessment = assess_with_model(&page, Some(&model));
        assert_eq!(assessment.verdict, "malicious");
        assert!(!assessment.hard);
        assert!(assessment.ai_score.is_some_and(|score| score >= 1.0));
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.rule == "WEB-PAGE-AI-NOVELTY"));
        assert_eq!(decide(&assessment, None), Decision::Warning);

        let trust = AuthorityTrust {
            pinned_spki: true,
            microsoft_root: true,
            code_signing_eku: true,
            timestamp_valid: true,
            revoked: false,
        };
        assert_eq!(decide(&assessment, Some(&trust)), Decision::Report);
    }

    #[test]
    fn authority_downgrades_ai_only_to_report_not_clean() {
        let assessment = Assessment {
            verdict: "malicious".to_string(),
            score: 0.91,
            reasons: vec![],
            script_score: Some(0.99),
            ai_score: None,
            hard: false,
        };
        let trust = AuthorityTrust {
            pinned_spki: true,
            microsoft_root: true,
            code_signing_eku: true,
            timestamp_valid: true,
            revoked: false,
        };
        assert_eq!(decide(&assessment, Some(&trust)), Decision::Report);
    }

    #[test]
    fn a_plain_page_is_clean() {
        let mut page = features();
        page.scripts.push("console.log('hello');".to_string());
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "clean");
        assert!(assessment.score < WARNING_THRESHOLD);
    }

    #[test]
    fn google_like_script_signals_are_clean() {
        let mut page = features();
        page.eval_atob = 1;
        page.hidden_iframes = 2;
        page.iframes = vec![FrameFeature::default(); 2];
        page.scripts.push("eval(atob('ZG9jdW1lbnQud3JpdGU='));".to_string());
        let assessment = assess(&page);
        // Large first-party JavaScript and hidden frames exist on Google
        // Search; without a hard behavioural signal this must stay clean.
        assert_eq!(assessment.verdict, "clean");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-SCRIPT-AI") || assessment.reasons.iter().any(|reason| reason.rule == "WEB-EVAL-ATOB"));
    }

    #[test]
    fn hidden_frame_with_raw_ip_is_hard_signal() {
        let mut page = features();
        page.hidden_iframes = 1;
        page.hidden_cross_origin = 1;
        page.raw_ip_connections = 1;
        page.eval_atob = 1;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-HIDDEN-RAW-IP"));
    }

    #[test]
    fn obfuscated_cross_origin_hidden_frame_is_hard() {
        let mut page = features();
        page.eval_atob = 1;
        page.document_write_unescape = 1;
        page.hidden_cross_origin = 1;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-EVAL-HIDDEN-CROSS"));
    }

    #[test]
    fn popup_burst_with_obfuscation_is_hard() {
        let mut page = features();
        page.popup_count = 5;
        page.eval_atob = 1;
        page.document_write_unescape = 1;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-POPUP-BURST"));
    }

    #[test]
    fn clipboard_read_plus_raw_ip_is_exfil() {
        let mut page = features();
        page.clipboard_reads = 1;
        page.network_raw_ip = 1;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-CLIPBOARD-EXFIL"));
    }

    #[test]
    fn websocket_to_public_raw_ip_is_hard() {
        let mut page = features();
        page.websocket_connections = 1;
        page.network_raw_ip = 1;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-WEBSOCKET-RAW-IP"));
    }

    #[test]
    fn raw_dynamic_fetch_alone_is_not_enough() {
        let mut page = features();
        page.network_raw_ip = 1;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "clean");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-RAW-NETWORK"));
    }

    #[test]
    fn reserved_network_destination_is_hard() {
        let mut page = features();
        page.network_raw_ip = 1;
        page.network_reserved_ip = 1;
        page.network_raw_urls.push("http://203.0.113.7/beacon".to_string());
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-RESERVED-NETWORK"));
    }

    #[test]
    fn ordinary_fetch_without_raw_ip_is_clean() {
        let mut page = features();
        page.clipboard_reads = 1;
        page.network_raw_ip = 0;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "clean");
    }

    #[test]
    fn miner_runtime_is_hard_signal() {
        let mut page = features();
        page.miner_runtime = true;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.score >= WARNING_THRESHOLD);
    }

    #[test]
    fn miner_runtime_in_legacy_script_payload_is_hard() {
        let mut page = features();
        page.scripts
            .push("new CoinHive.Anonymous('site'); miner.start();".to_string());
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-MINER-RUNTIME"));
    }

    #[test]
    fn miner_keywords_on_a_documentation_page_are_clean() {
        let mut page = features();
        page.crypto_mining = 1;
        page.scripts
            .push("coinhive cryptonight WebAssembly worker".to_string());
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "clean");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-MINER-KEYWORDS"));
    }

    #[test]
    fn one_weak_signal_is_not_enough() {
        let mut page = features();
        page.redirects = 1;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "clean");
    }

    #[test]
    fn executable_download_is_drive_by() {
        let mut page = features();
        page.downloads.push("https://example.test/setup.exe".to_string());
        page.auto_download = true;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "malicious");
        assert!(assessment.reasons.iter().any(|reason| reason.rule == "WEB-DRIVE-BY-DOWNLOAD"));
    }

    #[test]
    fn an_executable_link_without_automatic_navigation_is_clean() {
        let mut page = features();
        page.downloads.push("https://example.test/setup.exe".to_string());
        page.hidden_iframes = 2;
        let assessment = assess(&page);
        assert_eq!(assessment.verdict, "clean");
        assert!(!assessment.reasons.iter().any(|reason| reason.rule == "WEB-DRIVE-BY-DOWNLOAD"));
    }
}
