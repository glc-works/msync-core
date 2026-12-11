use super::aix::validate_https_no_ssrf;
use super::types::{AidokuHttpClient, AidokuHttpRequest};
use super::{AIDOKU_MAX_MEMORY_PAGES, DEFAULT_USER_AGENT};
use crate::{detect_challenge_response, HttpResponseData, SourceError};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ego_tree::NodeId;
use scraper::{ElementRef, Html, Selector};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use url::Url;
use wasmi::{Caller, Memory, StoreLimits, StoreLimitsBuilder};

// ---------------------------------------------------------------------------
// Aidoku Host Store & HTML DOM Wrapper (pure Rust scraper + ego-tree)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(super) enum DefaultValue {
    Data(Vec<u8>),
    Bool(bool),
    Int(i32),
    Float(f32),
    String(String),
    StringArray(Vec<String>),
    Null,
}

#[derive(Debug, Clone)]
pub(super) struct HtmlDoc {
    pub(super) html: Rc<Html>,
    pub(super) base_uri: Option<Rc<Url>>,
}

#[derive(Debug, Clone)]
pub(super) struct HtmlNodeRef {
    pub(super) html: Rc<Html>,
    pub(super) base_uri: Option<Rc<Url>>,
    pub(super) id: NodeId,
}

impl HtmlDoc {
    pub(super) fn parse(text: &str, base: Option<&str>) -> Self {
        Self {
            html: Rc::new(Html::parse_document(text)),
            base_uri: base
                .filter(|s| !s.is_empty())
                .and_then(|s| Url::parse(s).ok())
                .map(Rc::new),
        }
    }

    pub(super) fn parse_fragment(text: &str, base: Option<&str>) -> Self {
        Self {
            html: Rc::new(Html::parse_fragment(text)),
            base_uri: base
                .filter(|s| !s.is_empty())
                .and_then(|s| Url::parse(s).ok())
                .map(Rc::new),
        }
    }

    pub(super) fn select(&self, selector: &Selector) -> Vec<HtmlNodeRef> {
        self.html
            .select(selector)
            .map(|el| HtmlNodeRef {
                html: self.html.clone(),
                base_uri: self.base_uri.clone(),
                id: el.id(),
            })
            .collect()
    }
}

impl HtmlNodeRef {
    pub(super) fn child(&self, id: NodeId) -> Self {
        Self {
            html: self.html.clone(),
            base_uri: self.base_uri.clone(),
            id,
        }
    }

    pub(super) fn element_ref(&self) -> Option<ElementRef<'_>> {
        self.html.tree.get(self.id).and_then(ElementRef::wrap)
    }

    pub(super) fn select(&self, selector: &Selector) -> Option<Vec<HtmlNodeRef>> {
        let el = self.element_ref()?;
        let mut out = Vec::new();
        if selector.matches(&el) {
            out.push(self.clone());
        }
        for found in el.select(selector) {
            out.push(self.child(found.id()));
        }
        Some(out)
    }

    pub(super) fn attr(&self, name: &str) -> Option<String> {
        let (abs, key) = match name.strip_prefix("abs:") {
            Some(k) => (true, k),
            None => (false, name),
        };
        let el = self.element_ref()?;
        let raw = el.value().attr(key)?.to_string();
        if !abs {
            return Some(raw);
        }
        if let Ok(u) = Url::parse(&raw) {
            return Some(u.to_string());
        }
        self.base_uri
            .as_ref()
            .and_then(|base| base.join(&raw).ok())
            .map(|u| u.to_string())
            .or(Some(raw))
    }

    pub(super) fn text(&self, trimmed: bool) -> Option<String> {
        let node = self.html.tree.get(self.id)?;
        if let Some(t) = node.value().as_text() {
            let s: &str = t;
            return Some(if trimmed {
                s.trim().to_string()
            } else {
                s.to_string()
            });
        }
        let el = ElementRef::wrap(node)?;
        let joined: String = el.text().collect();
        Some(if trimmed {
            joined.trim().to_string()
        } else {
            joined
        })
    }

    pub(super) fn own_text(&self) -> Option<String> {
        let node = self.html.tree.get(self.id)?;
        let mut out = String::new();
        for ch in node.children() {
            if let Some(t) = ch.value().as_text() {
                out.push_str(t);
            }
        }
        Some(out.trim().to_string())
    }
}

pub(super) struct NetReq {
    pub(super) method: String,
    pub(super) url: Option<String>,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) body: Option<Vec<u8>>,
    pub(super) timeout: Option<f64>,
    pub(super) response: Option<NetResp>,
}

pub(super) struct NetResp {
    pub(super) status: u16,
    pub(super) final_url: String,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) data: Vec<u8>,
}

pub(super) enum StoreItem {
    String(String),
    Encoded(Vec<u8>),
    Request(Box<NetReq>),
    HtmlDocument(HtmlDoc),
    HtmlElement(HtmlNodeRef),
    HtmlNode(HtmlNodeRef),
    HtmlNodeList(Vec<HtmlNodeRef>),
    HtmlElementList(Vec<HtmlNodeRef>),
}

impl StoreItem {
    pub(super) fn as_encoded(&self) -> Option<&[u8]> {
        match self {
            StoreItem::Encoded(b) => Some(b),
            StoreItem::String(s) => Some(s.as_bytes()),
            _ => None,
        }
    }
}

pub(super) const MAX_STORE_ITEMS: usize = 4_096;
pub(super) const MAX_NET_REQUESTS: usize = 32;

pub(super) struct HostState<'a> {
    pub(super) limits: StoreLimits,
    pub(super) http: &'a dyn AidokuHttpClient,
    pub(super) next_rid: i32,
    pub(super) store: HashMap<i32, StoreItem>,
    pub(super) defaults: HashMap<String, DefaultValue>,
    pub(super) challenge_host: Option<String>,
    pub(super) logs: Vec<String>,
    pub(super) net_requests: usize,
}

impl<'a> HostState<'a> {
    pub(super) fn new(
        http: &'a dyn AidokuHttpClient,
        defaults: HashMap<String, DefaultValue>,
    ) -> Self {
        let limits = StoreLimitsBuilder::new()
            .memory_size((AIDOKU_MAX_MEMORY_PAGES as usize) * 65_536)
            .tables(8)
            .instances(2)
            .build();
        Self {
            limits,
            http,
            next_rid: 1,
            store: HashMap::new(),
            defaults,
            challenge_host: None,
            logs: Vec::new(),
            net_requests: 0,
        }
    }

    pub(super) fn insert(&mut self, item: StoreItem) -> i32 {
        if self.store.len() >= MAX_STORE_ITEMS {
            return -3;
        }
        let rid = self.next_rid;
        self.next_rid = self.next_rid.saturating_add(1);
        self.store.insert(rid, item);
        rid
    }

    pub(super) fn insert_encoded<T: Serialize>(&mut self, value: &T) -> i32 {
        match postcard::to_allocvec(value) {
            Ok(bytes) => self.insert(StoreItem::Encoded(bytes)),
            Err(_) => -3,
        }
    }
}

pub(super) fn get_memory(caller: &mut Caller<'_, HostState<'_>>) -> Option<Memory> {
    caller.get_export("memory").and_then(|e| e.into_memory())
}

pub(super) fn read_guest_bytes(
    caller: &mut Caller<'_, HostState<'_>>,
    ptr: u32,
    len: u32,
) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    if len as usize > 16 * 1024 * 1024 {
        return None;
    }
    let mem = get_memory(caller)?;
    let mut buf = vec![0u8; len as usize];
    mem.read(&*caller, ptr as usize, &mut buf).ok()?;
    Some(buf)
}

pub(super) fn read_guest_string(
    caller: &mut Caller<'_, HostState<'_>>,
    ptr: u32,
    len: u32,
) -> Option<String> {
    let bytes = read_guest_bytes(caller, ptr, len)?;
    String::from_utf8(bytes).ok()
}

pub(super) fn write_guest_bytes(
    caller: &mut Caller<'_, HostState<'_>>,
    ptr: u32,
    bytes: &[u8],
) -> bool {
    let Some(mem) = get_memory(caller) else {
        return false;
    };
    mem.write(&mut *caller, ptr as usize, bytes).is_ok()
}

pub(super) fn read_encoded_item_at_ptr(
    caller: &mut Caller<'_, HostState<'_>>,
    ptr: u32,
) -> Option<Vec<u8>> {
    let mem = get_memory(caller)?;
    let mut header = [0u8; 8];
    mem.read(&*caller, ptr as usize, &mut header).ok()?;
    let total_len = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if total_len < 8 || (total_len as usize) > 16 * 1024 * 1024 {
        return None;
    }
    let payload_len = (total_len as usize) - 8;
    let mut payload = vec![0u8; payload_len];
    mem.read(&*caller, (ptr as usize) + 8, &mut payload).ok()?;
    Some(payload)
}

pub(super) fn execute_net_send(caller: &mut Caller<'_, HostState<'_>>, rid: i32) -> i32 {
    if caller.data().net_requests >= MAX_NET_REQUESTS {
        return -9;
    }
    caller.data_mut().net_requests += 1;

    let req_spec = {
        let Some(StoreItem::Request(req)) = caller.data_mut().store.get_mut(&rid) else {
            return -1;
        };
        let Some(url) = req.url.clone() else {
            return -4;
        };
        if validate_https_no_ssrf(&url).is_err() {
            return -4;
        }
        let mut headers = req.headers.clone();
        headers.retain(|k, v| crate::is_valid_header(k, v));
        if !headers.keys().any(|k| k.eq_ignore_ascii_case("user-agent")) {
            headers.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
        }
        AidokuHttpRequest {
            method: req.method.clone(),
            url,
            headers,
            body_base64: req.body.as_ref().map(|b| BASE64.encode(b)),
            timeout_secs: req.timeout,
        }
    };

    let resp = match caller.data().http.execute(&req_spec) {
        Ok(r) => r,
        Err(_) => return -10,
    };

    let data = match BASE64.decode(resp.body_base64.trim()) {
        Ok(b) => b,
        Err(_) => return -10,
    };

    // Detect Cloudflare / anti-bot challenge so host can surface interactive WebView prompt
    if resp.status == 403 || resp.status == 503 {
        if let Ok(text) = std::str::from_utf8(&data) {
            let check = HttpResponseData {
                status: resp.status,
                body: text.to_string(),
            };
            if let Err(SourceError::ChallengeRequired(host)) =
                detect_challenge_response(&resp.final_url, &check)
            {
                caller.data_mut().challenge_host = Some(host);
            }
        }
    }

    if let Some(StoreItem::Request(req)) = caller.data_mut().store.get_mut(&rid) {
        req.response = Some(NetResp {
            status: resp.status,
            final_url: if resp.final_url.is_empty() {
                req_spec.url
            } else {
                resp.final_url
            },
            headers: resp.headers,
            data,
        });
        0
    } else {
        -1
    }
}
