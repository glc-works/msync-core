use super::host::{
    execute_net_send, read_encoded_item_at_ptr, read_guest_bytes, read_guest_string,
    write_guest_bytes, DefaultValue, HostState, HtmlDoc, NetReq, StoreItem,
};
use super::imports_html::register_html_imports;
use super::imports_stubs::{register_js_and_canvas_stubs, swift_date_format_to_chrono};
use crate::SourceError;
use chrono::NaiveDateTime;
use std::collections::BTreeMap;
use url::Url;
use wasmi::{Caller, Linker};

pub(super) fn register_aidoku_imports(
    linker: &mut Linker<HostState<'_>>,
) -> Result<(), SourceError> {
    let map_err =
        |e: wasmi::errors::LinkerError| SourceError::Runtime(format!("WASM linker error: {e}"));

    // env
    linker
        .func_wrap("env", "abort", |mut c: Caller<'_, HostState<'_>>| {
            c.data_mut().logs.push("abort".into());
        })
        .map_err(map_err)?;
    linker
        .func_wrap(
            "env",
            "print",
            |mut c: Caller<'_, HostState<'_>>, ptr: u32, len: u32| {
                if let Some(s) = read_guest_string(&mut c, ptr, len) {
                    if c.data().logs.len() < 64 {
                        c.data_mut().logs.push(s);
                    }
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "env",
            "sleep",
            |_c: Caller<'_, HostState<'_>>, secs: i32| {
                #[cfg(not(target_arch = "wasm32"))]
                if secs > 0 {
                    std::thread::sleep(std::time::Duration::from_secs((secs as u64).min(5)));
                }
                #[cfg(target_arch = "wasm32")]
                let _ = secs;
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "env",
            "send_partial_result",
            |_c: Caller<'_, HostState<'_>>, _ptr: i32| {},
        )
        .map_err(map_err)?;

    // std
    linker
        .func_wrap(
            "std",
            "destroy",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| {
                c.data_mut().store.remove(&rid);
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "buffer_len",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                c.data()
                    .store
                    .get(&rid)
                    .and_then(StoreItem::as_encoded)
                    .map(|b| b.len() as i32)
                    .unwrap_or(-1)
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "read_buffer",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, ptr: u32, size: u32| -> i32 {
                let Some(slice) = c
                    .data()
                    .store
                    .get(&rid)
                    .and_then(StoreItem::as_encoded)
                    .map(|b| b.to_vec())
                else {
                    return -1;
                };
                if (size as usize) > slice.len() {
                    return -3;
                }
                if write_guest_bytes(&mut c, ptr, &slice[..size as usize]) {
                    0
                } else {
                    -3
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "current_date",
            |_c: Caller<'_, HostState<'_>>| -> f64 {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as f64)
                        .unwrap_or(0.0)
                }
                #[cfg(target_arch = "wasm32")]
                {
                    0.0
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "utc_offset",
            |_c: Caller<'_, HostState<'_>>| -> i64 { 0 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "parse_date",
            |mut c: Caller<'_, HostState<'_>>,
             date_ptr: u32,
             date_len: u32,
             fmt_ptr: u32,
             fmt_len: u32,
             _loc_ptr: u32,
             _loc_len: u32,
             _tz_ptr: u32,
             _tz_len: u32|
             -> f64 {
                let Some(date_s) = read_guest_string(&mut c, date_ptr, date_len) else {
                    return -4.0;
                };
                let Some(fmt_s) = read_guest_string(&mut c, fmt_ptr, fmt_len) else {
                    return -4.0;
                };
                let chrono_fmt = swift_date_format_to_chrono(&fmt_s);
                if let Ok(dt) = NaiveDateTime::parse_from_str(date_s.trim(), &chrono_fmt) {
                    return dt.and_utc().timestamp() as f64;
                }
                if let Ok(d) = chrono::NaiveDate::parse_from_str(date_s.trim(), &chrono_fmt) {
                    if let Some(dt) = d.and_hms_opt(0, 0, 0) {
                        return dt.and_utc().timestamp() as f64;
                    }
                }
                -5.0
            },
        )
        .map_err(map_err)?;

    // defaults
    linker
        .func_wrap(
            "defaults",
            "get",
            |mut c: Caller<'_, HostState<'_>>, key_ptr: u32, len: u32| -> i32 {
                let Some(key) = read_guest_string(&mut c, key_ptr, len) else {
                    return -1;
                };
                let Some(val) = c.data().defaults.get(&key).cloned() else {
                    return -2;
                };
                match val {
                    DefaultValue::Data(b) => c.data_mut().insert(StoreItem::Encoded(b)),
                    DefaultValue::Bool(b) => c.data_mut().insert_encoded(&b),
                    DefaultValue::Int(i) => c.data_mut().insert_encoded(&i),
                    DefaultValue::Float(f) => c.data_mut().insert_encoded(&f),
                    DefaultValue::String(s) => c.data_mut().insert_encoded(&s),
                    DefaultValue::StringArray(a) => c.data_mut().insert_encoded(&a),
                    DefaultValue::Null => -2,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "defaults",
            "set",
            |mut c: Caller<'_, HostState<'_>>,
             key_ptr: u32,
             len: u32,
             kind: i32,
             val_ptr: u32|
             -> i32 {
                let Some(key) = read_guest_string(&mut c, key_ptr, len) else {
                    return -1;
                };
                if kind == 6 {
                    c.data_mut().defaults.insert(key, DefaultValue::Null);
                    return 0;
                }
                let Some(bytes) = read_encoded_item_at_ptr(&mut c, val_ptr) else {
                    return -4;
                };
                let parsed = match kind {
                    0 => Ok(DefaultValue::Data(bytes)),
                    1 => postcard::from_bytes::<bool>(&bytes).map(DefaultValue::Bool),
                    2 => postcard::from_bytes::<i32>(&bytes).map(DefaultValue::Int),
                    3 => postcard::from_bytes::<f32>(&bytes).map(DefaultValue::Float),
                    4 => postcard::from_bytes::<String>(&bytes).map(DefaultValue::String),
                    5 => postcard::from_bytes::<Vec<String>>(&bytes).map(DefaultValue::StringArray),
                    _ => return -2,
                };
                match parsed {
                    Ok(v) => {
                        c.data_mut().defaults.insert(key, v);
                        0
                    }
                    Err(_) => -4,
                }
            },
        )
        .map_err(map_err)?;

    // net
    linker
        .func_wrap(
            "net",
            "init",
            |mut c: Caller<'_, HostState<'_>>, method: i32| -> i32 {
                let method_str = match method {
                    0 => "GET",
                    1 => "POST",
                    3 => "HEAD",
                    _ => return -3,
                };
                c.data_mut().insert(StoreItem::Request(Box::new(NetReq {
                    method: method_str.into(),
                    url: None,
                    headers: BTreeMap::new(),
                    body: None,
                    timeout: None,
                    response: None,
                })))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "send",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 { execute_net_send(&mut c, rid) },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "send_all",
            |mut c: Caller<'_, HostState<'_>>, ptr: u32, len: u32| -> i32 {
                let Some(raw) = read_guest_bytes(&mut c, ptr, len.saturating_mul(4)) else {
                    return -1;
                };
                let mut rids = Vec::with_capacity(len as usize);
                for chunk in raw.as_chunks::<4>().0 {
                    rids.push(i32::from_le_bytes(*chunk));
                }
                let mut out_bytes = Vec::with_capacity(rids.len() * 4);
                let mut had_err = false;
                for rid in rids {
                    let res = execute_net_send(&mut c, rid);
                    if res != 0 {
                        had_err = true;
                    }
                    out_bytes.extend_from_slice(&res.to_le_bytes());
                }
                if !write_guest_bytes(&mut c, ptr, &out_bytes) {
                    -11
                } else if had_err {
                    -10
                } else {
                    0
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_url",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, ptr: u32, len: u32| -> i32 {
                let Some(url_s) = read_guest_string(&mut c, ptr, len) else {
                    return -2;
                };
                if Url::parse(&url_s).is_err() {
                    return -4;
                }
                if let Some(StoreItem::Request(req)) = c.data_mut().store.get_mut(&rid) {
                    req.url = Some(url_s);
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_header",
            |mut c: Caller<'_, HostState<'_>>,
             rid: i32,
             k_ptr: u32,
             k_len: u32,
             v_ptr: u32,
             v_len: u32|
             -> i32 {
                let (Some(k), Some(v)) = (
                    read_guest_string(&mut c, k_ptr, k_len),
                    read_guest_string(&mut c, v_ptr, v_len),
                ) else {
                    return -2;
                };
                if !crate::is_valid_header(&k, &v) {
                    return -4;
                }
                if let Some(StoreItem::Request(req)) = c.data_mut().store.get_mut(&rid) {
                    req.headers.insert(k, v);
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_body",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, ptr: u32, len: u32| -> i32 {
                let Some(body) = read_guest_bytes(&mut c, ptr, len) else {
                    return -2;
                };
                if let Some(StoreItem::Request(req)) = c.data_mut().store.get_mut(&rid) {
                    req.body = Some(body);
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_timeout",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, val: f64| -> i32 {
                if let Some(StoreItem::Request(req)) = c.data_mut().store.get_mut(&rid) {
                    req.timeout = Some(val);
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "data_len",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                    return -1;
                };
                req.response
                    .as_ref()
                    .map(|r| r.data.len() as i32)
                    .unwrap_or(-8)
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "read_data",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, buf_ptr: u32, size: u32| -> i32 {
                let data = {
                    let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                        return -1;
                    };
                    let Some(resp) = req.response.as_ref() else {
                        return -8;
                    };
                    if (size as usize) > resp.data.len() {
                        return -11;
                    }
                    resp.data[..size as usize].to_vec()
                };
                if write_guest_bytes(&mut c, buf_ptr, &data) {
                    0
                } else {
                    -11
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "get_image",
            |_c: Caller<'_, HostState<'_>>, _rid: i32| -> i32 { -12 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "get_status_code",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                    return -1;
                };
                req.response.as_ref().map(|r| r.status as i32).unwrap_or(-8)
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "get_url",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let url = {
                    let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                        return -1;
                    };
                    let Some(resp) = req.response.as_ref() else {
                        return -8;
                    };
                    resp.final_url.clone()
                };
                c.data_mut().insert(StoreItem::String(url))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "get_header",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, k_ptr: u32, k_len: u32| -> i32 {
                let Some(key) = read_guest_string(&mut c, k_ptr, k_len) else {
                    return -2;
                };
                let val = {
                    let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                        return -1;
                    };
                    let Some(resp) = req.response.as_ref() else {
                        return -8;
                    };
                    resp.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&key))
                        .map(|(_, v)| v.clone())
                };
                match val {
                    Some(v) if !v.is_empty() => c.data_mut().insert(StoreItem::String(v)),
                    _ => -7,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "html",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let doc = {
                    let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                        return -1;
                    };
                    let Some(resp) = req.response.as_ref() else {
                        return -8;
                    };
                    let text = String::from_utf8_lossy(&resp.data);
                    HtmlDoc::parse(&text, Some(&resp.final_url))
                };
                c.data_mut().insert(StoreItem::HtmlDocument(doc))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_rate_limit",
            |_c: Caller<'_, HostState<'_>>, _permits: i32, _period: i32, _unit: i32| {},
        )
        .map_err(map_err)?;

    // html
    register_html_imports(linker)?;

    // js & canvas link-safe stubs so sources importing them still instantiate cleanly
    register_js_and_canvas_stubs(linker)?;

    Ok(())
}
