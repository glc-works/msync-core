use super::host::{read_guest_string, HostState, HtmlDoc, StoreItem};
use crate::SourceError;
use scraper::{CaseSensitivity, Selector};
use wasmi::{Caller, Linker};

pub(super) fn register_html_imports(linker: &mut Linker<HostState<'_>>) -> Result<(), SourceError> {
    let map_err = |e: wasmi::errors::LinkerError| {
        SourceError::Runtime(format!("WASM html linker error: {e}"))
    };

    linker
        .func_wrap(
            "html",
            "parse",
            |mut c: Caller<'_, HostState<'_>>, hp: u32, hl: u32, bp: u32, bl: u32| -> i32 {
                let Some(text) = read_guest_string(&mut c, hp, hl) else {
                    return -2;
                };
                let base = read_guest_string(&mut c, bp, bl).unwrap_or_default();
                let doc = HtmlDoc::parse(&text, Some(&base));
                c.data_mut().insert(StoreItem::HtmlDocument(doc))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "parse_fragment",
            |mut c: Caller<'_, HostState<'_>>, hp: u32, hl: u32, bp: u32, bl: u32| -> i32 {
                let Some(text) = read_guest_string(&mut c, hp, hl) else {
                    return -2;
                };
                let base = read_guest_string(&mut c, bp, bl).unwrap_or_default();
                let doc = HtmlDoc::parse_fragment(&text, Some(&base));
                c.data_mut().insert(StoreItem::HtmlDocument(doc))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "escape",
            |mut c: Caller<'_, HostState<'_>>, p: u32, l: u32| -> i32 {
                let Some(s) = read_guest_string(&mut c, p, l) else {
                    return -2;
                };
                let out = s
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                c.data_mut().insert(StoreItem::String(out))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "unescape",
            |mut c: Caller<'_, HostState<'_>>, p: u32, l: u32| -> i32 {
                let Some(s) = read_guest_string(&mut c, p, l) else {
                    return -2;
                };
                let out = s
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&#39;", "'")
                    .replace("&apos;", "'")
                    .replace("&nbsp;", "\u{00A0}")
                    .replace("&amp;", "&");
                c.data_mut().insert(StoreItem::String(out))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "kind",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let Some(item) = c.data().store.get(&rid) else {
                    return -1;
                };
                match item {
                    StoreItem::HtmlDocument(_) => 7,
                    StoreItem::HtmlElementList(_) => 6,
                    StoreItem::HtmlElement(_) => 5,
                    StoreItem::HtmlNode(n) => {
                        let Some(node) = n.html.tree.get(n.id) else {
                            return 0;
                        };
                        if node.value().is_element() {
                            5
                        } else if node.value().is_comment() {
                            4
                        } else if node.value().is_text() {
                            2
                        } else if node.value().is_document() {
                            7
                        } else {
                            1
                        }
                    }
                    _ => 0,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "select",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, qp: u32, ql: u32| -> i32 {
                let Some(q) = read_guest_string(&mut c, qp, ql) else {
                    return -2;
                };
                let Ok(sel) = Selector::parse(&q) else {
                    return -4;
                };
                let list = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => d.select(&sel),
                    Some(StoreItem::HtmlElement(e)) => e.select(&sel).unwrap_or_default(),
                    Some(StoreItem::HtmlElementList(els)) => els
                        .iter()
                        .flat_map(|e| e.select(&sel).unwrap_or_default())
                        .collect(),
                    _ => return -1,
                };
                c.data_mut().insert(StoreItem::HtmlElementList(list))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "select_first",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, qp: u32, ql: u32| -> i32 {
                let Some(q) = read_guest_string(&mut c, qp, ql) else {
                    return -2;
                };
                let Ok(sel) = Selector::parse(&q) else {
                    return -4;
                };
                let found = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => d.select(&sel).into_iter().next(),
                    Some(StoreItem::HtmlElement(e)) => {
                        e.select(&sel).and_then(|v| v.into_iter().next())
                    }
                    Some(StoreItem::HtmlElementList(els)) => els
                        .iter()
                        .find_map(|e| e.select(&sel).and_then(|v| v.into_iter().next())),
                    _ => return -1,
                };
                match found {
                    Some(el) => c.data_mut().insert(StoreItem::HtmlElement(el)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "attr",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, kp: u32, kl: u32| -> i32 {
                let Some(k) = read_guest_string(&mut c, kp, kl) else {
                    return -2;
                };
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e.attr(&k),
                    Some(StoreItem::HtmlElementList(els)) => els.first().and_then(|e| e.attr(&k)),
                    _ => return -1,
                };
                match val {
                    Some(v) => c.data_mut().insert(StoreItem::String(v)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "has_attr",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, kp: u32, kl: u32| -> i32 {
                let Some(k) = read_guest_string(&mut c, kp, kl) else {
                    return 0;
                };
                match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => {
                        i32::from(e.attr(&k).is_some())
                    }
                    _ => 0,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "text",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => Some(
                        d.html
                            .root_element()
                            .text()
                            .collect::<String>()
                            .trim()
                            .to_string(),
                    ),
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e.text(true),
                    Some(StoreItem::HtmlElementList(els)) => Some(
                        els.iter()
                            .filter_map(|e| e.text(true))
                            .collect::<Vec<_>>()
                            .join(" "),
                    ),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "untrimmed_text",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => {
                        Some(d.html.root_element().text().collect::<String>())
                    }
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e.text(false),
                    Some(StoreItem::HtmlElementList(els)) => Some(
                        els.iter()
                            .filter_map(|e| e.text(false))
                            .collect::<Vec<_>>()
                            .join(" "),
                    ),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "own_text",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e.own_text(),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "html",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => Some(d.html.root_element().inner_html()),
                    Some(StoreItem::HtmlElement(e)) => e.element_ref().map(|el| el.inner_html()),
                    Some(StoreItem::HtmlElementList(els)) => Some(
                        els.iter()
                            .filter_map(|e| e.element_ref().map(|el| el.inner_html()))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "outer_html",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => Some(d.html.html()),
                    Some(StoreItem::HtmlElement(e)) => e.element_ref().map(|el| el.html()),
                    Some(StoreItem::HtmlElementList(els)) => Some(
                        els.iter()
                            .filter_map(|e| e.element_ref().map(|el| el.html()))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "data",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e.element_ref().map(|el| el.inner_html()),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "id",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .element_ref()
                        .and_then(|el| el.value().id().map(str::to_string)),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "tag_name",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => {
                        e.element_ref().map(|el| el.value().name().to_string())
                    }
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "class_name",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e.attr("class"),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "has_class",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, cp: u32, cl: u32| -> i32 {
                let Some(cls) = read_guest_string(&mut c, cp, cl) else {
                    return 0;
                };
                match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .element_ref()
                        .map(|el| {
                            i32::from(
                                el.value()
                                    .has_class(&cls, CaseSensitivity::AsciiCaseInsensitive),
                            )
                        })
                        .unwrap_or(0),
                    _ => 0,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "base_uri",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => d.base_uri.as_ref().map(|u| u.to_string()),
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => {
                        e.base_uri.as_ref().map(|u| u.to_string())
                    }
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "size",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElementList(els)) => els.len() as i32,
                    Some(StoreItem::HtmlNodeList(ns)) => ns.len() as i32,
                    _ => -1,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "get",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, idx: u32| -> i32 {
                let item = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElementList(els)) => {
                        els.get(idx as usize).cloned().map(StoreItem::HtmlElement)
                    }
                    Some(StoreItem::HtmlNodeList(ns)) => {
                        ns.get(idx as usize).cloned().map(StoreItem::HtmlNode)
                    }
                    _ => return -1,
                };
                match item {
                    Some(it) => c.data_mut().insert(it),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "first",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let item = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElementList(els)) => {
                        els.first().cloned().map(StoreItem::HtmlElement)
                    }
                    Some(StoreItem::HtmlNodeList(ns)) => {
                        ns.first().cloned().map(StoreItem::HtmlNode)
                    }
                    _ => return -1,
                };
                match item {
                    Some(it) => c.data_mut().insert(it),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "last",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let item = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElementList(els)) => {
                        els.last().cloned().map(StoreItem::HtmlElement)
                    }
                    Some(StoreItem::HtmlNodeList(ns)) => {
                        ns.last().cloned().map(StoreItem::HtmlNode)
                    }
                    _ => return -1,
                };
                match item {
                    Some(it) => c.data_mut().insert(it),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "children",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let list = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e.element_ref().map(|el| {
                        el.children()
                            .filter(|ch| ch.value().is_element())
                            .map(|ch| e.child(ch.id()))
                            .collect::<Vec<_>>()
                    }),
                    _ => return -1,
                };
                match list {
                    Some(v) => c.data_mut().insert(StoreItem::HtmlElementList(v)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "child_nodes",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let list = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .map(|n| n.children().map(|ch| e.child(ch.id())).collect::<Vec<_>>()),
                    _ => return -1,
                };
                match list {
                    Some(v) => c.data_mut().insert(StoreItem::HtmlNodeList(v)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "parent",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let parent = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.parent())
                        .map(|p| StoreItem::HtmlElement(e.child(p.id()))),
                    Some(StoreItem::HtmlNode(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.parent())
                        .map(|p| StoreItem::HtmlNode(e.child(p.id()))),
                    _ => return -1,
                };
                match parent {
                    Some(p) => c.data_mut().insert(p),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "siblings",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let sibs = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e.html.tree.get(e.id).map(|n| {
                        let mut prev: Vec<_> = n
                            .prev_siblings()
                            .filter(|s| s.value().is_element())
                            .map(|s| e.child(s.id()))
                            .collect();
                        prev.reverse();
                        prev.extend(
                            n.next_siblings()
                                .filter(|s| s.value().is_element())
                                .map(|s| e.child(s.id())),
                        );
                        StoreItem::HtmlElementList(prev)
                    }),
                    Some(StoreItem::HtmlNode(e)) => e.html.tree.get(e.id).map(|n| {
                        let mut prev: Vec<_> = n.prev_siblings().map(|s| e.child(s.id())).collect();
                        prev.reverse();
                        prev.extend(n.next_siblings().map(|s| e.child(s.id())));
                        StoreItem::HtmlNodeList(prev)
                    }),
                    _ => return -1,
                };
                match sibs {
                    Some(s) => c.data_mut().insert(s),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "next",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let next = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.next_siblings().find(|s| s.value().is_element()))
                        .map(|s| StoreItem::HtmlElement(e.child(s.id()))),
                    Some(StoreItem::HtmlNode(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.next_sibling())
                        .map(|s| StoreItem::HtmlNode(e.child(s.id()))),
                    _ => return -1,
                };
                match next {
                    Some(s) => c.data_mut().insert(s),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "previous",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let prev = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.prev_siblings().find(|s| s.value().is_element()))
                        .map(|s| StoreItem::HtmlElement(e.child(s.id()))),
                    Some(StoreItem::HtmlNode(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.prev_sibling())
                        .map(|s| StoreItem::HtmlNode(e.child(s.id()))),
                    _ => return -1,
                };
                match prev {
                    Some(s) => c.data_mut().insert(s),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;

    // Mutation DOM functions (read-only scraper returns -1 matching aidoku-test-runner)
    linker
        .func_wrap(
            "html",
            "set_attr",
            |_c: Caller<'_, HostState<'_>>,
             _r: i32,
             _kp: u32,
             _kl: u32,
             _vp: u32,
             _vl: u32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    for name in [
        "remove_attr",
        "set_text",
        "set_html",
        "prepend",
        "append",
        "add_class",
        "remove_class",
    ] {
        linker
            .func_wrap(
                "html",
                name,
                |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32| -> i32 { -1 },
            )
            .map_err(map_err)?;
    }
    linker
        .func_wrap(
            "html",
            "remove",
            |_c: Caller<'_, HostState<'_>>, _r: i32| -> i32 { -1 },
        )
        .map_err(map_err)?;

    Ok(())
}
