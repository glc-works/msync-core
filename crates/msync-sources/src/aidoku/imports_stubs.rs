use super::host::HostState;
use crate::SourceError;
use wasmi::{Caller, Linker};

#[allow(clippy::too_many_arguments)]
pub(super) fn register_js_and_canvas_stubs(
    linker: &mut Linker<HostState<'_>>,
) -> Result<(), SourceError> {
    let map_err = |e: wasmi::errors::LinkerError| {
        SourceError::Runtime(format!("WASM stub linker error: {e}"))
    };

    // js
    linker
        .func_wrap(
            "js",
            "context_create",
            |_c: Caller<'_, HostState<'_>>| -> i32 { -2 },
        )
        .map_err(map_err)?;
    for name in ["context_eval", "context_eval_async", "context_get"] {
        linker
            .func_wrap(
                "js",
                name,
                |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32| -> i32 { -2 },
            )
            .map_err(map_err)?;
    }
    linker
        .func_wrap(
            "js",
            "webview_create",
            |_c: Caller<'_, HostState<'_>>| -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_set_rule_list",
            |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32| -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_load",
            |_c: Caller<'_, HostState<'_>>, _r: i32, _req: i32| -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_load_html",
            |_c: Caller<'_, HostState<'_>>,
             _r: i32,
             _hp: u32,
             _hl: u32,
             _bp: u32,
             _bl: u32|
             -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_wait_for_load",
            |_c: Caller<'_, HostState<'_>>, _r: i32| {},
        )
        .map_err(map_err)?;
    for name in ["webview_eval", "webview_eval_async"] {
        linker
            .func_wrap(
                "js",
                name,
                |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32| -> i32 { -2 },
            )
            .map_err(map_err)?;
    }
    linker
        .func_wrap(
            "js",
            "webview_add_user_script",
            |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32, _e: i32, _m: i32| -> i32 {
                -2
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_get_cookies",
            |_c: Caller<'_, HostState<'_>>, _r: i32| -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_delete_cookie",
            |_c: Caller<'_, HostState<'_>>,
             _r: i32,
             _np: u32,
             _nl: u32,
             _vp: u32,
             _vl: u32,
             _dp: u32,
             _dl: u32|
             -> i32 { -2 },
        )
        .map_err(map_err)?;

    // canvas
    linker
        .func_wrap(
            "canvas",
            "new_context",
            |_c: Caller<'_, HostState<'_>>, _w: f32, _h: f32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "set_transform",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _tx: f32,
             _ty: f32,
             _sx: f32,
             _sy: f32,
             _rot: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "draw_image",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _img: i32,
             _dx: f32,
             _dy: f32,
             _dw: f32,
             _dh: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "copy_image",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _img: i32,
             _sx: f32,
             _sy: f32,
             _sw: f32,
             _sh: f32,
             _dx: f32,
             _dy: f32,
             _dw: f32,
             _dh: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "fill",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _path: u32,
             _r: f32,
             _g: f32,
             _b: f32,
             _a: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "stroke",
            |_c: Caller<'_, HostState<'_>>, _ctx: i32, _path: u32, _style: u32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "draw_text",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _tp: u32,
             _tl: u32,
             _sz: f32,
             _x: f32,
             _y: f32,
             _f: i32,
             _r: f32,
             _g: f32,
             _b: f32,
             _a: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "get_image",
            |_c: Caller<'_, HostState<'_>>, _ctx: i32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    for name in ["new_font", "load_font", "new_image"] {
        linker
            .func_wrap(
                "canvas",
                name,
                |_c: Caller<'_, HostState<'_>>, _p: u32, _l: u32| -> i32 { -1 },
            )
            .map_err(map_err)?;
    }
    linker
        .func_wrap(
            "canvas",
            "system_font",
            |_c: Caller<'_, HostState<'_>>, _w: i32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "get_image_data",
            |_c: Caller<'_, HostState<'_>>, _img: i32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "get_image_width",
            |_c: Caller<'_, HostState<'_>>, _img: i32| -> f32 { 0.0 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "get_image_height",
            |_c: Caller<'_, HostState<'_>>, _img: i32| -> f32 { 0.0 },
        )
        .map_err(map_err)?;

    Ok(())
}

pub(super) fn swift_date_format_to_chrono(format: &str) -> String {
    let mut out = String::new();
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            'y' => {
                let mut n = 1;
                while chars.peek() == Some(&'y') {
                    chars.next();
                    n += 1;
                }
                out.push_str(if n == 2 { "%y" } else { "%Y" });
            }
            'M' => {
                let mut n = 1;
                while chars.peek() == Some(&'M') {
                    chars.next();
                    n += 1;
                }
                out.push_str(match n {
                    1 | 2 => "%m",
                    3 => "%b",
                    _ => "%B",
                });
            }
            'd' => {
                while chars.peek() == Some(&'d') {
                    chars.next();
                }
                out.push_str("%d");
            }
            'H' => {
                while chars.peek() == Some(&'H') {
                    chars.next();
                }
                out.push_str("%H");
            }
            'h' => {
                while chars.peek() == Some(&'h') {
                    chars.next();
                }
                out.push_str("%I");
            }
            'm' => {
                while chars.peek() == Some(&'m') {
                    chars.next();
                }
                out.push_str("%M");
            }
            's' => {
                while chars.peek() == Some(&'s') {
                    chars.next();
                }
                out.push_str("%S");
            }
            'a' => out.push_str("%p"),
            'z' | 'Z' => {
                while chars.peek() == Some(&c) {
                    chars.next();
                }
                out.push_str("%z");
            }
            '\'' => {
                for lit in chars.by_ref() {
                    if lit == '\'' {
                        break;
                    }
                    out.push(lit);
                }
            }
            other => out.push(other),
        }
    }
    out
}
