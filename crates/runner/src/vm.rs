//! The actual sandboxed Luau execution: one fresh `mlua::Lua` per run,
//! Luau's `sandbox(true)` + a hard memory cap + an interrupt-based wall
//! clock deadline, a minimal host API (log/http/store/emit/json) that
//! proxies everything with side effects through a `Broker`, and nothing
//! else. No filesystem, no `os.execute`, no `require`, no `debug`.
//!
//! This module is the actual security boundary's first layer, so it's
//! designed to be testable without the IPC/process machinery: `Broker` is
//! a trait, and `MockBroker` (below, `#[cfg(test)]`) drives it directly.
//! `tests/adversarial.rs` exercises the same `execute()` entry point the
//! real worker loop calls.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use coderunner_core::RunLimits;
use coderunner_proto::{CapReq, CapResult, LogLevel, RunOutcome, RunStats};
use mlua::{Lua, LuaOptions, LuaSerdeExt, StdLib, Value, VmState};

/// Everything the VM can do that isn't pure computation goes through here.
/// The real implementation (in `ipc.rs`) is IPC to the supervisor; nothing
/// in this trait may touch the network or filesystem directly, or the
/// "worker has no I/O" property is void.
pub trait Broker {
    fn log(&mut self, level: LogLevel, message: String);
    fn call(&mut self, req: CapReq) -> CapResult;
}

pub struct ExecOutcome {
    pub outcome: RunOutcome,
    pub stats: RunStats,
}

/// Standard libraries we load. Deliberately excludes `IO`, `OS`, `PACKAGE`,
/// `DEBUG`, `JIT`, `FFI` even though Luau itself already strips most of
/// their dangerous surface (`io`, `package`, most of `debug`) — belt and
/// suspenders, and it keeps `os` from being present at all rather than
/// relying on it being time-functions-only.
fn allowed_stdlib() -> StdLib {
    StdLib::MATH
        | StdLib::STRING
        | StdLib::TABLE
        | StdLib::BIT
        | StdLib::UTF8
        | StdLib::VECTOR
        | StdLib::COROUTINE
        | StdLib::BUFFER
}

const MAX_JSON_DEPTH: u32 = 64;

fn json_depth_ok(v: &serde_json::Value, remaining: u32) -> bool {
    if remaining == 0 {
        return false;
    }
    match v {
        serde_json::Value::Array(items) => items.iter().all(|x| json_depth_ok(x, remaining - 1)),
        serde_json::Value::Object(map) => map.values().all(|x| json_depth_ok(x, remaining - 1)),
        _ => true,
    }
}

struct BudgetState {
    stats: RunStats,
    limits: RunLimits,
}

/// Tracks the true peak of `Lua::used_memory()` across a run, not just its
/// value at the end. Luau's interrupt hook (already used for the deadline
/// check below) fires on every loop back-edge and function call — frequent
/// enough that the call site throttles actual sampling to every 64th hit,
/// which still catches a script that allocates heavily and frees before
/// returning. `used_memory()` is public, safe mlua API — no need to reach
/// into Luau's allocator internals to get this.
fn sample_mem_peak(lua: &Lua, peak: &Cell<usize>) {
    peak.set(peak.get().max(lua.used_memory()));
}

/// Run one script to completion (or failure). Never panics on script
/// content — anything the script does that mlua/Luau doesn't already turn
/// into a `Result::Err` (memory limit, deadline, syntax, runtime error)
/// surfaces as `RunOutcome::Failed`.
///
/// `broker` is a plain borrow, not `Rc<RefCell<_>>`: the real IPC-backed
/// broker (`ipc::IpcBroker`) legitimately borrows a `UnixStream` and an
/// `mpsc::Receiver` with an ordinary stack lifetime, and forcing that
/// into an `Rc<RefCell<dyn Broker>>` (which Rust reads as `+ 'static`)
/// would mean either leaking/duplicating the socket fd or fighting
/// `Rc::try_unwrap` across every call — see the git history for the
/// version of this function that tried. `Lua::scope` is mlua's answer to
/// exactly this: it relaxes `create_function`'s closures from `'static`
/// to the scope's lifetime, so host shims can borrow `broker` directly.
pub fn execute(
    bytecode: &[u8],
    payload_json: &[u8],
    limits: RunLimits,
    broker: &mut dyn Broker,
    cancel: Arc<AtomicBool>,
) -> ExecOutcome {
    let state = RefCell::new(BudgetState {
        stats: RunStats::default(),
        limits,
    });
    let outcome = run_inner(bytecode, payload_json, limits, broker, &state, cancel);
    ExecOutcome {
        outcome,
        stats: state.into_inner().stats,
    }
}

fn run_inner(
    bytecode: &[u8],
    payload_json: &[u8],
    limits: RunLimits,
    broker: &mut dyn Broker,
    state: &RefCell<BudgetState>,
    cancel: Arc<AtomicBool>,
) -> RunOutcome {
    let lua = match Lua::new_with(allowed_stdlib(), LuaOptions::default()) {
        Ok(lua) => lua,
        Err(e) => {
            return RunOutcome::Failed {
                error: format!("failed to create Lua state: {e}"),
            }
        }
    };

    if let Err(e) = lua.set_memory_limit(limits.memory_bytes) {
        return RunOutcome::Failed {
            error: format!("failed to set memory limit: {e}"),
        };
    }

    let mem_peak = Rc::new(Cell::new(lua.used_memory()));

    let broker = RefCell::new(broker);

    let payload_value: serde_json::Value = match serde_json::from_slice(payload_json) {
        Ok(v) => v,
        Err(e) => {
            return RunOutcome::Failed {
                error: format!("invalid payload JSON: {e}"),
            }
        }
    };
    if !json_depth_ok(&payload_value, MAX_JSON_DEPTH) {
        return RunOutcome::Failed {
            error: format!("payload JSON exceeds max depth {MAX_JSON_DEPTH}"),
        };
    }

    let result: mlua::Result<mlua::Result<Value>> = lua.scope(|scope| {
        install_host_api(&lua, scope, &broker, state)?;

        // Freeze globals/metatables *after* installing our shims, so the
        // shims themselves become read-only globals too (shadowing via
        // `local` is still possible and harmless — it just shadows,
        // doesn't mutate).
        lua.sandbox(true)?;

        let deadline = Instant::now() + Duration::from_millis(limits.timeout_ms);
        let mem_peak_for_interrupt = Rc::clone(&mem_peak);
        // Memory changes gradually relative to how often this interrupt
        // fires (every loop back-edge and function call), so sampling on
        // every single hit is more overhead than a peak signal needs —
        // once every 64 hits still catches any allocation spike lasting
        // more than a handful of iterations. The deadline/cancel checks
        // below stay unthrottled: those must never miss a hit.
        let interrupt_count = Cell::new(0u32);
        lua.set_interrupt(move |lua| {
            interrupt_count.set(interrupt_count.get().wrapping_add(1));
            if interrupt_count.get().is_multiple_of(64) {
                sample_mem_peak(lua, &mem_peak_for_interrupt);
            }
            if Instant::now() >= deadline {
                Err(mlua::Error::RuntimeError(
                    "run exceeded its deadline".to_string(),
                ))
            } else if cancel.load(Ordering::Relaxed) {
                Err(mlua::Error::RuntimeError("run was cancelled".to_string()))
            } else {
                Ok(VmState::Continue)
            }
        });

        let lua_payload: Value = lua.to_value(&payload_value)?;
        let chunk = lua
            .load(bytecode)
            .set_mode(mlua::chunk::ChunkMode::Binary)
            .set_name("script");
        Ok(chunk.call(lua_payload))
    });

    sample_mem_peak(&lua, &mem_peak);
    state.borrow_mut().stats.mem_peak_bytes = mem_peak.get();

    let result = match result {
        Ok(inner) => inner,
        Err(e) => {
            return RunOutcome::Failed {
                error: format!("failed to set up run: {e}"),
            }
        }
    };

    match result {
        Ok(v) => match lua.from_value::<serde_json::Value>(v) {
            Ok(json) => match serde_json::to_vec(&json) {
                Ok(bytes) => RunOutcome::Succeeded { result: bytes },
                Err(e) => RunOutcome::Failed {
                    error: format!("failed to encode result: {e}"),
                },
            },
            Err(e) => RunOutcome::Failed {
                error: format!("failed to convert return value: {e}"),
            },
        },
        Err(e) => RunOutcome::Failed {
            error: e.to_string(),
        },
    }
}

fn install_host_api<'scope>(
    lua: &'scope Lua,
    scope: &'scope mlua::Scope<'scope, '_>,
    broker: &'scope RefCell<&mut dyn Broker>,
    state: &'scope RefCell<BudgetState>,
) -> mlua::Result<()> {
    let globals = lua.globals();

    // -- log.{info,warn,error} --
    let log_table = lua.create_table()?;
    for (name, level) in [
        ("info", LogLevel::Info),
        ("warn", LogLevel::Warn),
        ("error", LogLevel::Error),
    ] {
        let f = scope.create_function(move |lua, (msg, fields): (String, Option<Value>)| {
            let mut message = msg;
            if let Some(fields) = fields {
                if let Ok(json) = lua.from_value::<serde_json::Value>(fields) {
                    message = format!("{message} {json}");
                }
            }
            let mut st = state.borrow_mut();
            st.stats.log_bytes += message.len();
            if st.stats.log_bytes > st.limits.log_bytes {
                return Err(mlua::Error::RuntimeError("log budget exceeded".to_string()));
            }
            drop(st);
            broker.borrow_mut().log(level, message);
            Ok(())
        })?;
        log_table.set(name, f)?;
    }
    globals.set("log", log_table)?;

    // -- http.fetch(url, opts?) -> { status, headers, body } --
    {
        let http_table = lua.create_table()?;
        let fetch =
            scope.create_function(move |lua, (url, opts): (String, Option<mlua::Table>)| {
                {
                    let mut st = state.borrow_mut();
                    if st.stats.http_calls >= st.limits.http_budget {
                        return Err(mlua::Error::RuntimeError(
                            "http budget exceeded".to_string(),
                        ));
                    }
                    st.stats.http_calls += 1;
                }
                let method = opts
                    .as_ref()
                    .and_then(|t| t.get::<Option<String>>("method").ok().flatten())
                    .unwrap_or_else(|| "GET".to_string());
                let timeout_ms = opts
                    .as_ref()
                    .and_then(|t| t.get::<Option<u64>>("timeout_ms").ok().flatten())
                    .unwrap_or(10_000);
                let body: Option<Vec<u8>> = opts
                    .as_ref()
                    .and_then(|t| t.get::<Option<String>>("body").ok().flatten())
                    .map(|s| s.into_bytes());
                let mut headers = Vec::new();
                if let Some(t) = &opts {
                    if let Ok(h) = t.get::<mlua::Table>("headers") {
                        for (k, v) in h.pairs::<String, String>().flatten() {
                            headers.push((k, v));
                        }
                    }
                }
                let req = CapReq::HttpFetch {
                    method,
                    url,
                    headers,
                    body,
                    timeout_ms,
                };
                let result = broker.borrow_mut().call(req);
                match result {
                    CapResult::HttpFetch {
                        status,
                        headers,
                        body,
                    } => {
                        let t = lua.create_table()?;
                        t.set("status", status)?;
                        let h = lua.create_table()?;
                        for (k, v) in headers {
                            h.set(k, v)?;
                        }
                        t.set("headers", h)?;
                        t.set("body", lua.create_string(&body)?)?;
                        Ok(Value::Table(t))
                    }
                    CapResult::Error { message } => Err(mlua::Error::RuntimeError(message)),
                    _ => Err(mlua::Error::RuntimeError(
                        "unexpected broker response".to_string(),
                    )),
                }
            })?;
        http_table.set("fetch", fetch)?;
        globals.set("http", http_table)?;
    }

    // -- store.{get,set,delete,list} --
    {
        let store_table = lua.create_table()?;

        macro_rules! guarded {
            () => {{
                let mut st = state.borrow_mut();
                if st.stats.kv_ops >= st.limits.kv_ops_budget {
                    return Err(mlua::Error::RuntimeError(
                        "kv op budget exceeded".to_string(),
                    ));
                }
                st.stats.kv_ops += 1;
            }};
        }

        let get = scope.create_function(move |lua, key: String| {
            guarded!();
            match broker.borrow_mut().call(CapReq::KvGet { key }) {
                CapResult::KvGet { value: Some(bytes) } => {
                    let v: serde_json::Value = serde_json::from_slice(&bytes)
                        .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                    lua.to_value(&v)
                }
                CapResult::KvGet { value: None } => Ok(Value::Nil),
                CapResult::Error { message } => Err(mlua::Error::RuntimeError(message)),
                _ => Err(mlua::Error::RuntimeError(
                    "unexpected broker response".to_string(),
                )),
            }
        })?;
        store_table.set("get", get)?;

        let set = scope.create_function(
            move |lua, (key, value, ttl_ms): (String, Value, Option<u64>)| {
                guarded!();
                let json: serde_json::Value = lua.from_value(value)?;
                let bytes = serde_json::to_vec(&json)
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                match broker.borrow_mut().call(CapReq::KvSet {
                    key,
                    value: bytes,
                    ttl_ms,
                }) {
                    CapResult::KvSet => Ok(()),
                    CapResult::Error { message } => Err(mlua::Error::RuntimeError(message)),
                    _ => Err(mlua::Error::RuntimeError(
                        "unexpected broker response".to_string(),
                    )),
                }
            },
        )?;
        store_table.set("set", set)?;

        let delete = scope.create_function(move |_, key: String| {
            guarded!();
            match broker.borrow_mut().call(CapReq::KvDelete { key }) {
                CapResult::KvDelete => Ok(()),
                CapResult::Error { message } => Err(mlua::Error::RuntimeError(message)),
                _ => Err(mlua::Error::RuntimeError(
                    "unexpected broker response".to_string(),
                )),
            }
        })?;
        store_table.set("delete", delete)?;

        let list = scope.create_function(move |lua, prefix: String| {
            guarded!();
            match broker.borrow_mut().call(CapReq::KvList { prefix }) {
                CapResult::KvList { keys } => {
                    let t = lua.create_table()?;
                    for (i, k) in keys.into_iter().enumerate() {
                        t.set(i + 1, k)?;
                    }
                    Ok(t)
                }
                CapResult::Error { message } => Err(mlua::Error::RuntimeError(message)),
                _ => Err(mlua::Error::RuntimeError(
                    "unexpected broker response".to_string(),
                )),
            }
        })?;
        store_table.set("list", list)?;

        globals.set("store", store_table)?;
    }

    // -- emit(topic, payload) --
    {
        let emit = scope.create_function(move |lua, (topic, payload): (String, Value)| {
            {
                let mut st = state.borrow_mut();
                if st.stats.emits >= st.limits.emit_budget {
                    return Err(mlua::Error::RuntimeError(
                        "emit budget exceeded".to_string(),
                    ));
                }
                st.stats.emits += 1;
            }
            let json: serde_json::Value = lua.from_value(payload)?;
            let bytes =
                serde_json::to_vec(&json).map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            match broker.borrow_mut().call(CapReq::Emit {
                topic,
                payload: bytes,
            }) {
                CapResult::Emit => Ok(()),
                CapResult::Error { message } => Err(mlua::Error::RuntimeError(message)),
                _ => Err(mlua::Error::RuntimeError(
                    "unexpected broker response".to_string(),
                )),
            }
        })?;
        globals.set("emit", emit)?;
    }

    // Explicitly stomp `require` and `loadstring`. Both are present as
    // Luau globals regardless of our StdLib mask:
    //   - `require` is already inert with no backend configured (verified
    //     empirically: filesystem paths, `../` traversal, and `@alias`
    //     forms all error out before touching disk) — but we don't want to
    //     depend on that being an implementation detail that survives a
    //     future mlua/Luau upgrade.
    //   - `loadstring` is *not* inert: it actually compiles and executes
    //     arbitrary strings at runtime (verified: `loadstring('return
    //     1+1')()` returns `2`). That reintroduces the Luau compiler/
    //     parser as attacker-reachable code running on fully
    //     attacker-controlled bytes *inside* the sandboxed worker — the
    //     exact thing host-side bytecode compilation (see proto's `Start`
    //     doc comment) exists to avoid.
    for name in ["require", "loadstring"] {
        let deny = lua.create_function(move |_, _: mlua::MultiValue| -> mlua::Result<Value> {
            Err(mlua::Error::RuntimeError(format!("{name} is disabled")))
        })?;
        globals.set(name, deny)?;
    }

    // -- json.{encode,decode} -- pure, no IPC.
    {
        let json_table = lua.create_table()?;
        let encode = lua.create_function(|lua, v: Value| {
            let json: serde_json::Value = lua.from_value(v)?;
            serde_json::to_string(&json).map_err(|e| mlua::Error::RuntimeError(e.to_string()))
        })?;
        json_table.set("encode", encode)?;
        let decode = lua.create_function(|lua, s: String| {
            let json: serde_json::Value =
                serde_json::from_str(&s).map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            lua.to_value(&json)
        })?;
        json_table.set("decode", decode)?;
        globals.set("json", json_table)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlua::chunk::Compiler;

    struct MockBroker {
        http_response: Option<CapResult>,
    }
    impl Broker for MockBroker {
        fn log(&mut self, _level: LogLevel, _message: String) {}
        fn call(&mut self, req: CapReq) -> CapResult {
            match req {
                CapReq::HttpFetch { .. } => {
                    self.http_response.clone().unwrap_or(CapResult::Error {
                        message: "no mock response".into(),
                    })
                }
                CapReq::KvGet { .. } => CapResult::KvGet { value: None },
                CapReq::KvSet { .. } => CapResult::KvSet,
                CapReq::KvDelete { .. } => CapResult::KvDelete,
                CapReq::KvList { .. } => CapResult::KvList { keys: vec![] },
                CapReq::Emit { .. } => CapResult::Emit,
            }
        }
    }
    fn compile(src: &str) -> Vec<u8> {
        Compiler::new().compile(src).expect("compile")
    }

    fn run(src: &str, payload: &serde_json::Value, limits: RunLimits) -> ExecOutcome {
        let mut broker = MockBroker {
            http_response: None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        execute(
            &compile(src),
            &serde_json::to_vec(payload).unwrap(),
            limits,
            &mut broker,
            cancel,
        )
    }

    #[test]
    fn returns_a_value() {
        let out = run(
            "return 1 + 1",
            &serde_json::json!(null),
            RunLimits::default(),
        );
        match out.outcome {
            RunOutcome::Succeeded { result } => {
                let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
                assert_eq!(v, serde_json::json!(2));
            }
            RunOutcome::Failed { error } => panic!("expected success, got: {error}"),
        }
    }

    #[test]
    fn mem_peak_bytes_reflects_allocation_during_run_not_just_at_end() {
        // Regression guard for sampling only at run end: a script that
        // allocates heavily and then drops its own reference (`t = nil`)
        // before returning could report a peak close to a trivial baseline
        // if nothing sampled memory usage *during* the run — Luau's
        // incremental GC can shrink used_memory() well before the final
        // sample point. Interrupt-based sampling (see `sample_mem_peak`)
        // catches the allocation while it's live.
        let baseline = run("return 1", &serde_json::json!(null), RunLimits::default());
        let heavy = run(
            r#"
            local t = {}
            for i = 1, 20000 do
                t[i] = { i, i + 1, i + 2, i + 3, tostring(i) }
            end
            t = nil
            return 1
            "#,
            &serde_json::json!(null),
            RunLimits::default(),
        );
        assert!(
            matches!(baseline.outcome, RunOutcome::Succeeded { .. }),
            "expected baseline run to succeed"
        );
        assert!(
            matches!(heavy.outcome, RunOutcome::Succeeded { .. }),
            "expected heavy-allocation run to succeed"
        );
        assert!(
            heavy.stats.mem_peak_bytes > baseline.stats.mem_peak_bytes + (1 << 20),
            "expected the heavy-allocation run to report a meaningfully higher peak \
             than the baseline, baseline={} heavy={}",
            baseline.stats.mem_peak_bytes,
            heavy.stats.mem_peak_bytes
        );
    }

    #[test]
    fn receives_payload() {
        let out = run(
            "local p = ... return p.x + 1",
            &serde_json::json!({"x": 41}),
            RunLimits::default(),
        );
        match out.outcome {
            RunOutcome::Succeeded { result } => {
                let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
                assert_eq!(v, serde_json::json!(42));
            }
            RunOutcome::Failed { error } => panic!("expected success, got: {error}"),
        }
    }

    #[test]
    fn syntax_error_fails_cleanly() {
        let mut broker = MockBroker {
            http_response: None,
        };
        // Compiler::compile itself returns Err for a syntax error, so
        // exercise execute() with hand-built garbage bytecode instead to
        // hit the runtime `chunk.call` error path.
        let out = execute(
            b"not valid bytecode",
            b"null",
            RunLimits::default(),
            &mut broker,
            Arc::new(AtomicBool::new(false)),
        );
        assert!(matches!(out.outcome, RunOutcome::Failed { .. }));
    }

    #[test]
    fn runtime_error_fails_cleanly() {
        let out = run(
            "error('boom')",
            &serde_json::json!(null),
            RunLimits::default(),
        );
        match out.outcome {
            RunOutcome::Failed { error } => assert!(error.contains("boom")),
            RunOutcome::Succeeded { .. } => panic!("expected failure"),
        }
    }

    #[test]
    fn infinite_loop_hits_deadline() {
        let limits = RunLimits {
            timeout_ms: 50,
            ..Default::default()
        };
        let start = Instant::now();
        let out = run("while true do end", &serde_json::json!(null), limits);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "watchdog should fire quickly"
        );
        match out.outcome {
            RunOutcome::Failed { error } => assert!(error.contains("deadline")),
            RunOutcome::Succeeded { .. } => panic!("expected deadline failure"),
        }
    }

    #[test]
    fn cooperative_cancel_stops_the_loop() {
        let limits = RunLimits {
            timeout_ms: 30_000,
            ..Default::default()
        };
        let mut broker = MockBroker {
            http_response: None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_setter = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            cancel_setter.store(true, Ordering::Relaxed);
        });
        let start = Instant::now();
        let out = execute(
            &compile("while true do end"),
            b"null",
            limits,
            &mut broker,
            cancel,
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "cancel should stop the loop quickly"
        );
        match out.outcome {
            RunOutcome::Failed { error } => assert!(error.contains("cancelled")),
            RunOutcome::Succeeded { .. } => panic!("expected cancellation failure"),
        }
    }

    #[test]
    fn allocation_bomb_hits_memory_limit() {
        let limits = RunLimits {
            memory_bytes: 1 << 20,
            timeout_ms: 5_000,
            ..Default::default()
        };
        let out = run(
            "local t = {} for i=1,10000000 do t[i] = string.rep('x', 1000) end return #t",
            &serde_json::json!(null),
            limits,
        );
        assert!(matches!(out.outcome, RunOutcome::Failed { .. }));
    }

    #[test]
    fn cannot_reach_filesystem_or_os() {
        for expr in ["io", "os", "dofile", "debug"] {
            let out = run(
                &format!("return type({expr})"),
                &serde_json::json!(null),
                RunLimits::default(),
            );
            match out.outcome {
                RunOutcome::Succeeded { result } => {
                    let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
                    assert_eq!(v, serde_json::json!("nil"), "{expr} should not exist");
                }
                RunOutcome::Failed { error } => panic!("{expr} probe itself failed: {error}"),
            }
        }
    }

    #[test]
    fn require_is_disabled_and_cannot_touch_the_filesystem() {
        for path in ["./secret", "../../../../etc/passwd", "@lune/fs"] {
            let out = run(
                &format!("return require('{path}')"),
                &serde_json::json!(null),
                RunLimits::default(),
            );
            match out.outcome {
                RunOutcome::Failed { error } => assert!(error.contains("require is disabled")),
                RunOutcome::Succeeded { result } => {
                    panic!("require('{path}') should have failed, got: {result:?}")
                }
            }
        }
    }

    #[test]
    fn loadstring_is_disabled_and_cannot_execute_arbitrary_source() {
        let out = run(
            "local f = loadstring('return 1+1') return f()",
            &serde_json::json!(null),
            RunLimits::default(),
        );
        match out.outcome {
            RunOutcome::Failed { error } => assert!(error.contains("loadstring is disabled")),
            RunOutcome::Succeeded { result } => {
                panic!("loadstring should have failed, got: {result:?}")
            }
        }
    }

    #[test]
    fn getfenv_only_touches_the_scripts_own_env_not_the_shared_builtins() {
        // getfenv()/setfenv() exist and return a per-script *mutable*
        // global layer (Luau's intended sandbox model: scripts can shadow
        // globals for themselves without the underlying frozen library
        // tables being affected — verified empirically that
        // `getfenv() ~= _G` and that mutating it only shadows the name for
        // the calling script). Prove the shared builtin isn't actually
        // touched: mutate `string` via getfenv() in one run, then confirm
        // a fresh run (fresh Lua state, as every real run gets) still has
        // a working, unmodified `string.format`.
        let out = run(
            "local e = getfenv() e.string = 'pwned' return e.string",
            &serde_json::json!(null),
            RunLimits::default(),
        );
        match out.outcome {
            RunOutcome::Succeeded { result } => {
                let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
                assert_eq!(
                    v,
                    serde_json::json!("pwned"),
                    "shadowing via getfenv should work locally"
                );
            }
            RunOutcome::Failed { error } => panic!("expected success, got: {error}"),
        }

        let fresh = run(
            "return string.format('%d', 42)",
            &serde_json::json!(null),
            RunLimits::default(),
        );
        match fresh.outcome {
            RunOutcome::Succeeded { result } => {
                let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
                assert_eq!(
                    v,
                    serde_json::json!("42"),
                    "shared string library must be untouched"
                );
            }
            RunOutcome::Failed { error } => panic!("expected success, got: {error}"),
        }
    }

    #[test]
    fn builtin_library_tables_are_readonly_under_sandbox() {
        // Luau's per-script global env layering intentionally lets a script
        // set its own top-level globals (that's expected and harmless: each
        // run gets a throwaway Lua state). What must stay protected is the
        // shared builtin library tables themselves.
        let out = run(
            "string.format = nil return 1",
            &serde_json::json!(null),
            RunLimits::default(),
        );
        assert!(
            matches!(out.outcome, RunOutcome::Failed { .. }),
            "mutating a builtin library table must be rejected"
        );
    }

    #[test]
    fn http_budget_is_enforced() {
        let limits = RunLimits {
            http_budget: 1,
            ..Default::default()
        };
        let mut broker = MockBroker {
            http_response: Some(CapResult::HttpFetch {
                status: 200,
                headers: vec![],
                body: vec![],
            }),
        };
        let src = "http.fetch('https://example.com') http.fetch('https://example.com') return 1";
        let out = execute(
            &compile(src),
            b"null",
            limits,
            &mut broker,
            Arc::new(AtomicBool::new(false)),
        );
        match out.outcome {
            RunOutcome::Failed { error } => assert!(error.contains("budget")),
            RunOutcome::Succeeded { .. } => panic!("second http.fetch should have been denied"),
        }
        assert_eq!(out.stats.http_calls, 1);
    }

    #[test]
    fn json_round_trips_through_lua() {
        let out = run(
            "local p = ... local s = json.encode(p) local back = json.decode(s) return back",
            &serde_json::json!({"a": [1, 2, 3], "b": "hi"}),
            RunLimits::default(),
        );
        match out.outcome {
            RunOutcome::Succeeded { result } => {
                let v: serde_json::Value = serde_json::from_slice(&result).unwrap();
                assert_eq!(v, serde_json::json!({"a": [1, 2, 3], "b": "hi"}));
            }
            RunOutcome::Failed { error } => panic!("expected success, got: {error}"),
        }
    }

    #[test]
    fn deeply_nested_payload_is_rejected() {
        let mut v = serde_json::json!(1);
        for _ in 0..MAX_JSON_DEPTH + 10 {
            v = serde_json::json!([v]);
        }
        let out = run("return 1", &v, RunLimits::default());
        match out.outcome {
            RunOutcome::Failed { error } => assert!(error.contains("depth")),
            RunOutcome::Succeeded { .. } => panic!("expected depth rejection"),
        }
    }
}
