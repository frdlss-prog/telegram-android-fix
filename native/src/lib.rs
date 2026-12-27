mod protocol;
mod proxy;

use jni::{objects::{GlobalRef, JClass, JString, JValue}, sys::{jboolean, jint, jstring}, JNIEnv, JavaVM};
use rand::{rngs::OsRng, RngCore};
use std::{io::Write, path::{Path, PathBuf}, sync::{atomic::Ordering, mpsc, Arc, Mutex, OnceLock}, thread, time::Duration};
use tokio::sync::watch;

struct Engine {
    stop: watch::Sender<bool>,
    worker: thread::JoinHandle<()>,
    port: u16,
    secret: [u8; 16],
}
#[derive(Default)]
struct State {
    engine: Option<Engine>,
    stats: Arc<proxy::Stats>,
}
fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}
static TRAFFIC_CALLBACK: OnceLock<(JavaVM, GlobalRef)> = OnceLock::new();

pub(crate) fn notify_traffic(at: u64) {
    let Some((vm, class)) = TRAFFIC_CALLBACK.get() else { return; };
    let Ok(mut env) = vm.attach_current_thread_as_daemon() else { return; };
    let class: &JClass = class.as_obj().into();
    if env.call_static_method(class, "onTraffic", "(J)V", &[JValue::Long(at as i64)]).is_err() {
        let _ = env.exception_clear();
    }
}

fn secret(data: &Path) -> std::io::Result<[u8; 16]> {
    std::fs::create_dir_all(data)?;
    let path = data.join("secret");
    if let Ok(value) = std::fs::read(&path) {
        if let Ok(existing) = value.try_into() { return Ok(existing); }
    }
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut file = tempfile::NamedTempFile::new_in(data)?;
    file.write_all(&bytes)?;
    file.persist(path)?;
    Ok(bytes)
}
fn stop_engine(state: &mut State) {
    if let Some(engine) = state.engine.take() {
        let _ = engine.stop.send(true);
        let _ = engine.worker.join();
        state.stats.log("Фикс остановлен.");
    }
}
fn start_engine(data: PathBuf, preferred: u16) -> Result<String, String> {
    let mut state = state().lock().map_err(|e| e.to_string())?;
    if let Some(engine) = &state.engine {
        if !engine.worker.is_finished() {
            return Ok(format!("{}\t{}", engine.port, hex::encode(engine.secret)));
        }
        stop_engine(&mut state);
    }
    let secret = secret(&data).map_err(|e| e.to_string())?;
    let stats = state.stats.clone();
    stats.log("Запускаем локальный прокси Android.");
    let (stop, receiver) = watch::channel(false);
    let (ready, result) = mpsc::channel();
    let worker = thread::Builder::new().name("telegram-fix-proxy".into()).spawn(move || {
        match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
            Ok(runtime) => runtime.block_on(proxy::run(preferred, secret, receiver, stats, ready, data)),
            Err(error) => { let _ = ready.send(Err(error.to_string())); }
        }
    }).map_err(|e| e.to_string())?;
    let port = match result.recv_timeout(Duration::from_secs(8)) {
        Ok(Ok(port)) => port,
        other => {
            let _ = stop.send(true);
            let _ = worker.join();
            return Err(match other { Ok(Err(e)) => e, _ => "Прокси не запустился вовремя".into() });
        }
    };
    state.engine = Some(Engine { stop, worker, port, secret });
    Ok(format!("{port}\t{}", hex::encode(secret)))
}
fn java_string(env: &mut JNIEnv, value: String) -> jstring {
    env.new_string(value).map(|value| value.into_raw()).unwrap_or(std::ptr::null_mut())
}
#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_start(mut env: JNIEnv, class: JClass, dir: JString, port: jint) -> jstring {
    if TRAFFIC_CALLBACK.get().is_none() {
        if let (Ok(vm), Ok(reference)) = (env.get_java_vm(), env.new_global_ref(&class)) {
            let _ = TRAFFIC_CALLBACK.set((vm, reference));
        }
    }
    let result = match env.get_string(&dir) {
        Ok(dir) => start_engine(PathBuf::from(String::from(dir)), u16::try_from(port).unwrap_or(1443)),
        Err(e) => Err(e.to_string()),
    };
    java_string(&mut env, result.unwrap_or_else(|e| format!("ERROR\t{e}")))
}
#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_stop(_: JNIEnv, _: JClass) {
    if let Ok(mut state) = state().lock() { stop_engine(&mut state); }
}
#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_status(mut env: JNIEnv, _: JClass) -> jstring {
    let value = if let Ok(state) = state().lock() {
        let port = state.engine.as_ref().filter(|e| !e.worker.is_finished()).map_or(0, |e| e.port);
        format!("{port}\t{}\t{}\t{}\t{}", if port == 0 { 0 } else { state.stats.active.load(Ordering::Relaxed) }, state.stats.probing.load(Ordering::Relaxed), if port == 0 { 0 } else { state.stats.connecting.load(Ordering::Relaxed) }, if port == 0 { 0 } else { state.stats.last_activity_ms.load(Ordering::Relaxed) })
    } else { "0\t0\tfalse\t0\t0".into() };
    java_string(&mut env, value)
}
#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_logs(mut env: JNIEnv, _: JClass) -> jstring {
    let value = state().lock().ok().and_then(|state| state.stats.logs.lock().ok().map(|logs| {
        logs.iter().map(|entry| format!("{}\t{:?}\t{}", entry.timestamp, entry.level, entry.message.replace('\n', " "))).collect::<Vec<_>>().join("\n")
    })).unwrap_or_default();
    java_string(&mut env, value)
}
#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_clearLogs(_: JNIEnv, _: JClass) {
    if let Ok(state) = state().lock() { if let Ok(mut logs) = state.stats.logs.lock() { logs.clear(); } }
}
#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_resetRoutes(mut env: JNIEnv, _: JClass, dir: JString) -> jstring {
    let result = env.get_string(&dir).map_err(|e| e.to_string()).and_then(|dir| {
        let mut state = state().lock().map_err(|e| e.to_string())?;
        stop_engine(&mut state);
        state.stats.clear_saved_routes(&PathBuf::from(String::from(dir)).join("routes")).map_err(|e| e.to_string())?;
        state.stats.log("Сохранённые маршруты очищены.");
        Ok(())
    });
    java_string(&mut env, result.err().unwrap_or_default())
}

#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_note(mut env: JNIEnv, _: JClass, message: JString) {
    if let Ok(message) = env.get_string(&message) {
        if let Ok(state) = state().lock() {
            state.stats.log(String::from(message));
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_networkChanged(mut env: JNIEnv, _: JClass, description: JString, available: jboolean) {
    if let Ok(description) = env.get_string(&description) {
        if let Ok(state) = state().lock() {
            state.stats.network_changed(String::from(description), available != 0);
        }
    }
}


#[no_mangle]
pub extern "system" fn Java_org_frdlss_telegramfix_NativeBridge_screenOff(_: JNIEnv, _: JClass, off: jboolean) {
    if let Ok(state) = state().lock() {
        state.stats.screen_off.store(off != 0, Ordering::Relaxed);
    }
}
