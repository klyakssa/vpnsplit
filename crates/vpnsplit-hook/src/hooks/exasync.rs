//! Асинхронный `GetAddrInfoExW` — по-настоящему асинхронно.
//!
//! Раньше асинхронный вызов (OVERLAPPED с процедурой завершения или
//! событием) завершался синхронно: имя разрешалось через туннель прямо в
//! потоке вызывающего, до 2,5–5 с, а `lpTimeout` не соблюдался. Так .NET и
//! WinHTTP ждали ответа в потоке, который рассчитывал не ждать вовсе.
//!
//! Теперь вызов возвращает `WSA_IO_PENDING`, а работа — решение
//! (`decide`) и вызов оригинала с готовым адресом — уходит в пул потоков
//! Windows. Завершение — как у Windows (так же устроено и в Wine): код в
//! `OVERLAPPED.Internal`, затем процедура завершения, а без неё — событие
//! из OVERLAPPED. Свой хэндл отмены (уникальный номер, не хэндл ядра —
//! `next_token`) отдаётся через `lpHandle`, а
//! `GetAddrInfoExCancel` перехвачен: для наших хэндлов он завершает запрос
//! с `WSA_E_CANCELLED`, чужие передаёт системе. `lpTimeout` соблюдается:
//! не успели — запрос завершается с `WSAETIMEDOUT`. Срок ждёт ожидание пула
//! (`CreateThreadpoolWait`), а не поток: потоки пула общие для всей чужой
//! программы, и занимать их ожиданием нельзя.
//!
//! Чего здесь нельзя:
//! - паник наружу: всё, что может паниковать, — под `catch_unwind`, а
//!   запрос завершается в любом случае, иначе приложение ждало бы вечно;
//! - завершать запрос дважды: кто первый (ответ, срок или отмена) — тот и
//!   завершает (`Task::settled`), остальные только убирают за собой;
//! - трогать память вызывающего после завершения: он вправе освободить
//!   OVERLAPPED и `ppResult` сразу, как узнал о нём;
//! - выгружать DLL, пока задача в пуле: каждая задача держит ссылку на
//!   модуль, и отпускает её пул, когда процедура задачи уже вернулась
//!   (`FreeLibraryWhenCallbackReturns`).
//!
//! Если что-то из нужного не встало (перехват `GetAddrInfoExCancel`, пул,
//! событие), вызов идёт прежним синхронным путём: медленнее, но честно.

use super::{
    bounded_len, decide, ex_namespace_is_ours, numeric_flags, wide_address, wide_to_string, worth_resolving,
    GetAddrInfoExWFn, Plan, ORIG_GETADDRINFOEXW,
};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, FILETIME, HANDLE, HMODULE, WAIT_TIMEOUT};
use windows_sys::Win32::Networking::WinSock::{
    FreeAddrInfoExW, WSASetLastError, ADDRINFOEXW, AF_UNSPEC, AI_EXTENDED, TIMEVAL, WSAEINPROGRESS, WSAETIMEDOUT,
    WSATRY_AGAIN, WSA_E_CANCELLED, WSA_IO_PENDING,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS};
use windows_sys::Win32::System::Threading::{
    CallbackMayRunLong, CloseThreadpoolWait, CreateEventW, CreateThreadpoolWait, FreeLibraryWhenCallbackReturns,
    SetEvent, SetThreadpoolWait, TrySubmitThreadpoolCallback, PTP_CALLBACK_INSTANCE, PTP_WAIT,
};

/// Оригинал `GetAddrInfoExCancel`. Пока перехват не включён (`CANCEL_READY`),
/// свои хэндлы отмены раздавать нельзя: система их не знает.
pub(super) static ORIG_GETADDRINFOEXCANCEL: AtomicUsize = AtomicUsize::new(0);
/// Перехват `GetAddrInfoExCancel` создан и включён.
pub(super) static CANCEL_READY: AtomicBool = AtomicBool::new(false);
type GetAddrInfoExCancelFn = unsafe extern "system" fn(*const HANDLE) -> i32;

/// Сколько асинхронных запросов имён может ждать разом. Сверх — запрос
/// решается прежним синхронным путём: так медленнее, но потоков пула и
/// памяти программа сверх меры не займёт. Каждый запрос держит поток пула
/// по умолчанию, пока ждёт ответа (до секунд через туннель), а пул этот
/// общий для всей чужой программы и не больше 512 потоков: даже все разом
/// наши запросы оставляют его почти целиком другим.
const MAX_PENDING: usize = 64;

/// `OVERLAPPED` — ровно те поля, что нужны здесь (раскладка — как в
/// Windows). Своя, чтобы не тянуть ради неё ещё одну часть windows-sys.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: HANDLE,
}

/// `LPLOOKUPSERVICE_COMPLETION_ROUTINE`.
type CompletionRoutine = unsafe extern "system" fn(u32, u32, *mut Overlapped);

/// Один асинхронный запрос: всё, что нужно для ответа, — своей копией, в
/// куче, до конца задачи. Строки и подсказки вызывающего после возврата
/// `WSA_IO_PENDING` могут уже не жить.
struct Task {
    /// Имя строкой — для `decide`.
    host: Option<String>,
    /// Имя как дали (с нулём на конце) — если его всё же отдать системе.
    name: Vec<u16>,
    service: Option<Vec<u16>>,
    namespace: u32,
    provider: Option<GUID>,
    /// Подсказки — только обычные, без `AI_EXTENDED` (иначе синхронный
    /// путь): в расширенных есть указатели на память вызывающего.
    hints: Option<ADDRINFOEXW>,
    family: i32,
    flags: i32,
    /// Куда положить ответ (`ppResult`), OVERLAPPED и процедура завершения
    /// вызывающего — числами: задача ходит между потоками.
    result: usize,
    overlapped: usize,
    routine: usize,
    /// Событие задачи: будит ждущего срока — поднимается, когда запрос
    /// завершён.
    cancel: usize,
    /// Хэндл отмены, отданный вызывающему через `lpHandle` (`next_token`).
    /// Не событие: значение хэндла события после конца задачи достаётся
    /// следующему хэндлу процесса, и поздний `GetAddrInfoExCancel` по
    /// старому значению отменил бы чужой запрос.
    token: usize,
    /// Срок из `lpTimeout`, мс.
    timeout: Option<u32>,
    /// Запрос уже завершён — ответом, сроком или отменой.
    settled: AtomicBool,
}

// Указатели вызывающего живут, пока запрос не завершён: так велит API, и
// после завершения задача их не трогает (см. `finish`).
unsafe impl Send for Task {}
unsafe impl Sync for Task {}

impl Drop for Task {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.cancel as HANDLE) };
    }
}

/// Запросы в работе — по ним `GetAddrInfoExCancel` узнаёт свои хэндлы.
static PENDING: Mutex<Vec<Arc<Task>>> = Mutex::new(Vec::new());

fn pending() -> std::sync::MutexGuard<'static, Vec<Arc<Task>>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Счётчик хэндлов отмены (`next_token`).
static TOKENS: AtomicUsize = AtomicUsize::new(0);

/// Новый хэндл отмены — свой на каждый запрос и за время жизни DLL не
/// повторяющийся (счётчик, 2^62 запросов не случится). Два младших бита
/// подняты: у хэндлов ядра они — метки и у выданных системой нулевые, у
/// указателей на её структуры их нулями держит выравнивание. Так наш
/// хэндл не совпадёт ни с живым хэндлом, ни с хэндлом отмены системы, и
/// её отмену мы не перехватим по ошибке.
fn next_token() -> usize {
    (TOKENS.fetch_add(1, Ordering::Relaxed).wrapping_add(1) << 2) | 0b11
}

/// Запрос в работе по хэндлу отмены. Завершённый из списка уже убран
/// (`finish`), и его хэндл больше ничего не находит.
fn find_pending(token: usize) -> Option<Arc<Task>> {
    pending().iter().find(|task| task.token == token).cloned()
}

/// Срок из `TIMEVAL` в миллисекундах. Ноль и меньше — не срок: такой
/// запрос завершился бы, не начавшись, и приложение осталось бы без имени
/// ни за что.
fn timeout_millis(seconds: i32, micros: i32) -> Option<u32> {
    let millis = i64::from(seconds) * 1000 + i64::from(micros) / 1000;
    // INFINITE (u32::MAX) — «без срока»; дальше этого и так никто не ждёт.
    (millis > 0).then(|| millis.min(i64::from(u32::MAX - 1)) as u32)
}

/// Копия строки вызывающего с нулём на конце. `None` — строка длиннее
/// разумного: такой вызов уходит прежним путём.
unsafe fn copy_wide(text: *const u16) -> Option<Vec<u16>> {
    let len = bounded_len(text)?;
    let mut copy = std::slice::from_raw_parts(text, len).to_vec();
    copy.push(0);
    Some(copy)
}

/// Начать асинхронный запрос. `Some(WSA_IO_PENDING)` — запрос принят, и
/// ответ придёт процедурой завершения или событием; `None` — не наш случай
/// или нечем, решать прежним путём.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn start(
    name: *const u16,
    service: *const u16,
    namespace: u32,
    provider: *const c_void,
    hints: *const ADDRINFOEXW,
    result: *mut *mut ADDRINFOEXW,
    timeout: *const c_void,
    overlapped: *const c_void,
    routine: *const c_void,
    handle: *mut HANDLE,
) -> Option<i32> {
    if overlapped.is_null() || result.is_null() || !CANCEL_READY.load(Ordering::Acquire) {
        return None;
    }
    if !ex_namespace_is_ours(namespace) {
        return None;
    }
    let given = hints.as_ref().copied();
    // Подсказки копируются, а указатели в них — нет: память, на которую они
    // смотрят, вызывающий вправе освободить сразу после `WSA_IO_PENDING`.
    // Обычно в подсказках их и нет; есть — синхронный путь.
    let borrowed = |given: &ADDRINFOEXW| {
        given.ai_flags as u32 & AI_EXTENDED != 0
            || !given.ai_canonname.is_null()
            || !given.ai_addr.is_null()
            || !given.ai_blob.is_null()
            || !given.ai_provider.is_null()
            || !given.ai_next.is_null()
    };
    if given.as_ref().is_some_and(borrowed) {
        return None;
    }
    let (family, flags) = given.map_or((AF_UNSPEC as i32, 0), |given| (given.ai_family, given.ai_flags));
    let host = wide_to_string(name);
    // Имя, которое мы всё равно отдали бы системе, — системе и асинхронно:
    // она справится с ним сама, без потоков пула.
    if !worth_resolving(host.as_deref(), family, flags) {
        return None;
    }
    let name_copy = copy_wide(name)?;
    let service_copy = if service.is_null() { None } else { Some(copy_wide(service)?) };
    let provider_copy = (provider as *const GUID).as_ref().copied();
    let timeout = (timeout as *const TIMEVAL).as_ref().and_then(|t| timeout_millis(t.tv_sec, t.tv_usec));

    let cancel = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
    if cancel.is_null() {
        return None;
    }
    let task = Arc::new(Task {
        host,
        name: name_copy,
        service: service_copy,
        namespace,
        provider: provider_copy,
        hints: given,
        family,
        flags,
        result: result as usize,
        overlapped: overlapped as usize,
        routine: routine as usize,
        cancel: cancel as usize,
        token: next_token(),
        timeout,
        settled: AtomicBool::new(false),
    });
    {
        let mut pending = pending();
        if pending.len() >= MAX_PENDING {
            return None;
        }
        pending.push(task.clone());
    }

    // Всё, что вызывающий видит до завершения, — до того, как задача ушла в
    // пул: она может завершиться раньше, чем мы отсюда вернёмся.
    *result = std::ptr::null_mut();
    let lapped = overlapped as *mut Overlapped;
    (*lapped).internal_high = 0;
    (*lapped).internal = WSAEINPROGRESS as usize;
    if !handle.is_null() {
        *handle = task.token as HANDLE;
    }
    if !submit(work, task.clone()) {
        // Пул не принял: запроса как бы и не было, решаем прежним путём.
        pending().retain(|other| !Arc::ptr_eq(other, &task));
        if !handle.is_null() {
            *handle = std::ptr::null_mut();
        }
        return None;
    }
    if task.timeout.is_some_and(|millis| !watch(task.clone(), millis)) {
        // Ждать срока некому — ответ придёт, когда будет: не позже, чем
        // кончатся попытки резолвера. Задача уже в пуле, и паника отсюда
        // (из журнала) не должна увести вызов на синхронный путь — запрос
        // завершился бы дважды.
        let _ = catch_unwind(|| {
            crate::log::write("dns: срок асинхронного GetAddrInfoExW не соблюдается — пул не принял ожидание")
        });
    }
    WSASetLastError(WSA_IO_PENDING);
    Some(WSA_IO_PENDING)
}

/// Наша ли это отмена; если да — запрос завершается с `WSA_E_CANCELLED`.
pub(super) unsafe extern "system" fn hook_getaddrinfoexcancel(handle: *const HANDLE) -> i32 {
    let original: GetAddrInfoExCancelFn = std::mem::transmute(ORIG_GETADDRINFOEXCANCEL.load(Ordering::Acquire));
    if !handle.is_null() {
        let wanted = *handle as usize;
        let found = catch_unwind(|| find_pending(wanted)).ok().flatten();
        if let Some(task) = found {
            // Завершение — из пула, как у системы: процедура завершения
            // не должна выполняться внутри вызова отмены. Пул не принял —
            // завершаем здесь: так хотя бы ничего не ждёт вечно.
            if !submit(cancel, task.clone()) {
                finish(&task, WSA_E_CANCELLED, std::ptr::null_mut());
            }
            return 0;
        }
    }
    original(handle)
}

/// Ещё одна ссылка на свою DLL — на время одной процедуры пула. Её
/// отпускает пул, когда процедура вернулась (см. `take`).
fn hold_module() -> Option<HMODULE> {
    let mut module: HMODULE = std::ptr::null_mut();
    let anchor = hold_module as *const u16;
    if unsafe { GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, anchor, &mut module) } == 0 {
        return None;
    }
    OWN_MODULE.store(module as usize, Ordering::Release);
    Some(module)
}

/// Отдать задачу пулу. Задача держит ссылку на модуль, пока её процедура
/// не вернулась.
fn submit(callback: unsafe extern "system" fn(PTP_CALLBACK_INSTANCE, *mut c_void), task: Arc<Task>) -> bool {
    let Some(module) = hold_module() else {
        return false;
    };
    let raw = Arc::into_raw(task) as *mut c_void;
    if unsafe { TrySubmitThreadpoolCallback(Some(callback), raw, std::ptr::null()) } == 0 {
        drop(unsafe { Arc::from_raw(raw as *const Task) });
        unsafe { FreeLibrary(module) };
        return false;
    }
    true
}

/// Ждать срока запроса, не занимая поток: ожидание пула срабатывает один
/// раз — по событию задачи (оно поднимается, когда запрос завершён) или по
/// сроку. Сработает оно в любом случае, так что и задачу, и ссылку на
/// модуль отпустит всегда.
fn watch(task: Arc<Task>, millis: u32) -> bool {
    let Some(module) = hold_module() else {
        return false;
    };
    // Событие — до того, как задача ушла: процедура может отработать и
    // отпустить её раньше, чем `SetThreadpoolWait` вернётся.
    let event = task.cancel as HANDLE;
    let raw = Arc::into_raw(task) as *mut c_void;
    let wait = unsafe { CreateThreadpoolWait(Some(timed_out), raw, std::ptr::null()) };
    if wait == 0 {
        drop(unsafe { Arc::from_raw(raw as *const Task) });
        unsafe { FreeLibrary(module) };
        return false;
    }
    // Срок относительный: отрицательный, в сотнях наносекунд.
    let due = -(i64::from(millis) * 10_000);
    let due = FILETIME { dwLowDateTime: due as u32, dwHighDateTime: (due >> 32) as u32 };
    unsafe { SetThreadpoolWait(wait, event, &due) };
    true
}

/// Своя DLL: её ссылку отпускает пул после процедуры задачи.
static OWN_MODULE: AtomicUsize = AtomicUsize::new(0);

/// Принять задачу в процедуре пула: ссылка на модуль отпустится, когда
/// процедура вернётся.
unsafe fn take(instance: PTP_CALLBACK_INSTANCE, context: *mut c_void) -> Arc<Task> {
    FreeLibraryWhenCallbackReturns(instance, OWN_MODULE.load(Ordering::Acquire) as HMODULE);
    Arc::from_raw(context as *const Task)
}

unsafe extern "system" fn work(instance: PTP_CALLBACK_INSTANCE, context: *mut c_void) {
    let task = take(instance, context);
    // Ответ через туннель — это секунды: пусть пул знает и не ждёт этот
    // поток для других своих задач.
    CallbackMayRunLong(instance);
    let _ = catch_unwind(AssertUnwindSafe(|| resolve(&task)));
    // Что бы ни случилось по дороге, запрос завершён: приложение не ждёт
    // вечно. «Попробуйте позже», а не утечка имени мимо туннеля.
    finish(&task, WSATRY_AGAIN, std::ptr::null_mut());
}

unsafe extern "system" fn timed_out(instance: PTP_CALLBACK_INSTANCE, context: *mut c_void, wait: PTP_WAIT, result: u32) {
    let task = take(instance, context);
    if result == WAIT_TIMEOUT {
        finish(&task, WSAETIMEDOUT, std::ptr::null_mut());
    }
    // Ожидание одноразовое и больше не сработает. Закрыть его из его же
    // процедуры можно: пул освободит его, когда процедура вернётся.
    CloseThreadpoolWait(wait);
}

unsafe extern "system" fn cancel(instance: PTP_CALLBACK_INSTANCE, context: *mut c_void) {
    let task = take(instance, context);
    finish(&task, WSA_E_CANCELLED, std::ptr::null_mut());
}

/// Решить и спросить оригинал синхронно — в потоке пула.
unsafe fn resolve(task: &Task) {
    let plan = catch_unwind(AssertUnwindSafe(|| decide(task.host.as_deref(), task.family, task.flags, true)))
        .unwrap_or(Plan::PassThrough);
    // Пока решали, запрос отменили или вышел срок: спрашивать систему уже
    // незачем.
    if task.settled.load(Ordering::Acquire) {
        return;
    }
    let original: GetAddrInfoExWFn = std::mem::transmute(ORIG_GETADDRINFOEXW.load(Ordering::Acquire));
    let service = task.service.as_ref().map_or(std::ptr::null(), |service| service.as_ptr());
    let provider = task.provider.as_ref().map_or(std::ptr::null(), |provider| provider as *const GUID as *const c_void);
    let mut answer: *mut ADDRINFOEXW = std::ptr::null_mut();
    let code = match plan {
        Plan::Replace(address) => {
            let mut copy: ADDRINFOEXW = task.hints.unwrap_or_else(|| std::mem::zeroed());
            copy.ai_flags = numeric_flags(copy.ai_flags);
            let text = wide_address(address);
            original(
                text.as_ptr(),
                service,
                task.namespace,
                provider,
                &copy,
                &mut answer,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        }
        Plan::Fail(failure) => failure.wsa(),
        Plan::PassThrough => {
            let hints = task.hints.as_ref().map_or(std::ptr::null(), |hints| hints as *const ADDRINFOEXW);
            original(
                task.name.as_ptr(),
                service,
                task.namespace,
                provider,
                hints,
                &mut answer,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        }
    };
    finish(task, code, answer);
}

/// Завершить запрос — один раз. Опоздавший ответ освобождается здесь же:
/// его уже некому отдать.
unsafe fn finish(task: &Task, code: i32, answer: *mut ADDRINFOEXW) {
    if task.settled.swap(true, Ordering::AcqRel) {
        if !answer.is_null() {
            FreeAddrInfoExW(answer);
        }
        return;
    }
    pending().retain(|other| !std::ptr::eq(Arc::as_ptr(other), task));
    let result = task.result as *mut *mut ADDRINFOEXW;
    if code == 0 {
        *result = answer;
    } else {
        *result = std::ptr::null_mut();
        if !answer.is_null() {
            FreeAddrInfoExW(answer);
        }
    }
    let lapped = task.overlapped as *mut Overlapped;
    // Событие читается до кода: увидев код, вызывающий вправе тут же
    // освободить OVERLAPPED.
    let event = (*lapped).event;
    (*lapped).internal_high = 0;
    AtomicUsize::from_ptr(std::ptr::addr_of_mut!((*lapped).internal)).store(code as u32 as usize, Ordering::Release);
    if task.routine != 0 {
        let routine: CompletionRoutine = std::mem::transmute(task.routine);
        routine(code as u32, 0, lapped);
    } else if !event.is_null() {
        SetEvent(event);
    }
    // Ждущий срока больше не нужен.
    SetEvent(task.cancel as HANDLE);
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    #[test]
    fn a_timeout_is_counted_in_milliseconds_and_zero_is_none() {
        assert_eq!(timeout_millis(2, 500_000), Some(2500));
        assert_eq!(timeout_millis(0, 999), None);
        assert_eq!(timeout_millis(0, 0), None);
        assert_eq!(timeout_millis(-1, 0), None);
        assert_eq!(timeout_millis(i32::MAX, 0), Some(u32::MAX - 1));
    }

    fn lapped(internal: usize, event: HANDLE) -> Overlapped {
        Overlapped { internal, internal_high: 0, offset: 0, offset_high: 0, event }
    }

    fn task(overlapped: &mut Overlapped, result: &mut *mut ADDRINFOEXW, routine: usize) -> Arc<Task> {
        let cancel = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        assert!(!cancel.is_null());
        Arc::new(Task {
            host: None,
            name: vec![0],
            service: None,
            namespace: 0,
            provider: None,
            hints: None,
            family: 0,
            flags: 0,
            result: result as *mut *mut ADDRINFOEXW as usize,
            overlapped: overlapped as *mut Overlapped as usize,
            routine,
            cancel: cancel as usize,
            token: next_token(),
            timeout: None,
            settled: AtomicBool::new(false),
        })
    }

    #[test]
    fn cancel_handles_are_unique_and_never_look_like_kernel_handles() {
        let tokens: Vec<usize> = (0..1000).map(|_| next_token()).collect();
        let distinct: std::collections::HashSet<usize> = tokens.iter().copied().collect();
        assert_eq!(distinct.len(), tokens.len());
        assert!(tokens.iter().all(|token| token & 0b11 == 0b11), "младшие биты подняты");
        // Хэндл события процесса (как и любой хэндл ядра) кратен четырём.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        assert_eq!(event as usize & 0b11, 0);
        unsafe { CloseHandle(event) };
    }

    #[test]
    fn a_late_cancel_does_not_find_a_newer_request() {
        let (mut first_lapped, mut second_lapped) = (lapped(0, std::ptr::null_mut()), lapped(0, std::ptr::null_mut()));
        let (mut first_result, mut second_result): (*mut ADDRINFOEXW, *mut ADDRINFOEXW) =
            (std::ptr::null_mut(), std::ptr::null_mut());
        let first = task(&mut first_lapped, &mut first_result, 0);
        let old = first.token;
        pending().push(first.clone());
        assert!(find_pending(old).is_some_and(|found| Arc::ptr_eq(&found, &first)));
        unsafe { finish(&first, 0, std::ptr::null_mut()) };
        // Задача кончилась, её событие закрыто — значение хэндла свободно.
        drop(first);
        let second = task(&mut second_lapped, &mut second_result, 0);
        pending().push(second.clone());
        assert_ne!(second.token, old);
        assert!(find_pending(old).is_none(), "поздняя отмена прежнего запроса нового не трогает");
        assert!(find_pending(second.cancel).is_none(), "по хэндлу события запрос не ищется");
        assert!(find_pending(second.token).is_some_and(|found| Arc::ptr_eq(&found, &second)));
        unsafe { finish(&second, 0, std::ptr::null_mut()) };
        assert!(find_pending(second.token).is_none());
    }

    #[test]
    fn a_request_is_finished_once_and_the_event_is_raised() {
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        let mut overlapped = lapped(WSAEINPROGRESS as usize, event);
        let mut result: *mut ADDRINFOEXW = std::ptr::dangling_mut::<ADDRINFOEXW>();
        let task = task(&mut overlapped, &mut result, 0);
        unsafe { finish(&task, WSAETIMEDOUT, std::ptr::null_mut()) };
        assert_eq!(overlapped.internal, WSAETIMEDOUT as usize);
        assert!(result.is_null());
        assert_eq!(unsafe { WaitForSingleObject(event, 0) }, 0, "событие вызывающего поднято");
        assert_eq!(unsafe { WaitForSingleObject(task.cancel as HANDLE, 0) }, 0, "ждущий срока разбужен");
        // Второе завершение (опоздавший ответ) ничего не меняет.
        unsafe { finish(&task, 0, std::ptr::null_mut()) };
        assert_eq!(overlapped.internal, WSAETIMEDOUT as usize);
        unsafe { CloseHandle(event) };
    }

    #[test]
    fn a_request_past_its_timeout_is_finished_by_the_pool_wait() {
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        let mut overlapped = lapped(WSAEINPROGRESS as usize, event);
        let mut result: *mut ADDRINFOEXW = std::ptr::null_mut();
        let task = task(&mut overlapped, &mut result, 0);
        assert!(watch(task.clone(), 50));
        assert_eq!(unsafe { WaitForSingleObject(event, 5_000) }, 0, "срок вышел — запрос завершён");
        assert_eq!(overlapped.internal, WSAETIMEDOUT as usize);
        unsafe { CloseHandle(event) };
    }

    #[test]
    fn a_request_answered_in_time_is_not_timed_out() {
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        let mut overlapped = lapped(WSAEINPROGRESS as usize, event);
        let mut result: *mut ADDRINFOEXW = std::ptr::null_mut();
        let task = task(&mut overlapped, &mut result, 0);
        assert!(watch(task.clone(), 60_000));
        unsafe { finish(&task, 0, std::ptr::null_mut()) };
        assert_eq!(overlapped.internal, 0);
        // Ожидание пула сработало по событию и отпустило свою ссылку.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while Arc::strong_count(&task) > 1 {
            assert!(std::time::Instant::now() < deadline, "ожидание пула не отпустило задачу");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(overlapped.internal, 0);
        unsafe { CloseHandle(event) };
    }

    static CALLED: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "system" fn routine(code: u32, bytes: u32, overlapped: *mut Overlapped) {
        assert_eq!(bytes, 0);
        // Код уже лежит в OVERLAPPED, когда зовут процедуру.
        assert_eq!((*overlapped).internal, code as usize);
        CALLED.store(code as usize + 1, Ordering::SeqCst);
    }

    #[test]
    fn with_a_routine_the_routine_is_called_instead_of_the_event() {
        let mut overlapped = lapped(0, std::ptr::null_mut());
        let mut result: *mut ADDRINFOEXW = std::ptr::null_mut();
        let task = task(&mut overlapped, &mut result, routine as CompletionRoutine as usize);
        unsafe { finish(&task, WSA_E_CANCELLED, std::ptr::null_mut()) };
        assert_eq!(CALLED.load(Ordering::SeqCst), WSA_E_CANCELLED as usize + 1);
    }

    #[test]
    fn without_the_cancel_hook_nothing_goes_asynchronous() {
        let mut overlapped = lapped(0, std::ptr::null_mut());
        let mut result: *mut ADDRINFOEXW = std::ptr::null_mut();
        let name: Vec<u16> = "example.com".encode_utf16().chain([0]).collect();
        let started = unsafe {
            start(
                name.as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                std::ptr::null(),
                &mut result,
                std::ptr::null(),
                &mut overlapped as *mut Overlapped as *const c_void,
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(started, None);
        assert_eq!(overlapped.internal, 0, "OVERLAPPED не тронут");
    }
}
