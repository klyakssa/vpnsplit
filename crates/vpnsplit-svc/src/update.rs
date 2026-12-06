//! Обновление: служба сама находит новый выпуск, проверяет его и ставит.
//!
//! Решение пользователя от 23.11.2026: обновление приходит всем, кто
//! поставил программу, без вопросов и щелчков. Значит, служба скачивает
//! файл из сети и запускает его с правами системы — и всё здесь устроено
//! вокруг одного вопроса: **чей это файл**.
//!
//! - Выпуск лежит на GitHub (`releases/latest/download/…`): установщик,
//!   короткое описание к нему и подпись описания.
//! - **Подпись** делается ключом, которого на GitHub нет: он лежит у
//!   автора, а в программу вшита только открытая половина. Украденной
//!   учётной записи GitHub мало, чтобы подсунуть свой файл: без ключа
//!   подпись не подделать, а без подписи служба ничего не запустит.
//! - В описании — номер сборки, размер и SHA-256 установщика. Ставится
//!   только сборка **новее** нынешней: старый выпуск с настоящей подписью
//!   подсунуть нельзя.
//! - Скачанное кладётся в `Program Files\vpnsplit\update`: туда пишут
//!   только система и администраторы, так что между проверкой и запуском
//!   файл никто не подменит.
//!
//! Обновляется только установленная копия и только выпускная сборка: у
//! сборки из папки разработчика номера нет, и она ничего не ищет.
//!
//! Выключателей два. Галочка «Обновлять автоматически» в окне — выбор
//! любого, кто открыл окно (решение автора от 28.11.2026): служба помнит его
//! в файле `update-auto` каталога данных, и при выключенной сама не ищет, но
//! по просьбе (`update now`, «Проверить сейчас») проверяет и ставит. Файл
//! `no-update` в `%ProgramData%\vpnsplit` — решение администратора: пока он
//! есть, обновлений нет ни сами, ни по просьбе, что бы ни стояло в окне.
//!
//! Сам установщик останавливает службу, меняет файлы и запускает её снова;
//! если новая не поднимется, он возвращает прежнюю.

use crate::store::Store;
use crate::update_key::MODULUS;
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use vpnsplit_core::{UpdateState, BUILD};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptHash, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, BCryptVerifySignature, BCRYPT_PAD_PKCS1,
    BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSAPUBLIC_MAGIC,
    BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
};

/// Откуда берутся выпуски.
const HOST: &str = "github.com";
const BASE: &str = "/klyakssa/vpnsplit/releases/latest/download/";
const SETUP: &str = "vpnsplit-setup.exe";
const MANIFEST: &str = "vpnsplit-setup.manifest";
const SIGNATURE: &str = "vpnsplit-setup.manifest.sig";

/// Первая строка описания выпуска: по ней видно, что это оно и какого вида.
const MANIFEST_HEAD: &str = "vpnsplit-update 1";

/// Файл-отказ в каталоге данных: пока он есть, обновления не ищутся.
/// Положить его может только администратор — каталог защищён.
const OPT_OUT: &str = "no-update";

/// Выбор человека в окне: `on` или `off`. Нет файла — как по умолчанию,
/// то есть искать. Пишет его служба по запросу `SetAutoUpdate`.
const AUTO: &str = "update-auto";

/// Файл в каталоге данных: номер сборки, которая запускалась последней.
const LAST_BUILD: &str = "last-build";

/// Запущена ли служба впервые в этой сборке — то есть после обновления (или
/// возврата к прежней сборке). Заодно записывает номер, так что правда
/// выпадает один раз на сборку. У сборки для разработки номера нет — ложь.
///
/// Нет файла — тоже правда: его заводит только сборка, где это появилось,
/// и при первом её запуске до неё работала прежняя — или не работало ничего
/// (первая установка), и тогда приложений под правилами ещё нет.
pub fn first_run_of_build(store: &Store) -> bool {
    if BUILD == 0 {
        return false;
    }
    let first = is_new_build(store.load_text(LAST_BUILD).as_deref(), BUILD);
    if first {
        if let Err(e) = store.save_text(LAST_BUILD, &BUILD.to_string()) {
            store.log(&format!("номер сборки не записался в {LAST_BUILD} ({e})"));
        }
    }
    first
}

/// Новая ли сборка `build` по записанному прежде `last`.
fn is_new_build(last: Option<&str>, build: u64) -> bool {
    last.and_then(|text| text.trim().parse::<u64>().ok()) != Some(build)
}

/// Отметка в каталоге данных: номер сборки, установщик которой служба
/// запустила. Если служба потом всё ещё старее этой сборки, установка не
/// удалась (новая служба не поднялась, и установщик вернул прежнюю, или он
/// не смог её остановить). Такую сборку сама служба больше не ставит —
/// иначе каждые несколько минут она останавливалась бы ради установки,
/// которая снова откатится, и приложения из списка всякий раз теряли бы
/// сеть. Поставить её всё равно можно по просьбе: `update now` или кнопка в
/// окне. Сборка поновее ставится как обычно.
const TRIED: &str = "update-tried";

/// Первая проверка — не сразу: при запуске Windows сеть ещё поднимается, а
/// службе есть чем заняться.
const FIRST_CHECK: Duration = Duration::from_secs(180);
const PERIOD: Duration = Duration::from_secs(6 * 3600);

/// Проверка не удалась из-за сети — следующая через столько, а не через
/// `PERIOD`: прямой путь до GitHub бывает недоступен минутами, и ждать
/// следующего раза шесть часов незачем.
const RETRY_PERIOD: Duration = Duration::from_secs(30 * 60);

/// Сколько раз за одну проверку пробовать скачать файл.
const ATTEMPTS: u32 = 5;

const MANIFEST_LIMIT: usize = 16 * 1024;
const SIGNATURE_LIMIT: usize = 4 * 1024;
const SETUP_LIMIT: usize = 64 * 1024 * 1024;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Общий срок одной проверки: описание, подпись и установщик вместе. Сроки
/// WinHTTP ограничивают только каждое ожидание по отдельности, и сервер,
/// который отдаёт по байту чуть чаще раза в минуту, держал бы поток
/// обновлений сутками. 15 минут — это 64 МБ при 75 КБ/с; установщик в
/// разы меньше.
const CHECK_LIMIT: Duration = Duration::from_secs(15 * 60);

/// Описание выпуска.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Manifest {
    pub build: u64,
    pub version: String,
    pub size: usize,
    pub sha256: [u8; 32],
}

impl Manifest {
    /// Разбирает описание. Всё, чего не понял, — отказ: описание подписано,
    /// и непонятное в нём значит, что его писала другая версия правил.
    pub fn parse(bytes: &[u8]) -> Result<Manifest, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "описание выпуска — не текст".to_owned())?;
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        if lines.next() != Some(MANIFEST_HEAD) {
            return Err("описание выпуска неизвестного вида".to_owned());
        }
        let (mut build, mut version, mut size, mut sha256) = (None, None, None, None);
        for line in lines {
            let Some((name, value)) = line.split_once('=') else {
                return Err(format!("непонятная строка в описании выпуска: {line}"));
            };
            match name {
                "build" => build = value.parse::<u64>().ok(),
                "version" => version = Some(value.to_owned()),
                "size" => size = value.parse::<usize>().ok(),
                "sha256" => sha256 = unhex(value).and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()),
                _ => return Err(format!("непонятная строка в описании выпуска: {line}")),
            }
        }
        match (build, version, size, sha256) {
            (Some(build), Some(version), Some(size), Some(sha256)) if build > 0 => {
                Ok(Manifest { build, version, size, sha256 })
            }
            _ => Err("в описании выпуска не хватает номера сборки, версии, размера или SHA-256".to_owned()),
        }
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect()
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// SHA-256 средствами Windows.
pub fn sha256(data: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    unsafe {
        let mut algorithm = std::ptr::null_mut();
        if BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_SHA256_ALGORITHM, std::ptr::null(), 0) != 0 {
            return None;
        }
        let status = BCryptHash(
            algorithm,
            std::ptr::null(),
            0,
            data.as_ptr(),
            data.len() as u32,
            out.as_mut_ptr(),
            out.len() as u32,
        );
        BCryptCloseAlgorithmProvider(algorithm, 0);
        (status == 0).then_some(out)
    }
}

/// Сходится ли подпись RSA (PKCS#1 v1.5, SHA-256) с данными. `modulus_hex`
/// — открытый ключ: модуль шестнадцатеричной записью; показатель — 65537.
///
/// Любая неудача — «не сходится»: причины здесь не различаются намеренно,
/// потому что ответ на все один — не запускать.
pub fn verify(data: &[u8], signature: &[u8], modulus_hex: &str) -> bool {
    let Some(mut modulus) = unhex(modulus_hex) else { return false };
    // Ведущие нули в записи модуля — не часть числа.
    while modulus.first() == Some(&0) {
        modulus.remove(0);
    }
    // Ключи короче 2048 бит подписью не считаем.
    if modulus.len() < 256 || signature.len() != modulus.len() {
        return false;
    }
    let Some(hash) = sha256(data) else { return false };
    let exponent = [1u8, 0, 1];
    let mut blob = Vec::with_capacity(24 + exponent.len() + modulus.len());
    for field in [
        BCRYPT_RSAPUBLIC_MAGIC,
        (modulus.len() * 8) as u32,
        exponent.len() as u32,
        modulus.len() as u32,
        0,
        0,
    ] {
        blob.extend(field.to_le_bytes());
    }
    blob.extend(exponent);
    blob.extend(&modulus);
    unsafe {
        let mut algorithm = std::ptr::null_mut();
        if BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_RSA_ALGORITHM, std::ptr::null(), 0) != 0 {
            return false;
        }
        let mut key = std::ptr::null_mut();
        let imported = BCryptImportKeyPair(
            algorithm,
            std::ptr::null_mut(),
            BCRYPT_RSAPUBLIC_BLOB,
            &mut key,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        );
        let mut good = false;
        if imported == 0 {
            let padding = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM };
            good = BCryptVerifySignature(
                key,
                &padding as *const _ as *const c_void,
                hash.as_ptr(),
                hash.len() as u32,
                signature.as_ptr(),
                signature.len() as u32,
                BCRYPT_PAD_PKCS1,
            ) == 0;
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(algorithm, 0);
        good
    }
}

/// Ручка WinHTTP, которая закроется сама.
struct Net(*mut c_void);

impl Drop for Net {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

/// Вышел ли срок проверки, и что тогда сказать.
fn overdue(name: &str, deadline: Instant, now: Instant) -> Option<String> {
    (now >= deadline).then(|| {
        format!("{name}: скачивание не уложилось в {} мин — брошено", CHECK_LIMIT.as_secs() / 60)
    })
}

/// Неудача проверки. `retry` — причина в сети, а не в выпуске: повторить
/// попытку есть смысл.
#[derive(Debug)]
struct Failure {
    text: String,
    retry: bool,
}

impl Failure {
    fn net(text: String) -> Self {
        Failure { text, retry: true }
    }
}

/// Всё, что не сеть: подпись, описание, запись на диск, — повторять незачем.
impl From<String> for Failure {
    fn from(text: String) -> Self {
        Failure { text, retry: false }
    }
}

/// Стоит ли повторить запрос, на который сервер ответил так: сам сервер
/// или что-то по пути занято или сбоит. «Нет такого файла» и прочие 4xx —
/// ответ, а не сбой.
fn transient_status(status: u32) -> bool {
    status >= 500 || status == 429 || status == 408 || status == 0
}

/// Пауза перед попыткой номер `attempt` (считая с единицы). `None` — попытки
/// кончились.
fn retry_pause(attempt: u32) -> Option<Duration> {
    const PAUSES: [u64; 4] = [5, 15, 30, 60];
    match attempt {
        0 | 1 => Some(Duration::ZERO),
        n if n <= ATTEMPTS => Some(Duration::from_secs(PAUSES[(n as usize - 2).min(PAUSES.len() - 1)])),
        _ => None,
    }
}

/// Скачивает файл выпуска, повторяя при сбоях сети (`ATTEMPTS` раз, с
/// растущими паузами), — но не позже `deadline`. Прямой путь от службы до
/// хранилища GitHub бывает недоступен: запрос висит минуту и обрывается, а
/// следующий через полминуты проходит за секунду. `say` — куда сказать, что
/// файл дался не с первого раза.
fn fetch(name: &str, limit: usize, deadline: Instant, say: &dyn Fn(String)) -> Result<Vec<u8>, Failure> {
    let mut first: Option<String> = None;
    let mut attempt = 1;
    loop {
        match fetch_once(name, limit, deadline) {
            Ok(body) => {
                if let Some(first) = first {
                    say(format!("обновления: {name} скачан с {attempt}-й попытки (первая: {first})"));
                }
                return Ok(body);
            }
            Err(failure) if !failure.retry => return Err(failure),
            Err(failure) => {
                let Some(pause) = retry_pause(attempt + 1) else {
                    return Err(Failure::net(format!("{} — попыток было {ATTEMPTS}", failure.text)));
                };
                if Instant::now() + pause >= deadline {
                    return Err(failure);
                }
                first.get_or_insert(failure.text);
                std::thread::sleep(pause);
                attempt += 1;
            }
        }
    }
}

/// Одна попытка скачать файл выпуска. Только HTTPS; перенаправления GitHub
/// (на его хранилище) WinHTTP проходит сам и с HTTPS на HTTP не уходит. Не
/// позже `deadline` (с точностью до одного ожидания WinHTTP, не больше
/// минуты).
fn fetch_once(name: &str, limit: usize, deadline: Instant) -> Result<Vec<u8>, Failure> {
    if let Some(late) = overdue(name, deadline, Instant::now()) {
        return Err(late.into());
    }
    let failed = |what: &str| format!("{name}: {what} ({})", std::io::Error::last_os_error());
    unsafe {
        let session = Net(WinHttpOpen(
            wide("vpnsplit-update").as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        ));
        if session.0.is_null() {
            return Err(failed("сеть не открылась").into());
        }
        WinHttpSetTimeouts(session.0, 15_000, 15_000, 30_000, 60_000);
        let connection = Net(WinHttpConnect(session.0, wide(HOST).as_ptr(), 443, 0));
        if connection.0.is_null() {
            return Err(Failure::net(failed("нет соединения")));
        }
        let path = format!("{BASE}{name}");
        let request = Net(WinHttpOpenRequest(
            connection.0,
            wide("GET").as_ptr(),
            wide(&path).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ));
        if request.0.is_null() {
            return Err(failed("запрос не составился").into());
        }
        if WinHttpSendRequest(request.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(request.0, std::ptr::null_mut()) == 0
        {
            return Err(Failure::net(failed("сервер не ответил")));
        }
        let mut status = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut status as *mut u32 as *mut c_void,
            &mut size,
            std::ptr::null_mut(),
        );
        if status != 200 {
            let text = format!("{name}: сервер ответил {status}");
            return Err(Failure { text, retry: transient_status(status) });
        }
        let mut body = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let mut got = 0u32;
            if WinHttpReadData(request.0, chunk.as_mut_ptr() as *mut c_void, chunk.len() as u32, &mut got) == 0 {
                return Err(Failure::net(failed("скачивание оборвалось")));
            }
            if got == 0 {
                return Ok(body);
            }
            body.extend_from_slice(&chunk[..got as usize]);
            if body.len() > limit {
                return Err(format!("{name}: файл больше, чем бывает ({limit} байт)").into());
            }
            if let Some(late) = overdue(name, deadline, Instant::now()) {
                return Err(late.into());
            }
        }
    }
}

/// Каталог установленной копии — тот, где рядом со службой лежит
/// установщик. `None` — мы запущены из папки сборки.
fn installed() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.with_file_name(SETUP).is_file().then(|| exe.parent().map(Path::to_owned)).flatten()
}

/// Просьба проверить сейчас, не дожидаясь срока, — и работает ли вообще
/// поток, которому она адресована.
static ASKED: (std::sync::Mutex<bool>, std::sync::Condvar) =
    (std::sync::Mutex::new(false), std::sync::Condvar::new());
static ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Проверить обновление сейчас. Ложь — искать некому: сборка для
/// разработки или копия не установлена.
pub fn check_now() -> bool {
    if !ACTIVE.load(std::sync::atomic::Ordering::Acquire) {
        return false;
    }
    *ASKED.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    ASKED.1.notify_all();
    true
}

/// Спит до срока или до просьбы. Правда — разбудила просьба.
fn nap(patience: Duration) -> bool {
    let guard = ASKED.0.lock().unwrap_or_else(|e| e.into_inner());
    let (mut asked, _) = ASKED
        .1
        .wait_timeout_while(guard, patience, |asked| !*asked)
        .unwrap_or_else(|e| e.into_inner());
    std::mem::take(&mut *asked)
}

/// Каталог данных службы. Консоли он нужен только чтобы увидеть файл-отказ
/// и галочку из окна.
pub fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_default()).join("vpnsplit")
}

/// Что служба думает об обновлениях — одной строкой.
pub fn describe(data: &Path) -> String {
    if BUILD == 0 {
        return "сборка без номера (для разработки) — обновления не ищутся".to_owned();
    }
    let auto = auto_wanted(std::fs::read_to_string(data.join(AUTO)).ok().as_deref());
    let state = if MODULUS.is_empty() {
        "ключ выпусков в программу не вшит — обновления не ищутся"
    } else if installed().is_none() {
        "копия не установлена установщиком — обновления не ищутся"
    } else if data.join(OPT_OUT).is_file() {
        "обновления выключены администратором: файл no-update"
    } else if !auto {
        "сами обновления не ищутся (выключено в окне); по просьбе — update now"
    } else {
        "обновления ищутся сами, раз в шесть часов"
    };
    format!("сборка {BUILD}; {state}")
}

/// Включены ли обновления в окне, по тексту файла `update-auto`. Выключает
/// только ясное `off`: нет файла или в нём непонятное — как по умолчанию.
fn auto_wanted(text: Option<&str>) -> bool {
    text.map(str::trim) != Some("off")
}

/// Что делать в очередной раз, когда подошёл срок или пришла просьба.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Turn {
    Check,
    /// Файл администратора: не ищем ни сами, ни по просьбе.
    Locked,
    /// Выключено в окне, а просьбы не было.
    Off,
}

/// `locked` — лежит файл `no-update`; `auto` — галочка в окне; `asked` —
/// проверку попросил человек.
fn turn(locked: bool, auto: bool, asked: bool) -> Turn {
    match (locked, auto || asked) {
        (true, _) => Turn::Locked,
        (false, true) => Turn::Check,
        (false, false) => Turn::Off,
    }
}

/// Чем кончилась последняя проверка — для окна.
static LAST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn remember(outcome: &str) {
    let t = unsafe {
        let mut t = std::mem::zeroed();
        GetLocalTime(&mut t);
        t
    };
    let line = format!("{:02}.{:02} {:02}:{:02} — {outcome}", t.wDay, t.wMonth, t.wHour, t.wMinute);
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(line);
}

/// Обновления глазами службы — то, что окно показывает в «Настройках…».
///
/// Зовётся на каждый `GetStatus`, а их окно шлёт на каждое событие:
/// файл настройки читается молча, без строки в журнал на каждую ошибку
/// чтения, — о ней раз в шесть часов скажет круг обновлений.
pub fn state(store: &Store) -> UpdateState {
    UpdateState {
        auto: auto_wanted(std::fs::read_to_string(store.dir().join(AUTO)).ok().as_deref()),
        locked: store.dir().join(OPT_OUT).is_file(),
        supported: ACTIVE.load(std::sync::atomic::Ordering::Acquire),
        last: LAST.lock().unwrap_or_else(|e| e.into_inner()).clone(),
    }
}

/// Запомнить выбор из окна. `who` — кто выбрал, для журнала: настройка
/// одна на машину, а выбрать её может любой вошедший.
pub fn set_auto(store: &Store, on: bool, who: &str) -> Result<(), String> {
    store
        .save_text(AUTO, if on { "on\n" } else { "off\n" })
        .map_err(|e| format!("настройка обновлений не записалась: {e}"))?;
    let what = if on {
        "включил: служба снова ищет их сама, раз в шесть часов"
    } else {
        "выключил: сама служба их больше не ищет, по просьбе — проверяет и ставит"
    };
    let lock = if store.dir().join(OPT_OUT).is_file() {
        " (пока лежит файл no-update, обновлений нет всё равно)"
    } else {
        ""
    };
    // Выбор шлёт любой вошедший, и сколько угодно раз.
    store.log_limited("автообновление", || format!("обновления: автоматические {what}{lock}; выбрал {who}"));
    Ok(())
}

/// Сборка, которую служба уже пыталась поставить, — если та не встала.
/// Отметка о сборке, которая не новее нашей, своё отслужила (установка
/// удалась или вышло что-то ещё новее) и убирается.
fn failed_build(store: &Store) -> Option<u64> {
    let tried = store.load_text(TRIED).and_then(|text| text.trim().parse::<u64>().ok());
    match tried {
        Some(build) if newer(build) => Some(build),
        _ => {
            let _ = store.remove(TRIED);
            None
        }
    }
}

/// Запускает поиск обновлений в своём потоке.
pub fn start(store: Store) {
    store.log(&format!("обновления: {}", describe(store.dir())));
    if BUILD != 0 {
        if let Some(build) = failed_build(&store) {
            store.log(&format!(
                "обновления: сборка {build} не встала — сама больше не ставится, только по просьбе"
            ));
        }
    }
    let Some(dir) = installed() else { return };
    if BUILD == 0 || MODULUS.is_empty() {
        return;
    }
    // Что осталось от прошлого обновления — своё оно отслужило.
    let _ = std::fs::remove_dir_all(dir.join("update"));
    ACTIVE.store(true, std::sync::atomic::Ordering::Release);
    let spawned = std::thread::Builder::new().name("update".into()).spawn(move || {
        let mut asked = nap(FIRST_CHECK);
        // Одно и то же «не вышло» раз в шесть часов журналу ни к чему — а
        // тому, кто попросил проверить, ответ нужен всегда.
        let mut last_trouble = String::new();
        loop {
            // Через сколько следующий круг: сбой сети — скоро, иначе как всегда.
            let mut next = PERIOD;
            if asked {
                store.log("обновления: проверка по просьбе");
            }
            // Оба выключателя — заново на каждом круге: файл и галочку
            // меняют, пока служба работает.
            let locked = store.dir().join(OPT_OUT).is_file();
            let auto = auto_wanted(store.load_text(AUTO).as_deref());
            match turn(locked, auto, asked) {
                Turn::Locked => {
                    if asked {
                        store.log("обновления: выключены файлом no-update — не ищу");
                        remember("не проверено: обновления выключены администратором (файл no-update)");
                    }
                }
                // Выключили в окне — об этом в журнале строка уже есть.
                Turn::Off => {}
                // Удачный исход для окна запоминает сама проверка: только
                // она знает, какой он.
                Turn::Check => match check(&store, &dir, asked) {
                    Ok(found) => {
                        last_trouble.clear();
                        if asked && !found {
                            store.log("обновления: выпуска новее нашей сборки на GitHub нет");
                        }
                    }
                    Err(Failure { text: reason, retry }) => {
                        let again = if retry {
                            next = RETRY_PERIOD;
                            format!("; следующая попытка через {} мин", RETRY_PERIOD.as_secs() / 60)
                        } else {
                            String::new()
                        };
                        remember(&format!("не вышло: {reason}{again}"));
                        if asked || reason != last_trouble {
                            store.log(&format!("обновления: {reason}{again}"));
                            last_trouble = reason;
                        }
                    }
                },
            }
            asked = nap(next);
        }
    });
    if let Err(e) = spawned {
        // Без обновлений программа работает как работала.
        eprintln!("поток обновлений не завёлся: {e}");
    }
}

/// Новее ли сборка нашей.
fn newer(build: u64) -> bool {
    build > BUILD
}

/// Одна проверка: есть ли выпуск новее, и если есть — поставить. Правда —
/// нашёлся и установщик запущен. `asked` — проверку попросил человек: ему
/// ставится и сборка, которая однажды уже не встала.
fn check(store: &Store, dir: &Path, asked: bool) -> Result<bool, Failure> {
    let deadline = Instant::now() + CHECK_LIMIT;
    let say = |text: String| store.log(&text);
    let manifest = fetch(MANIFEST, MANIFEST_LIMIT, deadline, &say)?;
    let signature = fetch(SIGNATURE, SIGNATURE_LIMIT, deadline, &say)?;
    if !verify(&manifest, &signature, MODULUS) {
        return Err("подпись выпуска не сходится — он не от автора программы, не ставлю".to_owned().into());
    }
    let release = Manifest::parse(&manifest)?;
    if !newer(release.build) {
        remember("выпуска новее нашей сборки нет");
        return Ok(false);
    }
    if failed_build(store) == Some(release.build) {
        if !asked {
            // Сказано один раз при старте службы; каждые шесть часов
            // повторять незачем.
            remember(&format!(
                "есть сборка {}, но однажды она уже не встала — сама не ставится, только по просьбе",
                release.build
            ));
            return Ok(false);
        }
        store.log(&format!(
            "обновления: сборка {} однажды уже не встала, но проверку попросили — ставлю снова",
            release.build
        ));
    }
    store.log(&format!(
        "обновления: есть сборка {} (версия {}), у нас {BUILD} — скачиваю",
        release.build, release.version
    ));
    let setup = fetch(SETUP, SETUP_LIMIT, deadline, &say)?;
    if setup.len() != release.size || sha256(&setup) != Some(release.sha256) {
        return Err("скачанный установщик не тот, что описан в выпуске, — не ставлю".to_owned().into());
    }
    let folder = dir.join("update");
    std::fs::create_dir_all(&folder).map_err(|e| format!("папка обновления не создалась: {e}"))?;
    let path = folder.join(format!("vpnsplit-setup-{}.exe", release.build));
    std::fs::write(&path, &setup).map_err(|e| format!("установщик не записался: {e}"))?;
    // Перечитываем то, что легло на диск: запускается оно, а не то, что
    // было в памяти.
    let written = std::fs::read(&path).map_err(|e| format!("установщик не перечитался: {e}"))?;
    if sha256(&written) != Some(release.sha256) {
        return Err("установщик на диске не совпал со скачанным — не ставлю".to_owned().into());
    }
    // Отметка — до запуска: если установка откатится, вернувшаяся служба
    // должна об этом знать. Не записалась — не ставим вовсе: без неё
    // неудачная установка повторялась бы без конца.
    store
        .save_text(TRIED, &format!("{}\n", release.build))
        .map_err(|e| format!("отметка о попытке обновления не записалась ({e}) — не ставлю"))?;
    store.log(&format!(
        "обновления: сборка {} проверена, запускаю установщик; служба сейчас остановится и \
         вернётся новой",
        release.build
    ));
    std::process::Command::new(&path)
        .arg("/quiet")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| {
            // Установщик даже не запустился — служба не останавливалась, и
            // через шесть часов эту сборку можно попробовать снова.
            let _ = store.remove(TRIED);
            format!("установщик не запустился: {e}")
        })?;
    remember(&format!("сборка {} проверена и ставится", release.build));
    Ok(true)
}

/// `vpnsplit-svc update …` — посмотреть и проверить без службы.
pub fn command(first: Option<&String>, second: Option<&String>, third: Option<&String>) -> Result<(), String> {
    match (first.map(String::as_str), second, third) {
        (None, ..) => {
            println!("{}", describe(&data_dir()));
            Ok(())
        }
        // Проверка подписи выпуска тем же кодом, каким её проверит служба.
        (Some("verify"), Some(manifest), Some(signature)) => {
            let data = std::fs::read(manifest).map_err(|e| format!("{manifest}: {e}"))?;
            let signed = std::fs::read(signature).map_err(|e| format!("{signature}: {e}"))?;
            if MODULUS.is_empty() {
                return Err("ключ выпусков в программу не вшит".to_owned());
            }
            if !verify(&data, &signed, MODULUS) {
                return Err("подпись НЕ сходится".to_owned());
            }
            let release = Manifest::parse(&data)?;
            println!("подпись сходится: сборка {}, версия {}, установщик {} байт", release.build, release.version, release.size);
            if let Some(setup) = Path::new(manifest).parent().map(|dir| dir.join(SETUP)).filter(|p| p.is_file()) {
                let bytes = std::fs::read(&setup).map_err(|e| format!("{}: {e}", setup.display()))?;
                if bytes.len() == release.size && sha256(&bytes) == Some(release.sha256) {
                    println!("установщик рядом — тот самый");
                } else {
                    return Err("установщик рядом НЕ тот, что описан".to_owned());
                }
            }
            Ok(())
        }
        // Спросить GitHub прямо сейчас, ничего не ставя.
        (Some("look"), ..) => {
            let deadline = Instant::now() + CHECK_LIMIT;
            let say = |text: String| println!("{text}");
            let manifest = fetch(MANIFEST, MANIFEST_LIMIT, deadline, &say).map_err(|f| f.text)?;
            let signature = fetch(SIGNATURE, SIGNATURE_LIMIT, deadline, &say).map_err(|f| f.text)?;
            let good = !MODULUS.is_empty() && verify(&manifest, &signature, MODULUS);
            let release = Manifest::parse(&manifest)?;
            println!(
                "на GitHub сборка {} (версия {}), у нас {BUILD}; подпись {}",
                release.build,
                release.version,
                if good { "сходится" } else { "НЕ сходится" }
            );
            Ok(())
        }
        _ => Err(
            "update | update now | update on | update off | update look | update verify ОПИСАНИЕ ПОДПИСЬ"
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_download_past_its_deadline_is_dropped() {
        let now = Instant::now();
        assert_eq!(overdue(SETUP, now + Duration::from_secs(1), now), None);
        let late = overdue(SETUP, now, now).unwrap();
        assert!(late.starts_with(SETUP) && late.contains("15 мин"), "{late}");
    }

    #[test]
    fn a_download_is_tried_five_times_with_growing_pauses() {
        let pauses: Vec<Option<u64>> = (1..=6).map(|n| retry_pause(n).map(|p| p.as_secs())).collect();
        assert_eq!(pauses, [Some(0), Some(5), Some(15), Some(30), Some(60), None]);
    }

    #[test]
    fn only_a_busy_or_failing_server_is_asked_again() {
        for status in [500, 502, 503, 504, 429, 408, 0] {
            assert!(transient_status(status), "{status}");
        }
        for status in [301, 400, 403, 404, 410] {
            assert!(!transient_status(status), "{status}");
        }
    }

    #[test]
    fn a_build_is_new_unless_the_same_number_was_written_before() {
        assert!(!is_new_build(Some("202612030256"), 202_612_030_256));
        assert!(!is_new_build(Some("202612030256\r\n"), 202_612_030_256));
        assert!(is_new_build(Some("202612021457"), 202_612_030_256));
        assert!(is_new_build(None, 202_612_030_256));
        assert!(is_new_build(Some("мусор"), 202_612_030_256));
    }

    const SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn a_release_is_described_by_four_lines_and_nothing_else() {
        let text = format!("vpnsplit-update 1\nbuild=202611231200\nversion=0.1.0\nsize=2887168\nsha256={SHA}\n");
        let release = Manifest::parse(text.as_bytes()).unwrap();
        assert_eq!(release.build, 202_611_231_200);
        assert_eq!(release.version, "0.1.0");
        assert_eq!(release.size, 2_887_168);
        assert_eq!(release.sha256[..2], [0xe3, 0xb0]);
        // Строки Windows и пустые строки — не помеха.
        assert!(Manifest::parse(text.replace('\n', "\r\n\r\n").as_bytes()).is_ok());
        // А всё остальное — отказ.
        assert!(Manifest::parse(b"vpnsplit-update 2\nbuild=1\n").is_err());
        assert!(Manifest::parse(text.replace("build=202611231200\n", "").as_bytes()).is_err());
        assert!(Manifest::parse(text.replace("build=202611231200", "build=0").as_bytes()).is_err());
        assert!(Manifest::parse(text.replace(SHA, "abcd").as_bytes()).is_err());
        assert!(Manifest::parse(format!("{text}run=calc.exe\n").as_bytes()).is_err());
        assert!(Manifest::parse(&[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn a_build_that_did_not_install_is_remembered_until_ours_catches_up() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-update-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::scratch(dir.clone());
        assert_eq!(failed_build(&store), None, "отметки нет");
        let later = BUILD + 5;
        store.save_text(TRIED, &format!("{later}\n")).unwrap();
        assert_eq!(failed_build(&store), Some(later), "сборка новее нашей — не встала");
        assert!(dir.join(TRIED).is_file());
        // Наша сборка не старее отмеченной — отметка своё отслужила.
        store.save_text(TRIED, &format!("{BUILD}\n")).unwrap();
        assert_eq!(failed_build(&store), None);
        assert!(!dir.join(TRIED).exists());
        store.save_text(TRIED, "не число").unwrap();
        assert_eq!(failed_build(&store), None);
        assert!(!dir.join(TRIED).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_administrator_file_outweighs_everything_and_a_request_outweighs_the_window() {
        // Как было до галочки: по умолчанию ищем, файл администратора
        // запрещает и сроки, и просьбы.
        assert_eq!(turn(false, true, false), Turn::Check);
        assert_eq!(turn(false, true, true), Turn::Check);
        assert_eq!(turn(true, true, false), Turn::Locked);
        assert_eq!(turn(true, true, true), Turn::Locked);
        // Выключено в окне: сама не ищет, по просьбе — проверяет.
        assert_eq!(turn(false, false, false), Turn::Off);
        assert_eq!(turn(false, false, true), Turn::Check);
        assert_eq!(turn(true, false, true), Turn::Locked);
    }

    #[test]
    fn only_a_plain_off_turns_updates_off() {
        assert!(auto_wanted(None), "нет файла — по умолчанию");
        assert!(auto_wanted(Some("on\n")));
        assert!(!auto_wanted(Some("off\n")));
        assert!(!auto_wanted(Some("  off\r\n")));
        assert!(auto_wanted(Some("непонятно")));
        assert!(auto_wanted(Some("")));
    }

    #[test]
    fn the_choice_from_the_window_is_kept_in_the_data_folder() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-update-auto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::scratch(dir.clone());
        let fresh = state(&store);
        assert!(fresh.auto && !fresh.locked, "{fresh:?}");
        set_auto(&store, false, "тест").unwrap();
        assert!(!state(&store).auto);
        assert_eq!(std::fs::read_to_string(dir.join(AUTO)).unwrap(), "off\n");
        // Файл администратора — отдельно от выбора: тот помнится как был.
        std::fs::write(dir.join(OPT_OUT), "").unwrap();
        let locked = state(&store);
        assert!(locked.locked && !locked.auto && !locked.effective(), "{locked:?}");
        set_auto(&store, true, "тест").unwrap();
        let locked = state(&store);
        assert!(locked.locked && locked.auto && !locked.effective(), "{locked:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_hash_is_the_real_sha256() {
        // Известные значения: пустая строка и «abc».
        let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(sha256(b"").unwrap()), SHA);
        assert_eq!(
            hex(sha256(b"abc").unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(unhex("00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex("abc"), None);
    }

    #[test]
    fn a_signature_that_is_not_ours_is_never_accepted() {
        // Настоящую подпись проверяет `update verify` на настоящем выпуске;
        // здесь — что всё, кроме неё, отвергается.
        let key = "c3".repeat(384);
        assert!(!verify(b"data", &[0u8; 384], &key));
        assert!(!verify(b"data", &[0u8; 10], &key), "подпись не той длины");
        assert!(!verify(b"data", &[0u8; 128], &"c3".repeat(128)), "ключ слишком короткий");
        assert!(!verify(b"data", &[0u8; 384], ""), "ключа нет");
        assert!(!verify(b"data", &[0u8; 384], "это не ключ"));
    }
}
