//! Свои подключения: служба сама держит туннели OpenVPN.
//!
//! До 22.11.2026 туннель был чужой заботой: его поднимал VPN-клиент, а
//! vpnsplit только находил готовый интерфейс. Теперь пользователь выбирает
//! `.ovpn`, и служба запускает по нему `openvpn.exe` сама — при старте
//! Windows, пока подключение кому-то из списка нужно, и заново после
//! обрыва. С 23.11.2026 подключений может быть несколько, у каждого имя, и
//! приложению назначается одно из них: корпоративный VPN — одному,
//! зарубежный — другому.
//!
//! Что здесь важно:
//!
//! - **Конфиг до OpenVPN доходит очищенным** (`vpnsplit_core::ovpn`). Служба
//!   работает под SYSTEM, а конфиг присылает обычный пользователь.
//! - **Сеть машины OpenVPN не трогает.** Маршруты и DNS, которые велит
//!   поставить сервер, не принимаются (`--route-nopull`); вместо них на
//!   туннель ставится один маршрут по умолчанию с огромной метрикой. Он
//!   нужен пути B: пакет с адресом туннеля Windows отправит только туда,
//!   куда с этого интерфейса есть маршрут, — а обычный трафик он к себе не
//!   притягивает. Что сервер велел, служба читает из журнала OpenVPN и
//!   применяет сама и только к приложениям этого подключения (`lanes`).
//! - **У каждого подключения свой адаптер**, и назначает его служба
//!   (`--dev-node`): иначе не узнать, какой туннель чей.
//! - **Чужой туннель не перебиваем.** Пока туннель OpenVPN держит другая
//!   программа, свои подключения не начинаются: с тем же сертификатом они
//!   выбивали бы друг друга по очереди, а узнать, тот ли это сервер, нечем.
//! - **OpenVPN не переживает службу.** Он запущен в задании, которое
//!   закрывается вместе с нашим процессом: упавшая служба не оставит
//!   после себя туннель, о котором вернувшаяся ничего не знает.
//!
//! - **Живой ли туннель, проверяется делом** (`Vpns::watch_tunnels`): раз в
//!   полминуты через него уходит крошечный запрос имени. 11.12.2026 туннель
//!   три часа держал адрес и пинги сервера, а данных не пропускал: OpenVPN
//!   обрыва не видел, служба — тоже. Теперь три проверки подряд без ответа
//!   — и подключение перезапускается само.
//!
//! Поток подключения спит, пока его не разбудят — смена сети, правка
//! списка, новый конфиг, конец процесса OpenVPN или сторож туннеля. Часы у
//! него идут только перед повтором после неудачи и пока туннель чужой. Сам
//! сторож — один поток на все подключения, и опрашивает он только поднятые
//! туннели.

use crate::lanes;
use crate::store::Store;
use std::collections::HashMap;
use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use vpnsplit_core::{ovpn, Policy, Routing, VpnAction, VpnState};
use vpnsplit_net::{iface, routes};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForSingleObject};

/// Список подключений: номера и имена. Сами конфиги лежат рядом, по файлу
/// на подключение, и читать их могут только SYSTEM и администраторы.
const INDEX_FILE: &str = "vpns.json";

/// Конфиг и пароль ключа единственного подключения, как их хранила первая
/// версия. Найденные, они становятся подключением «VPN».
const OLD_CONFIG: &str = "vpn.ovpn";
const OLD_PASS: &str = "vpn.pass";

/// Файлы холостого запуска, которым проверяется новый конфиг. Живут
/// секунды и убираются при любом исходе.
const PROBE_CONFIG: &str = "verify.ovpn";
const PROBE_PASS: &str = "verify.pass";
const PROBE_AUTH: &str = "verify.auth";
const PROBE_LOG: &str = "verify.log";

/// Сколько ждать от холостого запуска ответа. Ключ OpenVPN читает в первые
/// доли секунды; не вышел за это время и не сказал ничего — значит, принял.
const PROBE_PATIENCE: Duration = Duration::from_secs(4);
const PROBE_STEP: Duration = Duration::from_millis(100);

/// Строки журнала, после которых ясно: ключ прочитан, OpenVPN перешёл к
/// связи с сервером.
const PROBE_PASSED: [&str; 2] = ["link remote:", "Attempting to establish TCP connection"];

/// Так OpenVPN говорит о неверном пароле ключа.
const WRONG_PASSWORD: &str = "private key password verification failed";

/// А так — что сервер не принял логин и пароль.
const WRONG_LOGIN: &str = "AUTH_FAILED";

/// Что говорим мы, когда пароль перестал подходить уже после того, как
/// конфиг был принят.
const BAD_PASSWORD: &str = "пароль ключа не подходит — выбери конфиг заново и введи верный";

/// Логин проверить заранее нечем: его знает только сервер. Повторять с
/// теми же словами нельзя — за несколько неверных попыток учётную запись
/// на сервере могут закрыть.
const BAD_LOGIN: &str = "сервер не принял логин и пароль — выбери конфиг заново и введи верные; \
                         повторять с прежними служба не будет";

/// Сервер не принял вход подключения с одноразовым кодом. Что именно не
/// подошло, он не говорит.
const BAD_CODE: &str = "сервер не принял логин, пароль или одноразовый код";

/// Сколько живёт файл с одноразовым кодом. OpenVPN читает его при запуске,
/// до связи с сервером; дольше коду лежать на диске незачем.
const ONCE_LIFE: Duration = Duration::from_secs(20);

/// Метрика маршрута по умолчанию на туннеле. Маршрут должен быть, но
/// выигрывать у домашнего не должен никогда.
const ROUTE_METRIC: u32 = 5000;

/// Сколько ждать, пока OpenVPN выйдет сам, прежде чем гасить его силой.
const GRACE: Duration = Duration::from_secs(5);
const KILL_WAIT: Duration = Duration::from_secs(3);

/// Проработал столько — прежние неудачи забыты.
const STABLE: Duration = Duration::from_secs(60);

/// Паузы перед повтором, секунды; последняя повторяется.
const PAUSES: [u64; 5] = [2, 5, 15, 30, 60];

/// Самая долгая пауза OpenVPN между попытками подключиться
/// (`--connect-retry`).
const RETRY_MOST: Duration = Duration::from_secs(10);

/// Сколько молчания сервера OpenVPN считает обрывом (`--ping-restart`).
const SILENCE: Duration = Duration::from_secs(30);

/// Как часто проверять поднятый туннель запросом через него.
///
/// `ping-restart` здесь не помощник. 11.12.2026 туннель с 14:55 до 18:16
/// не пропускал ни имён, ни соединений, а пинги сервера до OpenVPN доходили
/// — и он три часа считал подключение живым. Перезапуск лечил (в 14:50 и в
/// 18:16), но делать его было некому.
const PROBE_EVERY: Duration = Duration::from_secs(30);

/// После неудачной проверки следующая — так скоро: мёртвый туннель надо
/// узнать за десятки секунд, а не за полторы минуты.
const PROBE_RETRY: Duration = Duration::from_secs(5);

/// Сколько ждать ответа на проверку. Сервер имён через туннель отвечает за
/// десятки миллисекунд; три секунды — с запасом на нагруженный VPN.
const PROBE_WAIT: Duration = Duration::from_secs(3);

/// Столько проверок без ответа подряд — туннель мёртв. Одна потерянная
/// дейтаграмма или занятый сервер имён перезапуска не стоят.
const PROBE_FAILS: u32 = 3;

/// Пауза после перезапуска сторожем, прежде чем он перезапустит снова, —
/// по ступеням, последняя повторяется. Если сервер сломан всерьёз,
/// перезапуски по кругу только мешали бы. Первый же ответ сбрасывает
/// ступени.
const WATCH_GAPS: [Duration; 3] =
    [Duration::from_secs(2 * 60), Duration::from_secs(5 * 60), Duration::from_secs(15 * 60)];

/// Сколько записей «OpenVPN переподключается сам» держать до того, как
/// сторож скажет о них в журнал. Больше — повторы одного и того же.
const RESTART_NOTES: usize = 4;

/// Вернувшаяся сеть перезапускает OpenVPN, только если тот проработал хотя
/// бы столько: только что запущенный и так пробует по новой сети.
const KICK_AFTER: Duration = Duration::from_secs(5);

/// И не чаще, чем раз в столько: роутер, пока загружается, дёргает сеть
/// несколько раз подряд, а каждый перезапуск обрывает начатую попытку.
const KICK_GAP: Duration = Duration::from_secs(15);

/// Адрес, путь к которому показывает, как машина ходит в интернет. Пакетов
/// туда не шлётся — у системы только спрашивается маршрут. Сеть для
/// документации (TEST-NET-3): за ней никого нет, но маршрут к ней — тот же,
/// что ко всему интернету.
const ANY_OUTSIDE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

/// Пока туннель держит другая программа, о его падении нам скажет смена
/// сети. Это страховка на случай, если не скажет.
const FOREIGN_RECHECK: Duration = Duration::from_secs(30);

/// Длиннее имя подключения в окне не поместится.
const NAME_LIMIT: usize = 40;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Сколько ждать tapctl.exe. Установка адаптера — это секунды, на
/// медленной машине с антивирусом — десятки; дольше — зависла.
const TAPCTL_LIMIT: Duration = Duration::from_secs(60);
/// Как часто, ожидая служебную программу, смотреть, не пора ли бросить.
const TOOL_STEP: Duration = Duration::from_millis(100);
/// Сколько байт сказанного программой в stderr держать: нужна последняя
/// строка с причиной, а не всё, что она напишет.
const TOOL_SAID_LIMIT: u64 = 64 * 1024;
/// Сколько ждать конца программы, которую уже гасим. Программа, застрявшая
/// в ядре (в установке драйвера), может не умереть и от `kill` — тогда её
/// бросаем, а не держим поток присмотра.
const TOOL_KILL_PATIENCE_MS: u32 = 5_000;
/// Сколько после выхода программы дочитывать её stderr. Если пишущий конец
/// унёс потомок вне задания, конца чтения не будет вовсе.
const TOOL_TALE_PATIENCE: Duration = Duration::from_secs(2);

/// Что сейчас с подключением.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Phase {
    /// Подключаться незачем.
    Idle,
    /// Туннель OpenVPN уже держит другая программа — вот этот.
    Foreign(String),
    /// OpenVPN запущен. Поднят ли туннель, видно не отсюда, а по сети.
    Running,
    /// Не вышло; ждём повтора.
    Waiting { why: String, until: Instant },
    /// Не выйдет, пока что-то не изменится: нет OpenVPN, не тот пароль.
    Unable(String),
    /// Сервер ждёт одноразовый код, а его может дать только человек.
    /// Внутри — чем кончилась прошлая попытка, если она была.
    NeedsCode(Option<String>),
    /// Отключено человеком. Поток такого состояния не ставит — оно
    /// показывается поверх любого другого, пока подключение выключено.
    Off,
}

struct Inner {
    /// Сервер из конфига.
    remote: String,
    /// Ключ под паролем: OpenVPN надо дать файл с ним.
    askpass: bool,
    /// Сервер спрашивает логин и пароль: файл с ними.
    auth: bool,
    /// К паролю сервер ждёт одноразовый код — при каждом подключении новый.
    by_code: bool,
    /// Код приписывается к паролю как есть, а не в обёртке `SCRV1`.
    concat: bool,
    /// Код, который дал человек и который ещё не израсходован.
    code: Option<String>,
    /// Отключено человеком: не подключаться, пока он же не включит.
    off: bool,
    /// Растёт с каждой сменой конфига: запущенный по прежнему — перезапустить.
    serial: u64,
    /// Подключение нужно кому-то из списка.
    wanted: bool,
    leaving: bool,
    /// Разбудили, пока не спал, — не засыпать.
    poked: bool,
    phase: Phase,
}

/// Общее для всех подключений: кто какой адаптер занял и кому сообщать о
/// переменах.
pub struct Hub {
    store: Store,
    claimed: Mutex<HashMap<u32, String>>,
    listener: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// Холостой запуск — по одному: файлы у него одни на всех.
    probing: Mutex<()>,
}

/// Адаптер, на котором OpenVPN умеет поднимать туннель без ускорителя.
fn is_tap(adapter: &iface::Adapter) -> bool {
    adapter.description.to_lowercase().contains("tap-windows adapter")
}

impl Hub {
    fn changed(&self) {
        if let Some(listener) = self.listener.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            listener();
        }
    }

    fn claimed(&self) -> MutexGuard<'_, HashMap<u32, String>> {
        self.claimed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Адаптер для подключения: свободный, а если таких нет — новый.
    ///
    /// Свободный — значит не поднятый и не занятый другим нашим
    /// подключением. Поднятый чужой адаптер трогать нельзя: по нему идёт
    /// чья-то работа.
    ///
    /// `stop` — подключение уходит: заводить адаптер больше незачем.
    fn claim(&self, id: u32, stop: &dyn Fn() -> bool) -> Result<String, String> {
        let mut created = false;
        loop {
            {
                let mut claimed = self.claimed();
                if let Some(name) = claimed.get(&id) {
                    return Ok(name.clone());
                }
                let adapters = iface::list()?;
                let free = adapters
                    .iter()
                    .find(|a| is_tap(a) && !a.up && !claimed.values().any(|taken| *taken == a.name));
                if let Some(adapter) = free {
                    claimed.insert(id, adapter.name.clone());
                    return Ok(adapter.name.clone());
                }
            }
            if created {
                return Err("нет свободного адаптера OpenVPN (TAP-Windows), и новый не появился".to_owned());
            }
            // Новый адаптер заводится без замка: это секунды, а про занятые
            // адаптеры спрашивают на каждый запрос состояния.
            create_adapter(&self.store, id, stop)?;
            created = true;
        }
    }

    fn release(&self, id: u32) {
        self.claimed().remove(&id);
    }

    fn adapter_of(&self, id: u32) -> Option<String> {
        self.claimed().get(&id).cloned()
    }

    /// Туннель OpenVPN, который держим не мы: поднятый адаптер TAP с
    /// адресом, не занятый ни одним нашим подключением.
    pub fn foreign(&self) -> Option<String> {
        let claimed = self.claimed();
        iface::list()
            .ok()?
            .into_iter()
            .find(|a| is_tap(a) && a.usable() && !claimed.values().any(|taken| *taken == a.name))
            .map(|a| a.name)
    }
}

/// Заводит ещё один адаптер TAP — программой из состава OpenVPN.
///
/// Зовётся из потока присмотра, а его дожидается остановка службы. Поэтому
/// tapctl ждём не дольше `TAPCTL_LIMIT` и бросаем сразу, как только
/// подключение уходит (`stop`): зависшая установка драйвера иначе держала
/// бы остановку службы вечно.
fn create_adapter(store: &Store, id: u32, stop: &dyn Fn() -> bool) -> Result<(), String> {
    let Some(tool) = find_openvpn().map(|exe| exe.with_file_name("tapctl.exe")).filter(|p| p.is_file())
    else {
        return Err("свободных адаптеров OpenVPN нет, а завести новый нечем (нет tapctl.exe)".to_owned());
    };
    let name = format!("vpnsplit TAP {id}");
    let args = ["create", "--hwid", "root\\tap0901", "--name", &name];
    let (success, said) = run_tool(&tool, &args, TAPCTL_LIMIT, stop)
        .map_err(|e| format!("новый адаптер OpenVPN не создан: tapctl.exe {e}"))?;
    if !success {
        return Err(format!(
            "новый адаптер OpenVPN не создан: {}",
            said.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or("tapctl причину не назвал").trim()
        ));
    }
    store.log(&format!("свои подключения: свободных адаптеров не было — заведён «{name}»"));
    Ok(())
}

/// Запускает служебную программу без окна, в задании «умереть вместе с
/// нами», и ждёт её не дольше `limit`. `stop` спрашивается по ходу
/// ожидания: правда — бросить, не дожидаясь срока. Брошенная программа
/// гасится вместе со всем, что успела запустить.
///
/// Ответ — закончилась ли она успешно и что сказала в stderr (не больше
/// `TOOL_SAID_LIMIT` байт); ошибка — не запустилась, не уложилась в срок
/// или брошена.
fn run_tool(tool: &Path, args: &[&str], limit: Duration, stop: &dyn Fn() -> bool) -> Result<(bool, String), String> {
    let job = dying_job()?;
    let mut child = std::process::Command::new(tool)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("не запустился: {e}"))?;
    // Не вошла в задание (успела выйти или нет прав) — не беда: срок и
    // `kill` ниже действуют и без него. Задание лишь гасит её потомков и не
    // даёт ей пережить службу. Потомки вне задания могут унести с собой
    // stderr — поэтому и его дочитываем со сроком.
    unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle() as HANDLE) };
    // stderr читается отдельно и сразу: программа, которой некуда писать,
    // встала бы на записи и не вышла бы никогда.
    let reader = child.stderr.take().and_then(|stderr| {
        std::thread::Builder::new()
            .name("tool-stderr".into())
            .spawn(move || {
                let mut said = Vec::new();
                let _ = std::io::Read::read_to_end(&mut std::io::Read::take(stderr, TOOL_SAID_LIMIT), &mut said);
                said
            })
            .ok()
    });
    let deadline = Instant::now() + limit;
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status.success()),
            Ok(None) => {}
            Err(e) => break Err(format!("не дождались: {e}")),
        }
        if stop() {
            break Err("брошен: подключение уходит".to_owned());
        }
        if Instant::now() >= deadline {
            break Err(format!("не закончил за {} с — прерван", limit.as_secs()));
        }
        std::thread::sleep(TOOL_STEP);
    };
    // Всё, что осталось в задании, — прочь: и брошенная программа, и то, что
    // она могла запустить. После этого stderr закроется, и чтение кончится.
    unsafe { TerminateJobObject(job.0, 1) };
    if let Err(why) = outcome {
        let _ = child.kill();
        // Не `child.wait()`: застрявшая в ядре программа не выходит и после
        // `kill`, а этот поток ждёт остановка службы. Хэндл процесса
        // закроется вместе с `child` в любом случае.
        let ended =
            unsafe { WaitForSingleObject(child.as_raw_handle() as HANDLE, TOOL_KILL_PATIENCE_MS) } == WAIT_OBJECT_0;
        // Брошенную программу не дослушиваем: поток чтения кончится сам,
        // когда закроется последний пишущий конец.
        return Err(if ended { why } else { format!("{why}; не вышел и после принудительного завершения — оставлен") });
    }
    let said = reader.and_then(|reader| hear_out(reader, TOOL_TALE_PATIENCE)).unwrap_or_default();
    outcome.map(|success| (success, String::from_utf8_lossy(&said).into_owned()))
}

/// Дожидается потока чтения stderr не дольше `patience`. Не дождались —
/// `None`: поток оставляем, он кончится, когда закроется пишущий конец.
fn hear_out(reader: std::thread::JoinHandle<Vec<u8>>, patience: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + patience;
    while !reader.is_finished() {
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    reader.join().ok()
}

/// Имена файлов одного подключения в каталоге данных.
#[derive(Clone)]
struct Files {
    config: String,
    pass: String,
    auth: String,
    /// Логин и пароль с одноразовым кодом — на одно подключение.
    once: String,
    /// Пустой файл-пометка «отключено человеком»: служба должна помнить
    /// это и после перезапуска.
    off: String,
    log: String,
    /// Журнал прошлого запуска OpenVPN. Новый запуск начинает журнал
    /// заново, и раньше причина сбоя стиралась первым же перезапуском.
    prev_log: String,
}

impl Files {
    fn of(id: u32) -> Files {
        Files {
            config: format!("vpn-{id}.ovpn"),
            pass: format!("vpn-{id}.pass"),
            auth: format!("vpn-{id}.auth"),
            once: format!("vpn-{id}.once"),
            off: format!("vpn-{id}.off"),
            log: format!("openvpn-{id}.log"),
            prev_log: format!("openvpn-{id}.prev.log"),
        }
    }

    /// Все файлы подключения — чтобы убрать их разом.
    fn all(&self) -> [&String; 7] {
        [&self.config, &self.pass, &self.auth, &self.once, &self.off, &self.log, &self.prev_log]
    }
}

/// Одно подключение и поток, который за ним присматривает.
pub struct Vpn {
    id: u32,
    name: String,
    files: Files,
    store: Store,
    hub: Arc<Hub>,
    inner: Mutex<Inner>,
    woken: Condvar,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Журнал работающего OpenVPN глазами службы (`pushed`). Замок
    /// последний: под ним в журнал службы не пишется и других не берётся.
    log: Mutex<LogWatch>,
    /// Что сторож туннеля знает о нём (`Watch`). Замок последний и
    /// короткий: под ним ни сети, ни журнала.
    watch: Mutex<Watch>,
}

/// Сторож одного туннеля: как прошли проверки и когда можно перезапускать.
#[derive(Default, Debug)]
struct Watch {
    /// Проверок без ответа подряд.
    fails: u32,
    /// Когда проверять. `None` — туннель только что поднялся (или не
    /// поднят): первая проверка через `PROBE_RETRY`.
    next: Option<Instant>,
    /// Ступень паузы `WATCH_GAPS` для следующего перезапуска.
    step: usize,
    /// Раньше этого сторож не перезапускает снова.
    hold: Option<Instant>,
    /// Перезапускали, а ответа после этого ещё не было: первый ответ
    /// стоит строки в журнале — видно, что перезапуск помог.
    healing: bool,
    /// Пора перезапустить — сказано потоку присмотра.
    due: bool,
}

/// Что сторож решил по итогу проверки.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    /// Ответ есть.
    Alive,
    /// Ответ есть после перезапуска сторожем — помог.
    Healed,
    /// Ответа нет, но решать ещё рано или перезапускать пока нельзя.
    Silent,
    /// Перезапустить; следующий перезапуск — не раньше чем через столько.
    Restart { fails: u32, hold: Duration },
}

impl Watch {
    /// Учесть итог проверки, сделанной в `now`.
    fn after(&mut self, answered: bool, now: Instant) -> Verdict {
        if answered {
            self.fails = 0;
            self.step = 0;
            self.hold = None;
            self.next = Some(now + PROBE_EVERY);
            return if std::mem::take(&mut self.healing) { Verdict::Healed } else { Verdict::Alive };
        }
        self.fails += 1;
        self.next = Some(now + PROBE_RETRY);
        let allowed = self.hold.is_none_or(|hold| now >= hold);
        if self.fails < PROBE_FAILS || !allowed {
            return Verdict::Silent;
        }
        let fails = std::mem::take(&mut self.fails);
        let hold = WATCH_GAPS[self.step.min(WATCH_GAPS.len() - 1)];
        self.step += 1;
        self.hold = Some(now + hold);
        self.healing = true;
        self.due = true;
        // Новый туннель поднимется не сразу: проверять его — как только что
        // поднятый.
        self.next = None;
        Verdict::Restart { fails, hold }
    }

    /// Туннель не поднят: проверять нечего. Ступени и пауза помнятся —
    /// туннель, падающий и встающий по кругу, не должен сбрасывать паузу.
    fn idle(&mut self) {
        self.fails = 0;
        self.next = None;
    }
}

/// Журнал работающего OpenVPN, разобранный до `offset`.
///
/// Раньше `pushed` читал файл целиком на каждый вопрос (каждое событие
/// сети, каждый GetStatus), а файл рос, пока жив OpenVPN: за недели работы —
/// мегабайты на каждый вопрос. Теперь дочитывается только новое, а разбор
/// указаний сервера копится (`lanes::PushScan`).
#[derive(Default)]
struct LogWatch {
    /// Свой хэндл журнала, открытый на запись: через него журнал обрезается,
    /// когда вырос сверх `LOG_LIMIT`. Есть, пока OpenVPN работает.
    file: Option<std::fs::File>,
    /// До какого места журнал разобран (после последнего целого перевода
    /// строки).
    offset: u64,
    scan: lanes::PushScan,
    /// Прошлая строка по делу: причину своего перезапуска OpenVPN пишет
    /// строкой выше («Inactivity timeout», «TLS Error»).
    prev: String,
    /// OpenVPN переподключался сам (`restart_note`), а сторож ещё не
    /// сказал об этом в журнал службы. Не больше `RESTART_NOTES`.
    restarts: Vec<String>,
}

/// Хэндл Windows, который закроется сам.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Запущенный OpenVPN. Живёт только в потоке присмотра.
struct Running {
    /// Событие, по которому OpenVPN выходит сам: снимает маршруты и
    /// прощается с сервером.
    exit: Handle,
    /// Задание «умереть вместе с нами». Закрытие хэндла гасит всё, что в
    /// нём осталось.
    job: Handle,
    /// Код завершения придёт сюда.
    done: Receiver<i32>,
    since: Instant,
}

enum Failure {
    /// Повторять бессмысленно, пока что-то не изменится.
    Unable(String),
    Failed(String),
}

/// Пароль ключа и логин с паролем — то, что идёт к конфигу отдельно.
#[derive(Clone, Copy, Default)]
pub struct Secrets<'a> {
    pub key_password: Option<&'a str>,
    pub login: Option<(&'a str, &'a str)>,
}

impl Vpn {
    /// Подключение по уже лежащему на диске конфигу. `None` — конфиг не
    /// годится или к нему не хватает пароля; причина — в журнале.
    fn load(store: &Store, hub: &Arc<Hub>, id: u32, name: &str) -> Option<Arc<Vpn>> {
        let files = Files::of(id);
        let dismissed = |why: &str| {
            store.log(&format!("подключение «{name}»: {why} — не используется; выбери конфиг заново"));
            // Из списка оно уходит — значит, и его файлы: иначе пароль ключа
            // и логин лежали бы на диске бессрочно, а подключение, которому
            // потом достанется этот номер, унаследовало бы чужую пометку
            // «отключено человеком».
            for file in files.all() {
                if let Err(e) = store.remove(file) {
                    store.log(&format!("файл {file} отброшенного подключения не убран: {e}"));
                }
            }
            None
        };
        let Some(text) = store.load_text(&files.config) else {
            if store.dir().join(&files.config).exists() {
                // Файл есть, но не прочитался (о причине — строка в журнале):
                // это не повод стирать конфиг с паролями.
                store.log(&format!(
                    "подключение «{name}»: конфиг не прочитался — не используется; файлы {} оставлены \
                     на месте",
                    files.config
                ));
                return None;
            }
            return dismissed("конфига на диске нет");
        };
        let config = match ovpn::sanitize(&text) {
            Ok(config) => config,
            Err(e) => return dismissed(&format!("сохранённый конфиг не годится ({e})")),
        };
        if config.needs_password && !store.dir().join(&files.pass).is_file() {
            return dismissed("ключ закрыт паролем, а пароля рядом нет");
        }
        if config.needs_login && !store.dir().join(&files.auth).is_file() {
            return dismissed("сервер спрашивает логин и пароль, а их рядом нет");
        }
        // Правила разбора могли стать строже с прошлого запуска: на диске
        // должно лежать то, что прошло бы их сегодня.
        if config.text != text {
            if let Err(e) = store.save_secret(&files.config, &config.text) {
                // Сбой записи разовый (место, антивирус держит файл) — не
                // повод стирать годный конфиг с паролями. Но и запускать
                // нельзя: OpenVPN читает файл с диска, а там ещё текст,
                // не прошедший нынешних правил.
                store.log(&format!(
                    "подключение «{name}»: сохранённый конфиг не удалось переписать ({e}) — не \
                     используется; файлы {} оставлены на месте",
                    files.config
                ));
                return None;
            }
        }
        store.log(&format!("подключение «{name}»: конфиг есть, сервер {}", config.remote));
        let vpn = Vpn::new(store, hub, id, name, &config);
        vpn.lock().off = store.dir().join(&files.off).is_file();
        Some(vpn)
    }

    fn new(store: &Store, hub: &Arc<Hub>, id: u32, name: &str, config: &ovpn::Config) -> Arc<Vpn> {
        Arc::new(Vpn {
            id,
            name: name.to_owned(),
            files: Files::of(id),
            store: store.clone(),
            hub: hub.clone(),
            inner: Mutex::new(Inner {
                remote: config.remote.clone(),
                askpass: config.needs_password,
                auth: config.needs_login,
                by_code: config.needs_code,
                concat: config.code_concat,
                code: None,
                off: false,
                serial: 0,
                wanted: false,
                leaving: false,
                poked: false,
                phase: Phase::Idle,
            }),
            woken: Condvar::new(),
            thread: Mutex::new(None),
            log: Mutex::new(LogWatch::default()),
            watch: Mutex::new(Watch::default()),
        })
    }

    fn watch(&self) -> MutexGuard<'_, Watch> {
        self.watch.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Сторож велел перезапустить — забрать его просьбу.
    fn restart_due(&self) -> bool {
        std::mem::take(&mut self.watch().due)
    }

    /// Один взгляд сторожа на это подключение (`Vpns::watch_tunnels`).
    /// Проверка ждёт ответа до `PROBE_WAIT` — поэтому в своём потоке, а не
    /// в потоке присмотра.
    fn watch_tick(&self, adapters: &[iface::Adapter]) {
        let running = {
            let inner = self.lock();
            matches!(inner.phase, Phase::Running) && !inner.off && !inner.leaving
        };
        let adapter = self.adapter().filter(|_| running);
        // Свежий журнал дочитывается и тут: о том, что OpenVPN
        // переподключался сам, надо сказать, даже если больше никто его не
        // спрашивал.
        let pushed = adapter.as_ref().map(|_| self.pushed());
        let notes = std::mem::take(&mut self.log.lock().unwrap_or_else(|e| e.into_inner()).restarts);
        for note in notes {
            self.say(&note);
        }
        let source = adapter
            .and_then(|name| adapters.iter().find(|a| a.name == name && a.usable()))
            .and_then(|adapter| adapter.ipv4);
        let (Some(source), Some(pushed)) = (source, pushed) else {
            self.watch().idle();
            return;
        };
        let now = Instant::now();
        {
            let mut watch = self.watch();
            match watch.next {
                None => {
                    watch.next = Some(now + PROBE_RETRY);
                    return;
                }
                Some(next) if now < next => return,
                Some(_) => {}
            }
        }
        let servers = probe_servers(&pushed.dns);
        let targets: Vec<std::net::SocketAddrV4> =
            servers.iter().map(|server| std::net::SocketAddrV4::new(*server, 53)).collect();
        let answered = probe_tunnel(source, &targets, PROBE_WAIT);
        let verdict = self.watch().after(answered, Instant::now());
        let asked = servers.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(" и ");
        match verdict {
            Verdict::Alive | Verdict::Silent => {}
            Verdict::Healed => self.say("туннель снова отвечает — перезапуск помог"),
            Verdict::Restart { fails, hold } => {
                self.say(&format!(
                    "туннель не ответил на {fails} проверки подряд (запрос имени к {asked} с адреса \
                     {source}): данные по нему не идут, хотя адрес есть — переподключаю. Если не \
                     поможет, следующий такой перезапуск — не раньше чем через {} мин",
                    hold.as_secs() / 60
                ));
                self.poke();
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn say(&self, what: &str) {
        self.store.log(&format!("подключение «{}»: {what}", self.name));
    }

    /// То, что сказано на просьбу человека из окна: её может слать любой
    /// вошедший и сколько угодно раз, поэтому частота таких строк
    /// ограничена (`Store::log_limited`).
    fn say_limited(&self, topic: &'static str, what: &str) {
        self.store.log_limited(topic, || format!("подключение «{}»: {what}", self.name));
    }

    /// Запускает поток присмотра. Повторный вызов только сообщает, нужно ли
    /// подключение: при старте службы канал работает раньше, чем доходит до
    /// `Vpns::start`, и подключение, заведённое в этот промежуток, могли
    /// запустить оба — с двумя потоками присмотра на один туннель, а первый
    /// поток при этом терялся, и дождаться его на остановке было нельзя.
    /// Подключению, которое уходит, поток не заводится.
    fn start(self: &Arc<Self>, wanted: bool) {
        let mut thread = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        if thread.is_some() {
            drop(thread);
            self.set_wanted(wanted);
            return;
        }
        {
            let mut inner = self.lock();
            if inner.leaving {
                return;
            }
            inner.wanted = wanted;
        }
        let vpn = self.clone();
        match std::thread::Builder::new().name("vpn".into()).spawn(move || vpn.run()) {
            Ok(started) => *thread = Some(started),
            Err(e) => self.say(&format!("поток присмотра не завёлся ({e}) — подключаться некому")),
        }
    }

    /// Разбудить поток: в мире что-то изменилось.
    fn poke(&self) {
        self.lock().poked = true;
        self.woken.notify_all();
    }

    fn set_wanted(&self, wanted: bool) {
        let mut inner = self.lock();
        if inner.wanted == wanted {
            return;
        }
        inner.wanted = wanted;
        inner.poked = true;
        drop(inner);
        self.woken.notify_all();
    }

    /// Одноразовый код от человека: подключаться с ним сейчас.
    fn connect(&self, code: &str) -> Result<(), String> {
        ovpn::check_code(code)?;
        let mut inner = self.lock();
        if !inner.by_code {
            return Err(format!("подключению «{}» одноразовый код не нужен", self.name));
        }
        // Код живёт полминуты: принять его «на потом» значило бы молча
        // его потерять.
        if !inner.wanted {
            return Err(format!(
                "подключение «{}» пока не назначено ни одному приложению из списка — \
                 подключаться не для кого, код не израсходован",
                self.name
            ));
        }
        if matches!(inner.phase, Phase::Running) && !inner.off {
            return Err(format!("подключение «{}» уже подключается или работает", self.name));
        }
        // Код — это и есть «подключить»: отключённое человеком включается.
        if inner.off {
            inner.off = false;
            let _ = self.store.remove(&self.files.off);
        }
        inner.code = Some(code.to_owned());
        inner.poked = true;
        drop(inner);
        self.woken.notify_all();
        Ok(())
    }

    /// Человек отключил подключение или включил обратно. Помнится и после
    /// перезапуска службы: отключённое само не поднимется.
    fn switch(&self, on: bool) -> Result<(), String> {
        let saved = if on {
            self.store.remove(&self.files.off)
        } else {
            self.store.save_secret(&self.files.off, "")
        };
        saved.map_err(|e| format!("не удалось запомнить выбор: {e}"))?;
        let mut inner = self.lock();
        if inner.off == !on {
            return Ok(());
        }
        inner.off = !on;
        if !on {
            inner.code = None;
        }
        inner.poked = true;
        drop(inner);
        self.woken.notify_all();
        self.say_limited("подключение: выбор человека", if on { "включено человеком" } else { "отключено человеком" });
        Ok(())
    }

    /// Сменить логин и пароль, не трогая конфиг. Подключение начинается
    /// заново: прежний отказ сервера к новым словам не относится.
    fn set_login(&self, user: &str, password: &str) -> Result<(), String> {
        ovpn::check_login(user, password)?;
        if !self.lock().auth {
            return Err(format!("подключение «{}» входит без логина и пароля", self.name));
        }
        self.store
            .save_secret(&self.files.auth, &format!("{user}\n{password}\n"))
            .map_err(|e| format!("не удалось сохранить логин и пароль: {e}"))?;
        let mut inner = self.lock();
        inner.code = None;
        inner.serial += 1;
        inner.poked = true;
        drop(inner);
        self.woken.notify_all();
        self.say_limited("подключение: логин", "логин и пароль заменены");
        Ok(())
    }

    /// Сохранить проверенный конфиг и подключаться по нему.
    fn accept(&self, config: &ovpn::Config, secrets: Secrets, checked: bool) -> Result<(), String> {
        let saving = |e| format!("не удалось сохранить конфиг: {e}");
        // Пароли — раньше конфига: конфиг без своего пароля хуже, чем
        // пароль без конфига.
        match secrets.key_password.filter(|_| config.needs_password) {
            Some(password) => {
                self.store.save_secret(&self.files.pass, &format!("{password}\n")).map_err(saving)?
            }
            None => self.store.remove(&self.files.pass).map_err(saving)?,
        }
        match secrets.login.filter(|_| config.needs_login) {
            Some((user, password)) => self
                .store
                .save_secret(&self.files.auth, &format!("{user}\n{password}\n"))
                .map_err(saving)?,
            None => self.store.remove(&self.files.auth).map_err(saving)?,
        }
        self.store.save_secret(&self.files.config, &config.text).map_err(saving)?;
        let mut note = format!("принят конфиг, сервер {}", config.remote);
        if config.needs_password {
            note.push_str(", ключ под паролем");
        }
        if config.needs_login {
            note.push_str(", вход по логину и паролю");
        }
        if config.needs_code {
            note.push_str(", к ним одноразовый код при каждом подключении");
        }
        if config.needs_password || config.needs_login {
            note.push_str(" (сохранены рядом, под теми же правами)");
        }
        note.push_str(if checked {
            "; OpenVPN его принимает"
        } else {
            "; проверить нечем — OpenVPN не установлен"
        });
        if !config.dropped.is_empty() {
            // Директивы, не ключи: показывать можно.
            note.push_str(&format!("; из него не сработает: {}", config.dropped.join("; ")));
        }
        // Конфиг шлёт любой вошедший, и сколько угодно раз.
        self.say_limited("подключение: конфиг", &note);
        let mut inner = self.lock();
        inner.remote = config.remote.clone();
        inner.askpass = config.needs_password;
        inner.auth = config.needs_login;
        inner.by_code = config.needs_code;
        inner.concat = config.code_concat;
        inner.code = None;
        inner.serial += 1;
        inner.poked = true;
        drop(inner);
        self.woken.notify_all();
        Ok(())
    }

    /// Опустить подключение, дождаться потока и убрать файлы.
    fn retire(&self) {
        self.shutdown();
        for name in self.files.all() {
            if let Err(e) = self.store.remove(name) {
                self.say_limited("подключение: забыто", &format!("файл {name} не убран: {e}"));
            }
        }
        // Забыть подключение (и завести его снова) просит любой вошедший:
        // частота строк ограничена, как у `accept`.
        self.say_limited("подключение: забыто", "забыто: конфиг и пароли убраны");
    }

    /// Поднят ли наш туннель: у занятого адаптера есть адрес.
    fn tunnel_up(&self) -> bool {
        let Some(name) = self.hub.adapter_of(self.id) else { return false };
        iface::list().is_ok_and(|adapters| adapters.iter().any(|a| a.name == name && a.usable()))
    }

    /// Адаптер, на котором сейчас работает наш OpenVPN.
    fn adapter(&self) -> Option<String> {
        matches!(self.lock().phase, Phase::Running).then(|| self.hub.adapter_of(self.id)).flatten()
    }

    /// Что сервер назначил подключению — из журнала OpenVPN. Дочитывается
    /// только то, что прибавилось с прошлого раза (`LogWatch`).
    ///
    /// Заодно журнал не даёт расти без предела: вырос сверх `LOG_LIMIT` —
    /// обрезается до нуля. OpenVPN пишет в него с дописыванием в конец
    /// (`spawn`), так что дальше пишет с начала, а разобранное раньше
    /// (указания сервера) остаётся в памяти.
    fn pushed(&self) -> lanes::Pushed {
        let path = self.store.dir().join(&self.files.log);
        let mut cut = None;
        let pushed = {
            let mut watch = self.log.lock().unwrap_or_else(|e| e.into_inner());
            let LogWatch { file, offset, scan, prev, restarts } = &mut *watch;
            let size = read_new(&path, offset, |line| {
                scan.line(line);
                let said = unstamped(line);
                if let Some(note) = restart_note(prev, said) {
                    if restarts.len() < RESTART_NOTES {
                        restarts.push(note);
                    }
                }
                if !said.is_empty() {
                    prev.clear();
                    prev.push_str(said);
                }
            });
            if let (Some(size), Some(file)) = (size, file.as_ref()) {
                if size > LOG_LIMIT {
                    cut = Some(file.set_len(0).map(|()| size));
                    *offset = 0;
                }
            }
            scan.pushed()
        };
        match cut {
            Some(Ok(size)) => self.say(&format!(
                "журнал OpenVPN вырос до {} МБ — обрезан, OpenVPN пишет его заново",
                size / (1024 * 1024)
            )),
            Some(Err(e)) => self.say_limited("подключение: журнал", &format!("журнал OpenVPN не обрезан: {e}")),
            None => {}
        }
        pushed
    }

    fn state(&self, address_of: &dyn Fn(&str) -> Option<Ipv4Addr>) -> VpnState {
        let address = self.adapter().and_then(|adapter| address_of(&adapter));
        let inner = self.lock();
        // «Отключено человеком» видно сразу, не дожидаясь потока.
        let phase = if inner.off { &Phase::Off } else { &inner.phase };
        VpnState {
            name: self.name.clone(),
            line: describe(&inner.remote, inner.wanted, phase, address.is_some(), Instant::now()),
            connected: address.is_some(),
            address,
            by_code: inner.by_code,
            off: inner.off,
            login: inner.auth,
        }
    }

    /// Сказать потоку присмотра, что подключение уходит, не дожидаясь его.
    fn leave(&self) {
        {
            let mut inner = self.lock();
            inner.leaving = true;
            inner.poked = true;
        }
        self.woken.notify_all();
    }

    /// Служба уходит или подключение убирают: опустить и дождаться потока.
    fn shutdown(&self) {
        self.leave();
        let thread = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }

    /// Спать, пока не разбудят или не выйдет время.
    fn wait(&self, patience: Option<Duration>) {
        let deadline = patience.map(|patience| Instant::now() + patience);
        let mut inner = self.lock();
        while !inner.poked {
            match deadline {
                None => inner = self.woken.wait(inner).unwrap_or_else(|e| e.into_inner()),
                Some(deadline) => {
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
                    inner = self.woken.wait_timeout(inner, left).unwrap_or_else(|e| e.into_inner()).0;
                }
            }
        }
        inner.poked = false;
    }

    /// Правда — состояние действительно изменилось.
    fn set_phase(&self, phase: Phase) -> bool {
        {
            let mut inner = self.lock();
            if inner.phase == phase {
                return false;
            }
            inner.phase = phase;
        }
        self.hub.changed();
        true
    }

    /// OpenVPN больше не работает: адаптер свободен.
    fn gone(&self, running: Running, why: Option<&str>) {
        if let Some(why) = why {
            self.stop(running, why);
        }
        // Обрезать больше некого: журнал остаётся как есть до следующего
        // запуска, который начнёт его заново.
        self.log.lock().unwrap_or_else(|e| e.into_inner()).file = None;
        // Одноразовый код своё отслужил, каким бы ни был исход.
        let _ = self.store.remove(&self.files.once);
        self.hub.release(self.id);
    }

    fn run(self: Arc<Self>) {
        let mut child: Option<Running> = None;
        let mut failures = 0u32;
        let mut retry: Option<Instant> = None;
        // До какого времени лежит файл с одноразовым кодом.
        let mut once_until: Option<Instant> = None;
        // Конфиг, с которым пробовать бесполезно, пока его не сменят, — и
        // почему.
        let mut blocked: Option<(u64, &'static str)> = None;
        let mut seen = self.lock().serial;
        // Каким путём машина ходила в интернет при прошлом взгляде и когда
        // OpenVPN в последний раз перезапускали из-за его возвращения.
        let mut home = home_route();
        let mut kicked: Option<Instant> = None;
        loop {
            // Умершего — забрать и сказать, от чего он умер.
            if let Some(code) = child.as_ref().and_then(|running| running.done.try_recv().ok()) {
                let lasted = match child.take() {
                    Some(running) => {
                        let lasted = running.since.elapsed();
                        self.gone(running, None);
                        lasted
                    }
                    None => Duration::ZERO,
                };
                if lasted >= STABLE {
                    failures = 0;
                }
                failures += 1;
                let pause = pause(failures);
                // Только хвост: причина и прощание — в последних строках, а
                // журнал за недели работы бывает мегабайтами.
                let log = read_tail(&self.store.dir().join(&self.files.log), LOG_TAIL);
                // Повторять незачем: те же слова не подойдут и через
                // минуту. Ждём нового конфига.
                let by_code = self.lock().by_code;
                let hopeless = if log.contains(WRONG_PASSWORD) {
                    Some(BAD_PASSWORD)
                } else if log.contains(WRONG_LOGIN) && !by_code {
                    Some(BAD_LOGIN)
                } else {
                    None
                };
                if let Some(why) = hopeless {
                    self.say(why);
                    // Отказ относится к тому конфигу, с которым OpenVPN
                    // запускали (`seen`), а не к нынешнему: конфиг или логин
                    // могли сменить, пока код выхода ещё не забран, — новый
                    // ещё ни разу не пробовали.
                    blocked = Some((seen, why));
                    continue;
                }
                let why = last_words(&log)
                    .unwrap_or_else(|| format!("OpenVPN завершился с кодом {code}"));
                if by_code {
                    // Повторять нечем: код одноразовый, новый даст только
                    // человек. Отказ сервера здесь — не приговор конфигу:
                    // чаще всего это опечатка в коде или код опоздал.
                    let why = if log.contains(WRONG_LOGIN) { BAD_CODE.to_owned() } else { why };
                    self.say(&format!(
                        "OpenVPN вышел через {} с (код {code}): {why}. Для нового подключения \
                         нужен новый одноразовый код",
                        lasted.as_secs()
                    ));
                    retry = None;
                    self.set_phase(Phase::NeedsCode(Some(why)));
                    continue;
                }
                self.say(&format!(
                    "OpenVPN вышел через {} с (код {code}): {why}. Повтор через {} с",
                    lasted.as_secs(),
                    pause.as_secs()
                ));
                let until = Instant::now() + pause;
                retry = Some(until);
                self.set_phase(Phase::Waiting { why, until });
            }

            let (leaving, want, off, serial) = {
                let inner = self.lock();
                (inner.leaving, inner.wanted && !inner.off, inner.off, inner.serial)
            };
            if leaving {
                if let Some(running) = child.take() {
                    self.gone(running, Some("подключение уходит"));
                }
                return;
            }
            if serial != seen {
                // Конфиг другой: прежние неудачи к нему не относятся, а
                // запущенный по старому должен уйти.
                seen = serial;
                failures = 0;
                retry = None;
                if let Some(running) = child.take() {
                    self.gone(running, Some("конфиг сменился"));
                }
            }
            if !want {
                if let Some(running) = child.take() {
                    let why =
                        if off { "отключено человеком" } else { "держать туннель больше не для кого" };
                    self.gone(running, Some(why));
                }
                failures = 0;
                retry = None;
                // Код, которым не успели воспользоваться, уже не годится.
                self.lock().code = None;
                self.set_phase(Phase::Idle);
                self.wait(None);
                continue;
            }
            if let Some((_, why)) = blocked.filter(|(at, _)| *at == serial) {
                // С этим конфигом не подключиться. Разбудит новый.
                self.set_phase(Phase::Unable(why.to_owned()));
                self.wait(None);
                continue;
            }
            // Сеть вернулась (роутер перезагрузился, Wi-Fi переподключился) —
            // ждать паузы незачем ни нашей, ни OpenVPN: тот мог как раз уйти
            // в паузу до десяти секунд или повиснуть на минуту в попытке,
            // начатой, пока сети не было.
            let now_home = home_route();
            let came_back = now_home.is_some() && now_home != home;
            home = now_home;
            if came_back && !self.lock().by_code {
                if retry.take().is_some() {
                    failures = 0;
                    self.say("сеть вернулась — подключаюсь сразу, не дожидаясь паузы");
                }
                let stalled = child.as_ref().is_some_and(|running| running.since.elapsed() >= KICK_AFTER);
                let rested = kicked.is_none_or(|at| at.elapsed() >= KICK_GAP);
                if stalled && rested && !self.tunnel_up() {
                    if let Some(running) = child.take() {
                        // Адаптер остаётся за нами: тот же OpenVPN сейчас же
                        // встанет на него снова. Отпусти мы его, следующий
                        // запуск мог бы застать адаптер ещё поднятым и завести
                        // новый.
                        self.stop(running, "сеть вернулась — переподключаюсь сразу");
                        self.log.lock().unwrap_or_else(|e| e.into_inner()).file = None;
                        kicked = Some(Instant::now());
                        failures = 0;
                        retry = None;
                        continue;
                    }
                }
            }
            // Сторож туннеля: адрес есть, а данные не идут. Перезапуск —
            // как при вернувшейся сети, с тем же адаптером. Причину и паузу
            // сторож уже сказал в журнал.
            if self.restart_due() {
                if let Some(running) = child.take() {
                    self.stop(running, "туннель не отвечает — переподключаюсь");
                    self.log.lock().unwrap_or_else(|e| e.into_inner()).file = None;
                    kicked = Some(Instant::now());
                    failures = 0;
                    retry = None;
                    continue;
                }
            }
            if child.is_some() {
                // Работает. Разбудит либо его конец, либо перемена — а пока
                // лежит файл с одноразовым кодом, ещё и его срок.
                match once_until.and_then(|at| at.checked_duration_since(Instant::now())) {
                    Some(left) => self.wait(Some(left)),
                    None => {
                        if once_until.take().is_some() {
                            let _ = self.store.remove(&self.files.once);
                        }
                        self.wait(None);
                    }
                }
                continue;
            }
            if let Some(at) = retry {
                if let Some(left) = at.checked_duration_since(Instant::now()) {
                    self.wait(Some(left));
                    continue;
                }
                retry = None;
            }
            // Туннель OpenVPN есть, а держим его не мы. Подключение с тем
            // же сертификатом выбило бы его, тот вернулся бы и выбил наше,
            // и так по кругу; а тот ли это сервер, узнать нечем.
            if let Some(foreign) = self.hub.foreign() {
                if self.set_phase(Phase::Foreign(foreign.clone())) {
                    self.say(&format!(
                        "туннель «{foreign}» уже держит другая программа — не начинаю, пока она \
                         не отключится"
                    ));
                }
                self.wait(Some(FOREIGN_RECHECK));
                continue;
            }
            // Подключение по одноразовому коду без кода не начать, а дать
            // его может только человек.
            let (by_code, once) = {
                let mut inner = self.lock();
                (inner.by_code, inner.code.take())
            };
            if by_code && once.is_none() {
                // Чем кончилась прошлая попытка, остаётся на виду.
                let waiting = matches!(self.lock().phase, Phase::NeedsCode(_));
                if !waiting {
                    self.set_phase(Phase::NeedsCode(None));
                }
                self.wait(None);
                continue;
            }
            match self.launch(once.as_deref().filter(|_| by_code)) {
                Ok(running) => {
                    child = Some(running);
                    once_until = by_code.then(|| Instant::now() + ONCE_LIFE);
                    self.set_phase(Phase::Running);
                }
                // Запуск бросили, потому что подключение уходит (например,
                // tapctl прерван): ни строки «повтор через», ни нового круга.
                Err(_) if self.lock().leaving => {
                    self.hub.release(self.id);
                    let _ = self.store.remove(&self.files.once);
                }
                Err(Failure::Failed(why)) if by_code => {
                    self.hub.release(self.id);
                    let _ = self.store.remove(&self.files.once);
                    self.say(&format!(
                        "OpenVPN не запустился — {why}. Для новой попытки нужен новый одноразовый код"
                    ));
                    self.set_phase(Phase::NeedsCode(Some(why)));
                }
                Err(Failure::Unable(why)) => {
                    self.hub.release(self.id);
                    if self.set_phase(Phase::Unable(why.clone())) {
                        self.say(&why);
                    }
                    self.wait(None);
                }
                Err(Failure::Failed(why)) => {
                    self.hub.release(self.id);
                    failures += 1;
                    let pause = pause(failures);
                    self.say(&format!("OpenVPN не запустился — {why}. Повтор через {} с", pause.as_secs()));
                    let until = Instant::now() + pause;
                    retry = Some(until);
                    self.set_phase(Phase::Waiting { why, until });
                }
            }
        }
    }

    /// `once` — одноразовый код, если подключение входит с ним.
    fn launch(self: &Arc<Self>, once: Option<&str>) -> Result<Running, Failure> {
        let Some(exe) = find_openvpn() else {
            return Err(Failure::Unable(
                "OpenVPN не установлен: в Program Files нет OpenVPN\\bin\\openvpn.exe".to_owned(),
            ));
        };
        let failed = |what: &str, e: std::io::Error| Failure::Failed(format!("{what}: {e}"));
        let adapter = self.hub.claim(self.id, &|| self.lock().leaving).map_err(Failure::Failed)?;

        // Имя события — с номером нашего процесса: OpenVPN прежней службы,
        // если он почему-то ещё жив, наше событие не услышит, и наоборот.
        let event_name = format!("vpnsplit-openvpn-exit-{}-{}", std::process::id(), self.id);
        let wide: Vec<u16> = event_name.encode_utf16().chain([0]).collect();
        let exit = Handle(unsafe { CreateEventW(std::ptr::null(), 1, 0, wide.as_ptr()) });
        if exit.0.is_null() {
            return Err(failed("событие остановки не создалось", std::io::Error::last_os_error()));
        }
        // Событие могло остаться поднятым от прошлого запуска, если тот
        // OpenVPN ещё не до конца ушёл.
        unsafe { ResetEvent(exit.0) };

        let dir = self.store.dir();
        let (askpass, auth, concat) = {
            let inner = self.lock();
            (inner.askpass.then(|| dir.join(&self.files.pass)), inner.auth, inner.concat)
        };
        let auth = match (auth, once) {
            (false, _) => None,
            (true, None) => Some(dir.join(&self.files.auth)),
            // С кодом OpenVPN получает свой файл на один раз: логин и
            // пароль, к которому код приложен так, как ждёт сервер.
            (true, Some(code)) => {
                let stored = self.store.load_text(&self.files.auth).unwrap_or_default();
                let mut lines = stored.lines();
                let (Some(user), Some(password)) = (lines.next(), lines.next()) else {
                    return Err(Failure::Unable(
                        "логин и пароль подключения пропали — выбери конфиг заново".to_owned(),
                    ));
                };
                let text = format!("{user}\n{}\n", ovpn::with_code(password, code, concat));
                self.store
                    .save_secret(&self.files.once, &text)
                    .map_err(|e| failed("файл с одноразовым кодом не записался", e))?;
                Some(dir.join(&self.files.once))
            }
        };
        let mut list = arguments(&dir.join(&self.files.config), askpass.as_deref(), auth.as_deref());
        list.extend(live_arguments(&event_name, &adapter));
        let log = dir.join(&self.files.log);
        // Прошлый журнал — в сторону, а не под нож: 11.12.2026 перезапуск
        // стёр журнал сеанса, в котором туннель три часа не пропускал данные,
        // и почему — узнать стало не из чего.
        match std::fs::rename(&log, dir.join(&self.files.prev_log)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => self.say_limited(
                "подключение: журнал",
                &format!("прошлый журнал OpenVPN не отложен в {} ({e}) — начат заново поверх", self.files.prev_log),
            ),
            _ => {}
        }
        let Spawned { mut child, job, log: keeper } = spawn(&exe, list, &log).map_err(Failure::Failed)?;
        let pid = child.id();
        // Журнал начат заново — и разбор его тоже: указания прежнего
        // подключения к новому не относятся. Не сказанное сторожем о прежнем
        // сеансе остаётся — он скажет на следующем взгляде.
        {
            let mut watch = self.log.lock().unwrap_or_else(|e| e.into_inner());
            let restarts = std::mem::take(&mut watch.restarts);
            *watch = LogWatch { file: Some(keeper), restarts, ..LogWatch::default() };
        }

        let (tx, done) = channel();
        let vpn = self.clone();
        let waiter = std::thread::Builder::new().name("openvpn".into()).spawn(move || {
            let code = child.wait().ok().and_then(|status| status.code()).unwrap_or(-1);
            let _ = tx.send(code);
            vpn.poke();
        });
        if let Err(e) = waiter {
            // Процесс уже в задании: его конец — конец и процесса.
            unsafe { TerminateJobObject(job.0, 1) };
            return Err(failed("поток ожидания OpenVPN не завёлся", e));
        }
        self.say(&format!(
            "запущен OpenVPN (процесс {pid}) на адаптере «{adapter}», журнал — {}",
            log.display()
        ));
        Ok(Running { exit, job, done, since: Instant::now() })
    }

    fn stop(&self, running: Running, why: &str) {
        unsafe { SetEvent(running.exit.0) };
        let graceful = running.done.recv_timeout(GRACE).is_ok();
        if !graceful {
            unsafe { TerminateJobObject(running.job.0, 1) };
            let _ = running.done.recv_timeout(KILL_WAIT);
        }
        self.say(&format!(
            "OpenVPN остановлен ({why}){}",
            if graceful { "" } else { " — силой, сам за отведённое время не вышел" }
        ));
    }
}

/// Все свои подключения.
pub struct Vpns {
    store: Store,
    hub: Arc<Hub>,
    /// В порядке добавления; первое — подключение по умолчанию.
    list: Mutex<Vec<Arc<Vpn>>>,
    /// Какие подключения нужны списку приложений — чтобы новое подключение
    /// сразу знало, ждут ли его.
    policy: Mutex<Policy>,
    started: std::sync::atomic::AtomicBool,
    /// Изменение состава — по одному за раз: от поиска подключения по имени
    /// и выбора номера нового до того, как оно легло в список и в индекс.
    /// Без этого два одновременных `set_config` получали один номер, и
    /// второе затирало файлы первого. Порядок замков: `membership`, затем
    /// `index_serial`, затем `list`; `list` держится только коротко.
    membership: Mutex<()>,
    /// Служба уходит (`shutdown`): новые подключения не заводятся, потоки
    /// присмотра не запускаются. Ставится под `membership`.
    leaving: std::sync::atomic::AtomicBool,
    /// Номера подключений, которые сейчас забываются: их уже нет в списке, но
    /// файлы ещё убираются. Новому подключению такие номера не выдаются.
    /// Берётся последним (в том числе под `membership`) и держится коротко:
    /// под ним ничего не ждут и других замков не берут.
    retiring: Mutex<Vec<u32>>,
    /// Запись индекса — по одной за раз: снимок списка и запись идут под
    /// ним, иначе более старый снимок мог лечь на диск последним.
    index_serial: Mutex<()>,
    /// Можно ли писать индекс поверх того, что на диске. Нет — прежний
    /// список не прочитался или не разобрался, и в памяти его подключений
    /// нет: первая же перемена иначе записала бы короткий список поверх
    /// длинного. Перед такой записью прежний файл откладывается.
    index_trusted: std::sync::atomic::AtomicBool,
    /// Сторож туннелей (`watch_tunnels`): поток и чем будить его на
    /// остановке. Флаг `leaving` ставится под `watcher_sleep`, так что
    /// побудка не теряется.
    watcher: Mutex<Option<std::thread::JoinHandle<()>>>,
    watcher_sleep: Mutex<()>,
    watcher_woken: Condvar,
}

impl Vpns {
    /// Читает сохранённые подключения. Потоки присмотра ещё не запущены.
    pub fn open(store: Store) -> Arc<Vpns> {
        let hub = Arc::new(Hub {
            store: store.clone(),
            claimed: Mutex::new(HashMap::new()),
            listener: Mutex::new(None),
            probing: Mutex::new(()),
        });
        let (mut index, trusted) = read_index(&store);
        // Конфиг первой версии, когда подключение было одно и без имени.
        // Только если списка действительно нет: при битом списке файлы
        // `vpn-1.*` могут быть живыми, и переименование легло бы поверх них.
        if trusted && index.is_empty() && store.dir().join(OLD_CONFIG).is_file() {
            let files = Files::of(1);
            let dir = store.dir();
            let moved = std::fs::rename(dir.join(OLD_CONFIG), dir.join(&files.config)).is_ok();
            let _ = std::fs::rename(dir.join(OLD_PASS), dir.join(&files.pass));
            if moved {
                index.push((1, "VPN".to_owned()));
                store.log("свои подключения: прежнее безымянное подключение теперь называется «VPN»");
            }
        }
        let list: Vec<Arc<Vpn>> =
            index.iter().filter_map(|(id, name)| Vpn::load(&store, &hub, *id, name)).collect();
        let vpns = Arc::new(Vpns {
            store,
            hub,
            list: Mutex::new(list),
            policy: Mutex::new(Policy::default()),
            started: std::sync::atomic::AtomicBool::new(false),
            membership: Mutex::new(()),
            leaving: std::sync::atomic::AtomicBool::new(false),
            retiring: Mutex::new(Vec::new()),
            index_serial: Mutex::new(()),
            index_trusted: std::sync::atomic::AtomicBool::new(trusted),
            watcher: Mutex::new(None),
            watcher_sleep: Mutex::new(()),
            watcher_woken: Condvar::new(),
        });
        // Что не загрузилось — из списка уходит: иначе имя висело бы
        // занятым, а подключения за ним не было бы. Список, который не
        // прочитался, не переписывается пустым: он отложен или остался
        // как был, и по нему подключения можно вернуть.
        if trusted {
            vpns.save_index();
        }
        vpns
    }

    fn list(&self) -> MutexGuard<'_, Vec<Arc<Vpn>>> {
        self.list.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save_index(&self) {
        let _serial = self.index_serial.lock().unwrap_or_else(|e| e.into_inner());
        if !self.index_trusted.load(std::sync::atomic::Ordering::SeqCst) {
            // Не прочитанный при запуске список не затирается: он уходит в
            // сторону целым, и по нему прежние подключения можно вернуть.
            // Битый уже мог быть отложен при чтении — тогда его нет.
            let path = self.store.dir().join(INDEX_FILE);
            match crate::store::set_aside(&path) {
                Ok(aside) => self.store.log(&format!(
                    "свои подключения: прежний список {} так и не прочитан — отложен в {}, новый \
                     пишется заново",
                    path.display(),
                    aside.display()
                )),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    self.store.log(&format!(
                        "свои подключения: список не записан — прежний {} не прочитан, а отложить \
                         его не удалось ({e}); перемены продержатся до перезапуска службы",
                        path.display()
                    ));
                    return;
                }
            }
            self.index_trusted.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let index: Vec<(u32, String)> = self.list().iter().map(|vpn| (vpn.id, vpn.name.clone())).collect();
        let saved = if index.is_empty() {
            self.store.remove(INDEX_FILE)
        } else {
            self.store.save_text(INDEX_FILE, &index_to_json(&index))
        };
        if let Err(e) = saved {
            self.store.log(&format!(
                "свои подключения: список не записан ({e}) — после перезапуска службы их придётся \
                 задать заново"
            ));
        }
    }

    /// Кому сообщать о переменах. Вызывается без наших замков.
    pub fn listen(&self, listener: Box<dyn Fn() + Send + Sync>) {
        *self.hub.listener.lock().unwrap_or_else(|e| e.into_inner()) = Some(listener);
    }

    /// Запускает потоки присмотра. Один раз, при старте службы.
    ///
    /// Под замком состава: канал работает раньше, и `set_config`, заводящий
    /// подключение, либо успевает целиком до нас (и подключение запускается
    /// здесь), либо видит `started` и запускает его сам. Двойной запуск
    /// одного подключения `Vpn::start` всё равно сводит к одному потоку.
    pub fn start(self: &Arc<Self>, policy: &Policy) {
        let _membership = self.membership.lock().unwrap_or_else(|e| e.into_inner());
        if self.leaving.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = policy.clone();
        self.started.store(true, std::sync::atomic::Ordering::Release);
        let list = self.list().clone();
        for (at, vpn) in list.iter().enumerate() {
            vpn.start(wanted(policy, &vpn.name, at == 0));
        }
        let mut watcher = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        if watcher.is_none() {
            // Слабая ссылка: поток не держит подключения живыми сам.
            let vpns = Arc::downgrade(self);
            match std::thread::Builder::new().name("vpn-watch".into()).spawn(move || Vpns::watch_tunnels(&vpns)) {
                Ok(started) => *watcher = Some(started),
                Err(e) => self.store.log(&format!(
                    "свои подключения: сторож туннелей не завёлся ({e}) — мёртвый туннель сам не перезапустится"
                )),
            }
        }
    }

    /// Сторож туннелей: каждые `PROBE_RETRY` смотрит на поднятые туннели, и
    /// кому пора — проверяет запросом через туннель (`Vpn::watch_tick`).
    /// Один поток на все подключения: проверка ждёт ответа до `PROBE_WAIT`,
    /// и ждать её в потоке присмотра нельзя.
    fn watch_tunnels(vpns: &std::sync::Weak<Vpns>) {
        let leaving = |vpns: &Vpns| vpns.leaving.load(std::sync::atomic::Ordering::Acquire);
        loop {
            {
                let Some(vpns) = vpns.upgrade() else { return };
                let sleep = vpns.watcher_sleep.lock().unwrap_or_else(|e| e.into_inner());
                if leaving(&vpns) {
                    return;
                }
                drop(vpns.watcher_woken.wait_timeout(sleep, PROBE_RETRY).unwrap_or_else(|e| e.into_inner()));
            }
            let Some(vpns) = vpns.upgrade() else { return };
            let list = vpns.list().clone();
            if list.is_empty() {
                continue;
            }
            let adapters = iface::list().unwrap_or_default();
            for vpn in &list {
                if leaving(&vpns) {
                    return;
                }
                vpn.watch_tick(&adapters);
            }
        }
    }

    /// Список приложений изменился: кому-то подключение стало нужно,
    /// кому-то перестало.
    pub fn set_policy(&self, policy: &Policy) {
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = policy.clone();
        self.apply_policy();
    }

    fn apply_policy(&self) {
        let policy = self.policy.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let list = self.list().clone();
        for (at, vpn) in list.iter().enumerate() {
            vpn.set_wanted(wanted(&policy, &vpn.name, at == 0));
        }
    }

    /// Сеть изменилась: чужой туннель мог уйти — тогда пора поднимать свои.
    pub fn poke(&self) {
        for vpn in self.list().iter() {
            vpn.poke();
        }
    }

    /// Принять конфиг: очистить, проверить, сохранить, подключаться по нему.
    ///
    /// Проверяет его сам OpenVPN, запущенный вхолостую, — до того, как
    /// что-либо сохранено. Неверный пароль ключа иначе всплыл бы только
    /// при подключении: человек ушёл бы с уверенностью, что всё настроено,
    /// а приложения из списка остались бы без сети.
    ///
    /// Подключение с таким именем заменяется; без имени — заменяется
    /// первое, а если нет ни одного, заводится «VPN».
    pub fn set_config(&self, name: Option<&str>, source: &str, secrets: Secrets) -> Result<(), String> {
        let config = ovpn::sanitize(source)?;
        if config.needs_password {
            match secrets.key_password {
                None => return Err("ключ в конфиге закрыт паролем — нужен пароль ключа".to_owned()),
                Some(password) => ovpn::check_password(password)?,
            }
        }
        if config.needs_login {
            match secrets.login {
                None => return Err("сервер спрашивает логин и пароль — нужны они".to_owned()),
                Some((user, password)) => ovpn::check_login(user, password)?,
            }
        }
        let name = match name {
            Some(name) => check_name(name)?,
            None => self.list().first().map(|vpn| vpn.name.clone()).unwrap_or_else(|| "VPN".to_owned()),
        };
        let checked = {
            let _one = self.hub.probing.lock().unwrap_or_else(|e| e.into_inner());
            probe(&self.store, &config, secrets)?
        };

        // Замок состава — от поиска по имени до записи индекса: номер
        // нового подключения выбирается и занимается за один раз. Проверка
        // OpenVPN вхолостую (секунды) идёт выше, без этого замка.
        let membership = self.membership.lock().unwrap_or_else(|e| e.into_inner());
        // Служба уходит: заведённое сейчас подключение пережило бы остановку
        // своих соседей, и его поток никто бы не дождался.
        if self.leaving.load(std::sync::atomic::Ordering::Acquire) {
            return Err("служба останавливается — конфиг не принят".to_owned());
        }
        let existing = self.list().iter().find(|vpn| same_name(&vpn.name, &name)).cloned();
        match existing {
            Some(vpn) => {
                vpn.accept(&config, secrets, checked)?;
                drop(membership);
            }
            None => {
                let retiring = self.retiring().clone();
                let id = next_id(&self.list(), &retiring, self.store.dir());
                let vpn = Vpn::new(&self.store, &self.hub, id, &name, &config);
                if let Err(e) = vpn.accept(&config, secrets, checked) {
                    // Пароли пишутся раньше конфига и могли уже лечь. Номер
                    // ещё ничей (мы под замком состава), а без уборки файлы
                    // остались бы навсегда: next_id видит их и выдаёт
                    // следующий номер, а ни список, ни индекс о них не знают.
                    for file in vpn.files.all() {
                        if let Err(err) = self.store.remove(file) {
                            self.store.log(&format!("{name}: файл {file} несостоявшегося подключения не убран: {err}"));
                        }
                    }
                    return Err(e);
                }
                self.list().push(vpn.clone());
                self.save_index();
                // Запуск — ещё под замком состава, как и в `start`: иначе
                // он мог разминуться со стартом службы или с её остановкой.
                if self.started.load(std::sync::atomic::Ordering::Acquire) {
                    vpn.start(false);
                }
                drop(membership);
                self.apply_policy();
            }
        }
        self.hub.changed();
        Ok(())
    }

    /// Подключить, отключить или сделать подключением по умолчанию.
    pub fn act(&self, name: &str, action: VpnAction) -> Result<(), String> {
        let Some(vpn) = self.list().iter().find(|vpn| same_name(&vpn.name, name)).cloned() else {
            return Err(format!("подключения «{name}» нет"));
        };
        match action {
            VpnAction::Connect => vpn.switch(true)?,
            VpnAction::Disconnect => vpn.switch(false)?,
            // «По умолчанию» — первое в списке; порядок и хранит выбор.
            VpnAction::MakeDefault => {
                {
                    let mut list = self.list();
                    if let Some(at) = list.iter().position(|other| other.id == vpn.id) {
                        let moved = list.remove(at);
                        list.insert(0, moved);
                    }
                }
                self.save_index();
                vpn.say_limited("подключение: выбор человека", "теперь подключение по умолчанию");
                // Нужным могло стать другое подключение.
                self.apply_policy();
            }
        }
        self.hub.changed();
        Ok(())
    }

    /// Сменить логин и пароль подключения.
    pub fn set_login(&self, name: &str, user: &str, password: &str) -> Result<(), String> {
        let Some(vpn) = self.list().iter().find(|vpn| same_name(&vpn.name, name)).cloned() else {
            return Err(format!("подключения «{name}» нет"));
        };
        vpn.set_login(user, password)?;
        self.hub.changed();
        Ok(())
    }

    /// Одноразовый код для подключения с таким именем.
    pub fn connect(&self, name: &str, code: &str) -> Result<(), String> {
        let vpn = self.list().iter().find(|vpn| same_name(&vpn.name, name)).cloned();
        match vpn {
            Some(vpn) => vpn.connect(code),
            None => Err(format!("подключения «{name}» нет")),
        }
    }

    /// Забыть подключение. Без имени — все.
    pub fn clear_config(&self, name: Option<&str>) -> Result<(), String> {
        let membership = self.membership.lock().unwrap_or_else(|e| e.into_inner());
        let gone: Vec<Arc<Vpn>> = {
            let mut list = self.list();
            let (gone, kept) = std::mem::take(&mut *list)
                .into_iter()
                // Не `is_none_or`: он появился только в 1.82.
                .partition(|vpn| match name {
                    Some(name) => same_name(&vpn.name, name),
                    None => true,
                });
            *list = kept;
            gone
        };
        if gone.is_empty() {
            return match name {
                Some(name) => Err(format!("подключения «{name}» нет")),
                None => Ok(()),
            };
        }
        // Номера забытых подключений заняты, пока их файлы не убраны: новое
        // подключение, получив такой номер, лишилось бы своих файлов, которые
        // здесь ещё убираются (см. `next_id`).
        self.retiring().extend(gone.iter().map(|vpn| vpn.id));
        self.save_index();
        // Опускаются без замка списка и без замка состава: остановка OpenVPN
        // — это секунды, а поток присмотра может как раз ждать tapctl. Замок
        // состава держал бы всё это время и правку других подключений.
        drop(membership);
        // Сначала сказать всем, потом ждать каждого, как в `shutdown`.
        for vpn in &gone {
            vpn.leave();
        }
        for vpn in &gone {
            vpn.retire();
        }
        self.retiring().retain(|id| !gone.iter().any(|vpn| vpn.id == *id));
        // Первым могло стать другое подключение — и нужным тоже.
        self.apply_policy();
        self.hub.changed();
        Ok(())
    }

    /// Что с каждым подключением сейчас.
    pub fn states(&self) -> Vec<VpnState> {
        let list = self.list().clone();
        if list.is_empty() {
            return Vec::new();
        }
        let adapters = iface::list().unwrap_or_default();
        let address_of = |name: &str| {
            adapters.iter().find(|a| a.name == name && a.usable()).and_then(|a| a.ipv4)
        };
        list.iter().map(|vpn| vpn.state(&address_of)).collect()
    }

    /// DNS, который сервер назначил нашему подключению на этом адаптере
    /// (`dhcp-option DNS` из журнала OpenVPN). Пусто — адаптер не наш,
    /// подключение не работает или сервер DNS не назначил.
    pub fn dns_of(&self, adapter: &str) -> Vec<Ipv4Addr> {
        let list = self.list().clone();
        list.iter()
            .find(|vpn| vpn.adapter().as_deref() == Some(adapter))
            .map(|vpn| vpn.pushed().dns)
            .unwrap_or_default()
    }

    /// Дорожки для перехвата: правило пути B → куда его вести.
    ///
    /// Без своих подключений указаний нет вовсе: всё идёт, как шло, в
    /// туннель, который найдётся. С ними: названное в правиле подключение —
    /// в его туннель, а пока он не поднят — никуда; правило без названия —
    /// в чужой туннель, пока тот есть, иначе в первое своё подключение.
    pub fn specs(&self, policy: &Policy) -> HashMap<String, lanes::Spec> {
        let list = self.list().clone();
        if list.is_empty() {
            return HashMap::new();
        }
        let own: Vec<(String, lanes::Spec)> = list
            .iter()
            .map(|vpn| {
                let spec = match vpn.adapter() {
                    Some(adapter) => {
                        let pushed = vpn.pushed();
                        lanes::Spec {
                            via: lanes::Via::Adapter(adapter),
                            resolver: pushed.dns.first().copied(),
                            inside: pushed.routes,
                        }
                    }
                    None => lanes::Spec { via: lanes::Via::Nowhere, ..lanes::Spec::default() },
                };
                (vpn.name.clone(), spec)
            })
            .collect();
        let nowhere = lanes::Spec { via: lanes::Via::Nowhere, ..lanes::Spec::default() };
        let unnamed = match self.hub.foreign() {
            Some(foreign) => lanes::Spec { via: lanes::Via::Adapter(foreign), ..lanes::Spec::default() },
            None => own.first().map(|(_, spec)| spec.clone()).unwrap_or_else(|| nowhere.clone()),
        };
        policy
            .rules
            .iter()
            .filter(|rule| rule.routing == Routing::Tunnel)
            .map(|rule| {
                let spec = match &rule.vpn {
                    None => unnamed.clone(),
                    Some(name) => own
                        .iter()
                        .find(|(own, _)| same_name(own, name))
                        .map(|(_, spec)| spec.clone())
                        .unwrap_or_else(|| nowhere.clone()),
                };
                (rule.target.key(), spec)
            })
            .collect()
    }

    /// Служба уходит: опустить подключения и дождаться потоков. После этого
    /// новые подключения не заводятся (`leaving`): флаг ставится под замком
    /// состава, так что начатый `set_config` либо успел положить своё
    /// подключение в список (и оно опускается здесь), либо получит отказ.
    pub fn shutdown(&self) {
        let list = {
            let _membership = self.membership.lock().unwrap_or_else(|e| e.into_inner());
            {
                let _sleep = self.watcher_sleep.lock().unwrap_or_else(|e| e.into_inner());
                self.leaving.store(true, std::sync::atomic::Ordering::Release);
            }
            self.list().clone()
        };
        self.watcher_woken.notify_all();
        // Сначала сказать всем, потом ждать каждого: иначе остановка
        // трёх подключений шла бы втрое дольше.
        for vpn in &list {
            vpn.leave();
        }
        for vpn in &list {
            vpn.shutdown();
        }
        // Сторож выходит на ближайшем взгляде: начатая проверка — не дольше
        // `PROBE_WAIT`.
        let watcher = self.watcher.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(watcher) = watcher {
            let _ = watcher.join();
        }
    }

    /// Номера подключений, которые забываются прямо сейчас.
    fn retiring(&self) -> MutexGuard<'_, Vec<u32>> {
        self.retiring.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Нужно ли подключение списку: его назвало правило «в VPN», или оно первое,
/// а в списке есть правило без названия.
fn wanted(policy: &Policy, name: &str, first: bool) -> bool {
    policy.rules.iter().filter(|rule| rule.routing == Routing::Tunnel).any(|rule| match &rule.vpn {
        Some(chosen) => same_name(chosen, name),
        None => first,
    })
}

/// Одно ли это имя. Регистр не различается: «Работа» и «работа» в меню —
/// одно и то же для человека, значит, и для нас.
fn same_name(left: &str, right: &str) -> bool {
    left.to_lowercase() == right.to_lowercase()
}

/// Имя подключения, как оно будет записано, или почему оно не годится.
fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("у подключения должно быть имя".to_owned());
    }
    if name.chars().count() > NAME_LIMIT || name.chars().any(char::is_control) {
        return Err(format!("имя подключения — одна строка не длиннее {NAME_LIMIT} знаков"));
    }
    Ok(name.to_owned())
}

fn index_to_json(index: &[(u32, String)]) -> String {
    let list: Vec<serde_json::Value> =
        index.iter().map(|(id, name)| serde_json::json!({ "id": id, "name": name })).collect();
    serde_json::Value::Array(list).to_string()
}

/// Список своих подключений с диска — и можно ли ему верить. Неправда —
/// файл есть, но не прочитался или не разобрался (например, обрезан
/// сбоем питания): такой список не переписывается, а битый откладывается
/// в сторону, как и `policy.json`, — по нему подключения можно вернуть
/// руками, их конфиги остаются на месте. Не прочитанный остаётся как был
/// (после перезапуска он, может быть, прочтётся), а откладывается лишь
/// перед первой записью нового — см. `Vpns::save_index`.
fn read_index(store: &Store) -> (Vec<(u32, String)>, bool) {
    let path = store.dir().join(INDEX_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), true),
        Err(e) => {
            store.log(&format!(
                "свои подключения: {} не прочитался ({e}) — до перезапуска службы их нет; при \
                 первой перемене он будет отложен в сторону",
                path.display()
            ));
            return (Vec::new(), false);
        }
    };
    match index_from_json(&text) {
        Some(index) => (index, true),
        None => {
            let kept = match crate::store::set_aside(&path) {
                Ok(aside) => format!("отложен в {}", aside.display()),
                Err(e) => format!("отложить не удалось ({e}), оставлен как есть"),
            };
            store.log(&format!(
                "свои подключения: список {} не разобран, {kept}; конфиги vpn-*.ovpn остались на \
                 месте — подключения надо задать заново",
                path.display()
            ));
            (Vec::new(), false)
        }
    }
}

/// Номер подключения по имени его файла: `vpn-3.ovpn`, `openvpn-3.log`,
/// а также временные файлы их записи.
fn id_of_file(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("vpn-").or_else(|| name.strip_prefix("openvpn-"))?;
    let (digits, _) = rest.split_once('.')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Номер нового подключения: больше всех, что есть в списке **и на
/// диске**. Файлы подключения, которого нет в списке (список не
/// разобрался и отложен), новое не должно ни перезаписать, ни
/// унаследовать — ни пароль, ни пометку «отключено человеком». И больше
/// номеров, которые сейчас забываются (`retiring`): их файлы ещё
/// убираются, а на диске могут уже и не значиться.
fn next_id(list: &[Arc<Vpn>], retiring: &[u32], dir: &Path) -> u32 {
    let listed = list.iter().map(|vpn| vpn.id).chain(retiring.iter().copied()).max().unwrap_or(0);
    let on_disk = std::fs::read_dir(dir)
        .map(|entries| {
            entries.flatten().filter_map(|entry| id_of_file(&entry.file_name().to_string_lossy())).max().unwrap_or(0)
        })
        .unwrap_or(0);
    listed.max(on_disk).saturating_add(1)
}

fn index_from_json(text: &str) -> Option<Vec<(u32, String)>> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    value
        .as_array()?
        .iter()
        .map(|item| {
            Some((u32::try_from(item.get("id")?.as_u64()?).ok()?, item.get("name")?.as_str()?.to_owned()))
        })
        .collect()
}

/// Холостой запуск: принимает ли OpenVPN этот конфиг и подходит ли пароль
/// ключа.
///
/// Запускается настоящий `openvpn.exe` с тем же текстом, но сервером в нём
/// назван этот же компьютер: до настоящего сервера дело не доходит, адаптер
/// не открывается, маршруты не трогаются. Ключ OpenVPN читает до всякой
/// связи — если с ним или с конфигом что-то не так, он выходит сразу и
/// говорит что. Логин и пароль так не проверить: их знает только сервер.
///
/// Отдельно от службы затем, чтобы тем же самым мог проверить конфиг и
/// человек из консоли (`vpnsplit-svc vpn check`) — до того, как отдаст его
/// службе.
///
/// `Ok(false)` — проверить нечем: OpenVPN не установлен. Это не отказ: о
/// том, что его нет, скажет состояние подключения.
pub fn probe(store: &Store, config: &ovpn::Config, secrets: Secrets) -> Result<bool, String> {
    let Some(exe) = find_openvpn() else { return Ok(false) };
    let dir = store.dir();
    let outcome = (|| {
        let saving = |e| format!("не удалось подготовить проверку конфига: {e}");
        store.save_secret(PROBE_CONFIG, &config.probe).map_err(saving)?;
        let password = secrets.key_password.filter(|_| config.needs_password);
        if let Some(password) = password {
            store.save_secret(PROBE_PASS, &format!("{password}\n")).map_err(saving)?;
        }
        let login = secrets.login.filter(|_| config.needs_login);
        if let Some((user, password)) = login {
            store.save_secret(PROBE_AUTH, &format!("{user}\n{password}\n")).map_err(saving)?;
        }
        let askpass = password.map(|_| dir.join(PROBE_PASS));
        let auth = login.map(|_| dir.join(PROBE_AUTH));
        let log = dir.join(PROBE_LOG);
        let list = arguments(&dir.join(PROBE_CONFIG), askpass.as_deref(), auth.as_deref());
        let mut spawned = spawn(&exe, list, &log)?;
        let deadline = Instant::now() + PROBE_PATIENCE;
        loop {
            if let Ok(Some(_)) = spawned.child.try_wait() {
                // Вышел сам — значит, не принял. Причина в журнале.
                return Err(probe_failure(&read_log(&log)));
            }
            let said = read_log(&log);
            if PROBE_PASSED.iter().any(|mark| said.contains(mark)) || Instant::now() >= deadline {
                let _ = spawned.child.kill();
                let _ = spawned.child.wait();
                return Ok(true);
            }
            std::thread::sleep(PROBE_STEP);
        }
    })();
    // Ключ и пароли проверки не должны пережить проверку.
    for name in [PROBE_CONFIG, PROBE_PASS, PROBE_AUTH, PROBE_LOG] {
        let _ = store.remove(name);
    }
    outcome
}

/// Что сказать человеку, когда OpenVPN не принял конфиг.
fn probe_failure(log: &str) -> String {
    if log.contains(WRONG_PASSWORD) {
        return "пароль ключа не подошёл".to_owned();
    }
    match last_words(log) {
        Some(said) => format!("OpenVPN не принял конфиг: {said}"),
        None => "OpenVPN не принял конфиг и не сказал почему".to_owned(),
    }
}

/// Журнал читается как получится: в нём бывают сообщения Windows не в
/// UTF-8, и терять из-за них причину незачем. Целиком — только журнал
/// проверки конфига: он живёт секунды.
fn read_log(path: &Path) -> String {
    std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).unwrap_or_default()
}

/// Сколько журнала OpenVPN держать, прежде чем обрезать (`Vpn::pushed`).
/// С `verb` не выше 4 и `--mute` за сутки набегают килобайты; столько —
/// только если что-то сыплет строками.
const LOG_LIMIT: u64 = 8 * 1024 * 1024;

/// Сколько хвоста журнала читать, чтобы понять, почему OpenVPN вышел.
const LOG_TAIL: u64 = 64 * 1024;

/// Последние `limit` байт журнала. Первая строка может оказаться
/// обрезанной — причину ищут в последних.
fn read_tail(path: &Path, limit: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let read = || -> std::io::Result<Vec<u8>> {
        let mut file = std::fs::File::open(path)?;
        let size = file.metadata()?.len();
        file.seek(SeekFrom::Start(size.saturating_sub(limit)))?;
        let mut bytes = Vec::new();
        file.take(limit).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    read().map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).unwrap_or_default()
}

/// Дочитывает журнал с `offset` до последнего целого перевода строки и
/// отдаёт прочитанное по строкам; `offset` сдвигается за последнюю целую.
/// Файл короче `offset` — его обрезали: читается с начала. За раз — не
/// больше `LOG_LIMIT`. Возвращает размер файла; `None` — не прочитался.
fn read_new(path: &Path, offset: &mut u64, mut line: impl FnMut(&str)) -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let size = file.metadata().ok()?.len();
    if size < *offset {
        *offset = 0;
    }
    file.seek(SeekFrom::Start(*offset)).ok()?;
    let mut bytes = Vec::new();
    file.take((size - *offset).min(LOG_LIMIT)).read_to_end(&mut bytes).ok()?;
    let complete = bytes.iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1);
    for text in String::from_utf8_lossy(&bytes[..complete]).lines() {
        line(text);
    }
    *offset += complete as u64;
    Some(size)
}

/// Где лежит `openvpn.exe`. Только каталоги программ: туда пишет лишь
/// администратор, а запускать под SYSTEM то, что мог подложить
/// пользователь, нельзя.
fn find_openvpn() -> Option<PathBuf> {
    ["ProgramW6432", "ProgramFiles"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|base| PathBuf::from(base).join("OpenVPN").join("bin").join("openvpn.exe"))
        .find(|path| path.is_file())
}

/// OpenVPN, запущенный в задании «умереть вместе с нами».
struct Spawned {
    child: std::process::Child,
    /// Закрытие хэндла гасит всё, что в задании осталось.
    job: Handle,
    /// Свой хэндл журнала, открытый на запись (`LogWatch::file`).
    log: std::fs::File,
}

/// Задание «умереть вместе с нами»: закрытие его хэндла (и конец службы,
/// как бы она ни завершилась) гасит всё, что в нём осталось.
fn dying_job() -> Result<Handle, String> {
    let failed = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    let job = Handle(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
    if job.0.is_null() {
        return Err(failed("задание не создалось"));
    }
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let set = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if set == 0 {
        return Err(failed("задание не настроилось"));
    }
    Ok(job)
}

/// Запускает OpenVPN: без окна, с журналом в файл, в задании, которое
/// закроется вместе с нашим процессом, как бы тот ни завершился.
fn spawn(exe: &Path, arguments: Vec<OsString>, log: &Path) -> Result<Spawned, String> {
    let failed = |what: &str, e: std::io::Error| format!("{what}: {e}");
    // Не `File::create`: тот прошёл бы по ссылке, подложенной на месте
    // журнала, и служба от SYSTEM усекла бы чужой файл.
    let keeper = crate::store::open_log(log, true).map_err(|e| failed("журнал OpenVPN не открылся", e))?;
    // OpenVPN получает свой хэндл — на дописывание в конец, а не тот, что
    // выше: тогда журнал, обрезанный нашим хэндлом (`Vpn::pushed`), он
    // продолжает с начала. С общим хэндлом он писал бы дальше со своего
    // места, оставляя впереди дыру из нулей.
    let output = crate::store::open_log(log, false).map_err(|e| failed("журнал OpenVPN не открылся", e))?;
    let errors = output.try_clone().map_err(|e| failed("журнал OpenVPN не открылся", e))?;
    let job = dying_job()?;

    let mut child = std::process::Command::new(exe)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .stdout(output)
        .stderr(errors)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| failed("openvpn.exe не запустился", e))?;
    // Между запуском и этой строкой OpenVPN успевает разве что начать
    // читать конфиг; всё, что он запустит позже, окажется в задании.
    if unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle() as HANDLE) } == 0 {
        let error = std::io::Error::last_os_error();
        // Без задания он пережил бы службу — так не запускаем.
        let _ = child.kill();
        let _ = child.wait();
        return Err(failed("OpenVPN не вошёл в задание", error));
    }
    Ok(Spawned { child, job, log: keeper })
}

/// С чем OpenVPN запускается всегда — и вхолостую, и по-настоящему. Всё,
/// что конфигу запрещено решать самому, сказано здесь.
fn arguments(config: &Path, askpass: Option<&Path>, auth: Option<&Path>) -> Vec<OsString> {
    let mut list: Vec<OsString> = vec!["--config".into(), config.into()];
    if let Some(askpass) = askpass {
        // Пароль ключа — из файла: спросить его под службой не у кого.
        list.extend(["--askpass".into(), askpass.into()]);
    }
    if let Some(auth) = auth {
        // Логин и пароль — тоже. И без переспрашивания: не приняты —
        // OpenVPN выходит, а не ждёт у клавиатуры, которой нет.
        list.extend(["--auth-user-pass".into(), auth.into()]);
        list.extend(["--auth-retry", "none"].map(OsString::from));
    }
    let rest = [
        // Маршруты и DNS, которые велит поставить сервер, — мимо: иначе в
        // туннель ушла бы вся машина.
        "--route-nopull",
        // Ускоритель в ядре (DCO) — другой адаптер и другой путь пакетов;
        // перехват проверен на обычном TAP.
        "--disable-dco",
        // Чужих программ OpenVPN не запускает. Конфиг этого и не может
        // попросить, но пусть будет сказано и здесь.
        "--script-security",
        "1",
        // Одинаковые строки подряд — не больше двадцати: сбой, повторяющийся
        // на каждом пакете, иначе растил бы журнал на глазах. После конфига,
        // так что его `mute` здесь не сильнее.
        "--mute",
        "20",
    ];
    list.extend(rest.into_iter().map(OsString::from));
    list
}

/// Что добавляется, когда подключение настоящее. Всё это идёт после
/// конфига и потому сильнее того, что написано в нём.
fn live_arguments(exit_event: &str, adapter: &str) -> Vec<OsString> {
    let metric = ROUTE_METRIC.to_string();
    let retry_most = RETRY_MOST.as_secs().to_string();
    let silence = SILENCE.as_secs().to_string();
    [
        // Выйти по нашему событию, а не по Ctrl+C: консоли у него нет.
        "--service",
        exit_event,
        "0",
        // Адаптер назначаем мы: по нему служба знает, какой туннель чей.
        "--dev-node",
        adapter,
        // Один маршрут — свой: путь B шлёт пакеты с адресом туннеля, и
        // Windows выпустит их только туда, куда с этого интерфейса есть
        // маршрут. Метрика такая, что обычный трафик он не притягивает.
        "--route",
        "0.0.0.0",
        "0.0.0.0",
        "vpn_gateway",
        metric.as_str(),
        // Пауза между попытками подключиться растёт у OpenVPN вдвое до пяти
        // минут. Интернет, вернувшийся в начале такой паузы, ждал её конца:
        // после перезагрузки роутера пауза дошла до 300 с.
        "--connect-retry",
        "2",
        retry_most.as_str(),
        // Сколько молчания сервера считать обрывом. Сервер обычно велит
        // ждать две минуты (`ping-restart 120`), и всё это время служба
        // считала бы подключение живым. Сервер при этом шлёт ping каждые
        // 10 с, так что 30 с тишины — три пропущенных подряд.
        "--pull-filter",
        "ignore",
        "ping-restart",
        "--ping-restart",
        silence.as_str(),
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

/// Каким путём машина ходит в интернет мимо туннелей: интерфейс и свой
/// адрес на нём. `None` — такого пути нет: кабель выдернут, роутер
/// перезагружается, или наружу ведёт только туннель.
fn home_route() -> Option<routes::Route> {
    let route = routes::best_route(ANY_OUTSIDE)?;
    let adapters = iface::list().ok()?;
    let adapter = adapters.iter().find(|a| a.index.get() == route.interface_index)?;
    (!adapter.looks_like_tunnel() && !is_tap(adapter)).then_some(route)
}

fn pause(failures: u32) -> Duration {
    let index = (failures.max(1) as usize - 1).min(PAUSES.len() - 1);
    Duration::from_secs(PAUSES[index])
}

/// Последнее, что OpenVPN сказал по делу. Его последняя строка обычно
/// «Exiting due to fatal error», а причина — строкой выше.
fn last_words(log: &str) -> Option<String> {
    let lines: Vec<&str> = log.lines().map(unstamped).filter(|line| !line.is_empty()).collect();
    // Прощания и советы — не причина.
    let telling: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| {
            let low = line.to_lowercase();
            !low.contains("exiting due to fatal error") && !low.starts_with("use --help")
        })
        .collect();
    let said = telling
        .iter()
        .rev()
        .find(|line| line.to_lowercase().contains("error"))
        .or(telling.last())
        .or(lines.last())?;
    Some(said.chars().take(200).collect())
}

/// Кого спрашивать, проверяя туннель: сервер имён, назначенный
/// подключением, и общий публичный. Двое — чтобы туннель не сочли мёртвым
/// из-за одного занятого сервера; жив, если ответил хоть один.
fn probe_servers(pushed: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut servers: Vec<Ipv4Addr> = pushed.first().copied().into_iter().collect();
    for fallback in vpnsplit_core::hook::DEFAULT_DNS.map(Ipv4Addr::from) {
        if servers.len() < 2 && !servers.contains(&fallback) {
            servers.push(fallback);
        }
    }
    servers
}

/// Проверка туннеля: запрос имени с адреса `source` ко всем `servers`.
/// Правда — хоть один ответил за `wait`.
///
/// Сокет привязан к адресу туннеля, и Windows отправит запрос только туда,
/// куда с этого интерфейса есть маршрут, — в туннель (`--route … 5000`).
/// Путь B его не трогает: он переписывает только пакеты с домашнего адреса,
/// а ответ на чужой ему порт отдаёт как есть.
fn probe_tunnel(source: Ipv4Addr, servers: &[std::net::SocketAddrV4], wait: Duration) -> bool {
    let Ok(socket) = std::net::UdpSocket::bind((source, 0)) else { return false };
    // Номер запроса — из часов: ответ на прошлую проверку, пришедший с
    // опозданием, за ответ на эту не сойдёт.
    let id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| (since.subsec_nanos() >> 8) as u16 ^ std::process::id() as u16);
    let query = vpnsplit_net::dns::probe_query(id);
    let sent = servers.iter().filter(|server| socket.send_to(&query, **server).is_ok()).count();
    if sent == 0 {
        return false;
    }
    let deadline = Instant::now() + wait;
    let mut buffer = [0u8; 1500];
    loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()) else {
            return false;
        };
        if socket.set_read_timeout(Some(left)).is_err() {
            return false;
        }
        match socket.recv_from(&mut buffer) {
            Ok((length, from)) => {
                let known = servers.iter().any(|server| std::net::SocketAddr::V4(*server) == from);
                if known && vpnsplit_net::dns::is_answer_to(&buffer[..length], id) {
                    return true;
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return false
            }
            // Windows отдаёт сюда и «порт недоступен» на прошлую отправку
            // одному из серверов — второй ещё может ответить.
            Err(_) => {}
        }
    }
}

/// Строка для журнала службы, если OpenVPN объявил, что переподключается
/// сам («SIGUSR1[soft,ping-restart] received, process restarting»). Сам он
/// пишет причину строкой выше — её служба приводит тоже. Адрес туннеля при
/// таком перезапуске пропадает на секунды (в 14:50:51 11.12.2026 — на две),
/// и по адаптеру его не поймать.
fn restart_note(prev: &str, line: &str) -> Option<String> {
    if !line.to_lowercase().contains("process restarting") {
        return None;
    }
    let mut note = "OpenVPN переподключается сам: ".to_owned();
    if !prev.is_empty() {
        note.push_str(&prev.chars().take(200).collect::<String>());
        note.push_str(" — ");
    }
    note.push_str(&line.chars().take(200).collect::<String>());
    Some(note)
}

/// Строка журнала OpenVPN без отметки времени («2026-11-22 19:20:01 »).
fn unstamped(line: &str) -> &str {
    let line = line.trim();
    let bytes = line.as_bytes();
    let stamped = bytes.len() > 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[..4].iter().all(u8::is_ascii_digit);
    if stamped {
        line[20..].trim()
    } else {
        line
    }
}

fn describe(remote: &str, wanted: bool, phase: &Phase, tunnel_up: bool, now: Instant) -> String {
    let state = match phase {
        Phase::Idle if !wanted => "не подключаюсь: ни одному приложению из списка не назначено".to_owned(),
        Phase::Idle => "готовлюсь".to_owned(),
        Phase::Foreign(name) => {
            format!("не подключаюсь: туннель «{name}» уже держит другая программа")
        }
        Phase::Running if tunnel_up => "подключено".to_owned(),
        Phase::Running => "подключаюсь…".to_owned(),
        Phase::Waiting { why, until } => format!(
            "не подключено: {why}; повтор через {} с",
            until.saturating_duration_since(now).as_secs().max(1)
        ),
        Phase::Unable(why) => format!("не подключено: {why}"),
        Phase::Off => "отключено тобой: «VPN…» → «Подключить»".to_owned(),
        Phase::NeedsCode(None) => {
            "нужен одноразовый код: «VPN…» → «Подключить…»".to_owned()
        }
        Phase::NeedsCode(Some(why)) => format!(
            "не подключено: {why}. Нужен новый одноразовый код: «VPN…» → «Подключить…»"
        ),
    };
    format!("{remote} — {state}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpnsplit_core::{AppRule, AppTarget};

    fn words(list: Vec<OsString>) -> String {
        list.iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ")
    }

    /// Журнал дочитывается с прошлого места и только до целой строки; файл,
    /// ставший короче, читается с начала; хвост — последние байты.
    #[test]
    fn the_log_is_read_in_pieces_and_from_the_tail() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-vpn-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("openvpn.log");
        let mut offset = 0;
        let mut lines: Vec<String> = Vec::new();
        std::fs::write(&path, "раз\nдва\nнедопи").unwrap();
        assert_eq!(read_new(&path, &mut offset, |line| lines.push(line.to_owned())), Some("раз
два
недопи".len() as u64));
        assert_eq!(lines, ["раз", "два"]);
        assert_eq!(offset, "раз\nдва\n".len() as u64);
        std::fs::write(&path, "раз\nдва\nнедописано\nтри\n").unwrap();
        lines.clear();
        read_new(&path, &mut offset, |line| lines.push(line.to_owned()));
        assert_eq!(lines, ["недописано", "три"]);
        // Обрезан — с начала.
        std::fs::write(&path, "новое\n").unwrap();
        lines.clear();
        read_new(&path, &mut offset, |line| lines.push(line.to_owned()));
        assert_eq!(lines, ["новое"]);
        assert_eq!(offset, "новое\n".len() as u64);

        std::fs::write(&path, "начало\nсередина\nконец\n").unwrap();
        assert_eq!(read_tail(&path, 5), "ец\n");
        assert_eq!(read_tail(&path, 1000), "начало\nсередина\nконец\n");
        assert_eq!(read_tail(&dir.join("нет"), 10), "");
        assert_eq!(read_new(&dir.join("нет"), &mut offset, |_| {}), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn openvpn_is_told_to_leave_the_machine_alone() {
        let line = words(arguments(Path::new(r"C:\ProgramData\vpnsplit\vpn-1.ovpn"), None, None));
        assert!(line.starts_with(r"--config C:\ProgramData\vpnsplit\vpn-1.ovpn "), "{line}");
        assert!(line.contains("--route-nopull"), "{line}");
        assert!(line.contains("--script-security 1"), "{line}");
        assert!(line.ends_with("--mute 20"), "{line}");
        assert!(!line.contains("--askpass") && !line.contains("--auth-user-pass"), "{line}");
        // Вхолостую — ни события остановки, ни адаптера, ни маршрута: до
        // адаптера дело не доходит.
        assert!(!line.contains("--route ") && !line.contains("--service"), "{line}");
        assert!(!line.contains("--dev-node"), "{line}");
        // По-настоящему — на названном адаптере и с маршрутом по умолчанию
        // с метрикой, при которой он ничего не притягивает.
        let live = live_arguments("evt", "OpenVPN TAP-Windows6 #2");
        assert_eq!(
            words(live.clone()),
            "--service evt 0 --dev-node OpenVPN TAP-Windows6 #2 --route 0.0.0.0 0.0.0.0 vpn_gateway 5000 \
             --connect-retry 2 10 --pull-filter ignore ping-restart --ping-restart 30"
        );
        // Имя адаптера с пробелами — одно слово.
        assert_eq!(live[4].to_string_lossy(), "OpenVPN TAP-Windows6 #2");
        // Конфиг и файлы паролей — отдельными словами, даже если в пути
        // пробелы; с логином OpenVPN не переспрашивает.
        let spaced = arguments(
            Path::new(r"C:\My Data\vpn.ovpn"),
            Some(Path::new(r"C:\My Data\vpn.pass")),
            Some(Path::new(r"C:\My Data\vpn.auth")),
        );
        assert_eq!(spaced[1].to_string_lossy(), r"C:\My Data\vpn.ovpn");
        assert_eq!(spaced[3].to_string_lossy(), r"C:\My Data\vpn.pass");
        assert_eq!(spaced[5].to_string_lossy(), r"C:\My Data\vpn.auth");
        assert!(words(spaced).contains("--auth-retry none"));
    }

    #[test]
    fn a_refused_config_is_explained_in_plain_words() {
        let wrong = "2026-11-23 00:34:15 OpenSSL: error:1C800064:Provider routines::bad decrypt:\n\
                     2026-11-23 00:34:15 Cannot load private key file [[INLINE]]\n\
                     2026-11-23 00:34:15 Error: private key password verification failed\n\
                     2026-11-23 00:34:15 Exiting due to fatal error\n";
        assert_eq!(probe_failure(wrong), "пароль ключа не подошёл");
        let option = "2026-11-23 00:34:15 Options error: Unrecognized option or missing parameter(s): ns-cert-type\n\
                      2026-11-23 00:34:15 Use --help for more information.\n";
        let said = probe_failure(option);
        assert!(said.starts_with("OpenVPN не принял конфиг: Options error"), "{said}");
        assert!(probe_failure("").contains("не сказал"));
    }

    #[test]
    fn pauses_grow_and_then_hold() {
        let seconds: Vec<u64> = (0..8).map(|n| pause(n).as_secs()).collect();
        assert_eq!(seconds, [2, 2, 5, 15, 30, 60, 60, 60]);
    }

    #[test]
    fn three_silent_probes_in_a_row_restart_the_tunnel_and_one_answer_forgives() {
        let start = Instant::now();
        let mut watch = Watch::default();
        assert_eq!(watch.after(true, start), Verdict::Alive);
        assert_eq!(watch.next, Some(start + PROBE_EVERY));
        // Одна-две тишины — ещё не повод; проверяют чаще.
        assert_eq!(watch.after(false, start), Verdict::Silent);
        assert_eq!(watch.next, Some(start + PROBE_RETRY));
        assert_eq!(watch.after(false, start), Verdict::Silent);
        // Ответ посреди тишины всё прощает.
        assert_eq!(watch.after(true, start), Verdict::Alive);
        for _ in 1..PROBE_FAILS {
            assert_eq!(watch.after(false, start), Verdict::Silent);
        }
        assert_eq!(watch.after(false, start), Verdict::Restart { fails: PROBE_FAILS, hold: WATCH_GAPS[0] });
        assert!(watch.due && watch.next.is_none() && watch.fails == 0);
        // Первый ответ после перезапуска — видно, что помог.
        assert_eq!(watch.after(true, start), Verdict::Healed);
        assert_eq!(watch.after(true, start), Verdict::Alive);
        assert!(watch.hold.is_none() && watch.step == 0);
    }

    #[test]
    fn a_tunnel_that_stays_dead_is_restarted_ever_more_rarely() {
        let start = Instant::now();
        let mut watch = Watch::default();
        let mut now = start;
        let mut holds = Vec::new();
        for _ in 0..5 {
            loop {
                if let Verdict::Restart { hold, .. } = watch.after(false, now) {
                    holds.push(hold);
                    watch.due = false;
                    break;
                }
                // Пока пауза не вышла, тишина остаётся тишиной.
                now += PROBE_RETRY;
            }
        }
        assert_eq!(holds, [WATCH_GAPS[0], WATCH_GAPS[1], WATCH_GAPS[2], WATCH_GAPS[2], WATCH_GAPS[2]]);
        // Между перезапусками прошла как раз пауза — не меньше.
        assert!(now - start >= WATCH_GAPS[0] + WATCH_GAPS[1] + WATCH_GAPS[2] * 2);
    }

    #[test]
    fn a_tunnel_going_down_does_not_reset_the_pause() {
        let start = Instant::now();
        let mut watch = Watch::default();
        for _ in 0..PROBE_FAILS {
            watch.after(false, start);
        }
        assert!(watch.due);
        let hold = watch.hold;
        watch.idle();
        assert_eq!((watch.fails, watch.next, watch.hold, watch.step), (0, None, hold, 1));
    }

    /// Сервер имён на 127.0.0.1: отвечает на запрос так, как велит `answer`
    /// (`None` — молчит). Порт — какой дала система.
    fn resolver(answer: fn(&mut [u8])) -> std::net::SocketAddrV4 {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(address) = socket.local_addr().unwrap() else { unreachable!() };
        std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            if let Ok((length, from)) = socket.recv_from(&mut buffer) {
                let reply = &mut buffer[..length];
                answer(reply);
                let _ = socket.send_to(reply, from);
            }
        });
        address
    }

    #[test]
    fn the_probe_is_answered_by_a_live_server() {
        let live = resolver(|reply| reply[2] |= 0x80);
        assert!(probe_tunnel(Ipv4Addr::LOCALHOST, &[live], Duration::from_secs(2)));
    }

    #[test]
    fn one_live_server_of_two_is_enough() {
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(silent_address) = silent.local_addr().unwrap() else { unreachable!() };
        let live = resolver(|reply| reply[2] |= 0x80);
        assert!(probe_tunnel(Ipv4Addr::LOCALHOST, &[silent_address, live], Duration::from_secs(2)));
        drop(silent);
    }

    #[test]
    fn silence_and_strangers_are_not_an_answer() {
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(silent_address) = silent.local_addr().unwrap() else { unreachable!() };
        let began = Instant::now();
        assert!(!probe_tunnel(Ipv4Addr::LOCALHOST, &[silent_address], Duration::from_millis(300)));
        let took = began.elapsed();
        assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(2), "{took:?}");
        // Ответ, но на чужой номер, — не ответ.
        let wrong = resolver(|reply| {
            reply[2] |= 0x80;
            reply[1] ^= 1;
        });
        assert!(!probe_tunnel(Ipv4Addr::LOCALHOST, &[wrong], Duration::from_millis(300)));
        // Свой же запрос, отражённый назад, — тоже нет.
        let echo = resolver(|_| {});
        assert!(!probe_tunnel(Ipv4Addr::LOCALHOST, &[echo], Duration::from_millis(300)));
        drop(silent);
    }

    #[test]
    fn a_probe_from_an_address_the_machine_lacks_fails_quietly() {
        let any = std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53);
        assert!(!probe_tunnel(Ipv4Addr::new(203, 0, 113, 7), &[any], Duration::from_millis(100)));
        assert!(!probe_tunnel(Ipv4Addr::LOCALHOST, &[], Duration::from_millis(100)));
    }

    #[test]
    fn the_probe_asks_the_vpn_server_of_names_and_a_public_one() {
        let pushed = Ipv4Addr::new(10, 77, 0, 1);
        let [one, eight] = vpnsplit_core::hook::DEFAULT_DNS.map(Ipv4Addr::from);
        assert_eq!(probe_servers(&[pushed, Ipv4Addr::new(10, 77, 0, 2)]), [pushed, one]);
        assert_eq!(probe_servers(&[]), [one, eight]);
        // Сервер подключения и есть публичный — второй берётся другой.
        assert_eq!(probe_servers(&[one]), [one, eight]);
    }

    #[test]
    fn openvpn_restarting_by_itself_is_noted_with_its_reason() {
        let note = restart_note(
            "[server] Inactivity timeout (--ping-restart), restarting",
            "SIGUSR1[soft,ping-restart] received, process restarting",
        )
        .unwrap();
        assert!(note.starts_with("OpenVPN переподключается сам: [server] Inactivity timeout"), "{note}");
        assert!(note.ends_with("SIGUSR1[soft,ping-restart] received, process restarting"), "{note}");
        assert_eq!(
            restart_note("", "SIGUSR1[soft,tls-error] received, process restarting").as_deref(),
            Some("OpenVPN переподключается сам: SIGUSR1[soft,tls-error] received, process restarting")
        );
        // Выход по нашей просьбе — не перезапуск.
        assert_eq!(restart_note("x", "SIGTERM[hard,] received, process exiting"), None);
        assert_eq!(restart_note("x", "Initialization Sequence Completed"), None);
    }

    #[test]
    fn the_log_scan_collects_restarts_and_keeps_the_line_above() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-restarts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::scratch(dir.clone());
        let hub = Arc::new(Hub {
            store: store.clone(),
            claimed: Mutex::new(HashMap::new()),
            listener: Mutex::new(None),
            probing: Mutex::new(()),
        });
        let config = ovpn::sanitize(
            "client\ndev tun\nremote 203.0.113.7 3333\n<ca>\nA\n</ca>\n<cert>\nB\n</cert>\n<key>\nC\n</key>\n",
        )
        .unwrap();
        let vpn = Vpn::new(&store, &hub, 4, "Тест", &config);
        let mut log = String::new();
        for _ in 0..(RESTART_NOTES + 2) {
            log.push_str("2026-12-11 14:50:51 [server] Inactivity timeout (--ping-restart), restarting\n");
            log.push_str("2026-12-11 14:50:51 SIGUSR1[soft,ping-restart] received, process restarting\n");
        }
        std::fs::write(dir.join("openvpn-4.log"), &log).unwrap();
        vpn.pushed();
        let notes = std::mem::take(&mut vpn.log.lock().unwrap().restarts);
        assert_eq!(notes.len(), RESTART_NOTES, "повторы не копятся без предела");
        assert!(notes[0].contains("Inactivity timeout"), "{}", notes[0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_previous_openvpn_log_belongs_to_the_connection() {
        let files = Files::of(9);
        assert_eq!(files.prev_log, "openvpn-9.prev.log");
        assert!(files.all().contains(&&files.prev_log), "убирается вместе с подключением");
    }

    #[test]
    fn the_reason_is_the_line_above_the_farewell() {
        let log = "2026-11-22 19:20:01 OpenVPN 2.7.6 [git:release] Windows\n\
                   2026-11-22 19:20:01 Options error: Unrecognized option or missing parameter(s): bogus\n\
                   2026-11-22 19:20:01 Use --help for more information.\n";
        assert_eq!(
            last_words(log).as_deref(),
            Some("Options error: Unrecognized option or missing parameter(s): bogus")
        );
        let log = "2026-11-22 19:20:05 All tap-windows6 adapters on this system are currently in use or disabled.\n\
                   2026-11-22 19:20:05 Exiting due to fatal error\n";
        // Слова «error» в причине нет — но прощание причиной не становится.
        assert!(last_words(log).unwrap().starts_with("All tap-windows6 adapters"));
        // А если кроме прощания ничего нет — хотя бы оно.
        assert_eq!(
            last_words("2026-11-22 19:20:05 Exiting due to fatal error\n").as_deref(),
            Some("Exiting due to fatal error")
        );
        let log = "2026-11-22 19:20:05 TLS Error: TLS key negotiation failed to occur within 60 seconds\n\
                   2026-11-22 19:20:05 SIGTERM[soft,exit-with-notification] received, process exiting\n";
        assert!(last_words(log).unwrap().starts_with("TLS Error"));
        assert_eq!(last_words("\n\n"), None);
        // Строка без отметки времени остаётся как есть.
        assert_eq!(unstamped("  просто строка "), "просто строка");
    }

    #[test]
    fn the_state_says_what_a_person_needs_to_know() {
        let now = Instant::now();
        let say = |wanted, phase: Phase, up| describe("s:1 (udp)", wanted, &phase, up, now);
        assert!(say(false, Phase::Idle, false).contains("не назначено"));
        // Запущенный OpenVPN — ещё не туннель: «подключено» только когда
        // туннель виден в сети.
        assert_eq!(say(true, Phase::Running, false), "s:1 (udp) — подключаюсь…");
        assert_eq!(say(true, Phase::Running, true), "s:1 (udp) — подключено");
        let foreign = say(true, Phase::Foreign("TAP".to_owned()), true);
        assert!(foreign.contains("«TAP»") && foreign.contains("другая программа"), "{foreign}");
        let waiting = say(
            true,
            Phase::Waiting { why: "нет адаптера".to_owned(), until: now + Duration::from_secs(15) },
            false,
        );
        assert!(waiting.contains("нет адаптера") && waiting.contains("через 15 с"), "{waiting}");
        // Время вышло, а строку ещё не обновили — минуса и нуля не бывает.
        let late = describe(
            "s",
            true,
            &Phase::Waiting { why: "x".to_owned(), until: now },
            false,
            now + Duration::from_secs(9),
        );
        assert!(late.contains("через 1 с"), "{late}");
        // Подключение по коду говорит, чего ждёт и чем кончилось прошлое.
        let code = say(true, Phase::NeedsCode(None), false);
        assert!(code.contains("нужен одноразовый код") && code.contains("Подключить"), "{code}");
        let again = say(true, Phase::NeedsCode(Some(BAD_CODE.to_owned())), false);
        assert!(again.contains("не принял") && again.contains("новый одноразовый код"), "{again}");
    }

    #[test]
    fn a_connection_is_wanted_by_the_rules_that_name_it() {
        let rule = |target: &str, vpn: Option<&str>| AppRule {
            vpn: vpn.map(str::to_owned),
            ..AppRule::tunnel_family(AppTarget::Package(target.to_owned()))
        };
        let policy = |rules: Vec<AppRule>| Policy { rules, ..Policy::default() };
        // Правило без названия держит первое подключение — и только его.
        let unnamed = policy(vec![rule("chat", None)]);
        assert!(wanted(&unnamed, "Зарубежный", true));
        assert!(!wanted(&unnamed, "Работа", false));
        // Названное — своё, как бы ни было набрано имя и каким бы по счёту
        // оно ни стояло.
        let named = policy(vec![rule("firefox", Some("работа"))]);
        assert!(wanted(&named, "Работа", false));
        assert!(!wanted(&named, "Зарубежный", true));
        // Пустой список не держит ничего.
        assert!(!wanted(&policy(Vec::new()), "Работа", true));
        // Правило «напрямую» туннеля не просит.
        let mut direct = rule("x", Some("Работа"));
        direct.routing = Routing::Direct;
        assert!(!wanted(&policy(vec![direct]), "Работа", true));
    }

    #[test]
    fn names_are_one_line_and_the_list_survives_the_disk() {
        assert_eq!(check_name("  Работа ").as_deref(), Ok("Работа"));
        assert!(check_name("   ").is_err());
        assert!(check_name("a\nb").is_err());
        assert!(check_name(&"я".repeat(NAME_LIMIT)).is_ok());
        assert!(check_name(&"я".repeat(NAME_LIMIT + 1)).is_err());
        assert!(same_name("Работа", "РАБОТА") && !same_name("Работа", "Работа 2"));
        let index = vec![(1, "Зарубежный".to_owned()), (4, "Работа \"офис\"".to_owned())];
        assert_eq!(index_from_json(&index_to_json(&index)), Some(index));
        assert_eq!(index_from_json("{}"), None);
        assert_eq!(index_from_json(r#"[{"id":"один","name":"x"}]"#), None);
        assert_eq!(index_from_json("[]"), Some(Vec::new()));
    }

    #[test]
    fn connections_are_kept_between_starts_and_forgotten_by_name() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-vpn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::scratch(dir.clone());
        let source = "client\ndev tun\nremote 203.0.113.7 3333\nredirect-gateway def1\n\
                      <ca>\nA\n</ca>\n<cert>\nB\n</cert>\n<key>\nC\n</key>\n";
        let locked = source.replace("<key>\nC\n", "<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nC\n");
        let login = format!("{source}auth-user-pass\n");
        let none = Secrets::default();

        let vpns = Vpns::open(store.clone());
        assert!(vpns.states().is_empty());
        assert!(vpns.set_config(Some("Работа"), "up evil.bat\n", none).is_err());
        // Без пароля ключа и без логина, когда они нужны, — отказ до всякой
        // проверки и без следов на диске.
        assert!(vpns.set_config(Some("Работа"), &locked, none).unwrap_err().contains("пароль"));
        assert!(vpns.set_config(Some("Работа"), &login, none).unwrap_err().contains("логин"));
        let empty = Secrets { key_password: Some(""), login: Some(("", "")) };
        assert!(vpns.set_config(Some("Работа"), &locked, empty).is_err());
        assert!(vpns.set_config(Some("  "), source, none).is_err());
        assert!(vpns.states().is_empty());
        // Там, где OpenVPN установлен, конфиг проверяет он сам — и «ключ»
        // из одной буквы не примет. Отвергнутое не сохраняется, а файлы
        // проверки её не переживают.
        if find_openvpn().is_some() {
            let error = vpns.set_config(Some("Работа"), source, none).unwrap_err();
            assert!(error.starts_with("OpenVPN не принял конфиг"), "{error}");
            assert!(vpns.states().is_empty(), "отвергнутое не сохраняется");
            for name in [PROBE_CONFIG, PROBE_PASS, PROBE_AUTH, PROBE_LOG] {
                assert!(!dir.join(name).exists(), "{name} пережил проверку");
            }
        }

        // Дальше — принятые конфиги, как если бы проверка прошла.
        let add = |vpns: &Vpns, id: u32, name: &str, text: &str, secrets: Secrets| {
            let config = ovpn::sanitize(text).unwrap();
            let vpn = Vpn::new(&vpns.store, &vpns.hub, id, name, &config);
            vpn.accept(&config, secrets, true).unwrap();
            vpns.list().push(vpn);
            vpns.save_index();
        };
        add(&vpns, 1, "Зарубежный", &locked, Secrets { key_password: Some("пароль"), login: None });
        add(&vpns, 2, "Работа", &login, Secrets { key_password: None, login: Some(("иван", "тайна")) });
        assert_eq!(store.load_text("vpn-1.pass").as_deref(), Some("пароль\n"));
        assert_eq!(store.load_text("vpn-2.auth").as_deref(), Some("иван\nтайна\n"));
        // На диске — очищенное, а не присланное; логин в конфиг не попал.
        let saved = store.load_text("vpn-2.ovpn").unwrap();
        // На диске — очищенное, а не присланное. Вход по логину в тексте
        // помечен: по нему служба после перезапуска знает, что OpenVPN
        // нужен файл с логином.
        assert!(!saved.contains("redirect-gateway") && saved.contains("auth-user-pass"), "{saved}");
        let states = vpns.states();
        assert_eq!(states.len(), 2);
        assert_eq!(states[0].name, "Зарубежный");
        // Потоки не запущены, приложений нет — подключаться не для кого.
        assert!(states[1].line.starts_with("203.0.113.7:3333 (udp) — не подключаюсь"), "{}", states[1].line);
        assert!(!states[0].connected && states[0].address.is_none());

        // Пока ничего не поднято, названному правилу некуда, а правилу без
        // названия — в первое подключение, то есть тоже пока некуда.
        let rule = |target: &str, vpn: Option<&str>| AppRule {
            vpn: vpn.map(str::to_owned),
            ..AppRule::tunnel_family(AppTarget::Package(target.to_owned()))
        };
        let policy = Policy {
            rules: vec![rule("chat", None), rule("fox", Some("работа")), rule("gone", Some("Нет такого"))],
            ..Policy::default()
        };
        let specs = vpns.specs(&policy);
        assert_eq!(specs.len(), 3);
        if vpns.hub.foreign().is_none() {
            assert!(specs.values().all(|spec| spec.via == lanes::Via::Nowhere), "{specs:?}");
        } else {
            // На машине, где туннель держит другая программа, правило без
            // названия идёт в него; названные — всё равно никуда.
            assert!(matches!(specs["pkg:chat"].via, lanes::Via::Adapter(_)));
            assert_eq!(specs["pkg:fox"].via, lanes::Via::Nowhere);
            assert_eq!(specs["pkg:gone"].via, lanes::Via::Nowhere);
        }

        // Следующий запуск службы находит оба сам, в том же порядке.
        let again = Vpns::open(store.clone());
        let names: Vec<String> = again.states().into_iter().map(|state| state.name).collect();
        assert_eq!(names, ["Зарубежный", "Работа"]);
        // И помнит, чем каждое входит: первое — паролем ключа, второе —
        // логином. Кода не просит ни одно, и подсунуть его нельзя.
        {
            let list = again.list();
            let how = |at: usize| {
                let inner = list[at].lock();
                (inner.askpass, inner.auth, inner.by_code)
            };
            assert_eq!(how(0), (true, false, false));
            assert_eq!(how(1), (false, true, false));
        }
        assert!(again.connect("Работа", "123456").unwrap_err().contains("не нужен"));
        assert!(again.connect("Нет такого", "123456").is_err());
        // Подключение по коду: без назначенного приложения код не берётся,
        // а назначенное ждёт именно его.
        let coded = format!("{login}static-challenge \"Enter OTP token:\" 1\n");
        add(&again, 3, "По коду", &coded, Secrets { key_password: None, login: Some(("иван", "тайна")) });
        assert!(again.states()[2].by_code && !again.states()[1].by_code);
        assert!(again.connect("по коду", "12 34").is_err(), "пробел в коде");
        assert!(again.connect("по коду", "123456").unwrap_err().contains("не назначено"));
        let reread = Vpns::open(store.clone());
        assert!(reread.list()[2].lock().by_code, "после перезапуска код всё так же нужен");
        // Порядок — это и есть «по умолчанию»: первое. Его меняют, и он
        // переживает перезапуск; как и «отключено человеком» и новый логин.
        reread.act("работа", VpnAction::MakeDefault).unwrap();
        reread.act("Зарубежный", VpnAction::Disconnect).unwrap();
        let states = reread.states();
        assert_eq!(states[0].name, "Работа");
        assert!(states[0].login && !states[1].login);
        assert!(states[1].off && states[1].line.contains("отключено тобой"), "{}", states[1].line);
        assert!(reread.act("Нет такого", VpnAction::Connect).is_err());
        reread.set_login("Работа", "пётр", "новый").unwrap();
        assert_eq!(store.load_text("vpn-2.auth").as_deref(), Some("пётр\nновый\n"));
        assert!(reread.set_login("Зарубежный", "a", "b").unwrap_err().contains("без логина"));
        assert!(reread.set_login("Работа", "", "b").is_err());
        let later = Vpns::open(store.clone());
        let states = later.states();
        assert_eq!((states[0].name.as_str(), states[1].name.as_str()), ("Работа", "Зарубежный"));
        assert!(states[1].off && !states[0].off);
        later.act("Зарубежный", VpnAction::Connect).unwrap();
        later.act("Зарубежный", VpnAction::MakeDefault).unwrap();
        let states = later.states();
        assert!(states[0].name == "Зарубежный" && !states[0].off);
        assert!(!dir.join("vpn-1.off").exists());
        later.clear_config(Some("По коду")).unwrap();
        // Пропал пароль — подключение не используется и из списка уходит.
        store.remove("vpn-1.pass").unwrap();
        let without = Vpns::open(store.clone());
        assert_eq!(without.states().len(), 1);
        assert_eq!(without.states()[0].name, "Работа");
        // Его файлы уходят вместе с ним: ни конфига с ключом, ни пометок.
        assert!(!dir.join("vpn-1.ovpn").exists() && !dir.join("vpn-1.off").exists());
        // Забыть по имени — файлов нет; того, чего нет, забыть нельзя.
        assert!(without.clear_config(Some("Зарубежный")).is_err());
        without.clear_config(Some("РАБОТА")).unwrap();
        assert!(without.states().is_empty());
        assert_eq!(store.load_text("vpn-2.ovpn"), None);
        assert_eq!(store.load_text("vpn-2.auth"), None);
        assert_eq!(store.load_text(INDEX_FILE), None);
        assert!(Vpns::open(store.clone()).states().is_empty());
        // Без своих подключений указаний перехвату нет вовсе.
        assert!(without.specs(&policy).is_empty());

        // Конфиг первой версии становится подключением «VPN».
        store.save_secret(OLD_CONFIG, &ovpn::sanitize(source).unwrap().text).unwrap();
        let old = Vpns::open(store.clone());
        assert_eq!(old.states().len(), 1);
        assert_eq!(old.states()[0].name, "VPN");
        assert!(store.load_text(OLD_CONFIG).is_none() && store.load_text("vpn-1.ovpn").is_some());
        old.clear_config(None).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Долгая системная программа — `ping` по себе на полминуты.
    fn slow_tool() -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        PathBuf::from(root).join("System32").join("PING.EXE")
    }

    #[test]
    fn a_hung_tool_is_cut_off_at_its_deadline() {
        let started = Instant::now();
        let error = run_tool(&slow_tool(), &["-n", "30", "127.0.0.1"], Duration::from_millis(300), &|| false)
            .unwrap_err();
        assert!(error.contains("не закончил"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_tool_is_dropped_as_soon_as_the_connection_leaves() {
        let started = Instant::now();
        let asked = std::cell::Cell::new(0);
        // Третий вопрос «не пора ли» — уже пора.
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() >= 3
        };
        let error = run_tool(&slow_tool(), &["-n", "30", "127.0.0.1"], Duration::from_secs(60), &stop).unwrap_err();
        assert!(error.contains("брошен"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_quick_tool_is_heard_out() {
        // Неизвестный ключ: ping сразу выходит с ошибкой.
        let (success, _) = run_tool(&slow_tool(), &["-нет-такого"], Duration::from_secs(30), &|| false).unwrap();
        assert!(!success);
    }

    #[test]
    fn a_tale_that_never_ends_is_not_awaited() {
        let (tx, rx) = channel::<()>();
        // Чтение, которое не кончается, пока жив `tx`, — как stderr,
        // унесённый потомком вне задания.
        let endless = std::thread::spawn(move || {
            let _ = rx.recv();
            b"never".to_vec()
        });
        let started = Instant::now();
        assert!(hear_out(endless, Duration::from_millis(200)).is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(tx);
        let done = std::thread::spawn(|| b"done".to_vec());
        assert_eq!(hear_out(done, Duration::from_secs(5)).as_deref(), Some(&b"done"[..]));
    }

    #[test]
    fn a_broken_list_is_set_aside_and_its_files_are_not_reused() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-vpn-broken-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::scratch(dir.clone());
        // Списка нет — это пустой список, и верить ему можно.
        assert_eq!(read_index(&store), (Vec::new(), true));
        // Обрезанный сбоем питания список не стирается, а откладывается.
        std::fs::write(dir.join(INDEX_FILE), b"[{\"id\":1,\"na").unwrap();
        std::fs::write(dir.join("vpn-1.ovpn"), b"client
").unwrap();
        std::fs::write(dir.join("vpn-1.off"), b"").unwrap();
        let vpns = Vpns::open(store.clone());
        assert!(vpns.states().is_empty());
        assert!(dir.join("vpns.json.broken").is_file(), "битый список отложен");
        assert!(dir.join("vpn-1.ovpn").is_file(), "конфиг за битым списком не тронут");
        // Новое подключение не наследует ни номер, ни пометку «отключено».
        assert_eq!(next_id(&vpns.list(), &[], &dir), 2);
        // Номер, который сейчас забывается, тоже занят, хотя в списке его нет.
        assert_eq!(next_id(&vpns.list(), &[5], &dir), 6);
        assert_eq!(id_of_file("vpn-12.ovpn"), Some(12));
        assert_eq!(id_of_file("openvpn-3.log"), Some(3));
        assert_eq!(id_of_file("openvpn-3.prev.log"), Some(3));
        assert_eq!(id_of_file("vpn-7.pass.tmp-1"), Some(7));
        assert_eq!(id_of_file("vpns.json"), None);
        assert_eq!(id_of_file("vpn-.ovpn"), None);
        assert_eq!(id_of_file("vpn-+1.ovpn"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unread_list_is_not_overwritten_by_the_first_change() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-vpn-unread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::scratch(dir.clone());
        // Каталог на месте списка читается с ошибкой, но не `NotFound` —
        // как файл, который держит антивирус.
        std::fs::create_dir_all(dir.join(INDEX_FILE)).unwrap();
        std::fs::write(dir.join(INDEX_FILE).join("прежний"), b"").unwrap();
        let vpns = Vpns::open(store.clone());
        assert!(vpns.states().is_empty());
        assert!(dir.join(INDEX_FILE).is_dir(), "при запуске не прочитанный список не трогается");
        // Первая перемена: прежний список уходит в сторону, а не затирается.
        let config = ovpn::sanitize(
            "client\ndev tun\nremote 203.0.113.7 3333\n<ca>\nA\n</ca>\n<cert>\nB\n</cert>\n<key>\nC\n</key>\n",
        )
        .unwrap();
        vpns.list().push(Vpn::new(&vpns.store, &vpns.hub, 1, "Новое", &config));
        vpns.save_index();
        assert!(dir.join("vpns.json.broken").join("прежний").is_file(), "прежний список отложен целым");
        assert_eq!(read_index(&store), (vec![(1, "Новое".to_owned())], true));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
