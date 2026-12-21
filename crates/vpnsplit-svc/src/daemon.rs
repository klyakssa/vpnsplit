//! Работа службы: состояние, канал для клиентов, слежение за туннелем.
//!
//! Одинаково работает и как служба Windows, и в консоли (`vpnsplit-svc run`):
//! отличается только хранилище.
//!
//! Ни таймеров, ни опросов: канал ждёт клиента в ConnectNamedPipe, сеть
//! сообщает о себе обработчиком, процессы — событиями ETW. Просыпается
//! служба только тогда, когда в системе что-то действительно произошло.
//! Исключение одно — проверка сеанса движка фильтрации раз в полминуты
//! (`GUARD_CHECK`): о его пропаже события нет.
//!
//! У слежения за процессами цена выше, чем у остального: ETW будит нас на
//! каждый старт и каждое завершение процесса в системе, а не только своих.
//! Поэтому в обработчике нельзя делать ничего тяжёлого — там только один
//! вопрос «чей это образ», а всё остальное уходит в отдельный поток и
//! только для приложений из списка.

use crate::procs::{self, Running, Table};
use crate::store::{Hush, Store};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use vpnsplit_core::{Event, Policy, Request, Response, Status, TunnelState};
use vpnsplit_net::etw::{ProcessEvent, ProcessWatcher};
use vpnsplit_net::pipe::{Connection, Instance, Server};
use vpnsplit_net::stall::{Remote, Watch};
use vpnsplit_net::watch::Watcher;
use vpnsplit_net::wfp;

/// Сколько держится запрет при проверке. Достаточно, чтобы успеть
/// запустить приложение и увидеть отказ, и мало, чтобы о нём забыть.
const CHECK_SECONDS: u64 = 12;

struct State {
    policy: Policy,
    tunnel: TunnelState,
    processes: Table,
}

pub struct Shared {
    state: Mutex<State>,
    /// Подписки: чьи, их очереди и чем прервать запись того, кто не читает.
    /// Запись убирает сама подписка, уходя (`Subscription`). Замок —
    /// последний: под ним в журнал не пишется и других замков не берётся.
    subscribers: Mutex<Subscribers<Remote>>,
    store: Store,
    /// Kill-switch. `None` — движок фильтрации открыть не удалось (в
    /// консоли без прав администратора это обычное дело), и тогда защиты
    /// от утечки для незахученных приложений нет.
    ///
    /// Под этим замком — только добавление и снятие фильтров. Знаки
    /// приложений (`wfp::AppId::of` открывает файл) и проверка сетевых путей
    /// (читает части пути на диске) делаются до него: медленный диск не
    /// должен задерживать запреты остальным приложениям при падении
    /// туннеля. Вложенно он берётся только перед `state`
    /// (`refresh_killswitch`), обратного порядка нигде нет.
    guard: Mutex<Option<wfp::Guard>>,
    /// Сколько приложений сейчас под запретом kill-switch — для GetStatus,
    /// чтобы вопрос о состоянии не ждал замка `guard`. Пишется под ним.
    killswitch_blocked: AtomicUsize,
    /// Сеанс движка фильтрации пропал и ещё не открыт заново, и об этом
    /// уже сказано в журнале (`revive_guard`).
    guard_lost: AtomicBool,
    /// Сомнение в сеансе движка фильтрации: проверка кончилась кодом, не
    /// означающим потерю сеанса (`judge_guard`). Берётся только в
    /// `revive_guard` и ни с каким другим замком вместе.
    guard_doubt: Mutex<Option<GuardDoubt>>,
    /// Программы на сетевых путях, о которых уже сказано в журнале: чей
    /// пересмотр (`local_only`) → пути со сложенным регистром. Замок —
    /// последний в любом порядке: под ним ничего не берётся и в журнал не
    /// пишется.
    network_noted: Mutex<HashMap<&'static str, HashSet<String>>>,
    /// Самопроверка разбора родителя в событиях ETW.
    parent_check: Mutex<ParentCheck>,
    /// Такая же самопроверка пути к образу из события: он находится в
    /// нагрузке по своему началу и переводится из записи ядра в привычную,
    /// и оба шага могут ошибиться молча. Счётчики те же, смысл тот же.
    image_check: Mutex<ParentCheck>,
    /// Работающий путь B, если он сейчас включён.
    engine: Mutex<Option<EngineSlot>>,
    /// Решения о движке пути B — по одному за раз: «посмотреть в ячейку,
    /// собрать и запустить движок, положить его туда» (`refresh_engine`,
    /// `path_b`) и «забрать и остановить». Без этого два одновременных
    /// SetPolicy оба видели пустую ячейку и поднимали два движка, и один
    /// из них, выброшенный из ячейки, продолжал перехватывать без присмотра.
    ///
    /// Порядок замков: `policy_serial` → `engine_serial` → всё остальное
    /// (`state`, ячейка `engine`, `restarts`, `carried`, `divert_error`, а
    /// при поломке пути B и `guard` с `learned` — пересмотр kill-switch в
    /// `retire_broken`). Держащий его ждёт
    /// остановки рабочих потоков движка и открытия ручек; ни рабочие потоки,
    /// ни поток ETW этот замок не берут, поэтому ждать их под ним можно.
    /// Сломавшийся рабочий поток, докладывая о поломке, берёт `guard`,
    /// `learned`, `state` и ячейку (`watch_breakdown`) — но не этот замок и
    /// не `policy_serial`, а под теми четырьмя движок никто не
    /// останавливает. Сам опыт (`path_b`) свои секунды под ним не спит.
    engine_serial: Mutex<()>,
    /// Запись о тех, кто был под присмотром до остановки службы, ещё не
    /// прочитана. Читает её (и удаляет файл) тот `refresh_engine`, который
    /// первым после старта действительно создаёт движок, — под
    /// `engine_serial`: канал работает раньше, чем старт доходит до пути B,
    /// и SetPolicy, успевший первым, иначе поднимал движок без неё, а
    /// стартовый вызов находил движок готовым и выбрасывал её.
    family_unread: std::sync::atomic::AtomicBool,
    /// Служба запущена впервые в этой сборке — после обновления
    /// (`update::first_run_of_build`). Тогда соединения приложений из
    /// списка, оставшиеся мимо VPN, первый движок рвёт сам, не спрашивая
    /// (`Engine::take_over_at_start`): человек ничего не менял, а связь
    /// прервалась на секунды обновления — ей и вернуться через VPN.
    after_update: bool,
    /// Правки списка (SetPolicy) — по одной за раз, целиком: проверка,
    /// запись на диск, состояние и всё, что от списка зависит. Иначе две
    /// одновременные правки могли оставить на диске одну политику, а в
    /// памяти другую. Берётся первым, раньше всех остальных замков.
    policy_serial: Mutex<()>,
    /// Запись `learned.json` и `alone.json` — по одной за раз, со снимком,
    /// снятым уже под этим замком: последней на диск ложится самая свежая
    /// копия. Сами данные под своими замками на время записи не держатся —
    /// их на каждый запуск процесса спрашивает поток ETW. Берутся раньше
    /// замков `learned` и `alone`.
    learned_disk: Mutex<()>,
    alone_disk: Mutex<()>,
    /// Программы, виденные под правилами пути B. Нужны запретам на время
    /// простоя: правило называет одну программу, а ведёт и её потомков; у
    /// правила на значок-запускатель настоящая программа вообще другая.
    learned: Mutex<crate::store::Learned>,
    /// День последней записи виденных программ (`learned.json` и дни к нему
    /// в `learned-seen.json`, см. `store::today`). Что
    /// уже известная программа снова замечена под правилом, пишется на диск
    /// не чаще раза в сутки: день нужен сроку давности, а писать файл на
    /// каждый запуск процесса незачем.
    learned_written: std::sync::atomic::AtomicU32,
    /// В памяти есть дни «видели под правилом», ещё не записанные на диск.
    /// Меняется под замком `learned`. Их дописывает остановка службы: машину
    /// выключают каждый вечер, и без этого на диск попадал бы только первый
    /// за день.
    learned_dirty: std::sync::atomic::AtomicBool,
    /// Программы, которые видели и под правилом, и запущенными сами по
    /// себе (`git`, `wsl`, запущенные приложением из списка). Им сеть на
    /// время простоя не закрывается: запрет стоит на образ и оставил бы
    /// без неё всех. Решение пользователя от 22.11.2026.
    alone: Mutex<crate::store::Alone>,
    /// Каким приложениям сейчас закрыта сеть на время простоя службы.
    standing: Mutex<Vec<std::path::PathBuf>>,
    /// Запреты пересматриваются по одному разу за раз: пересмотр — это
    /// «посмотрел и поправил», и два одновременных сошлись бы на разном.
    standing_serial: Mutex<()>,
    /// Работа для потока пересмотра (`request_standing`). Замок — последний:
    /// под ним ничего не берётся и в журнал не пишется.
    standing_queue: Mutex<StandingQueue>,
    /// О каких пределах выученных программ уже сказано в журнале
    /// (`learned_full`): правило, а пустая строка — общий предел. Замок —
    /// последний.
    learned_full_noted: Mutex<HashSet<String>>,
    /// Когда последний раз выбрасывались записи о мёртвых процессах
    /// (`sweep_processes`). Замок — сам по себе.
    processes_swept: Mutex<Option<Instant>>,
    /// Каталог Windows: программы из него под запреты на время простоя не
    /// берутся (см. `store::worth_remembering`).
    system_root: std::path::PathBuf,
    /// Временные каталоги: программы из них тоже не берутся (см.
    /// `store::temp_roots`).
    temp_roots: Vec<std::path::PathBuf>,
    /// Запись родословной на диск идёт из двух мест — из потока, который
    /// пишет её при каждой перемене, и при штатной остановке. Писать разом
    /// им нельзя: файл один, временный файл тоже.
    family_serial: Mutex<()>,
    /// Служба уходит: пишущему родословную пора остановиться, последнее
    /// слово за записью при остановке.
    leaving: std::sync::atomic::AtomicBool,
    /// Своё подключение OpenVPN: служба сама держит туннель, если ей дали
    /// конфиг. Без конфига туннель — по-прежнему забота другой программы.
    vpn: Arc<crate::vpn::Vpns>,
    /// Состояние подключений, каким его разослали в последний раз: о том,
    /// что не изменилось, подписчикам не сообщается.
    vpn_seen: Mutex<Vec<vpnsplit_core::VpnState>>,
    /// Почему перехват (путь B) не поднялся, если не поднялся. Окно
    /// показывает это человеку: «подробности в журнале» на чужой машине —
    /// не ответ.
    divert_error: Mutex<Option<String>>,
    /// Перезапуски перехвата после поломки (`restart_engine`). Замок берётся
    /// сам по себе или под `engine_serial`; под ним другие не берутся.
    restarts: Mutex<Restarts>,
    /// Сломавшийся движок, у которого следующий созданный перенимает
    /// родословную и уведённые потоки (`Engine::inherit`). Забирает его тот
    /// `refresh_engine`, который создаёт движок, — под `engine_serial`, как
    /// и запись о родословной (`family_unread`). Замок — как у `restarts`.
    carried: Mutex<Option<Arc<crate::redirect::Engine>>>,
    /// Путь B сломался и ещё не поднят заново: от того, как сломавшийся
    /// поток доложил о поломке (`watch_breakdown`, ещё до того, как его ручки
    /// отпущены) или служба взялась за сломанный движок (`restart_engine`,
    /// `refresh_engine`), до того, как новый встал в ячейку, правил пути B
    /// не осталось или служба ушла. Пока он поднят, kill-switch закрывает
    /// сеть целям правил пути B и программам, виденным под ними
    /// (`killswitch_wanted`), и при живом туннеле: без перехвата их
    /// соединения шли бы мимо VPN.
    ///
    /// Пишется только через `set_outage`, и всякая перемена кончается
    /// пересмотром kill-switch (`refresh_engine` пересматривает и тогда,
    /// когда за вызов отметка побывала поднятой и снова снята). Пишется под
    /// `engine_serial`, кроме доклада о поломке: его поток ждёт остановка,
    /// которую зовут под этим замком (см. `watch_breakdown` — почему это не
    /// гонка). Потому за работающим движком отметка снимается только через
    /// `outage_cleared_behind` (снять, затем перепроверить поломку), иначе
    /// снятие затирало бы отметку доклада. Читается без замков.
    divert_outage: AtomicBool,
}

/// Работа для потока пересмотра запретов (`Shared::request_standing`).
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct Chores {
    /// Записать программы «сами по себе».
    alone: bool,
    /// Записать виденные программы.
    learned: bool,
    /// Пересмотреть запреты на время простоя — и почему (для журнала). Из
    /// нескольких причин остаётся последняя: пересмотр всё равно один.
    review: Option<&'static str>,
}

impl Chores {
    fn add(&mut self, other: Chores) {
        self.alone |= other.alone;
        self.learned |= other.learned;
        if other.review.is_some() {
            self.review = other.review;
        }
    }

    fn is_empty(&self) -> bool {
        *self == Chores::default()
    }
}

/// Очередь потока пересмотра: что накопилось и работает ли он сейчас.
#[derive(Default)]
struct StandingQueue {
    pending: Chores,
    running: bool,
}

/// Чем кончилась попытка запомнить программу под правилом (`Shared::learn`).
enum Learnt {
    /// Уже известна; `touched` — день «видели» обновлён впервые за сутки.
    Known { touched: bool },
    /// Запомнена только что.
    New,
    /// Места нет.
    Full(crate::store::Full),
}

/// Почему приложениям из списка закрыта сеть (kill-switch).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Closure {
    /// Туннеля нет.
    TunnelDown,
    /// Туннель есть, но путь B сломался и ещё не поднят (`divert_outage`).
    Outage,
}

/// Перезапуски перехвата после поломки.
#[derive(Default)]
struct Restarts {
    /// Сколько раз за время работы службы.
    count: u64,
    /// Сколько подряд, каждый раньше `RESTART_CALM` после прошлого.
    streak: u32,
    /// Когда был последний и почему.
    last: Option<(std::time::Instant, String)>,
    /// До какого момента движок заново не поднимается (`restart_pause`).
    paused_until: Option<std::time::Instant>,
    /// Номер последней поломки. Поток перезапуска, чья поломка уже не
    /// последняя, уходит: новую ведёт свой поток.
    epoch: u64,
    /// Сколько раз подряд новый движок не поднялся (`refresh_engine`) — для
    /// частоты строк журнала: после поломки подъём повторяется, пока не
    /// выйдет, и строка на каждую попытку журналу не нужна.
    failed_starts: u64,
}

/// Движок, проживший после перезапуска дольше этого, сломался «впервые»:
/// счёт подряд (`Restarts::streak`) начинается заново.
const RESTART_CALM: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Сколько после перезапуска окно показывает, что он был.
const RESTART_SHOWN: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Какой по счёту подряд этот перезапуск. `since_last` — сколько прошло с
/// прошлого; `None` — прошлого не было.
fn restart_streak(previous: u32, since_last: Option<std::time::Duration>) -> u32 {
    match since_last {
        Some(since) if since < RESTART_CALM => previous.saturating_add(1),
        _ => 1,
    }
}

/// Пауза перед подъёмом нового движка (и между попытками поднять его, если
/// он не поднимается). Первый перезапуск — сразу: поломка бывает разовой
/// (странный пакет, сбой драйвера), и каждая секунда без перехвата —
/// секунда, когда приложениям из списка закрыта сеть. Если же новый движок
/// ломается снова и снова (разбор падает на каждом пакете), подъём раз за
/// разом давал бы всей машине сеть урывками, а журналу — строки без конца.
/// Между попытками остальные пакеты машины ходят, как без перехвата, а
/// приложениям пути B, которым велено блокироваться без VPN, сеть закрыта
/// (`divert_outage`): мимо VPN они не уходят.
fn restart_pause(streak: u32) -> std::time::Duration {
    std::time::Duration::from_secs(match streak {
        0 | 1 => 0,
        2 => 2,
        3 => 10,
        4 => 30,
        _ => 60,
    })
}

/// Кому закрывать сеть (kill-switch) и почему; `None` — никому.
///
/// Туннеля нет — целям правил «в VPN», которым велено блокироваться без
/// него (`Shared::tunnel_down_apps`). Туннель есть, но путь B сломан и ещё
/// не поднят (`outage`) — целям его правил с той же галочкой и программам,
/// виденным под ними (`learned`): правило пути B ведёт и потомков, а у
/// правила на значок-запускатель настоящая программа вообще другая. Без
/// перехвата их соединения шли бы мимо VPN, а раньше, до перезапуска
/// движка, умерший поток перехвата глотал их пакеты — закрыто было и так.
/// Правила, которым без VPN разрешено напрямую, не закрываются: путь B
/// стоит — для них это тоже «без VPN».
fn closed_to(state: &State, outage: bool, learned: &crate::store::Learned) -> (Option<Closure>, Vec<PathBuf>) {
    let (down, mut apps) = Shared::tunnel_down_apps(state);
    if outage {
        // Туннель есть — путь A (хуки) работает и закрывать ему нечего.
        if !down {
            apps.clear();
        }
        for rule in &state.policy.rules {
            if rule.mechanism() != vpnsplit_core::Mechanism::Divert
                || rule.routing != vpnsplit_core::Routing::Tunnel
                || !rule.blocks_outside()
            {
                continue;
            }
            if let vpnsplit_core::AppTarget::Executable(path) = &rule.target {
                apps.push(path.clone());
            }
            if let Some(images) = learned.get(&rule.target.key()) {
                apps.extend(images.values().map(|image| image.path.clone()));
            }
        }
        // Одна программа может прийти и как цель правила, и как виденная.
        let mut seen = HashSet::new();
        apps.retain(|app| seen.insert(app.to_string_lossy().to_lowercase()));
        // Программа со своим правилом «всегда напрямую», выученная под
        // чужим до того, как правило появилось, — не закрывается: путь B
        // её и так бы не повёл. `standing_apps` её забудет, но запреты
        // простоя могут понадобиться раньше.
        let exempt: HashSet<String> = state
            .policy
            .exempt_targets()
            .into_iter()
            .filter_map(|target| match target {
                vpnsplit_core::AppTarget::Executable(path) => Some(path.to_string_lossy().to_lowercase()),
                vpnsplit_core::AppTarget::Package(_) => None,
            })
            .collect();
        apps.retain(|app| !exempt.contains(&app.to_string_lossy().to_lowercase()));
    }
    let closure = if down {
        Some(Closure::TunnelDown)
    } else if outage {
        Some(Closure::Outage)
    } else {
        None
    };
    (closure, apps)
}

/// Пересматривать ли kill-switch после `refresh_engine`: простой пути B был
/// до вызова (`before`), есть после (`after`) или менялся за сам вызов
/// (`moved`) — сломанный движок заменён здесь же, запреты простоя
/// поставлены, а новый движок уже встал. По одним «до» и «после» последний
/// случай не виден, и запреты оставались бы при живом туннеле и работающем
/// перехвате.
fn outage_review_needed(before: bool, moved: bool, after: bool) -> bool {
    before || moved || after
}

/// Снимает простой пути B (`set` — `Shared::set_outage`) за работающим
/// движком: `place` кладёт его в ячейку (или ничего, если он уже там),
/// `broken` — `Engine::is_broken`. Возвращает, менялась ли отметка.
///
/// Доклад о поломке (`watch_breakdown`) пишет отметку без `engine_serial`:
/// сначала поток ставит флаг поломки, потом колбэк, найдя движок в ячейке,
/// поднимает отметку и запреты и лишь затем отпускает ручки. Поэтому
/// снимать — до перепроверки поломки, а не после: флаг, поднятый до
/// перепроверки, виден здесь, и отметка возвращается; поднятый после —
/// колбэк поставит отметку уже за нашим снятием. Иначе снятие затёрло бы
/// отметку, поставленную докладом, и `refresh_engine` снял бы запреты при
/// отпущенных ручках.
fn outage_cleared_behind(
    mut set: impl FnMut(bool) -> bool,
    place: impl FnOnce(),
    broken: impl Fn() -> bool,
) -> bool {
    let mut moved = set(false);
    place();
    if broken() {
        moved |= set(true);
    }
    moved
}

/// Как часто проверять, что сеанс движка фильтрации жив (`watch_guard`).
/// Это единственный опрос службы по часам, и он того стоит: падение или
/// перезапуск службы BFE молча уносят все динамические фильтры сеанса, а
/// события об этом нет. Без разрешений «служба жива» приложения из списка
/// остались бы под постоянными запретами без сети при живой службе, а без
/// запретов kill-switch — без защиты при упавшем туннеле. Проверка — один
/// вызов к движку (`wfp::Guard::health`).
const GUARD_CHECK: std::time::Duration = std::time::Duration::from_secs(30);

/// Сколько проверок подряд с непонятным отказом (`wfp::Health::Unsure`)
/// нужно, чтобы счесть сеанс потерянным. Закрыть живой сеанс — снять все
/// запреты kill-switch и разрешения «служба жива» до пересмотров, поэтому
/// одного отказа (BFE занята, таймаут RPC) мало.
const GUARD_DOUBTS: u32 = 2;

/// Сомнение в сеансе движка фильтрации (`judge_guard`).
#[derive(Debug, Default)]
struct GuardDoubt {
    /// Код последнего непонятного отказа.
    code: u32,
    /// Сколько проверок подряд кончились этим кодом.
    streak: u32,
    /// Сеанс уже заменён из-за этого кода, а новый отвечает так же: код,
    /// значит, о потере сеанса не говорит, и менять его снова незачем.
    replaced: bool,
    /// О коде уже сказано в журнале.
    told: bool,
}

/// Что делать с сеансом по ответу движка. Второе — строка для журнала
/// (о каждом коде — один раз).
fn judge_guard(doubt: &mut Option<GuardDoubt>, health: wfp::Health) -> (bool, Option<String>) {
    let code = match health {
        wfp::Health::Alive => {
            *doubt = None;
            return (false, None);
        }
        wfp::Health::Gone(_) => {
            *doubt = None;
            return (true, None);
        }
        wfp::Health::Unsure(code) => code,
    };
    let doubt = match doubt {
        Some(doubt) if doubt.code == code => doubt,
        _ => doubt.insert(GuardDoubt { code, ..GuardDoubt::default() }),
    };
    doubt.streak += 1;
    let replace = !doubt.replaced && doubt.streak >= GUARD_DOUBTS;
    if replace {
        doubt.streak = 0;
        return (true, None);
    }
    if doubt.told {
        return (false, None);
    }
    doubt.told = true;
    let what = wfp::describe(code);
    let text = if doubt.replaced {
        format!(
            "kill-switch: новый сеанс движка фильтрации отвечает на проверку так же ({what}) — \
             значит, это не потеря сеанса; больше его из-за этого не меняю"
        )
    } else {
        format!(
            "kill-switch: сеанс движка фильтрации не ответил на проверку ({what}); \
             сочту его потерянным, если так будет {GUARD_DOUBTS} раза подряд"
        )
    };
    (false, Some(text))
}

/// Сеанс заменён: если из-за непонятного отказа, то тот же отказ от нового
/// сеанса уже не повод его менять (`GuardDoubt::replaced`), и сказать об
/// этом в журнале стоит заново.
fn guard_replaced(doubt: &mut Option<GuardDoubt>) {
    if let Some(doubt) = doubt {
        doubt.replaced = true;
        doubt.told = false;
        doubt.streak = 0;
    }
}

/// Следит за сеансом движка фильтрации: пропал — открыть заново и
/// поставить фильтры снова (`revive_guard`). Не открылся при старте (BFE
/// ещё не поднялась) — так же пробует снова. Служба держится слабой
/// ссылкой, как у `keep_family`.
fn watch_guard(service: std::sync::Weak<Shared>) {
    loop {
        std::thread::sleep(GUARD_CHECK);
        let Some(shared) = service.upgrade() else { return };
        if shared.leaving.load(Ordering::Acquire) {
            return;
        }
        Shared::revive_guard(&shared);
    }
}

/// Как часто, самое большее, выбрасывать записи о процессах, чьё событие о
/// завершении потерялось (`Shared::sweep_processes`).
const PROCESS_SWEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Жив ли записанный процесс (`procs::lives_by`) — по ядру и по снимку
/// процессов `listed` (номера из `proc::list`).
///
/// Именно `running_since`, а не «открывается ли процесс»: завершившийся
/// процесс открывается, пока его ручку кто-то держит, а родитель (лончер,
/// проводник, IDE) обычно держит ручку ребёнка и после его конца. Такой
/// «зомби» с тем же временем создания и есть самый частый призрак, ради
/// которого чистка (`sweep_processes`) заведена. Нет прав открыть процесс —
/// тоже `None`, и тогда решает снимок: зомби в нём нет, а живой, но
/// закрытый от нас процесс есть. Иначе такой процесс раз за разом
/// «умирал» бы в окне (`ProcessGone`) и возвращался обходом.
fn process_lives(pid: u32, created: Option<u64>, listed: &HashSet<u32>) -> bool {
    procs::lives_by(created, vpnsplit_net::proc::running_since(pid), listed.contains(&pid))
}

/// Номера процессов системы — снимок для `process_lives`. `None` — снимка
/// нет (система не дала): тогда о живости процесса, который нам не открыть,
/// судить не по чему, и чистка ждёт следующего раза.
fn listed_processes() -> Option<HashSet<u32>> {
    let listed: HashSet<u32> = vpnsplit_net::proc::list().into_iter().map(|(pid, _)| pid).collect();
    (!listed.is_empty()).then_some(listed)
}

/// Что сказать окну о недавнем перезапуске.
fn restarted_text(count: u64, ago: std::time::Duration, why: &str) -> String {
    let minutes = ago.as_secs() / 60;
    let when = if minutes == 0 { "меньше минуты назад".to_owned() } else { format!("{minutes} мин назад") };
    format!(
        "перехват сломался и был перезапущен {when} (за время работы службы — раз: {count}); \
         причина: {why}"
    )
}

/// Как часто пишущий родословную просыпается без повода — проверить, не
/// сменился ли движок и не уходит ли служба.
const FAMILY_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// Сколько ждать после перемены, прежде чем писать. Приложение заводит
/// потомков пачкой, и писать файл на каждого незачем; а после падения
/// службы потеряется самое большее то, что случилось за это время.
const FAMILY_SETTLE: std::time::Duration = std::time::Duration::from_millis(300);

/// Пишет родословную на диск при каждой её перемене.
///
/// Раньше она записывалась только при штатной остановке, и падение службы
/// её теряло: браузер, запущенный значком из списка, после возвращения
/// службы снова получал сеть, но шёл мимо туннеля. Теперь после падения
/// теряются только последние доли секунды.
///
/// Файл читается при старте один раз и стирается — здесь он появляется
/// заново при первой же перемене, то есть сразу: старт службы сам её
/// создаёт.
fn keep_family(service: std::sync::Weak<Shared>) {
    // Какой движок и какую его перемену мы уже записали.
    let mut seen: Option<(usize, u64)> = None;
    let mut saved: Option<Vec<crate::flows::Remembered>> = None;
    let mut complained = false;
    loop {
        let Some(shared) = service.upgrade() else { return };
        if shared.leaving.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let Some(engine) = shared.policy_engine() else {
            drop(shared);
            std::thread::sleep(FAMILY_POLL);
            continue;
        };
        // Службу на время ожидания не держим: иначе она не смогла бы уйти.
        drop(shared);
        let id = Arc::as_ptr(&engine) as usize;
        let last = match seen {
            Some((engine, generation)) if engine == id => generation,
            // Новый движок — число, которого у него быть не может: первое
            // же ожидание вернётся сразу.
            _ => u64::MAX,
        };
        if engine.wait_change(last, FAMILY_POLL) == last {
            continue;
        }
        std::thread::sleep(FAMILY_SETTLE);
        let now = engine.wait_change(last, std::time::Duration::ZERO);
        let members = engine.export();
        seen = Some((id, now));
        if saved.as_ref() == Some(&members) {
            continue;
        }
        let Some(shared) = service.upgrade() else { return };
        let _serial = shared.family_serial.lock().unwrap_or_else(|e| e.into_inner());
        if shared.leaving.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        match shared.store.save_family(&members) {
            Ok(()) => {
                if saved.is_none() {
                    shared.store.log(&format!(
                        "путь B: родословная записывается при каждой перемене (сейчас под \
                         присмотром {}) — после падения службы она вернётся",
                        members.len()
                    ));
                }
                saved = Some(members);
            }
            Err(e) if !complained => {
                complained = true;
                shared.store.log(&format!(
                    "путь B: НЕ удалось записать родословную ({e}); после падения службы \
                     запущенное запускателями останется без присмотра"
                ));
            }
            Err(_) => {}
        }
    }
}

/// Движок пути B и то, откуда он взялся.
///
/// Разница существенная. Движок по списку живёт, пока в списке есть
/// подходящее правило, и гаснет сам, когда последнее снято. Движок опыта
/// (`pathb` из консоли) живёт отведённые ему секунды и уходит. Второй не
/// должен быть погашен правкой списка, а первый — не должен остаться
/// забытым: открытая ручка WinDivert глотает пакеты.
struct EngineSlot {
    engine: Arc<crate::redirect::Engine>,
    from_policy: bool,
}

/// Сверка разбора родителя с независимым источником — снимком системы.
///
/// Смещение родителя в нагрузке события зависит от версии события, и
/// ошибка в нём дала бы не отказ, а правдоподобное чужое число. Проверять
/// это надо там же, где код работает в бою, а не в отдельном опыте;
/// поэтому первые события после запуска сверяются, результат пишется в
/// журнал, и дальше проверка выключается и ничего не стоит.
#[derive(Default)]
struct ParentCheck {
    matched: usize,
    mismatched: usize,
    done: bool,
}

/// Сколько событий сверить. Больше незачем: ошибка в смещении проявится на
/// первом же.
const PARENT_CHECKS: usize = 20;

/// Работающая служба. Пока объект жив, слежение за сетью и за процессами идёт.
pub struct Daemon {
    _watcher: Watcher,
    /// Нет, если сеанс ETW не удалось завести: в консоли без прав
    /// администратора это обычное дело, и служба работает дальше без
    /// пометки процессов.
    _processes: Option<ProcessWatcher>,
    shared: Arc<Shared>,
}

impl Daemon {
    pub fn log(&self, message: &str) {
        self.shared.store.log(message);
    }
}

/// Служба уходит — перехват должен уйти вместе с ней. В службе Windows
/// процесс всё равно завершается, и ручки закрылись бы сами, но в консоли
/// (`vpnsplit-svc run`) объект может быть выпущен и без выхода, а
/// оставленная открытой ручка WinDivert глотает пакеты.
impl Drop for Daemon {
    fn drop(&mut self) {
        // Кто под присмотром — записать до остановки движка: после
        // перезапуска службы родословную иначе не восстановить, её знает
        // только память. Движок опыта не записывается: его цель —
        // подстрока, а не правило.
        // Пишущий родословную при переменах дальше не пишет: последнее
        // слово — за этой записью.
        self.shared.leaving.store(true, std::sync::atomic::Ordering::Release);
        // Своё подключение опускается первым, пока перехват ещё стоит:
        // туннель пропал — движок выбрасывает пакеты выбранных приложений.
        // В обратном порядке они на эти секунды пошли бы домашним
        // интернетом.
        self.shared.vpn.shutdown();
        let _serial = self.shared.family_serial.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(engine) = self.shared.policy_engine() {
            let members = engine.export();
            match self.shared.store.save_family(&members) {
                Ok(()) => self.shared.store.log(&format!(
                    "путь B: записано процессов под присмотром: {} — следующий запуск службы \
                     вернёт тех из них, кто доживёт",
                    members.len()
                )),
                // Не записалось — после перезапуска окно скажет «не
                // ведётся»; молчать об этом здесь нельзя.
                Err(e) => self.shared.store.log(&format!(
                    "путь B: НЕ удалось записать, кто под присмотром ({e}); после перезапуска \
                     службы запущенное запускателями останется без присмотра"
                )),
            }
        }
        // Под замком решений о движке: правка списка, начатая до нас,
        // успеет положить свой движок — и он будет остановлен здесь же, а
        // начатые после увидят, что служба уходит (`refresh_engine`).
        let _engine = self.shared.engine_serial.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(engine) = self.shared.engine() {
            // Уведённые в VPN соединения без движка мертвы: адрес туннеля
            // им подставлял он. Оставь их — и, пока служба не вернётся (а
            // при обновлении она возвращается через секунды), их пакеты
            // уходили бы домашним адресом, а следующий экземпляр нашёл бы
            // их «мимо VPN» и спрашивал бы о них. Оборванные, они сразу
            // соединяются заново: без службы — упираются в запреты, со
            // службой — уходят в VPN.
            engine.cut_tunneled();
            let stats = engine.stop();
            self.shared
                .store
                .log(&format!("путь B: выключен вместе со службой. {}", crate::redirect::describe(&stats)));
        }
        *self.shared.engine.lock().unwrap_or_else(|e| e.into_inner()) = None;
        // Движок остановлен — новых дней «видели под правилом» не будет.
        // Не записанные после первого за сутки (`learn`) — дописать: иначе
        // у машины, которую выключают каждый вечер, программа, замеченная
        // не первой за день, через месяц забывалась бы, хотя работает.
        if self.shared.learned_dirty.load(std::sync::atomic::Ordering::Acquire) {
            self.shared.persist_learned();
        }
    }
}

/// Паника в рабочем потоке службы не видна нигде: консоли нет, поток просто
/// исчезает, а клиент продолжает ждать ответа. Один такой случай в Этапе 11b
/// обошёлся часом поисков, поэтому паники теперь попадают в журнал.
///
/// Обработчик держит службу слабой ссылкой: обработчик паник живёт до конца
/// процесса, и сильная ссылка не дала бы службе уйти — в консоли
/// (`vpnsplit-svc run`) её `Drop` с остановкой движка и записью родословной
/// не срабатывал бы никогда. Службы уже нет — паника идёт прежнему
/// обработчику.
fn log_panics(shared: &Arc<Shared>) {
    let previous = std::panic::take_hook();
    let service = Arc::downgrade(shared);
    std::panic::set_hook(Box::new(move |info| {
        // Паника при разборе пакета пути B поймана, а о повторной на
        // каждом пакете журналу хватит изредка (см. `redirect::panic_muted`).
        if crate::redirect::panic_muted() {
            return;
        }
        if let Some(shared) = service.upgrade() {
            let place = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_else(|| "место неизвестно".to_owned());
            shared.store.log(&format!("ПАНИКА в {place}: {info}"));
        }
        previous(info);
    }));
}

/// О каких сетевых путях из `network` ещё не сказано в журнале (`seen` —
/// о каких уже). Ушедшие из списка забываются: вернётся такой путь — будет
/// назван снова; так же `seen` не растёт больше нынешнего списка.
fn not_yet_noted(seen: &mut HashSet<String>, network: &[PathBuf]) -> Vec<String> {
    let keys: HashSet<String> = network.iter().map(|app| app.to_string_lossy().to_lowercase()).collect();
    seen.retain(|key| keys.contains(key));
    network
        .iter()
        .filter(|app| seen.insert(app.to_string_lossy().to_lowercase()))
        .map(|app| app.display().to_string())
        .collect()
}

/// Строка журнала о забытых выученных программах — одна на всю чистку, а
/// не по строке на образ: их бывают сотни.
fn forgotten_learned(missing: usize, stale: usize) -> String {
    let mut reasons = Vec::new();
    if missing > 0 {
        reasons.push(format!("{missing} — их больше нет на диске"));
    }
    if stale > 0 {
        reasons.push(format!(
            "{stale} — под правилами не замечены {} дней",
            crate::store::FORGET_AFTER_DAYS
        ));
    }
    format!(
        "программ под правилами забыто: {}. На время простоя службы им сеть больше не закрывается; \
         живая программа выучится снова при первом запуске под правилом",
        reasons.join("; ")
    )
}

pub fn start(store: Store) -> Result<Daemon, String> {
    // Канал создаётся первым: если он уже занят другим экземпляром службы,
    // об этом надо узнать сразу и ничего не писать в журнал.
    let server = Server::new()?;
    let first = server.create_instance()?;
    // До первого фильтра: каждое приложение перед ним сверяется с тем
    // файлом, который нашла Windows (см. `rights::vet`).
    wfp::vet_apps(crate::rights::vet);
    // Канал наш — значит, другой службы, которая могла бы писать в этот
    // каталог прямо сейчас, нет, и временные файлы в нём — остатки.
    store.sweep_leftovers();

    let policy = store.load();
    let tunnel = vpnsplit_net::detect_tunnel(None);
    store.log(&format!(
        "старт: данные в {}, правил {}, туннель {}",
        store.dir().display(),
        policy.rules.len(),
        describe(&tunnel)
    ));
    if store.diagnostics_open() {
        // Не по умолчанию и не молча: это ослабление, и в журнале оно
        // должно быть видно с первой строки.
        store.log(
            "ВНИМАНИЕ: проверки и опыты разрешены всем вошедшим пользователям \
             (в каталоге данных лежит diagnostics.allow)",
        );
    }

    let after_update = crate::update::first_run_of_build(&store);
    if after_update && !policy.rules.is_empty() {
        store.log(
            "старт после обновления: соединения приложений из списка, оставшиеся мимо VPN, служба оборвёт сама, не спрашивая, — приложения соединятся заново через VPN",
        );
    }

    let guard = match wfp::Guard::open() {
        Ok(guard) => Some(guard),
        Err(e) => {
            store.log(&format!("kill-switch: движок фильтрации недоступен — {e}"));
            None
        }
    };

    // Выученные программы, которых больше нет на диске или под правилом
    // давно не видели, — забыть сразу: запрет на несуществующий файл WFP не
    // ставит, а каждый пересмотр запретов спотыкался бы о них заново, под
    // замком движка фильтрации. Без этой чистки список рос без предела:
    // пересобранные и обновлённые программы с хешем или версией в пути
    // оставляли старые пути навсегда.
    let system_root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let temp_roots = crate::store::temp_roots(&system_root);
    let learned = {
        let mut learned = store.load_learned();
        let stale = crate::store::forget_stale(&mut learned, crate::store::today());
        // Выученные прежними сборками однодневки — временные каталоги,
        // сценарии и тестовые сборки cargo: сейчас такие не запоминаются
        // (`store::worth_remembering`), а запрет на них бесполезен — путь в
        // следующий раз другой. Иначе они занимали бы место под пределом
        // (`store::room_for`) до срока давности. Проверка — по строке;
        // сетевые пути забываются ниже, своей строкой.
        let unworthy = crate::store::prune_missing(&mut learned, |path| {
            vpnsplit_net::netpath::is_network(path)
                || crate::store::worth_remembering(path, &system_root, &temp_roots)
        });
        // Запущенные с сетевого пути — выучены прежней сборкой: запрета им
        // всё равно не поставить (служба такие файлы не открывает), а
        // проверка «есть ли файл» была бы обращением к чужому серверу.
        let network = crate::store::prune_missing(&mut learned, |path| !vpnsplit_net::netpath::is_network(path));
        // Путь с буквой, который через ссылку ведёт на сервер, не
        // проверяется и не забывается: о нём скажет пересмотр запретов.
        // Проверка не проходит ссылок и при открытии (`netpath::gone`).
        let missing = crate::store::prune_missing(&mut learned, |path| !vpnsplit_net::netpath::gone(path));
        if stale + missing + network + unworthy > 0 {
            if let Err(e) = store.save_learned(&learned) {
                store.log(&format!("не удалось записать виденные программы: {e}"));
            }
        }
        if stale + missing > 0 {
            store.log(&forgotten_learned(missing, stale));
        }
        if network > 0 {
            store.log(&format!(
                "программ под правилами забыто: {network} — они запущены с сетевого пути; служба от \
                 имени системы к другим компьютерам не обращается, и запрета на время простоя у них нет"
            ));
        }
        if unworthy > 0 {
            store.log(&format!(
                "программ под правилами забыто: {unworthy} — из временных каталогов, каталога Windows \
                 и сборки cargo; такие больше не запоминаются"
            ));
        }
        learned
    };
    // Программ, которых на диске больше нет, в списке «сами по себе»
    // держать незачем: удалённая программа никому не мешает, а строка о
    // ней в `status` только путает. Дальше то же делает каждый пересмотр
    // запретов (`prune_alone`).
    let alone = {
        let mut alone = store.load_alone();
        let before = alone.len();
        // Сетевые пути не проверяются (см. `vpnsplit_net::netpath`) и
        // остаются: запись о них ничего не открывает.
        alone.retain(|_, path| !vpnsplit_net::netpath::gone(path));
        if alone.len() != before {
            if let Err(e) = store.save_alone(&alone) {
                store.log(&format!("не удалось записать программы «сами по себе»: {e}"));
            }
            store.log(&format!(
                "программ «сами по себе» забыто: {} — их больше нет на диске",
                before - alone.len()
            ));
        }
        alone
    };
    let vpn = crate::vpn::Vpns::open(store.clone());
    let shared = Arc::new(Shared {
        vpn,
        vpn_seen: Mutex::new(Vec::new()),
        divert_error: Mutex::new(None),
        restarts: Mutex::new(Restarts::default()),
        carried: Mutex::new(None),
        divert_outage: AtomicBool::new(false),
        state: Mutex::new(State { policy, tunnel, processes: Table::default() }),
        subscribers: Mutex::new(Subscribers::new()),
        store,
        guard: Mutex::new(guard),
        killswitch_blocked: AtomicUsize::new(0),
        guard_lost: AtomicBool::new(false),
        guard_doubt: Mutex::new(None),
        network_noted: Mutex::new(HashMap::new()),
        parent_check: Mutex::new(ParentCheck::default()),
        image_check: Mutex::new(ParentCheck::default()),
        engine: Mutex::new(None),
        engine_serial: Mutex::new(()),
        family_unread: std::sync::atomic::AtomicBool::new(true),
        after_update,
        policy_serial: Mutex::new(()),
        learned_disk: Mutex::new(()),
        alone_disk: Mutex::new(()),
        learned: Mutex::new(learned),
        // Ещё не писали: первая же замеченная сегодня программа запишется.
        learned_written: std::sync::atomic::AtomicU32::new(0),
        learned_dirty: std::sync::atomic::AtomicBool::new(false),
        alone: Mutex::new(alone),
        standing: Mutex::new(Vec::new()),
        standing_serial: Mutex::new(()),
        standing_queue: Mutex::new(StandingQueue::default()),
        learned_full_noted: Mutex::new(HashSet::new()),
        processes_swept: Mutex::new(None),

        temp_roots,
        system_root,
        family_serial: Mutex::new(()),
        leaving: std::sync::atomic::AtomicBool::new(false),
    });

    log_panics(&shared);

    // Первым делом — разрешения «служба жива». Пока службы не было,
    // приложениям из списка сеть была закрыта постоянными запретами, и
    // каждая секунда до этого места — секунда, которую они ждут зря.
    Shared::refresh_standing(&shared, "старт");

    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("pipe".into())
            .spawn(move || serve(server, first, shared))
            .map_err(|e| format!("не удалось запустить поток канала: {e}"))?;
    }

    let watcher = {
        let shared = shared.clone();
        Watcher::start(move || shared.refresh_tunnel())?
    };
    // Между первым определением и подпиской туннель мог смениться.
    shared.refresh_tunnel();

    let started = {
        let sink = shared.clone();
        ProcessWatcher::start(move |event| Shared::on_process(&sink, event))
    };
    let processes = match started {
        Ok(watcher) => {
            // Сеанс остановили снаружи: события о процессах шли мимо, и
            // заведённый заново сеанс их не вернёт. Кого из списка запустили
            // в промежутке, восполняет пересмотр по снимку — в своём потоке:
            // обработчик зовётся из потока разбора событий.
            let weak = Arc::downgrade(&shared);
            watcher.on_trouble(move |what, working| {
                let Some(shared) = weak.upgrade() else { return };
                shared.store.log(&format!("процессы: {what}"));
                if !working {
                    return;
                }
                let spawned = std::thread::Builder::new()
                    .name("rescan".into())
                    .spawn(move || shared.rescan("слежение за процессами заведено заново"));
                if let Err(e) = spawned {
                    eprintln!("не удалось завести пересмотр процессов: {e}");
                }
            });
            Some(watcher)
        }
        Err(e) => {
            // Не повод падать: всё остальное работает и без этого.
            shared.store.log(&format!("процессы: слежение не поднялось — {e}"));
            None
        }
    };
    // Приложения из списка могли запуститься до нас.
    shared.rescan("старт");
    // И туннеля могло не быть ещё до нашего запуска.
    shared.refresh_killswitch();
    // А путь B нужен ровно тогда, когда в списке есть его правила. Запись
    // о тех, кто был под присмотром до остановки, забирает себе тот, кто
    // создаёт движок (см. `family_unread`); не создал никто — она всё
    // равно читается и удаляется здесь: она верна для одного запуска,
    // следующего за остановкой, и лежать до лучших времён ей незачем.
    Shared::refresh_engine(&shared, "старт");
    {
        let _serial = shared.engine_serial.lock().unwrap_or_else(|e| e.into_inner());
        if shared.family_unread.swap(false, std::sync::atomic::Ordering::AcqRel) {
            let _ = shared.store.take_family();
        }
    }
    // Запреты на время простоя могли остаться на программах, которые
    // работают и сами по себе: пока службы не было, заметить это было
    // некому. Сейчас, когда родословная восстановлена, это видно.
    Shared::review_learned(&shared);
    // Сеанс движка фильтрации может пропасть вместе со службой BFE — или не
    // открыться при старте, если она ещё не поднялась.
    {
        let weak = Arc::downgrade(&shared);
        if let Err(e) = std::thread::Builder::new().name("wfp".into()).spawn(move || watch_guard(weak)) {
            shared.store.log(&format!(
                "kill-switch: поток присмотра за движком фильтрации не завёлся ({e}); пропавший \
                 сеанс вернётся только с перезапуском службы"
            ));
        }
    }
    // Родословная пишется на диск при каждой перемене: после падения
    // службы взять её больше неоткуда.
    {
        let weak = Arc::downgrade(&shared);
        if let Err(e) = std::thread::Builder::new().name("family".into()).spawn(move || keep_family(weak)) {
            shared.store.log(&format!(
                "путь B: поток записи родословной не завёлся ({e}); она запишется только при \
                 штатной остановке"
            ));
        }
    }
    // Своё подключение — последним: перехват уже стоит, и когда туннель
    // поднимется, вести в него есть кому. Слушатель держит службу слабой
    // ссылкой по той же причине, что и у движка.
    {
        let weak = Arc::downgrade(&shared);
        shared.vpn.listen(Box::new(move || {
            if let Some(shared) = weak.upgrade() {
                // Сначала дорожки, потом событие: пока окно рисует
                // «подключено», вести туда уже должно быть кому.
                shared.refresh_lanes();
                shared.announce_vpns();
            }
        }));
    }
    let policy = shared.state.lock().unwrap_or_else(|e| e.into_inner()).policy.clone();
    shared.vpn.start(&policy);
    // Обновления — самыми последними: всё остальное уже работает, и новый
    // выпуск, если он есть, застанет службу в порядке.
    crate::update::start(shared.store.clone());

    Ok(Daemon { _watcher: watcher, _processes: processes, shared })
}

fn describe(tunnel: &TunnelState) -> String {
    tunnel.describe()
}

impl Shared {
    /// Вызывается Windows при любом изменении сети. Событие рассылается,
    /// только если туннель действительно изменился: изменения других
    /// интерфейсов приходят сюда же, и шуметь из-за них незачем.
    fn refresh_tunnel(&self) {
        // Путь B узнаёт о сети раньше всего остального и при **любом**
        // изменении, а не только когда изменился туннель: домашний адрес
        // тоже может смениться (другая сеть Wi-Fi, другой кабель), а
        // переписывать пакеты с прежним адресом источника — значит молча
        // перестать переписывать вообще.
        // Вместе с вестью идут дорожки: у поднявшегося подключения
        // появились адрес и то, что назначил ему сервер.
        self.refresh_lanes();
        // Своим подключениям перемена сети тоже новость: чужой туннель мог
        // уйти — тогда пора поднимать свои.
        self.vpn.poke();
        // «Подключаюсь» и «подключено» различаются только адресом туннеля,
        // и сказать о нём надо, даже если главный туннель остался тем же.
        self.announce_vpns();
        let fresh = vpnsplit_net::detect_tunnel(None);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.tunnel == fresh {
            return;
        }
        self.store.log(&format!("туннель: {} → {}", describe(&state.tunnel), describe(&fresh)));
        state.tunnel = fresh.clone();
        drop(state);
        // Сначала фильтры, потом событие: пока подписчик рисует «туннеля
        // нет», утечка уже должна быть закрыта.
        self.refresh_killswitch();
        self.broadcast(Event::TunnelChanged(fresh));
    }

    /// Дорожки перехвату: какое правило в какое подключение вести. Для
    /// перехвата это заодно и весть о смене сети — адреса туннелей он
    /// пересчитывает там же.
    fn refresh_lanes(&self) {
        let Some(engine) = self.engine() else { return };
        let policy = self.state.lock().unwrap_or_else(|e| e.into_inner()).policy.clone();
        engine.set_lanes(self.vpn.specs(&policy));
    }

    /// Строка пересмотра с причиной `why`. Пересмотр, вызванный правкой
    /// списка (`LIST_CHANGED`), — по запросу клиента, а правит список любой
    /// вошедший, и сколько угодно раз: такие строки идут в журнал с
    /// ограничением частоты по роду `topic`. Пересмотры от старта, событий
    /// туннеля и поломок пишутся всегда.
    fn say(&self, why: &str, topic: &'static str, line: impl FnOnce() -> String) {
        if why == LIST_CHANGED {
            self.store.log_limited(topic, line);
        } else {
            self.store.log(&line());
        }
    }

    /// Рассылает состояние своих подключений, если оно изменилось.
    fn announce_vpns(&self) {
        let states = self.vpn.states();
        {
            let mut seen = self.vpn_seen.lock().unwrap_or_else(|e| e.into_inner());
            if *seen == states {
                return;
            }
            *seen = states.clone();
        }
        self.broadcast(Event::VpnChanged(states));
    }

    /// Пока туннеля нет, приложениям из списка закрыта сеть — кроме
    /// локальной. Когда туннель возвращается, запреты снимаются.
    ///
    /// Это страховка от того, чего хук не видит: приложение из списка,
    /// запущенное мимо лончера, хуков не имеет вовсе и без фильтра
    /// спокойно пойдёт через домашний интернет.
    ///
    /// Закрывается сеть и тогда, когда туннель есть, но путь B сломался и
    /// ещё не поднят заново (`divert_outage`): тогда — его целям и
    /// программам, виденным под ними (`Closure::Outage`).
    ///
    /// Решение принимается под замком фильтров, и состояние читается уже
    /// под ним (порядок `guard` → `state`, `guard` → `learned`; обратного
    /// нигде нет). Иначе
    /// вызов, прочитавший «туннеля нет» и вытесненный, мог взять замок после
    /// того, кто уже увидел туннель поднятым и снял запреты, — и поставить
    /// их при живом туннеле.
    ///
    /// Но знаки приложений (открытие файлов) и отсев сетевых путей —
    /// раньше, без замка (шаг 1): пока они идут, запреты остальным и
    /// GetStatus ждать не должны. Под замком (шаг 2) состояние перечитывается
    /// заново, и запрет получает только тот, чей знак готов. Кого на шаге 1
    /// не было — список или туннель сменились между шагами, — тот здесь
    /// пропускается: каждая такая перемена сама зовёт пересмотр уже после
    /// себя, и его шаг 1 этого приложения не пропустит.
    ///
    /// Запреты приводятся к нужным разностью: сначала ставятся недостающие,
    /// потом снимаются лишние, а стоящие не трогаются. Снять всё и поставить
    /// заново значило бы на время пересоздания оставить приложения из
    /// списка при упавшем туннеле без запрета.
    fn refresh_killswitch(&self) {
        self.refresh_killswitch_for("");
    }

    /// `refresh_killswitch` с причиной: строки пересмотра, вызванного
    /// правкой списка, идут в журнал с ограничением частоты (см. `say`).
    fn refresh_killswitch_for(&self, why: &str) {
        // Шаг 1: без замка `guard`.
        let (seen, apps) = self.killswitch_wanted();
        let mut prepared: HashMap<PathBuf, Result<wfp::AppId, String>> = HashMap::new();
        if seen.is_some() {
            let apps = self.local_only(apps, "kill-switch");
            let unblocked: Vec<PathBuf> = {
                let guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
                let Some(guard) = guard.as_ref() else { return };
                apps.into_iter().filter(|app| !guard.is_blocked(app)).collect()
            };
            for app in unblocked {
                let app_id = wfp::AppId::of(&app);
                prepared.insert(app, app_id);
            }
        }

        // Шаг 2: под замком — только фильтры. Журнал — после замка.
        let mut lines = Vec::new();
        {
            let mut guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            let Some(guard) = guard.as_mut() else {
                return;
            };
            let (closed, apps) = self.killswitch_wanted();
            if closed.is_none() {
                let had = guard.blocked();
                guard.clear();
                self.killswitch_blocked.store(guard.blocked(), Ordering::Release);
                if had > 0 {
                    // Это и возвращение туннеля, и подъём пути B после
                    // поломки, и конец проверки — все приходят сюда, и
                    // называть одну причину мы не вправе.
                    lines.push("kill-switch: запреты сняты — туннель есть, перехват работает".to_owned());
                }
            } else {
                let had = guard.blocked();
                let mut placed = 0;
                for app in &apps {
                    if guard.is_blocked(app) {
                        placed += 1;
                        continue;
                    }
                    // Нет среди готовых — сетевой путь (о нём сказано на
                    // шаге 1) или появился между шагами (см. выше).
                    let outcome = match prepared.get(app) {
                        Some(Ok(app_id)) => guard.block_as(app, app_id),
                        Some(Err(e)) => Err(e.clone()),
                        None => continue,
                    };
                    match outcome {
                        Ok(()) => placed += 1,
                        Err(e) => lines.push(format!("kill-switch: {} — {e}", app.display())),
                    }
                }
                // Лишние — после: убранные из списка и проверочный запрет.
                guard.unblock_except(&apps);
                self.killswitch_blocked.store(guard.blocked(), Ordering::Release);
                // Шаг 1 видел сеть открытой и ничего не готовил: «под
                // запретом 0 из N» читалось бы как сбой, а это лишь туннель,
                // упавший между шагами (или поломка пути B). Запреты поставит
                // пересмотр, который зовёт после себя каждая такая перемена.
                //
                // Простой пути B пересматривается при каждой попытке поднять
                // движок (`keep_restarting`, до раза в минуту, пока не
                // поднимется), поэтому о нём — только когда запреты
                // изменились.
                let outage = closed == Some(Closure::Outage);
                if !apps.is_empty() && seen.is_some() && (!outage || guard.blocked() != had) {
                    let reason = if outage { "перехват пути B сломан и ещё не поднят заново" } else { "туннеля нет" };
                    lines.push(format!(
                        "kill-switch: {reason}, приложений под запретом {placed} из {}",
                        apps.len()
                    ));
                }
            }
        }
        for line in lines {
            self.say(why, "kill-switch", || line);
        }
    }

    /// Закрывать ли сеть и кому — по нынешнему состоянию (см. `closed_to`).
    /// Выученные программы снимаются до замка состояния и только при
    /// поломке пути B: в остальное время они здесь не нужны.
    fn killswitch_wanted(&self) -> (Option<Closure>, Vec<PathBuf>) {
        let outage = self.divert_outage.load(Ordering::Acquire);
        let learned = if outage {
            self.learned.lock().unwrap_or_else(|e| e.into_inner()).clone()
        } else {
            crate::store::Learned::default()
        };
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        closed_to(&state, outage, &learned)
    }

    /// Упал ли туннель и кому тогда закрывать сеть: цели правил «в VPN».
    fn tunnel_down_apps(state: &State) -> (bool, Vec<PathBuf>) {
        let apps = state
            .policy
            .rules
            .iter()
            // Как и у запретов на время простоя: правило «напрямую»
            // просили пускать мимо туннеля, и без туннеля оно сеть не
            // теряет.
            .filter(|rule| rule.routing == vpnsplit_core::Routing::Tunnel)
            // Так же и приложение, которому человек разрешил без VPN
            // ходить напрямую («блокировать, если не через VPN» снято):
            // запрет оборвал бы ровно то, что разрешено.
            .filter(|rule| rule.blocks_outside())
            .filter_map(|rule| match &rule.target {
                vpnsplit_core::AppTarget::Executable(path) => Some(path.clone()),
                vpnsplit_core::AppTarget::Package(_) => None,
            })
            .collect();
        (matches!(state.tunnel, TunnelState::Down), apps)
    }

    /// Убирает из списка программы на сетевых путях: служба их не
    /// открывает (см. `vpnsplit_net::netpath`), а без этого фильтров WFP на
    /// них не поставить. О каждой — одна строка журнала, пока она в списке,
    /// а не по строке на каждый пересмотр; убранная и возвращённая снова
    /// будет названа. `whose` — чей пересмотр: у kill-switch и запретов на
    /// время простоя списки разные, и помнят они каждый своё.
    ///
    /// Путь, **написанный** как сетевая папка (`\\сервер\общая\…` — так
    /// бывает только у правил администратора), остаётся: знак приложения
    /// для него строится по строке, без обращения к серверу
    /// (`netpath::unc_kernel_name`). Сетевая буква диска, WebDAV и ссылка на
    /// сервер по дороге так не переводятся и убираются.
    ///
    /// Проверка читает сведения о частях пути на диске — звать без замка
    /// `guard`.
    fn local_only(&self, apps: Vec<PathBuf>, whose: &'static str) -> Vec<PathBuf> {
        let (network, local): (Vec<PathBuf>, Vec<PathBuf>) = apps.into_iter().partition(|app| {
            vpnsplit_net::netpath::unc_kernel_name(app).is_none() && vpnsplit_net::netpath::reaches_network(app)
        });
        let fresh = {
            let mut noted = self.network_noted.lock().unwrap_or_else(|e| e.into_inner());
            not_yet_noted(noted.entry(whose).or_default(), &network)
        };
        if !fresh.is_empty() {
            const NAMED: usize = 3;
            let mut names: Vec<String> = fresh.iter().take(NAMED).cloned().collect();
            if fresh.len() > NAMED {
                names.push(format!("и ещё {}", fresh.len() - NAMED));
            }
            self.store.log(&format!(
                "{whose}: пропущено {} — сетевые пути ({}). Служба работает от имени системы и к \
                 другим компьютерам не обращается, поэтому фильтров у этих программ нет",
                fresh.len(),
                names.join(", ")
            ));
        }
        local
    }

    /// Кому закрывать сеть на время простоя службы: цели правил «в VPN» и
    /// программы, виденные под правилами пути B. Заодно забывает
    /// программы тех правил, которых в списке больше нет, тех, чьего файла
    /// больше нет, и тех, кого под правилом давно не видели, — чтобы такие
    /// записи не доживали до следующего старта службы.
    fn standing_apps(&self) -> Vec<std::path::PathBuf> {
        let (mut apps, rules, open, exempt) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let apps: Vec<std::path::PathBuf> = state
                .policy
                .rules
                .iter()
                .filter(|rule| rule.routing == vpnsplit_core::Routing::Tunnel)
                // Приложению, которому без VPN разрешено напрямую, сеть на
                // время простоя тоже не закрывается: служба не работает —
                // VPN ему не дать, а блокировать его человек не велел.
                .filter(|rule| rule.blocks_outside())
                .filter_map(|rule| match &rule.target {
                    vpnsplit_core::AppTarget::Executable(path) => Some(path.clone()),
                    // Пакеты Store опознаются не по пути; запрета на время
                    // простоя у них пока нет.
                    vpnsplit_core::AppTarget::Package(_) => None,
                })
                .collect();
            let rules: Vec<String> =
                state.policy.divert_targets().iter().map(|target| target.key()).collect();
            // Выученные программы таких правил остаются в памяти (правило-то
            // есть, и выбор могут вернуть), но под запреты не идут.
            let open: std::collections::HashSet<String> =
                state.policy.direct_when_down().into_iter().collect();
            // Программы «всегда напрямую», выученные раньше под чужим
            // правилом (Firefox, запущенный из Claude), забываются: закрывать
            // им сеть на время простоя — против прямо сказанного.
            let exempt: std::collections::HashSet<String> = state
                .policy
                .exempt_targets()
                .into_iter()
                .filter_map(|target| match target {
                    vpnsplit_core::AppTarget::Executable(path) => Some(path.to_string_lossy().to_lowercase()),
                    vpnsplit_core::AppTarget::Package(_) => None,
                })
                .collect();
            (apps, rules, open, exempt)
        };
        // Кто работает под правилами прямо сейчас — у тех день обновится до
        // чистки по сроку: программа, запущенная месяц назад и с тех пор
        // не перезапускавшаяся, движком больше не сообщается, но она здесь.
        // Движок спрашивается без замка `learned`.
        let alive = self.policy_engine().map(|engine| engine.member_images()).unwrap_or_default();
        let (unruled, known, released) = {
            let mut learned = self.learned.lock().unwrap_or_else(|e| e.into_inner());
            let before = learned.len();
            learned.retain(|rule, _| rules.contains(rule));
            let released = crate::store::forget_images(&mut learned, &exempt);
            let known: Vec<std::path::PathBuf> =
                learned.values().flat_map(|images| images.values().map(|image| image.path.clone())).collect();
            (learned.len() != before || !released.is_empty(), known, released)
        };
        if !released.is_empty() {
            let lines: Vec<String> = released
                .iter()
                .map(|(rule, path)| format!("{} (правило {rule})", path.display()))
                .collect();
            self.store.log(&format!(
                "виденные программы: по правилам «всегда напрямую» забыто {}: {} — на время простоя службы сеть им больше не закрывается",
                released.len(),
                lines.join(", ")
            ));
        }
        // Файлы проверяются без замка `learned`: его на каждый запуск
        // процесса в системе спрашивает поток ETW. Несколько сотен
        // `exists` — миллисекунды, но держать его столько незачем.
        // Сетевой путь не проверяется: «есть ли файл» было бы обращением к
        // чужому серверу от имени системы. Такая программа остаётся в
        // памяти, а из запретов её уберёт `local_only`. И проверка не
        // проходит ссылок при открытии (`netpath::gone`): каталог, ставший
        // ссылкой после прохода по пути, не уведёт её на сервер.
        let missing: std::collections::HashSet<std::path::PathBuf> =
            known.into_iter().filter(|path| vpnsplit_net::netpath::gone(path)).collect();
        let today = crate::store::today();
        let (touched, stale, gone) = {
            let mut learned = self.learned.lock().unwrap_or_else(|e| e.into_inner());
            let touched = crate::store::mark_seen(&mut learned, &alive, today);
            if touched {
                self.learned_dirty.store(true, std::sync::atomic::Ordering::Release);
            }
            let stale = crate::store::forget_stale(&mut learned, today);
            // Выученное между двумя замками в `missing` не попало и остаётся.
            let gone = crate::store::prune_missing(&mut learned, |path| !missing.contains(path));
            apps.extend(
                learned
                    .iter()
                    .filter(|(rule, _)| !open.contains(*rule))
                    .flat_map(|(_, images)| images.values().map(|image| image.path.clone())),
            );
            (touched, stale, gone)
        };
        if stale + gone > 0 {
            self.store.log(&forgotten_learned(gone, stale));
            // Движок помнит, о чём уже сообщил, и о забытой здесь программе
            // промолчал бы, вернись она под правило сегодня же. Замок
            // `learned` уже отпущен.
            if let Some(engine) = self.policy_engine() {
                engine.forget_reported();
            }
        }
        // Дни — на диск не чаще раза в сутки, как и в `learn`.
        let daily = touched
            && self.learned_written.swap(today, std::sync::atomic::Ordering::AcqRel) != today;
        if unruled || stale + gone > 0 || daily {
            self.persist_learned();
        }
        self.prune_alone();
        // Одна программа может прийти и как цель правила, и как виденная.
        let mut seen = std::collections::HashSet::new();
        apps.retain(|app| seen.insert(app.to_string_lossy().to_lowercase()));
        apps
    }

    /// Записывает виденные программы на диск — нынешние, снятые уже под
    /// замком записи. Две записи подряд из разных потоков поэтому не могут
    /// лечь в обратном порядке: какая бы ни была последней, она пишет
    /// самое свежее. Звать без замка `learned`.
    fn persist_learned(&self) {
        use std::sync::atomic::Ordering;
        let _disk = self.learned_disk.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = {
            let learned = self.learned.lock().unwrap_or_else(|e| e.into_inner());
            // Под тем же замком, под которым дни и меняются: обновлённое
            // после снимка снова поднимет отметку.
            self.learned_dirty.store(false, Ordering::Release);
            learned.clone()
        };
        match self.store.save_learned(&snapshot) {
            Ok(()) => self.learned_written.store(crate::store::today(), Ordering::Release),
            Err(e) => {
                self.learned_dirty.store(true, Ordering::Release);
                self.store.log(&format!("не удалось записать виденные программы: {e}"));
            }
        }
    }

    /// Забыть программы «сами по себе», которых больше нет на диске. Раньше
    /// это делал только старт службы, и у службы, работающей неделями,
    /// список копил удалённые и пересобранные программы. Файлы проверяются
    /// без замка `alone` (его на каждый запуск процесса спрашивает поток
    /// ETW), а сетевые пути не проверяются вовсе (`netpath::gone`): «есть ли
    /// файл» было бы обращением к чужому серверу от имени системы.
    fn prune_alone(&self) {
        let known: Vec<(String, PathBuf)> = self
            .alone
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(key, path)| (key.clone(), path.clone()))
            .collect();
        let missing: Vec<String> = known
            .into_iter()
            .filter(|(_, path)| vpnsplit_net::netpath::gone(path))
            .map(|(key, _)| key)
            .collect();
        if missing.is_empty() {
            return;
        }
        let forgotten = {
            let mut alone = self.alone.lock().unwrap_or_else(|e| e.into_inner());
            missing.iter().filter(|key| alone.remove(*key).is_some()).count()
        };
        if forgotten == 0 {
            return;
        }
        self.store.log(&format!("программ «сами по себе» забыто: {forgotten} — их больше нет на диске"));
        self.persist_alone();
    }

    /// То же для программ «сами по себе». Звать без замка `alone`.
    fn persist_alone(&self) {
        let _disk = self.alone_disk.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = self.alone.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Err(e) = self.store.save_alone(&snapshot) {
            self.store.log(&format!("не удалось записать программы «сами по себе»: {e}"));
        }
    }

    /// Приводит запреты на время простоя в согласие со списком.
    ///
    /// Устройство — в `vpnsplit_net::wfp`: на каждом приложении стоит
    /// постоянный запрет, а работающая служба кладёт поверх динамическое
    /// разрешение. Порядок шагов здесь существен. **Сначала разрешение,
    /// потом запрет:** наоборот у работающего приложения на миг остался бы
    /// один запрет, и Windows оборвала бы его соединения. **И запрет только
    /// тем, кому разрешение удалось поставить:** приложение, закрытое при
    /// живой службе, — это поломка, а не защита.
    fn refresh_standing(shared: &Arc<Shared>, why: &str) {
        let _serial = shared.standing_serial.lock().unwrap_or_else(|e| e.into_inner());
        // Служба уходит — запреты больше не пересматриваются. Её могут
        // удалять: `uninstall` снимает запреты после остановки, и
        // поставленный сейчас запрет пережил бы службу, которая его уже
        // никогда не снимет.
        if shared.leaving.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let apps = shared.standing_apps();
        // Движка нет — мы без прав администратора (консольный режим). Ни
        // разрешений, ни запретов поставить нельзя, и молчать об этом каждый
        // раз незачем: о движке уже сказано при старте.
        if shared.guard.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
            return;
        }
        // Сетевые пути служба не открывает — ни здесь, ни в `Standing::sync`.
        let apps = shared.local_only(apps, "запреты на время простоя");
        // Знаки приложений, у которых разрешения ещё нет, — до замка `guard`
        // (см. `refresh_killswitch`). Разрешения меняет только этот
        // пересмотр, а он идёт по одному (`standing_serial`): кто был с
        // разрешением при подсчёте, с ним и останется.
        let fresh: Vec<PathBuf> = {
            let guard = shared.guard.lock().unwrap_or_else(|e| e.into_inner());
            let Some(guard) = guard.as_ref() else { return };
            apps.iter().filter(|app| !guard.is_alive(app)).cloned().collect()
        };
        // Пропущенные потому, что файла нет. Выученные без файла уже забыты
        // (`standing_apps`); остаются цели правил, которых пользователь не
        // убирал, — о них одна строка на пересмотр, а не по строке на каждую.
        let mut missing: Vec<PathBuf> = Vec::new();
        let mut prepared: HashMap<PathBuf, Result<wfp::AppId, String>> = HashMap::new();
        for app in fresh {
            match wfp::AppId::of(&app) {
                // Не `exists`: тот проходит ссылки, а путь могли подменить
                // между `local_only` и `AppId::of`.
                Err(_) if vpnsplit_net::netpath::gone(&app) => missing.push(app),
                app_id => {
                    prepared.insert(app, app_id);
                }
            }
        }
        let mut permitted = Vec::new();
        let mut skipped = Vec::new();
        {
            let mut guard = shared.guard.lock().unwrap_or_else(|e| e.into_inner());
            let Some(guard) = guard.as_mut() else { return };
            for app in &apps {
                if guard.is_alive(app) {
                    permitted.push(app.clone());
                    continue;
                }
                let outcome = match prepared.get(app) {
                    Some(Ok(app_id)) => guard.permit_alive_as(app, app_id).map(|_| ()),
                    Some(Err(e)) => Err(e.clone()),
                    // Файла нет — сказано ниже одной строкой.
                    None => continue,
                };
                match outcome {
                    Ok(()) => permitted.push(app.clone()),
                    Err(e) => skipped.push(format!("запреты на время простоя: {} пропущен — {e}", app.display())),
                }
            }
        }
        for line in skipped {
            shared.say(why, "запреты на время простоя: сбои", || line);
        }
        if !missing.is_empty() {
            const NAMED: usize = 3;
            let mut names: Vec<String> = missing.iter().take(NAMED).map(|app| app.display().to_string()).collect();
            if missing.len() > NAMED {
                names.push(format!("и ещё {}", missing.len() - NAMED));
            }
            shared.say(why, "запреты на время простоя: нет файлов", || {
                format!(
                    "запреты на время простоя ({why}): пропущено {} — их файлов нет на диске ({})",
                    missing.len(),
                    names.join(", ")
                )
            });
        }

        let outcome = wfp::Standing::open().and_then(|standing| standing.sync(&permitted));
        // У убранных из списка разрешение снимается только **после** того,
        // как с них снят постоянный запрет: в обратном порядке у работающего
        // приложения на миг остался бы один запрет, и Windows оборвала бы
        // его соединения. А если запреты обновить не удалось, разрешения
        // остаются как были: иначе приложение, которого в списке уже нет,
        // осталось бы при живой службе без сети.
        if outcome.is_ok() {
            let mut guard = shared.guard.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(guard) = guard.as_mut() {
                guard.revoke_alive_except(&permitted);
            }
        }
        match outcome {
            Ok(change) => {
                let failed: Vec<&std::path::PathBuf> = change.failed.iter().map(|(app, _)| app).collect();
                let standing: Vec<std::path::PathBuf> =
                    permitted.iter().filter(|app| !failed.contains(app)).cloned().collect();
                let total = standing.len();
                *shared.standing.lock().unwrap_or_else(|e| e.into_inner()) = standing;
                for (app, reason) in &change.failed {
                    shared.say(why, "запреты на время простоя: сбои", || {
                        format!("запреты на время простоя: {} НЕ закрыт — {reason}", app.display())
                    });
                }
                if !change.added.is_empty() || !change.removed.is_empty() || why == "старт" {
                    let names = |apps: &[std::path::PathBuf]| {
                        apps.iter()
                            .map(|app| app.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    shared.say(why, "запреты на время простоя", || {
                        format!(
                            "запреты на время простоя ({why}): приложений под запретом {total}; \
                             добавлено {}{}; снято {}{}. Пока служба работает, запреты перекрыты \
                             её разрешениями; не станет службы — этим приложениям останется только \
                             локальная сеть",
                            change.added.len(),
                            if change.added.is_empty() { String::new() } else { format!(" ({})", names(&change.added)) },
                            change.removed.len(),
                            if change.removed.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", change.removed.join(", "))
                            },
                        )
                    });
                }
            }
            Err(e) => shared.say(why, "запреты на время простоя: сбои", || {
                format!("запреты на время простоя ({why}): НЕ обновлены — {e}. Что стояло, то и стоит")
            }),
        }
    }

    /// Под правилом пути B замечена программа. Если она новая и не из
    /// каталога Windows — запомнить и закрыть ей сеть на время простоя.
    ///
    /// Зовётся из потоков движка, иногда с пакетом в руках, поэтому сама
    /// работа с фильтрами и запись на диск уходят в отдельный поток. Новая программа под
    /// правилом — редкость: у браузера их две-три за всю жизнь правила.
    ///
    /// `alone_now` — эта же программа прямо сейчас работает и вне правил.
    /// Такую не запоминаем, а записываем в «сами по себе»; туда же она
    /// попадает, если её когда-то уже видели запущенной отдельно.
    ///
    /// Уже известная программа сюда тоже приходит — движок повторяет пару
    /// «правило, образ» раз в сутки (`redirect::Engine::learn`): так у неё
    /// обновляется день, по которому давно не виденные забываются. На диск
    /// это ложится не чаще раза в сутки и тоже из отдельного потока.
    fn learn(shared: &Arc<Shared>, rule: &str, image: &std::path::Path, alone_now: bool) {
        use std::sync::atomic::Ordering;
        if !crate::store::worth_remembering(image, &shared.system_root, &shared.temp_roots) {
            return;
        }
        let key = image.to_string_lossy().to_lowercase();
        if shared.alone.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&key) {
            return;
        }
        if alone_now {
            Shared::set_free(shared, image, "замечена под правилом, но работает и вне его");
            return;
        }
        let today = crate::store::today();
        let learnt = {
            let mut learned = shared.learned.lock().unwrap_or_else(|e| e.into_inner());
            let touched = learned.get_mut(rule).and_then(|images| images.get_mut(&key)).map(|known| {
                let touched = known.last_seen < today;
                if touched {
                    known.last_seen = today;
                    shared.learned_dirty.store(true, Ordering::Release);
                }
                touched
            });
            match touched {
                Some(touched) => Learnt::Known { touched },
                // Предел — до записи: сотни образов под правилом значат, что
                // учится что-то пересобираемое, а каждый выученный — фильтры
                // на каждом пересмотре запретов.
                None => match crate::store::room_for(&learned, rule) {
                    Ok(()) => {
                        learned
                            .entry(rule.to_owned())
                            .or_default()
                            .insert(key, crate::store::LearnedImage::new(image.to_owned(), today));
                        Learnt::New
                    }
                    Err(full) => Learnt::Full(full),
                },
            }
        };
        match learnt {
            Learnt::Known { touched } => {
                // Первый за сегодня — записать; кто занял день, тот и пишет.
                // Не завёлся поток — допишет следующая запись или остановка.
                if touched && shared.learned_written.swap(today, Ordering::AcqRel) != today {
                    Shared::request_standing(shared, Chores { learned: true, ..Chores::default() });
                }
            }
            Learnt::Full(full) => shared.learned_full(rule, full, image),
            Learnt::New => {
                shared.store.log(&format!(
                    "под правилом {rule} замечена программа {} — на время простоя службы сеть ей \
                     будет закрыта",
                    image.display()
                ));
                // И запись на диск — в потоке пересмотра: она ждёт сброса
                // файла на диск, а держать столько пакет нельзя.
                Shared::request_standing(
                    shared,
                    Chores { learned: true, review: Some("новая программа под правилом"), ..Chores::default() },
                );
            }
        }
    }

    /// Новую программу под правилом `rule` не запомнить: места нет (см.
    /// `store::room_for`). Строка журнала — одна на правило (или на общий
    /// предел) за время работы службы, а не по строке на каждую программу:
    /// упёрлось в предел как раз то, что плодит образы десятками.
    fn learned_full(&self, rule: &str, full: crate::store::Full, image: &std::path::Path) {
        let key = match full {
            crate::store::Full::Rule => rule.to_owned(),
            crate::store::Full::Total => String::new(),
        };
        if !self.learned_full_noted.lock().unwrap_or_else(|e| e.into_inner()).insert(key) {
            return;
        }
        let limit = match full {
            crate::store::Full::Rule => {
                format!("под правилом {rule} их уже {}", crate::store::LEARNED_PER_RULE)
            }
            crate::store::Full::Total => format!("всего их уже {}", crate::store::LEARNED_TOTAL),
        };
        self.store.log(&format!(
            "программы под правилами больше не запоминаются: {limit} (первая не запомненная — {}). \
             Новым сеть не закрывается ни на время простоя службы, ни, у правил с «блокировать \
             мимо VPN», пока сломан путь B — их соединения тогда пойдут мимо VPN. Давно не \
             виденные забываются через {} дней, и место освободится",
            image.display(),
            crate::store::FORGET_AFTER_DAYS
        ));
    }

    /// Отдать работу потоку пересмотра запретов: запись виденных программ,
    /// программ «сами по себе» и сам пересмотр (`refresh_standing`).
    ///
    /// Поток один на всех: раньше каждая новая программа заводила свой, и
    /// каждый делал полный пересмотр — приложение, запустившее сотню новых
    /// программ, получало сотню потоков, по очереди ждущих замка. Пришедшее,
    /// пока поток работает, он сделает следующим кругом: просьбы
    /// складываются, а не множатся.
    fn request_standing(shared: &Arc<Shared>, chores: Chores) {
        {
            let mut queue = shared.standing_queue.lock().unwrap_or_else(|e| e.into_inner());
            queue.pending.add(chores);
            if queue.running {
                return;
            }
            queue.running = true;
        }
        let worker = shared.clone();
        let spawned = std::thread::Builder::new().name("standing".into()).spawn(move || Shared::do_standing(&worker));
        if let Err(e) = spawned {
            // Запрет встанет при следующем пересмотре — при правке списка
            // или старте службы; записи на диск делаются здесь же. Пересмотр
            // здесь не делается: сюда приходят из потоков перехвата, иногда
            // с пакетом в руках.
            eprintln!("не удалось завести поток запретов: {e}");
            let chores = {
                let mut queue = shared.standing_queue.lock().unwrap_or_else(|e| e.into_inner());
                queue.running = false;
                let mut chores = std::mem::take(&mut queue.pending);
                // Пересмотр остаётся ждать следующей просьбы.
                queue.pending.review = chores.review.take();
                chores
            };
            if chores.alone {
                shared.persist_alone();
            }
            if chores.learned {
                shared.persist_learned();
            }
        }
    }

    /// Поток пересмотра: делает накопившееся, пока просьбы идут.
    fn do_standing(shared: &Arc<Shared>) {
        // Упавший пересмотр не должен оставить очередь «занятой»: иначе ни
        // одна следующая просьба потока бы не завела.
        struct Release<'a>(&'a Mutex<StandingQueue>);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    self.0.lock().unwrap_or_else(|e| e.into_inner()).running = false;
                }
            }
        }
        let _release = Release(&shared.standing_queue);
        loop {
            let chores = {
                let mut queue = shared.standing_queue.lock().unwrap_or_else(|e| e.into_inner());
                let chores = std::mem::take(&mut queue.pending);
                if chores.is_empty() {
                    queue.running = false;
                    return;
                }
                chores
            };
            if chores.alone {
                shared.persist_alone();
            }
            if chores.learned {
                shared.persist_learned();
            }
            if let Some(why) = chores.review {
                Shared::refresh_standing(shared, why);
            }
        }
    }

    /// Программа работает и сама по себе: записать это и снять с неё
    /// запрет на время простоя, если он стоял.
    ///
    /// Цена названа пользователю до решения и остаётся в силе: с этого
    /// места программа на время простоя службы ходит домашним интернетом,
    /// даже когда её запустило приложение из списка. Для `git` это и нужно.
    /// Для браузера, открытого не тем значком, что в правиле, — следствие,
    /// с которым согласились: раз он запускается и мимо правила, запрет на
    /// образ всё равно закрывал бы не только «свой» запуск.
    fn set_free(shared: &Arc<Shared>, image: &std::path::Path, why: &str) {
        let key = image.to_string_lossy().to_lowercase();
        let fresh = {
            let mut alone = shared.alone.lock().unwrap_or_else(|e| e.into_inner());
            if alone.contains_key(&key) {
                false
            } else {
                alone.insert(key.clone(), image.to_owned());
                true
            }
        };
        if !fresh {
            return;
        }
        let forgotten = {
            let mut learned = shared.learned.lock().unwrap_or_else(|e| e.into_inner());
            let mut removed = false;
            for images in learned.values_mut() {
                removed |= images.remove(&key).is_some();
            }
            removed
        };
        shared.store.log(&format!(
            "программа {} {why} — сеть на время простоя службы ей не закрывается{}",
            image.display(),
            if forgotten { "; запрет снимается" } else { "" }
        ));
        // Запись на диск и пересмотр запретов — в потоке пересмотра, как и в
        // `learn`: сюда приходят и из потоков движка, и из потока ETW, а
        // запись ждёт сброса файла на диск.
        Shared::request_standing(
            shared,
            Chores {
                alone: true,
                learned: forgotten,
                review: forgotten.then_some("программа работает и сама по себе"),
            },
        );
    }

    /// Процесс запущен и под присмотр не принят. Если это программа, которую
    /// мы запомнили под правилом, — значит, она работает и сама по себе.
    ///
    /// Зовётся на каждый запуск процесса в системе, поэтому сначала самое
    /// дешёвое: есть ли вообще что проверять. Путь берётся из события, а
    /// не у процесса: `git status` живёт десятки миллисекунд и к этому
    /// времени уже завершился.
    fn notice_alone(shared: &Arc<Shared>, pid: u32, event_image: Option<&str>) {
        if shared.learned.lock().unwrap_or_else(|e| e.into_inner()).values().all(|i| i.is_empty()) {
            return;
        }
        let Some(image) = event_image
            .and_then(vpnsplit_net::devpath::to_dos)
            .or_else(|| vpnsplit_net::proc::image_path(pid))
        else {
            return;
        };
        let key = image.to_string_lossy().to_lowercase();
        // Программа пакета Store под присмотр берётся по имени пакета, а его
        // у завершившегося процесса уже не спросить: «не принят» здесь может
        // значить всего лишь «не успели узнать». Отдельно от своего пакета
        // такая программа не запускается, так что и терять нечего.
        if key.contains("\\windowsapps\\") {
            return;
        }
        let ours = shared
            .learned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|images| images.contains_key(&key));
        if ours {
            Shared::set_free(shared, &image, "запущена сама по себе, вне правил");
        }
    }

    /// Пересмотр запомненных программ при старте службы: кто из них прямо
    /// сейчас работает вне правил.
    fn review_learned(shared: &Arc<Shared>) {
        let Some(engine) = shared.policy_engine() else { return };
        let images: Vec<std::path::PathBuf> = shared
            .learned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .flat_map(|images| images.values().map(|image| image.path.clone()))
            .collect();
        for image in images {
            if engine.runs_alone(&image) {
                Shared::set_free(shared, &image, "работает вне правил на момент старта службы");
            }
        }
    }

    /// Поставить запрет на несколько секунд, чтобы его можно было увидеть
    /// своими глазами при живом туннеле. Снимается не по таймеру, а
    /// обычным пересмотром состояния — тем же, что снимает запреты, когда
    /// туннель возвращается.
    fn check_killswitch(shared: &Arc<Shared>, app: &std::path::Path) -> Result<(), String> {
        let unavailable = || "движок фильтрации недоступен: нужны права администратора".to_owned();
        if shared.guard.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
            return Err(unavailable());
        }
        // Знак — без замка, как и в `refresh_killswitch`; сетевой путь он
        // не открывает и отвечает отказом (с `diagnostics.allow` проверку
        // может попросить любой пользователь).
        let app_id = wfp::AppId::of(app)?;
        {
            let mut guard = shared.guard.lock().unwrap_or_else(|e| e.into_inner());
            let Some(guard) = guard.as_mut() else { return Err(unavailable()) };
            guard.block_as(app, &app_id)?;
            shared.killswitch_blocked.store(guard.blocked(), Ordering::Release);
        }
        shared.store.log(&format!("kill-switch: проверка на {}", app.display()));

        let shared = shared.clone();
        std::thread::Builder::new()
            .name("killswitch-check".into())
            .spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(CHECK_SECONDS));
                shared.refresh_killswitch();
                shared.store.log("kill-switch: проверка закончена");
            })
            .map_err(|e| format!("не удалось завести поток проверки: {e}"))?;
        Ok(())
    }

    /// Сеанс движка фильтрации пропал (или не открылся при старте) —
    /// открыть заново и поставить всё снова: запреты kill-switch и
    /// разрешения «служба жива». Постоянные запреты живут в хранилище BFE и
    /// перезапуск переживают — ради них одних пересматривать незачем, но
    /// пересмотр запретов на время простоя заодно ставит и разрешения.
    ///
    /// Проверка сеанса (вызов RPC к BFE раз в `GUARD_CHECK`) — без замка
    /// `guard`, по своей ссылке на сеанс (`wfp::Probe`): под этим замком
    /// ставятся запреты при падении туннеля и ждать ответа BFE им незачем.
    /// Гонки здесь нет: сеанс в `guard` меняет только этот поток
    /// (`watch_guard`), а ссылка проверки держит хэндл открытым, даже если
    /// бы его заменили, — проверяется тогда прежний, и замена под замком это
    /// увидит (`Probe::is_of`).
    ///
    /// Под замком `guard` — только замена сеанса и сразу за ней разрешения
    /// «служба жива» тем, у кого они были (знаки — заранее, без замка).
    /// Иначе с закрытием прежнего сеанса приложения из списка остались бы
    /// под одними постоянными запретами без сети, пока пересмотр не дойдёт
    /// до них. Пересмотры — после, без замка и здесь же, синхронно:
    /// `refresh_killswitch` и полный пересмотр запретов на время простоя
    /// (`refresh_standing`) — он поправит то, что изменилось с прошлого.
    fn revive_guard(shared: &Arc<Shared>) {
        let probe = shared.guard.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(wfp::Guard::probe);
        let had = probe.as_ref().map(wfp::Probe::health);
        // Закрыть живой сеанс — снять все его фильтры, поэтому решение —
        // по коду отказа и, если он непонятный, по повторам (`judge_guard`).
        let had = match had {
            None => false,
            Some(health) => {
                let mut doubt = shared.guard_doubt.lock().unwrap_or_else(|e| e.into_inner());
                let (replace, note) = judge_guard(&mut doubt, health);
                drop(doubt);
                if let Some(note) = note {
                    shared.store.log(&note);
                }
                if !replace {
                    return;
                }
                true
            }
        };
        let fresh = match wfp::Guard::open() {
            Ok(fresh) => fresh,
            Err(e) => {
                // О сеансе, не открывшемся при старте, уже сказано; о
                // пропавшем — один раз, пока не откроется.
                if had && !shared.guard_lost.swap(true, Ordering::AcqRel) {
                    shared.store.log(&format!(
                        "kill-switch: сеанс движка фильтрации пропал (служба BFE перезапускалась \
                         или упала), а новый не открывается — {e}. Пробую раз в {} с",
                        GUARD_CHECK.as_secs()
                    ));
                }
                return;
            }
        };
        // Пока открывали новый, прежний мог ожить (BFE ответила после
        // отказа) — тогда не трогать его. Тоже без замка.
        if probe.as_ref().is_some_and(|probe| probe.health() == wfp::Health::Alive) {
            return;
        }
        // Кому разрешения стояли — тем и вернуть, знаки — до замка.
        let permitted = shared.standing.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let prepared: Vec<(PathBuf, Result<wfp::AppId, String>)> = permitted
            .into_iter()
            .map(|app| {
                let app_id = wfp::AppId::of(&app);
                (app, app_id)
            })
            .collect();
        let mut failed = Vec::new();
        {
            let mut guard = shared.guard.lock().unwrap_or_else(|e| e.into_inner());
            // Сеанс в ячейке — тот, что проверяли (или его не было вовсе):
            // менять его может только этот поток.
            let same = match (guard.as_ref(), probe.as_ref()) {
                (Some(guard), Some(probe)) => probe.is_of(guard),
                (None, None) => true,
                _ => false,
            };
            if !same {
                return;
            }
            // Прежний сеанс закроется с последней ссылкой на него — ссылкой
            // проверки, которую мы отпустим, когда запреты kill-switch уже
            // встанут в новом: фильтров в нём уже нет, а если после
            // непонятных отказов они там ещё живы, то до тех пор и держат.
            let fresh = guard.insert(fresh);
            shared.killswitch_blocked.store(0, Ordering::Release);
            for (app, app_id) in &prepared {
                let outcome = match app_id {
                    Ok(app_id) => fresh.permit_alive_as(app, app_id).map(|_| ()),
                    Err(e) => Err(e.clone()),
                };
                if let Err(e) = outcome {
                    failed.push(format!("{} — {e}", app.display()));
                }
            }
        }
        guard_replaced(&mut shared.guard_doubt.lock().unwrap_or_else(|e| e.into_inner()));
        shared.guard_lost.store(false, Ordering::Release);
        shared.store.log(if had {
            "kill-switch: сеанс движка фильтрации пропал (служба BFE перезапускалась или упала) — \
             открыт заново, запреты и разрешения ставятся снова"
        } else {
            "kill-switch: движок фильтрации стал доступен — запреты и разрешения ставятся"
        });
        if !failed.is_empty() {
            shared.store.log(&format!(
                "запреты на время простоя: разрешения в новом сеансе вернулись не всем ({}); \
                 пересмотр попробует ещё раз",
                failed.join("; ")
            ));
        }
        shared.refresh_killswitch();
        drop(probe);
        Shared::refresh_standing(shared, "сеанс движка фильтрации открыт заново");
    }

    /// Без замка `guard`: пересмотр запретов держит его, пока ставит
    /// фильтры, а GetStatus ждать этого не должен.
    fn killswitch_on(&self) -> bool {
        self.killswitch_blocked.load(Ordering::Acquire) > 0
    }

    fn broadcast(&self, event: Event) {
        // Подписчик, который не читает, выпадает (см. `Subscribers::send`).
        // Его поток, скорее всего, завис на записи в канал (буфер канала
        // полон): запись прерывается сторожем, иначе поток и место его
        // пользователя висели бы, пока клиент жив. Прерывается — уже без
        // замка подписок: `doom` берёт замок сторожа, а `subscribers` —
        // последний замок, под ним других не берут.
        let doomed = self.subscribers.lock().unwrap_or_else(|e| e.into_inner()).send(&event);
        for remote in doomed {
            remote.doom();
        }
    }

    fn status(&self) -> Status {
        self.sweep_processes();
        // Kill-switch — по счётчику, без замка фильтров (`killswitch_on`).
        let killswitch = self.killswitch_on();
        // Так же и путь B: замок его ячейки берётся до замка состояния.
        let engine = self.policy_engine();
        let divert = self.engine().map(|engine| engine.summary());
        let live = engine.as_ref().map(|engine| engine.live_rules()).unwrap_or_default();
        // Прямые соединения: закрывшиеся выбрасываются здесь же, по свежей
        // таблице TCP, — по вопросу о состоянии, а не по пакетам.
        let direct = engine.as_ref().map(|engine| engine.direct_summary()).unwrap_or_default();
        let counted = engine.map(|engine| engine.rule_traffic()).unwrap_or_default();
        let supervised = self.supervised_among(&live);
        let standing = self.standing.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let vpns = self.vpn.states();
        // Два маленьких файла каталога данных — до замка состояния.
        let updates = crate::update::state(&self.store);
        let divert_restarted = {
            let restarts = self.restarts.lock().unwrap_or_else(|e| e.into_inner());
            restarts.last.as_ref().and_then(|(at, why)| {
                let ago = at.elapsed();
                (ago < RESTART_SHOWN).then(|| restarted_text(restarts.count, ago, why))
            })
        };
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Счётчики движок ведёт по именам правил, а показывать надо цели.
        // Правила, которого в списке уже нет, в ответе нет: спрашивают о
        // нынешнем списке.
        let traffic = state
            .policy
            .divert_targets()
            .into_iter()
            .filter_map(|target| {
                let key = target.key();
                let counted = counted.iter().find(|(rule, _, _)| *rule == key);
                let found = direct.iter().find(|(rule, _, _)| *rule == key);
                // Прямые соединения бывают и у правила без счёта: служба
                // стартовала при работающем приложении, и с тех пор оно
                // ничего нового не открыло.
                if counted.is_none() && found.is_none() {
                    return None;
                }
                let (seen, processes) =
                    counted.map(|(_, seen, processes)| (*seen, *processes)).unwrap_or_default();
                let (direct, direct_epoch) =
                    found.map(|(_, count, epoch)| (*count, *epoch)).unwrap_or_default();
                Some(vpnsplit_core::RuleTraffic {
                    target,
                    processes,
                    connects: seen.connects,
                    led: seen.led,
                    past: seen.past,
                    before: seen.before,
                    v6: seen.v6,
                    local: seen.local,
                    udp: seen.udp,
                    bypass: seen.bypass,
                    kept: seen.kept,
                    direct,
                    direct_epoch,
                })
            })
            .collect();
        let mut status = Status {
            standing,
            alone: self.alone.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect(),
            traffic,
            tunnel: state.tunnel.clone(),
            rules: state.policy.rules.len(),
            attached_processes: state.processes.attached(),
            divert_active: divert.is_some(),
            divert,
            supervised,
            killswitch,
            vpns,
            build: vpnsplit_core::BUILD,
            divert_error: self.divert_error.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            divert_restarted,
            updates: Some(updates),
            per_rule_block: true,
            exempt_rules: true,
            keep_home: true,
        };
        drop(state);
        // DNS подключения — для лончера: он передаст его hook.dll. В
        // `state.tunnel` его нет намеренно: туннель сравнивается при каждой
        // перемене сети, а журнал OpenVPN читается с диска, и делать это
        // стоит только по вопросу и без замка состояния.
        if let TunnelState::Up(info) = &mut status.tunnel {
            info.dns = self.vpn.dns_of(&info.name);
        }
        status
    }

    /// Правила списка, под которыми сейчас кто-то есть: движок называет их
    /// своими именами, а окну нужны сами цели.
    fn supervised_among(&self, live: &[String]) -> Vec<vpnsplit_core::AppTarget> {
        if live.is_empty() {
            return Vec::new();
        }
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .policy
            .divert_targets()
            .into_iter()
            .filter(|target| live.contains(&target.key()))
            .collect()
    }

    /// Движок, поднятый по списку. Движок опыта сюда не годится: его
    /// «правило» — подстрока, и к целям списка она отношения не имеет.
    fn policy_engine(&self) -> Option<Arc<crate::redirect::Engine>> {
        self.engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|slot| slot.from_policy)
            .map(|slot| slot.engine.clone())
    }

    /// Вызывается из потока ETW на каждый старт и каждое завершение процесса
    /// в системе. Поэтому здесь нельзя ничего ждать: всё, что долго, уходит
    /// в отдельный поток, и только для процессов из списка.
    fn on_process(shared: &Arc<Shared>, event: ProcessEvent) {
        match event {
            ProcessEvent::Started { pid, parent, image } => {
                // Путь B узнаёт о запуске раньше всего остального: именно
                // здесь решается, попадёт ли процесс в родословную, и
                // этого решения может ждать соединение, которое держат в
                // руках. Самопроверки — после: каждая стоит снимка системы.
                if let Some(engine) = shared.engine() {
                    if !engine.on_process_started(pid, parent, image.as_deref()) {
                        Shared::notice_alone(shared, pid, image.as_deref());
                    }
                }
                Shared::verify_parent(shared, pid, parent);
                Shared::verify_image(shared, pid, image.as_deref());
                Shared::process_started(shared, pid)
            }
            ProcessEvent::Stopped(pid) => {
                if let Some(engine) = shared.engine() {
                    engine.on_process_stopped(pid);
                }
                shared.process_stopped(pid)
            }
        }
    }

    fn engine(&self) -> Option<Arc<crate::redirect::Engine>> {
        self.engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|slot| slot.engine.clone())
    }

    /// Приводит путь B в согласие со списком: есть правила «приложение и
    /// все его потомки» — движок работает, не осталось ни одного — гаснет.
    ///
    /// Вызывается при старте службы и после каждой правки списка. Движок
    /// не поднимается и не гасится сам по себе: решает это список, и
    /// только он.
    ///
    /// Создающий движок вызов первым после старта восстанавливает в нём
    /// тех, кто был под присмотром до остановки службы (`family_unread`),
    /// — кто бы это ни был: стартовый вызов или успевший раньше SetPolicy.
    /// Без этого перезапуск службы оставлял без присмотра всё, что запущено
    /// запускателем из списка.
    ///
    /// Всё решение — под `engine_serial`, от взгляда в ячейку до того, как
    /// движок в ней лёг или из неё ушёл и остановился: иначе два вызова
    /// разом оба видели пустую ячейку и поднимали по движку. Список
    /// читается уже под ним — решает самый свежий.
    ///
    /// Сломанный движок в ячейке (`Engine::is_broken`) не перенацеливается,
    /// а заменяется новым — так же, как это делает `restart_engine`.
    fn refresh_engine(shared: &Arc<Shared>, why: &str) {
        let before = shared.divert_outage.load(Ordering::Acquire);
        let moved = Shared::refresh_engine_serial(shared, why);
        // Простой пути B после поломки кончился (движок поднят или больше не
        // нужен), длится или побывал и кончился за этот самый вызов
        // (сломанный движок заменён здесь же, `retire_broken` поставил
        // запреты, а новый движок уже встал) — запреты на его время
        // приводятся в согласие. Уже без `engine_serial`: пересмотр
        // открывает файлы программ.
        let after = shared.divert_outage.load(Ordering::Acquire);
        if outage_review_needed(before, moved, after) {
            shared.refresh_killswitch_for(why);
        }
    }

    /// Ставит или снимает простой пути B (`divert_outage`). `true` — значение
    /// изменилось, и кто бы его ни менял, после этого обязан пересмотр
    /// kill-switch (`refresh_killswitch`): иначе запреты простоя остались бы
    /// при работающем перехвате или не встали бы при сломанном.
    fn set_outage(&self, on: bool) -> bool {
        self.divert_outage.swap(on, Ordering::AcqRel) != on
    }

    /// Тело `refresh_engine` — под `engine_serial`. `true` — за вызов менялся
    /// простой пути B (`set_outage`), даже если вернулся к прежнему.
    fn refresh_engine_serial(shared: &Arc<Shared>, why: &str) -> bool {
        let _serial = shared.engine_serial.lock().unwrap_or_else(|e| e.into_inner());
        // Служба уходит: движок, поднятый сейчас, остановить было бы уже
        // некому.
        if shared.leaving.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        let (targets, exempt, mode, open, kept) = {
            let state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                state.policy.divert_targets(),
                state.policy.exempt_targets(),
                state.policy.mode,
                state.policy.direct_when_down(),
                state.policy.keep_home(),
            )
        };
        if mode != vpnsplit_core::Mode::OnlySelected && !targets.is_empty() {
            // Молчать здесь нельзя: пользователь считал бы, что защита
            // стоит, а она стоит не на то.
            shared.say(why, "путь B: режим", || {
                "путь B: режим «всё, кроме выбранных» не поддерживается — \
                 правила применены как «только выбранные»"
                    .to_owned()
            });
        }

        // Движок опыта трогать нельзя: он живёт отведённые ему секунды, и
        // правка списка его не касается.
        let experiment = {
            let slot = shared.engine.lock().unwrap_or_else(|e| e.into_inner());
            slot.as_ref().is_some_and(|slot| !slot.from_policy)
        };
        if experiment {
            if !targets.is_empty() {
                shared.say(why, "путь B", || format!("{why}: путь B занят опытом; правила подхватятся после него"));
            }
            return false;
        }

        if targets.is_empty() {
            // Перенимать у сломавшегося движка больше некому и нечего:
            // правил нет, а с ними уходит и родословная.
            shared.carried.lock().unwrap_or_else(|e| e.into_inner()).take();
            // Забрать движок из ячейки и только потом останавливать:
            // остановка ждёт рабочие потоки, а они на каждый запуск
            // процесса спрашивают ячейку.
            let gone = shared.engine.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(slot) = &gone {
                let stats = slot.engine.stop();
                shared.say(why, "путь B", || {
                    format!(
                        "{why}: правил пути B не осталось, перехват выключен. {}",
                        crate::redirect::describe(&stats)
                    )
                });
            }
            // И вести без перехвата больше некого: запреты простоя снимутся.
            // После остановки: сломавшийся поток этого движка, если он ещё
            // докладывал о поломке (`watch_breakdown`), ставил отметку до
            // того, как остановка его дождалась, — последнее слово за нами.
            return shared.set_outage(false);
        }

        // Правила «всегда напрямую» — вторым списком: движок не берёт такие
        // программы из-под чужих правил, а уже взятые отпускает.
        let watch = crate::redirect::Watch::Rules { tunnel: targets, exempt };
        // Номер поломки, если сломанный движок заменяется здесь же.
        let mut retired = None;
        // Менялся ли простой за этот вызов (см. возвращаемое значение).
        let mut moved = false;
        match shared.engine() {
            Some(engine) if !engine.is_broken() => {
                engine.set_open(open);
                engine.set_kept(kept);
                engine.retarget(watch);
                // Движок работает — простоя нет (и запреты на его время,
                // если остались, снимет `refresh_engine`). Но, пока он
                // перенацеливался, его поток мог сломаться и, найдя движок в
                // ячейке, уже поставить отметку и запреты и отпустить ручки
                // (`watch_breakdown`, без `engine_serial`): снятие после
                // этого затёрло бы их — отсюда перепроверка поломки.
                return outage_cleared_behind(|on| shared.set_outage(on), || {}, || engine.is_broken());
            }
            // Сломанный движок перенацеливать бесполезно: его ручки
            // отпущены, новых он не открывает, и каждое новое соединение
            // приложений из списка он ронял бы до перезапуска службы. Так
            // бывает, если поток перезапуска не завёлся (`watch_breakdown`)
            // или ещё не дошёл до замка, — заменить его здесь же. Это
            // движок списка: опыт отсеян выше.
            Some(_) => {
                let slot = shared.engine.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(slot) = slot {
                    let (epoch, _) = Shared::retire_broken(shared, slot, "сломан, заменяется по правке списка");
                    // Пауза не выжидается: правят список — пробуем сразу.
                    shared.restarts.lock().unwrap_or_else(|e| e.into_inner()).paused_until = None;
                    retired = Some(epoch);
                    // Запреты простоя поставлены; новый движок, поднявшись
                    // ниже, снимет отметку, и `refresh_engine` должен
                    // пересмотреть запреты, хотя до и после отметки нет.
                    moved = true;
                }
            }
            None => {}
        }
        // Перехват ломался раз за разом и выжидает (`restart_pause`): движок
        // поднимет поток перезапуска, когда пауза кончится, — по списку,
        // каким он будет тогда.
        let paused = {
            let restarts = shared.restarts.lock().unwrap_or_else(|e| e.into_inner());
            restarts.paused_until.is_some_and(|until| std::time::Instant::now() < until)
        };
        if paused {
            shared.say(why, "путь B", || format!("{why}: путь B поднимется после паузы перезапуска"));
            return moved;
        }

        // Слушатель держит службу слабой ссылкой: движок лежит в самой
        // службе, и сильная замкнула бы их друг на друга навсегда.
        let listener: crate::redirect::Listener = {
            let weak = Arc::downgrade(shared);
            Box::new(move |rules: &[String]| {
                if let Some(shared) = weak.upgrade() {
                    let supervised = shared.supervised_among(rules);
                    shared.broadcast(Event::SupervisedChanged(supervised));
                }
            })
        };
        let learner: crate::redirect::Learner = {
            let weak = Arc::downgrade(shared);
            Box::new(move |rule: &str, image: &std::path::Path, alone_now: bool| {
                if let Some(shared) = weak.upgrade() {
                    Shared::learn(&shared, rule, image, alone_now);
                }
            })
        };
        let engine = crate::redirect::Engine::new(
            shared.store.clone(),
            watch,
            Some(listener),
            Some(learner),
        );
        // До начала перехвата: первое же соединение должно застать
        // родословную уже восстановленной. Под `engine_serial` — поэтому
        // запись достаётся ровно одному движку.
        //
        // Он же — первый движок после старта службы: приложения, которые
        // он принял, работали до неё, и их соединения могли пойти мимо VPN.
        let first = shared.family_unread.swap(false, std::sync::atomic::Ordering::AcqRel);
        if first {
            engine.restore(&shared.store.take_family());
        }
        // Прежний движок сломался — его подопечные и уведённые потоки
        // переходят к новому (`Engine::inherit`).
        let carried = shared.carried.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(old) = &carried {
            engine.inherit(old);
        }
        Shared::watch_breakdown(shared, &engine);
        // Кому без VPN можно напрямую — тоже до первого пакета.
        engine.set_open(open);
        // И какие адреса каким правилам оставлять напрямую.
        engine.set_kept(kept);
        // И дорожки — до начала: первое же соединение должно уйти в своё
        // подключение, а не в то, которое нашлось.
        {
            let policy = shared.state.lock().unwrap_or_else(|e| e.into_inner()).policy.clone();
            engine.set_lanes(shared.vpn.specs(&policy));
        }
        if let Err(e) = engine.start() {
            // Без прав администратора или без драйвера путь B не
            // поднимается. Это не повод падать, но и делать вид, что
            // приложения уведены, нельзя. После поломки подъём повторяется
            // (`restart_engine`) — о каждой попытке журналу не нужно.
            let failed = {
                let mut restarts = shared.restarts.lock().unwrap_or_else(|e| e.into_inner());
                restarts.failed_starts += 1;
                restarts.failed_starts
            };
            let outage = shared.divert_outage.load(Ordering::Acquire);
            if crate::redirect::worth_logging(failed) {
                let whom = if outage {
                    "Приложениям пути B, которым велено блокироваться без VPN, сеть закрыта до \
                     его подъёма; остальные из списка идут мимо туннеля"
                } else {
                    "Приложения из списка идут мимо туннеля"
                };
                shared.store.log(&format!("{why}: путь B НЕ поднялся (попытка {failed} подряд) — {e}. {whom}"));
            }
            *shared.divert_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(if outage {
                format!("{e} (перехват сломался и пока не поднят заново; служба пробует снова)")
            } else {
                e
            });
            // Перенять у сломавшегося — дело следующего, кто поднимет движок.
            if carried.is_some() {
                *shared.carried.lock().unwrap_or_else(|e| e.into_inner()) = carried;
            }
            // Сломанный движок заменялся здесь, и потока, который повторил
            // бы подъём, у этой поломки нет (`retire_broken` сменил номер, и
            // прежний поток уйдёт) — завести. Не завёлся — подъём будет при
            // следующей правке списка, а запреты простоя стоят.
            if let Some(epoch) = retired {
                let service = Arc::downgrade(shared);
                let pause = restart_pause(2);
                let spawned = std::thread::Builder::new()
                    .name("pathb-restart".into())
                    .spawn(move || Shared::keep_restarting(&service, epoch, pause));
                if let Err(e) = spawned {
                    shared.store.log(&format!(
                        "путь B: НЕ удалось завести поток перезапуска перехвата ({e}); перехват \
                         поднимется со следующей правкой списка или перезапуском службы"
                    ));
                }
            }
            return moved;
        }
        *shared.divert_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
        {
            let mut restarts = shared.restarts.lock().unwrap_or_else(|e| e.into_inner());
            restarts.paused_until = None;
            restarts.failed_starts = 0;
        }
        // Перехват снова стоит: запреты на время простоя снимет `refresh_engine`.
        // Отметка снимается до того, как движок лёг в ячейку, а после —
        // проверка, не сломался ли он уже (`outage_cleared_behind`). Снятая
        // после ячейки отметка могла бы затереть уже поставленную.
        moved |= outage_cleared_behind(
            |on| shared.set_outage(on),
            || {
                *shared.engine.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(EngineSlot { engine: engine.clone(), from_policy: true });
            },
            || engine.is_broken(),
        );
        shared.store.log(&format!("{why}: путь B поднят по списку"));
        // Служба стартовала, а приложения из списка уже работали: их
        // соединения, открытые без неё (или уведённые прежним её
        // экземпляром, чья таблица ушла вместе с ним), — мимо VPN. Найти
        // их сейчас, когда перехват стоит: окно спросит, переводить ли.
        // Движок, поднятый позже правкой списка, этого не делает: добавить
        // правило при открытом приложении — не повод рвать его соединения.
        if first {
            if shared.after_update {
                engine.take_over_at_start();
            } else {
                engine.offer_at_start();
            }
        }
        moved
    }

    /// Чтобы поломка движка (поток перехвата вышел без команды) не
    /// осталась молчаливой: служба пересоздаёт движок (`restart_engine`).
    ///
    /// Сообщает о поломке сам сломавшийся поток, и остановка движка ждёт в
    /// том числе его, — поэтому перезапуск идёт в своём потоке. Служба и
    /// движок держатся слабыми ссылками: движок лежит в службе.
    ///
    /// Но запреты простоя (`divert_outage`, kill-switch) ставятся здесь же,
    /// синхронно: движок зовёт нас **до** того, как отпустит ручки
    /// сломавшегося потока (`redirect::Engine::broke`). Пока они не
    /// отпущены, их пакеты лежат в очереди, которую никто не читает, —
    /// мимо VPN не уходит ничего. Отпусти он их раньше, всё время до
    /// запретов из потока перезапуска (а он ещё ждёт `engine_serial`)
    /// новые соединения приложений пути B шли бы напрямую, уведённые —
    /// с домашним адресом, имена — домашнему серверу.
    ///
    /// Под какими замками это можно. Сломавшийся поток замков движка не
    /// держит (его задача уже вернулась). Его ждёт остановка движка
    /// (`Engine::stop`), а её зовут под `engine_serial` (и `family_serial`
    /// при уходе службы) — поэтому здесь ни того, ни другого не берётся.
    /// Пересмотр kill-switch берёт `guard`, `learned`, `state` и ячейку
    /// движка; под ними никто движок не останавливает и его потоков не
    /// ждёт, так что взаимной блокировки нет. Тяжёлое в пересмотре (знаки
    /// приложений) — без замков службы и тем более движка; остановка,
    /// ждущая этот поток, подождёт его.
    ///
    /// Отметка ставится только движку, который всё ещё лежит в ячейке как
    /// движок списка: опыт запретов не заводит, а остановленный и
    /// вынутый — уже не наш. Кто вынул движок из ячейки, тот остановит его
    /// и дождётся этого потока, а потом сам решит об отметке
    /// (`refresh_engine_serial` пишет её после остановки, `retire_broken`
    /// ставит и так) — поставленная здесь не переживёт его решения.
    fn watch_breakdown(shared: &Arc<Shared>, engine: &Arc<crate::redirect::Engine>) {
        let service = Arc::downgrade(shared);
        let broken = Arc::downgrade(engine);
        engine.set_on_broken(Box::new(move |why: &str| {
            let closed = match service.upgrade() {
                Some(shared) if !shared.leaving.load(Ordering::Acquire) => {
                    let ours = broken.upgrade().is_some_and(|engine| {
                        shared.policy_engine().is_some_and(|current| Arc::ptr_eq(&current, &engine))
                    });
                    if ours {
                        shared.set_outage(true);
                        shared.refresh_killswitch();
                    }
                    ours
                }
                _ => false,
            };
            let (restarter, engine, why) = (service.clone(), broken.clone(), why.to_owned());
            let spawned = std::thread::Builder::new()
                .name("pathb-restart".into())
                .spawn(move || Shared::restart_engine(&restarter, &engine, &why));
            let (Err(e), Some(shared)) = (spawned, service.upgrade()) else { return };
            // Поток не завёлся — сломанный движок остаётся в ячейке, пока его
            // не заменит `refresh_engine` при правке списка. До тех пор
            // приложениям пути B закрыта сеть, как на любой простой после
            // поломки (запреты уже поставлены выше). Не наш движок (опыт,
            // уже вынутый из ячейки, служба уходит) — сказать только о потоке.
            if !closed {
                shared.store.log(&format!("путь B: НЕ удалось завести поток перезапуска перехвата ({e})"));
                return;
            }
            shared.store.log(&format!(
                "путь B: НЕ удалось завести поток перезапуска перехвата ({e}); перехват \
                 поднимется со следующей правкой списка или перезапуском службы. До тех пор \
                 приложениям пути B, которым велено блокироваться без VPN, сеть закрыта"
            ));
        }));
    }

    /// Забрать сломанный движок списка: под `engine_serial`, который держит
    /// вызывающий, а `slot` уже вынут из ячейки.
    ///
    /// Сначала запреты на время простоя (`divert_outage`), потом остановка:
    /// у остановленного движка ручек нет, и приложения пути B без запретов
    /// пошли бы мимо VPN. Новый движок перенимает у сломанного родословную и
    /// уведённые потоки (`carried`). Возвращает номер поломки и паузу перед
    /// подъёмом нового (`restart_pause`).
    fn retire_broken(shared: &Arc<Shared>, slot: EngineSlot, why: &str) -> (u64, std::time::Duration) {
        // Обычно отметка и запреты уже стоят — их поставил сломавшийся поток,
        // докладывая о поломке (`watch_breakdown`); пересмотр тогда ничего
        // не меняет. Порядок `engine_serial` → `guard` разрешён (обратного нет).
        shared.set_outage(true);
        shared.refresh_killswitch();
        let stats = slot.engine.stop();
        shared.store.log(&format!(
            "путь B: перехват сломался ({why}) — движок остановлен. {}",
            crate::redirect::describe(&stats)
        ));
        let now = std::time::Instant::now();
        let (epoch, pause) = {
            let mut restarts = shared.restarts.lock().unwrap_or_else(|e| e.into_inner());
            let since = restarts.last.as_ref().map(|(at, _)| now.saturating_duration_since(*at));
            restarts.streak = restart_streak(restarts.streak, since);
            restarts.count += 1;
            restarts.last = Some((now, why.to_owned()));
            restarts.epoch += 1;
            (restarts.epoch, restart_pause(restarts.streak))
        };
        *shared.carried.lock().unwrap_or_else(|e| e.into_inner()) = Some(slot.engine);
        (epoch, pause)
    }

    /// Движок `broken` сломался: остановить его и поднять новый.
    ///
    /// Остановка — под `engine_serial`, как всякое «забрать и остановить»
    /// (`retire_broken`). Если движки ломаются подряд, новый поднимается
    /// после паузы (`restart_pause`); если не поднимается (WinDivert
    /// перезагрузила или выгрузила другая программа), подъём повторяется с
    /// растущей паузой (`keep_restarting`). Всё это время остальные пакеты
    /// машины ходят, как без перехвата, а приложениям пути B, которым велено
    /// блокироваться без VPN, kill-switch закрывает сеть и при живом туннеле
    /// (`divert_outage`). Это видно и в журнале, и в окне (`divert_error`,
    /// `divert_restarted`).
    fn restart_engine(
        service: &std::sync::Weak<Shared>,
        broken: &std::sync::Weak<crate::redirect::Engine>,
        why: &str,
    ) {
        let Some(shared) = service.upgrade() else { return };
        let (epoch, pause) = {
            let _serial = shared.engine_serial.lock().unwrap_or_else(|e| e.into_inner());
            if shared.leaving.load(Ordering::Acquire) {
                return;
            }
            // Только если в ячейке всё ещё он: его могли уже остановить
            // правкой списка или остановкой службы — или уже заменить
            // (`refresh_engine`).
            let slot = {
                let mut cell = shared.engine.lock().unwrap_or_else(|e| e.into_inner());
                let current = cell.as_ref().is_some_and(|slot| {
                    broken.upgrade().is_some_and(|engine| Arc::ptr_eq(&slot.engine, &engine))
                });
                if current { cell.take() } else { None }
            };
            let Some(slot) = slot else { return };
            if !slot.from_policy {
                // Опыт не перезапускается: его поток сам вернёт движок по
                // списку, когда время выйдет, — а до тех пор это сделаем мы.
                let stats = slot.engine.stop();
                shared.store.log(&format!(
                    "путь B: перехват опыта сломался ({why}) — движок остановлен. {}",
                    crate::redirect::describe(&stats)
                ));
                (None, std::time::Duration::ZERO)
            } else {
                let (epoch, pause) = Shared::retire_broken(&shared, slot, why);
                if !pause.is_zero() {
                    let streak = {
                        let mut restarts = shared.restarts.lock().unwrap_or_else(|e| e.into_inner());
                        restarts.paused_until = Some(std::time::Instant::now() + pause);
                        restarts.streak
                    };
                    shared.store.log(&format!(
                        "путь B: перехват ломается раз за разом ({streak}-й раз подряд) — новый \
                         движок через {} с; до тех пор пакеты идут без перехвата, а приложениям \
                         пути B, которым велено блокироваться без VPN, сеть закрыта",
                        pause.as_secs()
                    ));
                    *shared.divert_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!(
                        "перехват сломался ({why}) и будет поднят заново через {} с; до тех пор \
                         приложениям пути B сеть закрыта",
                        pause.as_secs()
                    ));
                }
                (Some(epoch), pause)
            }
        };
        match epoch {
            Some(epoch) => {
                drop(shared);
                Shared::keep_restarting(service, epoch, pause);
            }
            None => {
                Shared::refresh_engine(&shared, "после сбоя опыта");
                let live = shared.engine().map(|engine| engine.live_rules()).unwrap_or_default();
                shared.broadcast(Event::SupervisedChanged(shared.supervised_among(&live)));
            }
        }
    }

    /// Поднимает движок после поломки `epoch`: выждав `pause` — и снова и
    /// снова с растущей паузой, пока он не поднимется. Ждать правки списка
    /// нельзя: до подъёма приложениям пути B закрыта сеть (а тем, кому без
    /// VPN разрешено напрямую, — идут мимо VPN).
    ///
    /// Уходит, когда простоя больше нет (движок поднят, правил пути B не
    /// осталось), служба уходит или случилась новая поломка — её ведёт
    /// свой поток.
    fn keep_restarting(service: &std::sync::Weak<Shared>, epoch: u64, mut pause: std::time::Duration) {
        let mut attempt: u32 = 1;
        loop {
            if !pause.is_zero() {
                if let Some(shared) = service.upgrade() {
                    // Окно должно увидеть, что перехвата нет. Своего события
                    // для этого нет (окно прежней версии рвало бы подписку
                    // на незнакомом); `SupervisedChanged` и так зовёт его
                    // перечитать состояние, а под правилами без движка и
                    // правда никого.
                    shared.broadcast(Event::SupervisedChanged(Vec::new()));
                }
                // Службу на время паузы не держим: иначе она не смогла бы уйти.
                std::thread::sleep(pause);
            }
            let Some(shared) = service.upgrade() else { return };
            if shared.leaving.load(Ordering::Acquire)
                || shared.restarts.lock().unwrap_or_else(|e| e.into_inner()).epoch != epoch
            {
                return;
            }
            Shared::refresh_engine(&shared, "после сбоя перехвата");
            // Окно — перечитать состояние: перехват перезапущен (или не поднялся).
            let live = shared.engine().map(|engine| engine.live_rules()).unwrap_or_default();
            shared.broadcast(Event::SupervisedChanged(shared.supervised_among(&live)));
            if !shared.divert_outage.load(Ordering::Acquire) {
                return;
            }
            // Не поднялся (или ячейку занял опыт): `refresh_engine` сказал
            // почему — с ограничением частоты — и оставил это в
            // `divert_error`. Ещё раз — после паузы.
            attempt = attempt.saturating_add(1);
            pause = restart_pause(attempt);
        }
    }

    /// Опыт из консоли: включить путь B на заданное время по подстроке.
    /// В бою движком распоряжается список, а это нужно для замеров.
    fn path_b(shared: &Arc<Shared>, target: &str, seconds: u32) -> Result<String, String> {
        {
            // Проверка, сборка, запуск и установка — под `engine_serial`:
            // кроме нас, класть в ячейку может только `refresh_engine`, а
            // он берёт тот же замок, так что пустая ячейка пустой и
            // останется. Поэтому сам замок ячейки на время сборки и запуска
            // не держится: на нём висит обработчик запуска процессов.
            let _serial = shared.engine_serial.lock().unwrap_or_else(|e| e.into_inner());
            if shared.engine.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                return Err("путь B уже работает — по списку правил или другим опытом".to_owned());
            }
            let engine = crate::redirect::Engine::new(
                shared.store.clone(),
                crate::redirect::Watch::Needle(target.to_lowercase()),
                // Опыт окну не докладывает и запретов не заводит: его цель —
                // не правило из списка.
                None,
                None,
            );
            Shared::watch_breakdown(shared, &engine);
            engine.start()?;
            *shared.engine.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(EngineSlot { engine, from_policy: false });
        }
        // Свои секунды опыт спит без замков: правки списка в это время
        // проходят (и откладывают путь B до конца опыта).
        std::thread::sleep(std::time::Duration::from_secs(seconds as u64));
        let line = {
            let _serial = shared.engine_serial.lock().unwrap_or_else(|e| e.into_inner());
            // Забрать из ячейки и только потом останавливать: остановка
            // ждёт рабочие потоки, а они спрашивают ячейку.
            // Движок списка опыт не трогает: остановить его значило бы снять
            // перехват по списку.
            let slot = {
                let mut cell = shared.engine.lock().unwrap_or_else(|e| e.into_inner());
                if cell.as_ref().is_some_and(|slot| !slot.from_policy) {
                    cell.take()
                } else {
                    None
                }
            };
            match slot {
                Some(slot) => crate::redirect::describe(&slot.engine.stop()),
                // Движок унесли из-под нас — такого быть не должно, но
                // придумывать итог нельзя.
                None => "итог неизвестен: движок остановлен не нами".to_owned(),
            }
        };
        shared.store.log(&format!("путь B: опыт закончен. {line}"));
        // Список мог измениться, пока шёл опыт.
        Shared::refresh_engine(shared, "после опыта");
        Ok(line)
    }

    /// Сверяет разобранного родителя со снимком системы — и только на
    /// первых событиях после запуска.
    ///
    /// Снимок для этого не годится как источник в бою (номера процессов
    /// переиспользуются), но как независимый свидетель на один раз — вполне.
    /// Несовпадение означает, что смещение в нагрузке прочитано неверно, и
    /// тогда родословная строилась бы по чужим числам.
    fn verify_parent(shared: &Arc<Shared>, pid: u32, parent: u32) {
        if shared.parent_check.lock().unwrap_or_else(|e| e.into_inner()).done {
            return;
        }
        let actual = vpnsplit_net::proc::parents()
            .into_iter()
            .find(|(candidate, _, _)| *candidate == pid)
            .map(|(_, parent, _)| parent);
        // Процесс уже умер — судить не о чем, это не ошибка разбора.
        let Some(actual) = actual else {
            return;
        };
        let mut check = shared.parent_check.lock().unwrap_or_else(|e| e.into_inner());
        if check.done {
            return;
        }
        if actual == parent {
            check.matched += 1;
        } else {
            check.mismatched += 1;
            if check.mismatched <= 3 {
                shared.store.log(&format!(
                    "родитель из события не сошёлся со снимком: процесс {pid}, \
                     в событии {parent}, в снимке {actual}"
                ));
            }
        }
        if check.matched + check.mismatched >= PARENT_CHECKS {
            check.done = true;
            shared.store.log(&format!(
                "разбор родителя в событиях ETW: сошлось {} из {}",
                check.matched,
                check.matched + check.mismatched
            ));
        }
    }

    /// Сверяет путь к образу из события с тем, что отвечает сам процесс, —
    /// на первых событиях после запуска, как и родителя.
    ///
    /// В бою путь из события нужен ровно тогда, когда процесс уже умер и
    /// свидетеля нет. Поэтому проверить его можно только заранее, на
    /// живых: если здесь сходится, запускателю из списка можно верить.
    fn verify_image(shared: &Arc<Shared>, pid: u32, image: Option<&str>) {
        if shared.image_check.lock().unwrap_or_else(|e| e.into_inner()).done {
            return;
        }
        // Процесс уже умер — судить не о чем.
        let Some(actual) = vpnsplit_net::proc::image_path(pid) else {
            return;
        };
        let translated = image.and_then(vpnsplit_net::devpath::to_dos);
        let same = translated.as_ref().is_some_and(|found| {
            found.to_string_lossy().to_lowercase() == actual.to_string_lossy().to_lowercase()
        });
        let mut check = shared.image_check.lock().unwrap_or_else(|e| e.into_inner());
        if check.done {
            return;
        }
        if same {
            check.matched += 1;
        } else {
            check.mismatched += 1;
            if check.mismatched <= 3 {
                shared.store.log(&format!(
                    "образ из события не сошёлся с ответом процесса {pid}: в событии {}, \
                     после перевода {}, сам процесс говорит {}",
                    image.unwrap_or("ничего"),
                    translated
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "ничего".to_owned()),
                    actual.display()
                ));
            }
        }
        if check.matched + check.mismatched >= PARENT_CHECKS {
            check.done = true;
            shared.store.log(&format!(
                "путь к образу в событиях ETW: сошлось {} из {}",
                check.matched,
                check.matched + check.mismatched
            ));
        }
    }

    fn process_started(shared: &Arc<Shared>, pid: u32) {
        // Путь к образу — единственное, что мы спрашиваем у каждого процесса
        // системы. Это одно открытие хэндла; всё остальное только для своих.
        let Some(image) = vpnsplit_net::proc::image_path(pid) else {
            return;
        };
        let target = {
            let state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            // Только правила пути A: у правил «приложение и все потомки»
            // хуков нет и быть не должно, и объявлять их «работающими мимо
            // туннеля» было бы ложной тревогой.
            match state.policy.hook_rule_for_image(&image) {
                Some(rule) => rule.target.clone(),
                None => return,
            }
        };

        // Время создания — сейчас, пока процесс точно жив: по нему потом
        // видно, тот ли это процесс или номер уже у другого.
        let created = vpnsplit_net::proc::created(pid);

        Shared::await_hooks(shared, pid, Running { target, image, hooked: false, created });
    }

    /// Ждёт в отдельном потоке «hooked?», встанут ли хуки в процессе, и
    /// записывает ответ. `hooked` в `running` не читается.
    fn await_hooks(shared: &Arc<Shared>, pid: u32, running: Running) {
        /// Снимает отметку «ждём» и при панике потока: иначе пересмотр
        /// списка больше никогда не заводил бы ожидание на этот номер.
        struct Waiting(Arc<Shared>, u32);
        impl Drop for Waiting {
            fn drop(&mut self) {
                self.0.state.lock().unwrap_or_else(|e| e.into_inner()).processes.wait_ends(self.1);
            }
        }
        shared.state.lock().unwrap_or_else(|e| e.into_inner()).processes.wait_begins(pid);
        let waiting = Waiting(shared.clone(), pid);
        // Поток не завёлся — замыкание со стражем уничтожается, и отметка
        // снимается его Drop.
        let _ = std::thread::Builder::new().name("hooked?".into()).spawn(move || {
            let Some(hooked) = procs::hooked(pid) else {
                return; // Процесс кончился, не дождавшись ответа.
            };
            waiting.0.remember(pid, Running { hooked, ..running });
        });
    }

    fn remember(&self, pid: u32, running: Running) {
        let event = if running.hooked {
            Event::ProcessAttached { pid, target: running.target.clone() }
        } else {
            Event::ProcessUnhooked { pid, image: running.image.clone() }
        };
        let name = running.target.display_name();
        let hooked = running.hooked;
        let created = running.created;
        let (replaced, upgraded) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // Reused — номер у нового процесса, а о завершении прежнего
            // события не было. Hooked — «мимо туннеля» было сказано раньше,
            // чем закончился init: окно этот процесс уже знает, и
            // ProcessAttached ниже заменит у него запись.
            let change = procs::change(state.processes.get(pid), created, hooked);
            if change == procs::Change::Same {
                return;
            }
            state.processes.insert(pid, running);
            (change == procs::Change::Reused, change == procs::Change::Hooked)
        };
        // Процесс мог завершиться, пока ждали его хуков: событие о его
        // завершении тогда уже обработано, и запись осталась бы навсегда.
        // Проверка после записи, а не до: завершение, обработанное позже,
        // снимет запись само. Именно «работает», а не «открывается»:
        // вышедший процесс открывается, пока его ручку держит родитель, а
        // короткоживущего помощника родитель держит почти всегда.
        let running = vpnsplit_net::proc::running_since(pid);
        let alive = match created {
            Some(created) => running == Some(created),
            None => running.is_some(),
        };
        if !alive {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .processes
                .remove_if_created(pid, created);
            // Прежнюю запись окно уже видело — ему надо сказать, что её нет.
            if replaced || upgraded {
                self.broadcast(Event::ProcessGone { pid });
            }
            return;
        }
        // Объявляется под замком состояния и только если запись всё ещё та,
        // что внесена здесь. Обход и ожидание хуков могут запоминать один
        // процесс разом: решают и вносят они под замком, а объявляли бы
        // после него, и «мимо туннеля», ушедшее последним, перекрыло бы в
        // окне «через туннель», которое уже в таблице. Заменивший запись
        // объявит её сам, и позже. Замок подписчиков под замком состояния
        // брать можно: наоборот их не берёт никто.
        let announced = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let ours = state.processes.holds(pid, created, hooked);
            if ours {
                if replaced {
                    self.broadcast(Event::ProcessGone { pid });
                }
                self.broadcast(event);
            }
            ours
        };
        if !announced {
            return;
        }
        self.store.log(&format!(
            "процесс {name} ({pid}): {}",
            if hooked { "через туннель" } else { "МИМО туннеля — запущен не лончером" }
        ));
    }

    /// Выбрасывает записи о процессах, которых больше нет, — не чаще раза в
    /// `PROCESS_SWEEP_EVERY`, по вопросу о состоянии. Запись снимает событие
    /// о завершении, а ETW теряет события при переполнении буферов: без этой
    /// чистки «призрак» жил в окне и в счёте приложений до перезапуска
    /// службы (или пока номер не достанется процессу из списка).
    fn sweep_processes(&self) {
        {
            let mut last = self.processes_swept.lock().unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|at| at.elapsed() < PROCESS_SWEEP_EVERY) {
                return;
            }
            *last = Some(Instant::now());
        }
        let tracked = self.state.lock().unwrap_or_else(|e| e.into_inner()).processes.tracked();
        if tracked.is_empty() {
            return;
        }
        // Опрос ядра — без замка состояния. Снимок — раньше опроса: процесс,
        // умерший между ними, доживёт до следующей чистки, а не наоборот.
        let Some(listed) = listed_processes() else { return };
        let dead: Vec<(u32, Option<u64>)> = tracked
            .into_iter()
            .filter(|(pid, _, created)| !process_lives(*pid, *created, &listed))
            .map(|(pid, _, created)| (pid, created))
            .collect();
        if dead.is_empty() {
            return;
        }
        let gone = self.state.lock().unwrap_or_else(|e| e.into_inner()).processes.forget(&dead);
        if gone.is_empty() {
            return;
        }
        self.store.log(&format!(
            "процессы: забыто {} — их больше нет, а события о завершении не было",
            gone.len()
        ));
        for pid in gone {
            self.broadcast(Event::ProcessGone { pid });
        }
    }

    fn process_stopped(&self, pid: u32) {
        let gone = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.processes.remove(pid)
        };
        if let Some(running) = gone {
            self.store.log(&format!("процесс {} ({pid}) завершился", running.target.display_name()));
            self.broadcast(Event::ProcessGone { pid });
        }
    }

    /// Пересмотреть, что из списка работает прямо сейчас. Нужно при старте
    /// службы и после правки списка: приложение могло быть запущено раньше,
    /// чем попало в список, и тогда события о нём уже не придёт.
    fn rescan(self: &Arc<Self>, why: &str) {
        let (policy, tracked) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (state.policy.clone(), state.processes.tracked())
        };

        let procs::Scan { found, pending } = procs::scan(&policy);
        let alive: Vec<u32> = found.iter().chain(&pending).map(|(pid, _)| *pid).collect();
        // Опрос «жив ли процесс» идёт вне замка: это обращение к ядру,
        // и держать на нём общее состояние незачем.
        // Снимок для тех, кого обход не нашёл: не открылся — ещё не умер
        // (`process_lives`). Снимка нет — забываются только те, чьего
        // правила больше нет.
        let listed = if tracked.is_empty() { Some(HashSet::new()) } else { listed_processes() };
        let dropped = procs::stale(&tracked, &alive, &policy, |pid, created| match &listed {
            Some(listed) => process_lives(pid, created, listed),
            None => true,
        });
        if !dropped.is_empty() {
            let dropped = self.state.lock().unwrap_or_else(|e| e.into_inner()).processes.forget(&dropped);
            for pid in dropped {
                self.broadcast(Event::ProcessGone { pid });
            }
        }

        for (pid, running) in found {
            self.remember(pid, running);
        }
        // init hook.dll ещё идёт: ответ даст ожидание. Если процесс уже ждут
        // (поток из `process_started`) или о нём уже записано «через
        // туннель», второе ожидание ничего нового не скажет. А записанное
        // «мимо» могло быть ответом ожидания, истёкшего раньше, чем DLL
        // показалась в процессе: его ожидание ещё может исправить (`true` —
        // «Same» только при записи «через туннель»).
        for (pid, running) in pending {
            let known = {
                let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                state.processes.waiting(pid)
                    || procs::change(state.processes.get(pid), running.created, true) == procs::Change::Same
            };
            if !known {
                Shared::await_hooks(self, pid, running);
            }
        }

        let (running, unhooked) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (state.processes.attached() + state.processes.unhooked(), state.processes.unhooked())
        };
        if running > 0 {
            self.say(why, "список: работает", || {
                format!("{why}: из списка работает {running} приложений, из них мимо туннеля {unhooked}")
            });
        }
    }
}

/// Причина пересмотров после правки списка (`Request::SetPolicy`). Строки
/// таких пересмотров идут в журнал с ограничением частоты (`Shared::say`).
const LIST_CHANGED: &str = "список изменён";

/// Сколько соединений одного пользователя служба обслуживает одновременно.
/// Окно держит одну подписку и изредка спрашивает ещё; лончер и консоль —
/// по соединению на запрос. Предел — на пользователя, а не общий: иначе
/// любой вошедший пользователь, открыв и бросив соединения, отрезал бы от
/// службы окно и лончер всех остальных. Повышенные клиенты того же
/// пользователя считаются отдельно (см. `SeatKey`).
const PER_USER: usize = 16;

/// Всего опознанных соединений — запас от ошибки в счёте, а не рабочий
/// предел: пользователей на машине куда меньше, чем `MAX_CLIENTS / PER_USER`.
const MAX_CLIENTS: usize = 256;

/// Сколько соединений одновременно ждут первого запроса. Чьё соединение,
/// до первого запроса не узнать (Windows не даёт примерить личность
/// клиента, пока от него ничего не прочитано), поэтому квоты тут нет.
/// Вместо отказа новое соединение вытесняет самое старое из ждущих, причём
/// сперва из тех, от кого не пришло ни байта: наплыв молчащих соединений
/// вытесняет сам себя, а не клиента, который передаёт длинную политику.
///
/// Вытесненного не обрывают, а торопят (`Remote::hurry`): запрос, который
/// уже лежит в канале, он дочитает и обслужит, а ждать остального не
/// станет. Так не теряется свой клиент, чей поток просто не успел дойти до
/// чтения. Что остаётся: наплыв соединений, которые шлют по байту без
/// перевода строки, вытеснит и длинный запрос, если тот передаётся дольше,
/// чем наплыв обновляет очередь.
const MAX_WAITING: usize = 32;

/// Срок первого запроса. Свой клиент шлёт его сразу; самый длинный —
/// политика с конфигом VPN — это десятки килобайт по локальному каналу.
const FIRST_REQUEST: std::time::Duration = std::time::Duration::from_secs(5);

/// Сколько соединение может молчать между запросами. Свои клиенты задают
/// один запрос на соединение и закрывают его, так что второй запрос либо
/// приходит сразу, либо не приходит вовсе; без срока поток службы ждал бы
/// молчащего клиента вечно.
const NEXT_REQUEST: std::time::Duration = std::time::Duration::from_secs(60);

/// Срок на запись ответа или события. Ответ ложится в буфер канала, и ждать
/// записи приходится, только если клиент не читает: такой клиент поток
/// службы держать не должен.
const WRITE_LIMIT: std::time::Duration = std::time::Duration::from_secs(20);

/// Срок на запись одного события подписчику — длиннее, чем ответа: живой,
/// но медленный подписчик бывает. Консольный `watch` печатает события
/// синхронно, и выделение текста в консоли (QuickEdit) останавливает его,
/// пока человек не отпустит. Тех, кто не читает вовсе, выкидывает раньше
/// переполнение очереди (`broadcast`); этот срок — для затихшего канала, по
/// которому событий почти нет.
const EVENT_WRITE_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Сколько событий ждут подписчика, который не успевает их читать.
const SUBSCRIBER_QUEUE: usize = 256;

/// Сколько подписок на события держит один пользователь (повышенные —
/// отдельно, как в `SeatKey`). Окно держит одну; запас — на окна в других
/// сеансах того же пользователя и на подписку закрытого окна, которую служба
/// ещё не заметила (заметит при следующем событии или проверке,
/// `SUBSCRIBER_PROBE`). Меньше `PER_USER`: подписки не займут все места
/// пользователя, и лончеру останется куда прийти.
const SUBSCRIPTIONS_PER_USER: usize = 8;

/// Всего подписок. Каждая сразу занимает очередь на `SUBSCRIBER_QUEUE`
/// событий; как и `MAX_CLIENTS`, это запас от ошибки в счёте, а не рабочий
/// предел.
const MAX_SUBSCRIPTIONS: usize = 128;

/// Об отказах в подписке — не чаще строки за этот срок; о промолчанных
/// следующая строка говорит числом.
const REFUSALS_SAID_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Как часто подписка без событий проверяет, не закрыл ли окно свой конец.
/// Без этого закрытое окно держало бы место своего пользователя до
/// следующего события, а на тихой машине его может не быть часами.
const SUBSCRIBER_PROBE: std::time::Duration = std::time::Duration::from_secs(20);

/// Чьё соединение для счёта мест: SID пользователя (`None` — не узнали) и
/// повышен ли клиент. Повышенные — отдельный запас: необычные программы
/// того же пользователя не займут место окна администратора.
type SeatKey = (Option<String>, bool);

/// Места клиентов канала. `R` — чем вытеснять ждущего (в службе —
/// `stall::Remote`; в тестах — что угодно).
struct Seats<R> {
    /// Ждущие первого запроса, старые впереди, и пришло ли от них хоть что-то.
    waiting: VecDeque<(u64, R, Arc<AtomicBool>)>,
    next: u64,
    users: HashMap<SeatKey, usize>,
    total: usize,
    /// О вытеснениях и отказах — не чаще строки за `REFUSALS_SAID_EVERY`,
    /// с числом промолчанных: иначе тот же наплыв соединений раздувал бы
    /// журнал. Флаг «волны» тут не годился: её кончает любое принятое
    /// соединение, и цикл «закрыл одно — открыл два» давал строку на
    /// каждый оборот.
    crowded: Hush,
    refusing: Hush,
}

impl<R> Seats<R> {
    fn new() -> Self {
        Seats {
            waiting: VecDeque::new(),
            next: 0,
            users: HashMap::new(),
            total: 0,
            crowded: Hush::new(1, REFUSALS_SAID_EVERY),
            refusing: Hush::new(1, REFUSALS_SAID_EVERY),
        }
    }

    /// Новое соединение ждёт первого запроса: его номер и тот, кого оно
    /// вытеснило: самое старое из молчащих, а если молчащих нет — самое
    /// старое вообще.
    fn wait(&mut self, remote: R, heard: Arc<AtomicBool>) -> (u64, Option<R>) {
        let evicted = if self.waiting.len() >= MAX_WAITING {
            let at = self.waiting.iter().position(|(_, _, heard)| !heard.load(Ordering::Relaxed)).unwrap_or(0);
            self.waiting.remove(at).map(|(_, remote, _)| remote)
        } else {
            None
        };
        let id = self.next;
        self.next += 1;
        self.waiting.push_back((id, remote, heard));
        (id, evicted)
    }

    /// Ожидание кончилось: запрос пришёл, срок вышел или поток ушёл.
    fn served(&mut self, id: u64) {
        self.waiting.retain(|(waiting, _, _)| *waiting != id);
    }

    /// Занять место пользователя; `false` — его места кончились.
    fn take(&mut self, key: &SeatKey) -> bool {
        if self.users.get(key).copied().unwrap_or(0) >= PER_USER || self.total >= MAX_CLIENTS {
            return false;
        }
        *self.users.entry(key.clone()).or_insert(0) += 1;
        self.total += 1;
        true
    }

    fn leave(&mut self, key: &SeatKey) {
        if let Some(count) = self.users.get_mut(key) {
            *count -= 1;
            if *count == 0 {
                self.users.remove(key);
            }
            self.total = self.total.saturating_sub(1);
        }
    }
}

type SharedSeats = Arc<Mutex<Seats<Remote>>>;

/// Одна подписка. `queue` — `None`, пока место занято, а очередь ещё не
/// заведена: подписчику сперва отвечают «принято».
struct Subscriber<R> {
    id: u64,
    key: SeatKey,
    queue: Option<(SyncSender<Event>, R)>,
}

/// Подписки на события. `R` — чем прервать запись того, кто не читает (в
/// службе — `stall::Remote`; в тестах — что угодно).
///
/// Запись живёт ровно столько, сколько поток подписки: её убирает страж
/// `Subscription` на любом пути выхода, паника тоже. Раньше её убирала только
/// рассылка, и на тихой машине клиент, который подписывался и сразу уходил,
/// копил в службе очереди по ~18 КБ без предела.
struct Subscribers<R> {
    list: Vec<Subscriber<R>>,
    next: u64,
    /// Когда сказать в журнал об отказе: отказ вызывает и пользователь без
    /// прав. Не чаще строки за `REFUSALS_SAID_EVERY`, с числом промолчанных.
    refusals: Hush,
}

/// Отказ в подписке: `say` — сказать ли о нём в журнал, и если да, о скольких
/// отказах промолчали с прошлой строки.
#[derive(Debug, PartialEq)]
struct Refused {
    say: Option<usize>,
}

impl<R> Subscribers<R> {
    fn new() -> Self {
        Subscribers { list: Vec::new(), next: 0, refusals: Hush::new(1, REFUSALS_SAID_EVERY) }
    }

    /// Занять место подписки за пользователем `key` — номер подписки, или
    /// отказ, если места его или общие кончились. `now` — для частоты строк
    /// журнала об отказах.
    fn join(&mut self, key: &SeatKey, now: Instant) -> Result<u64, Refused> {
        let mine = self.list.iter().filter(|subscriber| subscriber.key == *key).count();
        if mine >= SUBSCRIPTIONS_PER_USER || self.list.len() >= MAX_SUBSCRIPTIONS {
            return Err(Refused { say: self.refusals.allow(now) });
        }
        let id = self.next;
        self.next += 1;
        self.list.push(Subscriber { id, key: key.clone(), queue: None });
        Ok(id)
    }

    /// Очередь подписки заведена — с этого места ей идут события.
    fn attach(&mut self, id: u64, tx: SyncSender<Event>, remote: R) {
        if let Some(subscriber) = self.list.iter_mut().find(|subscriber| subscriber.id == id) {
            subscriber.queue = Some((tx, remote));
        }
    }

    fn leave(&mut self, id: u64) {
        self.list.retain(|subscriber| subscriber.id != id);
    }

    /// Разослать событие. Выпадает тот, чья очередь полна: копить для него
    /// события дальше значило бы растить память службы без предела. Чем
    /// прервать запись выпавших — в ответе. Отправка в закрытую очередь
    /// тоже не удаётся, и такая запись уходит сразу, не дожидаясь стража.
    fn send(&mut self, event: &Event) -> Vec<R> {
        let mut doomed = Vec::new();
        self.list.retain_mut(|subscriber| {
            let Some((tx, _)) = &subscriber.queue else { return true };
            match tx.try_send(event.clone()) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    if let Some((_, remote)) = subscriber.queue.take() {
                        doomed.push(remote);
                    }
                    false
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
        doomed
    }
}

/// Занятое место подписки; запись уходит из `Subscribers`, когда поток
/// подписки кончается — как угодно, паникой тоже.
struct Subscription<'a, R>(&'a Mutex<Subscribers<R>>, u64);

impl<R> Drop for Subscription<'_, R> {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).leave(self.1);
    }
}

/// Соединение среди ждущих первого запроса; уходит оттуда вместе с этим.
struct Waiting(SharedSeats, u64);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).served(self.1);
    }
}

/// Занятое место пользователя; освобождается, когда поток клиента кончается.
struct Seat(SharedSeats, SeatKey);

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).leave(&self.1);
    }
}

fn serve(server: Server, first: Instance, shared: Arc<Shared>) {
    let mut next = Some(first);
    let seats: SharedSeats = Arc::new(Mutex::new(Seats::new()));
    loop {
        let instance = match next.take() {
            Some(instance) => instance,
            None => match server.create_instance() {
                Ok(instance) => instance,
                // Экземпляр не создался (нет памяти, ручек) — пауза, иначе
                // поток крутился бы вхолостую.
                Err(e) => {
                    shared.store.log_limited("канал", || format!("канал: {e}"));
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    continue;
                }
            },
        };
        let connection = match instance.wait() {
            Ok(Some(c)) => c,
            // Клиент открыл канал и сразу закрыл (ERROR_NO_DATA) — штатно:
            // ни строки, ни паузы, сразу следующий экземпляр.
            Ok(None) => continue,
            // Прочие ошибки ожидания у свежего экземпляра не бывают; на
            // случай, если всё же повторяются, — короткая пауза от холостого
            // круга и строка с ограниченной частотой.
            Err(e) => {
                shared.store.log_limited("канал", || format!("канал: {e}"));
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
        };
        let shared = shared.clone();
        let seats = seats.clone();
        let _ = std::thread::Builder::new().name("client".into()).spawn(move || client(connection, shared, seats));
    }
}

/// Отказ «мест нет». Ответ ложится в пустой буфер канала (служба ещё ничего
/// не писала), и клиент, который не читает, поток не задержит.
fn refuse_busy(connection: &mut Connection) {
    let _ = connection.send(&Response::Error(
        "служба занята: открыто слишком много соединений. Попробуй ещё раз позже".to_owned(),
    ));
}

/// Поток одного клиента: первый запрос — в срок, место — из квоты его
/// пользователя, дальше обычный разговор.
fn client(mut connection: Connection, shared: Arc<Shared>, seats: SharedSeats) {
    let watch = match Watch::this_thread() {
        Ok(watch) => watch,
        Err(e) => {
            shared
                .store
                .log_limited("канал", || format!("канал: не удалось поставить сторожа на соединение: {e}"));
            refuse_busy(&mut connection);
            return;
        }
    };
    let heard = Arc::new(AtomicBool::new(false));
    let waiting = {
        let mut places = seats.lock().unwrap_or_else(|e| e.into_inner());
        let (id, evicted) = places.wait(watch.remote(), heard.clone());
        let say = evicted.map(|evicted| {
            evicted.hurry();
            places.crowded.allow(Instant::now())
        });
        drop(places);
        // В журнал — уже без замка мест.
        if let Some(Some(unsaid)) = say {
            shared.store.log(&format!(
                "канал: первого запроса ждут {MAX_WAITING} соединений, самые старые больше не ждут{}",
                crate::store::unsaid_note(unsaid)
            ));
        }
        Waiting(seats.clone(), id)
    };
    let first = watch.guard(Some(FIRST_REQUEST), || connection.receive_noting::<Request>(&heard));
    drop(waiting);
    // Соединение ушло из очереди ждущих, и торопить его больше некому.
    // Просьба, пришедшая уже после чтения запроса, не должна задеть
    // дальнейший разговор — подписку, например.
    watch.pardon();
    let first = match first {
        Ok(Some(request)) => request,
        Ok(None) => return,
        // Промолчал до срока или вытеснен: отвечать некому — ответ мог бы
        // застрять в записи.
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return,
        Err(e) => {
            let _ = connection.send_within(&watch, WRITE_LIMIT, &Response::Error(format!("непонятный запрос: {e}")));
            return;
        }
    };

    let identity = connection.client();
    let key: SeatKey = (
        identity.as_ref().and_then(|client| client.sid.clone()),
        identity.as_ref().is_some_and(|client| client.elevated),
    );
    let seat = {
        let mut places = seats.lock().unwrap_or_else(|e| e.into_inner());
        if places.take(&key) {
            Ok(Seat(seats.clone(), key.clone()))
        } else {
            Err(places.refusing.allow(Instant::now()))
        }
    };
    let seat = match seat {
        Ok(seat) => seat,
        Err(say) => {
            // В журнал — уже без замка мест.
            if let Some(unsaid) = say {
                shared.store.log(&format!(
                    "канал: у клиента {} {} открыто слишком много соединений, новые не принимаются, \
                     пока не закроются старые{}",
                    key.0.as_deref().unwrap_or("(не опознан)"),
                    if key.1 { "с повышенными правами" } else { "без повышения" },
                    crate::store::unsaid_note(unsaid),
                ));
            }
            refuse_busy(&mut connection);
            return;
        }
    };
    handle(connection, shared, &watch, first, &seat.1);
}

/// `key` — чьё соединение (место уже занято): по нему считаются подписки.
fn handle(mut connection: Connection, shared: Arc<Shared>, watch: &Watch, first: Request, key: &SeatKey) {
    let mut first = Some(first);
    loop {
        let request = match first.take() {
            Some(request) => request,
            // Следующий запрос — в срок: молчащий клиент поток не держит.
            None => match watch.guard(Some(NEXT_REQUEST), || connection.receive::<Request>()) {
                Ok(Some(request)) => request,
                Ok(None) => return,
                // Промолчал до срока: отвечать некому.
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return,
                Err(e) => {
                    let error = Response::Error(format!("непонятный запрос: {e}"));
                    let _ = connection.send_within(watch, WRITE_LIMIT, &error);
                    return;
                }
            },
        };

        // Проверки и опыты перехватывают чужие пакеты или отрезают
        // приложения от сети. Принимаются они только от процесса с
        // повышенными правами — или если администратор сам разрешил их
        // всем, положив файл в защищённый каталог данных.
        //
        // После отказа соединение закрывается: свои клиенты шлют такую
        // команду одну на соединение, а сыпать отказами по одному и тому же
        // соединению, не платя даже за новое, незачем давать никому.
        if request.privileged() && !connection.client_elevated() && !shared.store.diagnostics_open() {
            shared.store.log_limited("отказ без прав", || {
                let mut what = format!("{request:?}");
                what.truncate(what.char_indices().nth(60).map(|(at, _)| at).unwrap_or(what.len()));
                format!("отказано без прав администратора: {what}")
            });
            let refusal = Response::Error(
                "эта команда принимается только от администратора — запусти её из окна \
                 с повышенными правами"
                    .to_owned(),
            );
            let _ = connection.send_within(watch, WRITE_LIMIT, &refusal);
            return;
        }

        let response = match request {
            Request::GetStatus => Response::Status(shared.status()),
            Request::GetPolicy => {
                Response::Policy(shared.state.lock().unwrap_or_else(|e| e.into_inner()).policy.clone())
            }
            // Правка списка — целиком под `policy_serial`: от проверки и
            // записи на диск до последнего следствия. Две правки разом иначе
            // могли оставить на диске одну политику, а в памяти и в
            // перехвате другую.
            Request::SetPolicy(policy) => {
                let _serial = shared.policy_serial.lock().unwrap_or_else(|e| e.into_inner());
                match admit_policy(&connection, &shared, &policy).and_then(|()| {
                    shared.store.save(&policy).map_err(|e| format!("не удалось сохранить политику: {e}"))
                }) {
                    Ok(()) => {
                        // Список правит любой вошедший, и сколько угодно раз.
                        let count = policy.rules.len();
                        // Как и строки пересмотров ниже (`Shared::say`).
                        shared.store.log_limited("политика", || format!("политика обновлена: правил {count}"));
                        shared.state.lock().unwrap_or_else(|e| e.into_inner()).policy = policy.clone();
                        // Приложение могли добавить в список уже запущенным —
                        // события о его старте не будет, а знать о нём надо.
                        shared.rescan(LIST_CHANGED);
                        // И запреты должны знать о новом списке: добавили
                        // приложение при упавшем туннеле — запрет на него.
                        shared.refresh_killswitch_for(LIST_CHANGED);
                        // Запреты на время простоя службы — тоже по списку:
                        // новому приложению поставить, убранному снять.
                        Shared::refresh_standing(&shared, LIST_CHANGED);
                        // А путь B поднимается и гаснет ровно по этому списку.
                        Shared::refresh_engine(&shared, LIST_CHANGED);
                        // Свои подключения держатся, пока есть для кого, — и
                        // перехват должен знать, кого в какое вести.
                        shared.vpn.set_policy(&policy);
                        shared.refresh_lanes();
                        // Событие — последним. Подписчик по нему спрашивает
                        // состояние, и если разослать раньше, он увидит перехват,
                        // который ещё не поднялся: окно так и показывало
                        // «перехват не поднят» при работающем перехвате.
                        shared.broadcast(Event::PolicyChanged(policy));
                        Response::Ok
                    }
                    Err(e) => Response::Error(e),
                }
            }
            Request::Subscribe => {
                subscribe(connection, &shared, watch, key);
                return;
            }
            // Текст конфига дальше этой строки не идёт: ни в журнал, ни в
            // ответ. Что из него принято, запишет само подключение.
            Request::SetVpnConfig { name, config, key_password, login } => match shared.vpn.set_config(
                name.as_deref(),
                &config.0,
                crate::vpn::Secrets {
                    key_password: key_password.as_ref().map(|password| password.0.as_str()),
                    login: login
                        .as_ref()
                        .map(|login| (login.user.0.as_str(), login.password.0.as_str())),
                },
            ) {
                Ok(()) => Response::Ok,
                Err(e) => {
                    shared.store.log_limited("конфиг", || format!("своё подключение: конфиг не принят — {e}"));
                    Response::Error(e)
                }
            },
            Request::ClearVpnConfig { name } => match shared.vpn.clear_config(name.as_deref()) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            },
            Request::VpnAction { name, action } => match shared.vpn.act(&name, action) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            },
            Request::CheckUpdate => {
                if crate::update::check_now() {
                    Response::Ok
                } else {
                    Response::Error(
                        "эта копия обновлений не ищет: она не установлена установщиком или \
                         собрана для разработки"
                            .to_owned(),
                    )
                }
            }
            // Настройка одна на машину, а менять её может любой вошедший —
            // поэтому в журнале и то, кто её поменял.
            Request::SetAutoUpdate { on } => {
                let who = connection
                    .client()
                    .and_then(|client| client.sid)
                    .unwrap_or_else(|| "(не опознан)".to_owned());
                match crate::update::set_auto(&shared.store, on, &who) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            // Логин и пароль дальше этой строки не идут.
            Request::SetVpnLogin { name, login } => {
                match shared.vpn.set_login(&name, &login.user.0, &login.password.0) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            // Код дальше этой строки не идёт — ни в журнал, ни в ответ.
            Request::ConnectVpn { name, code } => match shared.vpn.connect(&name, &code.0) {
                Ok(()) => {
                    shared.store.log_limited("код", || format!("подключение «{name}»: получен одноразовый код"));
                    Response::Ok
                }
                Err(e) => Response::Error(e),
            },
            // Перевести прямые соединения приложения в VPN. Решает и
            // проверяет движок: что рвать, тот ли процесс, есть ли куда.
            Request::MoveToTunnel { rule } => match shared.policy_engine() {
                Some(engine) => match engine.move_to_tunnel(&rule.key()) {
                    Ok(moved) => Response::Moved(moved),
                    Err(e) => Response::Error(e),
                },
                None => Response::Error(
                    "путь B не поднят: переводить нечего — соединения мимо VPN ищет и рвёт \
                     только перехват"
                        .to_owned(),
                ),
            },
            Request::CheckKillswitch(app) => match Shared::check_killswitch(&shared, &app) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            },
            Request::ProbeDivert { seconds } => {
                // Наблюдение идёт в этом же потоке клиента: ответ придёт,
                // когда оно закончится, и консоль сможет сразу показать
                // журнал. Остальным клиентам это не мешает — у каждого свой
                // поток.
                let seconds = seconds.clamp(1, 60);
                match crate::probe::run(&shared.store, seconds) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            Request::ProbeFlows { seconds } => {
                let seconds = seconds.clamp(1, 60);
                match crate::probe::run_flows(&shared.store, seconds) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            Request::ProbeDns { seconds } => {
                let seconds = seconds.clamp(1, 120);
                match crate::dnsprobe::run(&shared.store, seconds) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            Request::ProbeDnsRace { seconds } => {
                let seconds = seconds.clamp(1, 120);
                match crate::dnsprobe::race(&shared.store, seconds) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            Request::PathB { target, seconds } => {
                // Как и у остальных опытов, время ограничено: перехват не
                // бесплатен, и забытая ручка глотает пакеты.
                let seconds = seconds.clamp(1, 300);
                match Shared::path_b(&shared, &target, seconds) {
                    Ok(_) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            Request::ProbeUdp { seconds } => {
                let seconds = seconds.clamp(1, 300);
                match crate::udpprobe::run(&shared.store, seconds) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            Request::ProbeFlush { rounds } => {
                // Каждый запуск — до полутора секунд ожидания, настроек
                // несколько: без потолка клиент ждал бы минутами.
                let rounds = rounds.clamp(1, 20);
                match crate::flushprobe::run(&shared.store, rounds) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            Request::CheckNoTunnel { seconds } => {
                // Время ограничено сверху: проверка оставляет выбранные
                // приложения без сети, и забыть её включённой нельзя.
                let seconds = seconds.clamp(1, 120);
                match shared.engine() {
                    Some(engine) => match engine.pretend_no_tunnel(seconds) {
                        Ok(()) => Response::Ok,
                        Err(e) => Response::Error(e),
                    },
                    None => Response::Error(
                        "путь B не поднят: проверять нечего. Добавь правило \
                         «приложение и все его потомки» (vpnsplit-svc addb ЦЕЛЬ)"
                            .to_owned(),
                    ),
                }
            }
            Request::Reroute { target, seconds } => {
                // Опыт перехвата живёт не дольше минуты и только на одном
                // адресе: ручка в рабочем режиме глотает пакеты, пока мы их
                // не отдадим, и забытая открытой она отрезала бы связь.
                let seconds = seconds.clamp(1, 60);
                match target.parse() {
                    Ok(target) => match crate::reroute::run(&shared.store, target, seconds) {
                        Ok(()) => Response::Ok,
                        Err(e) => Response::Error(e),
                    },
                    Err(_) => Response::Error(format!("«{target}» не адрес IPv4")),
                }
            }
        };
        if connection.send_within(watch, WRITE_LIMIT, &response).is_err() {
            return;
        }
    }
}

/// Можно ли принять эту политику от клиента на том конце.
///
/// Повышенному клиенту — любую. Обычному — если среди новых и изменённых
/// правил нет чужих программ (см. `rights`). Личность клиента спрашивается,
/// только когда есть что проверять: обычное сохранение списка из окна без
/// новых правил на `.exe` её не требует.
fn admit_policy(connection: &Connection, shared: &Shared, policy: &Policy) -> Result<(), String> {
    let current = shared.state.lock().unwrap_or_else(|e| e.into_inner()).policy.clone();
    let checked = crate::rights::checked(policy, &current)
        .any(|rule| matches!(rule.target, vpnsplit_core::AppTarget::Executable(_)));
    if !checked {
        return Ok(());
    }
    let client = connection.client();
    if client.as_ref().is_some_and(|client| client.elevated) {
        return Ok(());
    }
    let sid = client.and_then(|client| client.sid);
    crate::rights::admit(policy, &current, &crate::rights::Places::current(), sid.as_deref()).map_err(|e| {
        shared.store.log_limited("политика не принята", || format!("политика не принята: {e}"));
        e
    })
}

/// После подписки соединение только пишет. Поток спит в recv до следующего
/// события; отписка — клиент закрыл канал, и следующая запись не удастся.
/// Без событий поток изредка смотрит, жив ли канал (`SUBSCRIBER_PROBE`).
///
/// Записи — под сторожем: ответ не дольше `WRITE_LIMIT`, событие — не дольше
/// `EVENT_WRITE_LIMIT`, а подписчика,
/// который не читает, `broadcast` выкидывает и просит сторожа прервать
/// запись, на которой поток завис.
///
/// Место подписки занимается до ответа «принято»: сверх предела
/// (`SUBSCRIPTIONS_PER_USER`, `MAX_SUBSCRIPTIONS`) клиент получает отказ, и
/// очередь под него не заводится вовсе.
fn subscribe(mut connection: Connection, shared: &Shared, watch: &Watch, key: &SeatKey) {
    let joined = shared.subscribers.lock().unwrap_or_else(|e| e.into_inner()).join(key, Instant::now());
    let id = match joined {
        Ok(id) => id,
        Err(Refused { say }) => {
            // В журнал — уже без замка подписок.
            if let Some(unsaid) = say {
                let more = if unsaid > 0 {
                    format!(" (и ещё {unsaid} таких отказов с прошлой записи)")
                } else {
                    String::new()
                };
                shared.store.log(&format!(
                    "канал: у клиента {} {} или у всех вместе слишком много подписок на события, \
                     новые не принимаются, пока не закроются старые{more}",
                    key.0.as_deref().unwrap_or("(не опознан)"),
                    if key.1 { "с повышенными правами" } else { "без повышения" },
                ));
            }
            let busy = Response::Error(
                "служба занята: открыто слишком много подписок на события. Закрой лишние окна \
                 и попробуй ещё раз"
                    .to_owned(),
            );
            let _ = connection.send_within(watch, WRITE_LIMIT, &busy);
            return;
        }
    };
    // С этого места запись подписки уходит вместе с потоком, каким бы путём
    // он ни кончился.
    let _subscription = Subscription(&shared.subscribers, id);
    if connection.send_within(watch, WRITE_LIMIT, &Response::Ok).is_err() {
        return;
    }
    // Первыми событиями — текущее состояние, чтобы подписчик начал не
    // вслепую: туннель, а за ним всё, что из списка уже работает. Подписчик
    // может открыться позже службы и иначе не узнал бы об этом никогда.
    //
    // Очередь ограничена: подписчик, который не читает, при переполнении
    // выпадает (см. `broadcast`). Место под начальные события — сверх
    // обычного запаса: их число известно здесь же.
    let (tx, rx) = {
        let state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let initial: Vec<Event> = std::iter::once(Event::TunnelChanged(state.tunnel.clone()))
            .chain(state.processes.iter().map(|(pid, running)| {
                if running.hooked {
                    Event::ProcessAttached { pid, target: running.target.clone() }
                } else {
                    Event::ProcessUnhooked { pid, image: running.image.clone() }
                }
            }))
            .collect();
        let (tx, rx) = sync_channel(SUBSCRIBER_QUEUE + initial.len());
        for event in initial {
            let _ = tx.try_send(event);
        }
        (tx, rx)
    };
    shared.subscribers.lock().unwrap_or_else(|e| e.into_inner()).attach(id, tx, watch.remote());

    loop {
        match rx.recv_timeout(SUBSCRIBER_PROBE) {
            Ok(event) => {
                // Срок записи — свой у каждого события. Окно читает
                // подписку отдельным потоком и сразу; запись, которая ждёт
                // дольше `EVENT_WRITE_LIMIT`, — признак подписчика, который
                // не читает вовсе, даже если событий мало и очередь не
                // переполнится.
                if connection.send_within(watch, EVENT_WRITE_LIMIT, &event).is_err() {
                    return;
                }
            }
            // Окно ушло молча — место его пользователя и его подписка
            // освобождаются сейчас, а не при следующем событии.
            Err(RecvTimeoutError::Timeout) => {
                if connection.peer_gone() {
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Живой сеанс движка фильтрации не закрывается из-за одного
    /// непонятного отказа, а потерянный меняется сразу.
    #[test]
    fn the_filtering_session_is_dropped_only_when_surely_gone() {
        let mut doubt = None;
        assert_eq!(judge_guard(&mut doubt, wfp::Health::Alive), (false, None));
        assert_eq!(judge_guard(&mut doubt, wfp::Health::Gone(1722)), (true, None));

        // Непонятный отказ: первый — только строка журнала, второй подряд — замена.
        let (replace, note) = judge_guard(&mut doubt, wfp::Health::Unsure(1460));
        assert!(!replace && note.is_some());
        assert_eq!(judge_guard(&mut doubt, wfp::Health::Unsure(1460)), (true, None));
        guard_replaced(&mut doubt);
        // Новый сеанс отвечает так же — код не о потере сеанса: больше не менять,
        // сказать один раз.
        let (replace, note) = judge_guard(&mut doubt, wfp::Health::Unsure(1460));
        assert!(!replace && note.is_some());
        for _ in 0..5 {
            assert_eq!(judge_guard(&mut doubt, wfp::Health::Unsure(1460)), (false, None));
        }

        // Ответ между отказами обнуляет счёт.
        let mut doubt = None;
        judge_guard(&mut doubt, wfp::Health::Unsure(5));
        assert_eq!(judge_guard(&mut doubt, wfp::Health::Alive), (false, None));
        assert!(!judge_guard(&mut doubt, wfp::Health::Unsure(5)).0);
        // Другой код — счёт заново.
        assert!(!judge_guard(&mut doubt, wfp::Health::Unsure(6)).0);
        assert!(judge_guard(&mut doubt, wfp::Health::Unsure(6)).0);
    }

    /// Просьбы к потоку пересмотра складываются: записи — «хоть одна
    /// просила», причина пересмотра — последняя.
    #[test]
    fn standing_chores_pile_up_instead_of_multiplying() {
        let mut pending = Chores::default();
        assert!(pending.is_empty());
        pending.add(Chores { learned: true, review: Some("первая"), ..Chores::default() });
        pending.add(Chores { alone: true, ..Chores::default() });
        pending.add(Chores { review: Some("вторая"), ..Chores::default() });
        assert_eq!(pending, Chores { alone: true, learned: true, review: Some("вторая") });
        assert!(!pending.is_empty());
        assert!(std::mem::take(&mut pending).review.is_some());
        assert!(pending.is_empty());
    }

    fn user(sid: &str, elevated: bool) -> SeatKey {
        (Some(sid.to_owned()), elevated)
    }

    #[test]
    fn a_network_path_is_named_once_while_it_stays_in_the_list() {
        let mut seen = HashSet::new();
        let a = PathBuf::from(r"\\server\share\a.exe");
        let b = PathBuf::from(r"\\server\share\b.exe");
        assert_eq!(not_yet_noted(&mut seen, std::slice::from_ref(&a)).len(), 1);
        // Тот же путь в другом регистре — тот же путь; повторного слова нет.
        assert!(not_yet_noted(&mut seen, &[PathBuf::from(r"\\SERVER\share\A.EXE")]).is_empty());
        assert_eq!(not_yet_noted(&mut seen, &[a.clone(), b.clone()]), vec![b.display().to_string()]);
        // Убрали из списка — забыли; вернули — назван снова.
        assert!(not_yet_noted(&mut seen, std::slice::from_ref(&b)).is_empty());
        assert_eq!(seen.len(), 1);
        assert_eq!(not_yet_noted(&mut seen, &[a.clone(), b]), vec![a.display().to_string()]);
    }

    #[test]
    fn one_user_cannot_take_the_seats_of_another() {
        let mut seats = Seats::<()>::new();
        let greedy = user("S-1-5-21-1-2-3-1002", false);
        for _ in 0..PER_USER {
            assert!(seats.take(&greedy));
        }
        assert!(!seats.take(&greedy));
        // Другой пользователь и повышенный клиент того же — своим запасом.
        assert!(seats.take(&user("S-1-5-21-1-2-3-1001", false)));
        assert!(seats.take(&user("S-1-5-21-1-2-3-1002", true)));
        assert!(seats.take(&(None, false)));
        // Освободил место — снова можно.
        seats.leave(&greedy);
        assert!(seats.take(&greedy));
        assert!(!seats.take(&greedy));
    }

    #[test]
    fn leaving_frees_the_count_completely() {
        let mut seats = Seats::<()>::new();
        let key = user("S-1-5-18", true);
        assert!(seats.take(&key));
        seats.leave(&key);
        assert!(seats.users.is_empty());
        assert_eq!(seats.total, 0);
        // Лишний уход ничего не ломает.
        seats.leave(&key);
        assert_eq!(seats.total, 0);
    }

    #[test]
    fn the_total_limit_holds_across_users() {
        let mut seats = Seats::<()>::new();
        let mut taken = 0;
        for n in 0.. {
            let key = user(&format!("S-1-5-21-1-2-3-{n}"), false);
            if !(0..PER_USER).all(|_| seats.take(&key)) {
                break;
            }
            taken += PER_USER;
        }
        assert_eq!(taken, MAX_CLIENTS);
        assert_eq!(seats.total, MAX_CLIENTS);
    }

    #[test]
    fn a_new_connection_pushes_out_the_oldest_waiting_one() {
        let mut seats = Seats::<usize>::new();
        let silent = || Arc::new(AtomicBool::new(false));
        let ids: Vec<u64> = (0..MAX_WAITING).map(|n| {
            let (id, evicted) = seats.wait(n, silent());
            assert_eq!(evicted, None);
            id
        }).collect();
        let (_, evicted) = seats.wait(MAX_WAITING, silent());
        assert_eq!(evicted, Some(0));
        // Дождавшийся запроса из очереди уходит, и место есть снова.
        seats.served(ids[1]);
        assert_eq!(seats.wait(MAX_WAITING + 1, silent()).1, None);
        assert_eq!(seats.wait(MAX_WAITING + 2, silent()).1, Some(2));
        assert_eq!(seats.waiting.len(), MAX_WAITING);
    }

    #[test]
    fn a_connection_that_is_sending_outlives_silent_ones() {
        let mut seats = Seats::<usize>::new();
        let sending = Arc::new(AtomicBool::new(false));
        seats.wait(0, sending.clone());
        for n in 1..MAX_WAITING {
            seats.wait(n, Arc::new(AtomicBool::new(false)));
        }
        // Пошли байты длинного запроса: вытесняются молчащие, что за ним.
        sending.store(true, Ordering::Relaxed);
        for n in 0..MAX_WAITING * 2 {
            let (_, evicted) = seats.wait(MAX_WAITING + n, Arc::new(AtomicBool::new(false)));
            assert!(evicted.is_some_and(|evicted| evicted != 0), "{evicted:?}");
        }
        // Молчащих нет совсем — уходит самый старый, хоть он и говорит.
        let mut seats = Seats::<usize>::new();
        for n in 0..MAX_WAITING {
            seats.wait(n, Arc::new(AtomicBool::new(true)));
        }
        assert_eq!(seats.wait(MAX_WAITING, Arc::new(AtomicBool::new(true))).1, Some(0));
    }

    #[test]
    fn a_subscription_leaves_with_its_thread_on_any_path() {
        let subscribers = Mutex::new(Subscribers::<usize>::new());
        let alice = user("S-1-5-21-1", false);
        // Подписался и ушёл, не дождавшись ни одного события: раньше запись
        // оставалась до следующей рассылки.
        for _ in 0..SUBSCRIPTIONS_PER_USER * 4 {
            let id = subscribers.lock().unwrap().join(&alice, Instant::now()).unwrap();
            let _subscription = Subscription(&subscribers, id);
            let (tx, _rx) = sync_channel(SUBSCRIBER_QUEUE);
            subscribers.lock().unwrap().attach(id, tx, id as usize);
        }
        assert!(subscribers.lock().unwrap().list.is_empty());
        // Ушёл до того, как завёл очередь (не прочитал «принято»).
        {
            let id = subscribers.lock().unwrap().join(&alice, Instant::now()).unwrap();
            let _subscription = Subscription(&subscribers, id);
        }
        assert!(subscribers.lock().unwrap().list.is_empty());
        // Поток подписки упал.
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let id = subscribers.lock().unwrap().join(&alice, Instant::now()).unwrap();
            let _subscription = Subscription(&subscribers, id);
            panic!("поток подписки упал");
        }));
        assert!(caught.is_err());
        assert!(subscribers.lock().unwrap_or_else(|e| e.into_inner()).list.is_empty());
    }

    #[test]
    fn subscriptions_are_limited_per_user_and_in_total() {
        // Подписки не займут все места пользователя: лончеру что-то остаётся.
        const { assert!(SUBSCRIPTIONS_PER_USER < PER_USER) };
        let now = Instant::now();
        let mut subscribers = Subscribers::<usize>::new();
        let alice = user("S-1-5-21-1", false);
        let ids: Vec<u64> =
            (0..SUBSCRIPTIONS_PER_USER).map(|_| subscribers.join(&alice, now).unwrap()).collect();
        // Сверх предела — отказ.
        assert!(subscribers.join(&alice, now).is_err());
        // Повышенные того же пользователя и другие пользователи — отдельно.
        assert!(subscribers.join(&user("S-1-5-21-1", true), now).is_ok());
        assert!(subscribers.join(&user("S-1-5-21-2", false), now).is_ok());
        // Ушла одна подписка — место снова есть.
        subscribers.leave(ids[0]);
        assert!(subscribers.join(&alice, now).is_ok());
        assert!(subscribers.join(&alice, now).is_err());

        // Общий предел: много пользователей по одной подписке.
        let mut subscribers = Subscribers::<usize>::new();
        for n in 0..MAX_SUBSCRIPTIONS {
            subscribers.join(&user(&format!("S-1-5-21-{n}"), false), now).unwrap();
        }
        assert!(subscribers.join(&user("S-1-5-21-new", false), now).is_err());
    }

    #[test]
    fn refusals_reach_the_log_at_most_once_a_minute() {
        let start = Instant::now();
        let mut subscribers = Subscribers::<usize>::new();
        let alice = user("S-1-5-21-1", false);
        let ids: Vec<u64> =
            (0..SUBSCRIPTIONS_PER_USER).map(|_| subscribers.join(&alice, start).unwrap()).collect();
        // Первый отказ — в журнал сразу.
        assert_eq!(subscribers.join(&alice, start), Err(Refused { say: Some(0) }));
        // Цикл «закрыл одну — открыл две» новой строки не даёт: принятая
        // подписка счёт не сбрасывает.
        let mut held = ids[0];
        for _ in 0..5 {
            subscribers.leave(held);
            held = subscribers.join(&alice, start).unwrap();
            assert_eq!(subscribers.join(&alice, start), Err(Refused { say: None }));
        }
        // Срок прошёл — строка, и в ней число промолчанных.
        let later = start + REFUSALS_SAID_EVERY;
        assert_eq!(subscribers.join(&alice, later), Err(Refused { say: Some(5) }));
        assert_eq!(subscribers.join(&alice, later), Err(Refused { say: None }));
        let much_later = later + REFUSALS_SAID_EVERY;
        assert_eq!(subscribers.join(&alice, much_later), Err(Refused { say: Some(1) }));
    }

    #[test]
    fn a_subscriber_that_does_not_read_drops_out() {
        let mut subscribers = Subscribers::<usize>::new();
        let alice = user("S-1-5-21-1", false);
        let reading = subscribers.join(&alice, Instant::now()).unwrap();
        let stuck = subscribers.join(&alice, Instant::now()).unwrap();
        let waiting = subscribers.join(&alice, Instant::now()).unwrap();
        let (tx, rx) = sync_channel(4);
        subscribers.attach(reading, tx, 1);
        let (tx, _stuck_rx) = sync_channel(1);
        subscribers.attach(stuck, tx, 2);
        // У `waiting` очереди ещё нет: события мимо него, но он не выпадает.
        let event = Event::ProcessGone { pid: 7 };
        assert!(subscribers.send(&event).is_empty());
        // Очередь `stuck` полна — он выпадает, и его запись надо прервать.
        assert_eq!(subscribers.send(&event), vec![2]);
        let left: Vec<u64> = subscribers.list.iter().map(|subscriber| subscriber.id).collect();
        assert_eq!(left, vec![reading, waiting]);
        assert_eq!(rx.try_iter().count(), 2);
        // Закрытая очередь уходит сразу, прерывать там нечего.
        drop(rx);
        assert!(subscribers.send(&event).is_empty());
        let left: Vec<u64> = subscribers.list.iter().map(|subscriber| subscriber.id).collect();
        assert_eq!(left, vec![waiting]);
    }

    /// Первая поломка перехвата — подъём сразу; поломки подряд — с растущей
    /// паузой; движок, проживший спокойно, начинает счёт заново.
    #[test]
    fn a_broken_engine_is_restarted_at_once_then_ever_slower() {
        use std::time::Duration;
        let mut streak = 0;
        let mut pauses = Vec::new();
        for since in [None, Some(Duration::from_secs(1)), Some(Duration::from_secs(5)),
            Some(Duration::from_secs(20)), Some(Duration::from_secs(40)), Some(Duration::from_secs(70))]
        {
            streak = restart_streak(streak, since);
            pauses.push(restart_pause(streak).as_secs());
        }
        assert_eq!(pauses, vec![0, 2, 10, 30, 60, 60]);
        // Спокойно прожил дольше `RESTART_CALM` — снова «впервые», сразу.
        streak = restart_streak(streak, Some(RESTART_CALM));
        assert_eq!((streak, restart_pause(streak)), (1, Duration::ZERO));
        assert_eq!(restart_streak(u32::MAX, Some(Duration::ZERO)), u32::MAX);
    }

    /// Сломанный движок заменён правкой списка, и новый тут же встал: до и
    /// после простоя нет, но запреты простоя за вызов ставились — их надо
    /// снять. Ничего не менялось и простоя нет — пересматривать незачем.
    #[test]
    fn an_outage_that_came_and_went_within_one_refresh_is_reviewed() {
        assert!(outage_review_needed(false, true, false), "простой побывал и кончился");
        assert!(outage_review_needed(true, false, false), "простой кончился");
        assert!(outage_review_needed(false, false, true), "простой длится");
        assert!(outage_review_needed(true, true, true));
        assert!(!outage_review_needed(false, false, false));
    }

    /// Движок ломается, пока служба снимает простой за ним: доклад о
    /// поломке (флаг, затем отметка) может прийти до снятия, между снятием
    /// и перепроверкой или после неё — отметка в итоге поднята всегда.
    /// Движок цел — отметка снята.
    #[test]
    fn clearing_the_outage_never_overwrites_a_breakdown_report() {
        use std::cell::Cell;
        // Доклад: флаг поломки, затем отметка (как `broke` + `watch_breakdown`).
        let report = |broken: &Cell<bool>, outage: &Cell<bool>| {
            broken.set(true);
            outage.set(true);
        };
        // Где именно приходит доклад: 0 — до снятия, 1 — между снятием и
        // перепроверкой (в `place`), 2 — после всего.
        for at in 0..3 {
            let (broken, outage) = (Cell::new(false), Cell::new(false));
            if at == 0 {
                report(&broken, &outage);
            }
            let before = outage.get();
            let moved = outage_cleared_behind(
                |on| outage.replace(on) != on,
                || {
                    if at == 1 {
                        report(&broken, &outage);
                    }
                },
                || broken.get(),
            );
            if at == 2 {
                report(&broken, &outage);
            }
            assert!(outage.get(), "доклад на шаге {at} затёрт");
            // Запреты после вызова пересматриваются (а после шага 2 их
            // ставит сам доклад).
            assert!(outage_review_needed(before, moved, outage.get()), "шаг {at}");
        }
        // Доклад пришёл между флагом и отметкой: флаг виден перепроверке,
        // отметка колбэка ложится поверх — всё равно поднята.
        let (broken, outage) = (Cell::new(true), Cell::new(false));
        outage_cleared_behind(|on| outage.replace(on) != on, || {}, || broken.get());
        outage.set(true);
        assert!(outage.get());

        let outage = Cell::new(true);
        assert!(outage_cleared_behind(|on| outage.replace(on) != on, || {}, || false));
        assert!(!outage.get(), "движок цел — простоя нет");
        assert!(!outage_cleared_behind(|on| outage.replace(on) != on, || {}, || false));
    }

    /// Путь B сломан при живом туннеле — сеть закрыта его целям с галочкой
    /// «блокировать» и программам, виденным под ними; путь A, правила
    /// «напрямую» и «без VPN можно напрямую» не трогаются. Туннеля нет —
    /// как всегда, плюс то же для пути B.
    #[test]
    fn a_broken_path_b_closes_the_network_to_its_apps_even_with_the_tunnel_up() {
        use vpnsplit_core::{AppRule, AppTarget, Routing, TunnelInfo};
        let exe = |path: &str| AppTarget::Executable(PathBuf::from(path));
        let family = AppRule::tunnel_family(exe(r"C:\Apps\launcher.exe"));
        let mut open = AppRule::tunnel_family(exe(r"C:\Apps\open.exe"));
        open.block_outside = false;
        let hooked = AppRule::tunnel(exe(r"C:\Apps\hooked.exe"));
        let mut direct = AppRule::tunnel_family(exe(r"C:\Apps\direct.exe"));
        direct.routing = Routing::Direct;
        let policy = Policy {
            rules: vec![family.clone(), open.clone(), hooked, direct],
            ..Policy::default()
        };
        let mut learned = crate::store::Learned::default();
        let image = |path: &str| (path.to_lowercase(), crate::store::LearnedImage::new(PathBuf::from(path), 1));
        learned.entry(family.target.key()).or_default().extend([
            image(r"C:\Apps\game.exe"),
            // Та же программа, что и цель правила, — один запрет, не два.
            image(r"c:\apps\LAUNCHER.exe"),
            // Выучен под чужим правилом, а теперь у него своё «всегда
            // напрямую» — не закрывается.
            image(r"C:\Apps\Direct.exe"),
        ]);
        learned.entry(open.target.key()).or_default().extend([image(r"C:\Apps\open-child.exe")]);
        let up = TunnelState::Up(TunnelInfo {
            index: 8,
            name: "tap".to_owned(),
            ipv4: None,
            captures_all: false,
            dns: Vec::new(),
        });
        let names = |apps: Vec<PathBuf>| {
            let mut names: Vec<String> = apps.iter().map(|app| app.display().to_string()).collect();
            names.sort();
            names
        };

        let state = State { policy: policy.clone(), tunnel: up, processes: Table::default() };
        let (closure, apps) = closed_to(&state, false, &learned);
        assert_eq!(closure, None);
        let (closure, apps_out) = closed_to(&state, true, &learned);
        assert_eq!(closure, Some(Closure::Outage));
        assert_eq!(names(apps_out), vec![r"C:\Apps\game.exe", r"C:\Apps\launcher.exe"]);
        // Без поломки список тот же, что при упавшем туннеле, — но закрывать
        // его некому, раз туннель есть.
        assert_eq!(names(apps), vec![r"C:\Apps\hooked.exe", r"C:\Apps\launcher.exe"]);

        let state = State { policy, tunnel: TunnelState::Down, processes: Table::default() };
        let (closure, apps) = closed_to(&state, false, &learned);
        assert_eq!(closure, Some(Closure::TunnelDown));
        assert_eq!(names(apps), vec![r"C:\Apps\hooked.exe", r"C:\Apps\launcher.exe"]);
        let (closure, apps) = closed_to(&state, true, &learned);
        assert_eq!(closure, Some(Closure::TunnelDown));
        assert_eq!(
            names(apps),
            vec![r"C:\Apps\game.exe", r"C:\Apps\hooked.exe", r"C:\Apps\launcher.exe"]
        );
    }

    #[test]
    fn the_window_is_told_how_long_ago_the_engine_was_restarted() {
        use std::time::Duration;
        let fresh = restarted_text(1, Duration::from_secs(20), "pathb-dns: паника");
        assert!(fresh.contains("меньше минуты назад"), "{fresh}");
        assert!(fresh.contains("pathb-dns: паника"), "{fresh}");
        let older = restarted_text(3, Duration::from_secs(5 * 60 + 59), "x");
        assert!(older.contains("5 мин назад") && older.contains("раз: 3"), "{older}");
    }
}
