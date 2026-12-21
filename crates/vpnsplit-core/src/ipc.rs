//! Протокол между UI, лончером и службой.
//!
//! Транспорт — named pipe, по строке JSON на сообщение. Обычное соединение:
//! клиент шлёт `Request`, служба отвечает `Response`, и так сколько угодно
//! раз. После `Subscribe` служба отвечает `Ok` и дальше только присылает
//! `Event`, по одному на строку, пока клиент не закроет канал. Читать
//! из такого соединения больше не нужно и нельзя: на синхронном хэндле
//! Windows выполняет чтение и запись строго по очереди, и висящее чтение
//! заблокировало бы доставку событий.

use crate::policy::{AppTarget, Policy};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Request {
    GetStatus,
    GetPolicy,
    SetPolicy(Policy),
    /// Переключиться в режим подписки на события. Отписка — закрыть канал.
    Subscribe,
    /// Своё подключение: служба сама держит туннель OpenVPN по этому
    /// конфигу, пока в списке есть хоть одно приложение. Присылается текст
    /// `.ovpn` как он есть; что из него дойдёт до OpenVPN, решает служба
    /// (см. `ovpn::sanitize`).
    ///
    /// `key_password` — пароль закрытого ключа, если ключ им защищён.
    /// Служба хранит его рядом с конфигом и отдаёт OpenVPN сама: под
    /// службой спросить его не у кого, а подключаться надо и при старте
    /// Windows, когда никто ещё не вошёл.
    ///
    /// `name` — имя подключения: их может быть несколько, и приложению
    /// назначается одно из них по имени. Подключение с таким именем
    /// заменяется. `login` — логин и пароль, если сервер их спрашивает.
    SetVpnConfig {
        #[serde(default)]
        name: Option<String>,
        config: Secret,
        #[serde(default)]
        key_password: Option<Secret>,
        #[serde(default)]
        login: Option<Login>,
    },
    /// Забыть подключение с этим именем и опустить его. Без имени — все.
    ClearVpnConfig {
        #[serde(default)]
        name: Option<String>,
    },
    /// Одноразовый код для подключения, сервер которого ждёт его при
    /// каждом входе: подключиться с ним сейчас. Код нигде не хранится.
    ConnectVpn { name: String, code: Secret },
    /// Подключить, отключить или сделать подключением по умолчанию.
    VpnAction { name: String, action: VpnAction },
    /// Сменить логин и пароль подключения, не трогая его конфиг.
    SetVpnLogin { name: String, login: Login },
    /// Проверить обновление сейчас, не дожидаясь срока. Что ставить и
    /// ставить ли, служба решает сама, как и по сроку, — поэтому просить
    /// может любой.
    CheckUpdate,
    /// Искать ли обновления самой, раз в шесть часов: галочка «Обновлять
    /// автоматически» в окне. Проверка по просьбе (`CheckUpdate`) работает
    /// и при выключенной. Файл `no-update`, который кладёт администратор,
    /// сильнее этой настройки: пока он есть, обновлений нет вовсе.
    SetAutoUpdate { on: bool },
    /// Проверка kill-switch: закрыть приложению сеть на несколько секунд,
    /// не дожидаясь падения туннеля. Защита, которую нельзя проверить, —
    /// это обещание, а не защита.
    CheckKillswitch(PathBuf),
    /// Путь B, наблюдение: несколько секунд слушать события сокетов через
    /// WinDivert и записывать в журнал, кто их открывает. Только чтение.
    ProbeDivert { seconds: u32 },
    /// Путь B, наблюдение за потоками: открытие и закрытие с полной
    /// пятёркой. Отсюда берётся таблица «чей это поток». Только чтение.
    ProbeFlows { seconds: u32 },
    /// Путь B, опыт перенаправления: на несколько секунд перехватить обмен
    /// с одним адресом и подменить в нём адрес источника на адрес туннеля.
    /// Фильтр сужен до этого адреса — больше ничего пострадать не может.
    Reroute { target: String, seconds: u32 },
    /// Путь B целиком: приложение и всё, что оно запускает, на заданное
    /// число секунд уходит в туннель. `target` — подстрока пути к образу
    /// или имени семейства пакета.
    PathB { target: String, seconds: u32 },
    /// Этап 12: кто спрашивает имена. Несколько секунд слушать провайдер
    /// `DNS-Client` и записать, в контексте какого процесса приходят его
    /// события. Только чтение.
    ProbeDns { seconds: u32 },
    /// Этап 12, вопрос решающий: успевает ли привязка к процессу прийти
    /// раньше, чем запрос имени уходит на провод. Только чтение.
    ProbeDnsRace { seconds: u32 },
    /// Проверка отказа без туннеля: движок на несколько секунд делает вид,
    /// что туннеля нет, и пакеты выбранных приложений выбрасываются.
    ///
    /// Зачем это нужно отдельной командой — по той же причине, что и
    /// `CheckKillswitch`: иначе убедиться, что утечки нет, можно было бы
    /// только в момент настоящего падения туннеля, то есть когда проверять
    /// уже поздно. А отключить VPN ради проверки нельзя, если по нему же
    /// идёт работа.
    CheckNoTunnel { seconds: u32 },
    /// Этап 12, UDP: успевает ли событие о новом потоке прийти раньше его
    /// первого пакета и сколько вообще исходящего UDP на машине. От этих
    /// двух чисел зависит устройство перехвата UDP. Только чтение.
    ProbeUdp { seconds: u32 },
    /// Этап 12, запускатели: с каким опозданием доходит событие о запуске
    /// процесса при разных настройках доставки. Ничего не перехватывает:
    /// служба запускает пустые процессы и засекает время до события.
    ProbeFlush { rounds: u32 },
    /// Перевести в VPN соединения приложения, которые идут мимо него
    /// (`RuleTraffic::direct`): служба перепроверяет каждое — процесс всё
    /// ещё под этим правилом и тот же, соединение всё ещё прямое — и рвёт
    /// его. Приложение переподключается, и новое соединение уходит в VPN.
    /// Ответ — `Response::Moved`.
    ///
    /// Старая служба такого запроса не знает и отвечает ошибкой разбора с
    /// «unknown variant» — окно переводит её в «служба старее окна».
    MoveToTunnel { rule: AppTarget },
}

impl Request {
    /// Требует ли запрос прав администратора.
    ///
    /// Граница проведена по тому, что запрос может сделать **чужому**
    /// трафику. Читать состояние и править список должен уметь обычный
    /// пользователь: окно программы работает без повышения прав, и
    /// требовать администратора на каждое добавление приложения значило бы
    /// сделать программу непригодной. Всё остальное — проверки и опыты —
    /// перехватывает пакеты, отрезает приложения от сети или подменяет
    /// маршрут на время, и звать это любой программе вошедшего пользователя
    /// нельзя.
    ///
    /// Правка списка без прав — не правка чего угодно: правила на чужие
    /// программы (системные, из Store для всех, из профилей других
    /// пользователей) служба от обычного клиента не примет. Это решается
    /// по содержимому политики, а не по виду запроса, и потому не здесь, а
    /// в обработчике `SetPolicy`.
    ///
    /// Перечислено без «прочее»: новый запрос не скомпилируется, пока его
    /// не отнесут к одной из сторон.
    pub fn privileged(&self) -> bool {
        match self {
            Request::GetStatus | Request::GetPolicy | Request::SetPolicy(_) | Request::Subscribe => {
                false
            }
            // Забыть все подключения разом — в том числе те, что завёл
            // администратор и через которые идут чужие приложения. Окно
            // удаляет подключения по одному, по имени.
            Request::ClearVpnConfig { name: None } => true,
            // Конфиг выбирают в окне, а окно работает без повышения прав.
            // Цена этого решения — в том, что служба запускает OpenVPN под
            // SYSTEM по тексту от обычного пользователя, и уплачена она
            // разбором: до OpenVPN доходит только то, что не запускает
            // программ и не трогает файлов. Сделать чужому трафику этот
            // запрос может не больше, чем правка списка: решить, куда
            // пойдут выбранные приложения.
            Request::SetVpnConfig { .. }
            | Request::ClearVpnConfig { .. }
            | Request::ConnectVpn { .. }
            | Request::VpnAction { .. }
            | Request::SetVpnLogin { .. }
            | Request::CheckUpdate => false,
            // Рвёт соединения только процессов, которые правило списка и так
            // велит вести в VPN, и только прямые: делает с ними то же, что
            // сделал бы перезапуск приложения. Чужого трафика не трогает, а
            // спрашивает окно — без повышения прав.
            Request::MoveToTunnel { .. } => false,
            // Решение автора: выключить и включить обновления может любой,
            // кто открыл окно. Запретить их всем — дело администратора, и
            // для этого есть файл `no-update` в защищённом каталоге данных:
            // его этот запрос не трогает и пересилить не может.
            Request::SetAutoUpdate { .. } => false,
            Request::CheckKillswitch(_)
            | Request::ProbeDivert { .. }
            | Request::ProbeFlows { .. }
            | Request::Reroute { .. }
            | Request::PathB { .. }
            | Request::ProbeDns { .. }
            | Request::ProbeDnsRace { .. }
            | Request::CheckNoTunnel { .. }
            | Request::ProbeUdp { .. }
            // Чужого трафика не трогает, но заставляет службу под SYSTEM
            // запускать процессы и заводить сеанс ETW — не дело каждой
            // программы вошедшего пользователя.
            | Request::ProbeFlush { .. } => true,
        }
    }
}

/// Текст с ключами. В канале это обычная строка, а вот напечатать его
/// нельзя ни в журнал, ни в сообщение об ошибке: `{:?}` показывает только
/// размер. Запросы службы печатаются — например, при отказе без прав, — и
/// полагаться на то, что этот никто никогда не напечатает, незачем.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "‹скрыто, {} байт›", self.0.len())
    }
}

/// Логин и пароль для сервера, который их спрашивает.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Login {
    pub user: Secret,
    pub password: Secret,
}

/// Что человек велит своему подключению.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum VpnAction {
    /// Подключаться снова (после «отключить»).
    Connect,
    /// Опустить и не поднимать, пока человек не включит. Приложения этого
    /// подключения остаются без сети — утечки нет.
    Disconnect,
    /// Вести через него приложения, которым подключение не выбрано.
    MakeDefault,
}

/// Одно своё подключение глазами службы.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct VpnState {
    /// Имя, которым подключение назначают приложениям.
    pub name: String,
    /// Что с ним сейчас, одной строкой: сервер и состояние.
    pub line: String,
    /// Туннель поднят и приложения по нему идут.
    pub connected: bool,
    /// Адрес, с которым приложения этого подключения выходят в туннель.
    #[serde(default)]
    pub address: Option<Ipv4Addr>,
    /// Сервер ждёт одноразовый код при каждом входе: само такое
    /// подключение не поднимется, код даёт человек.
    #[serde(default)]
    pub by_code: bool,
    /// Отключено человеком: само не поднимется.
    #[serde(default)]
    pub off: bool,
    /// Входит по логину и паролю — их можно сменить, не трогая конфиг.
    #[serde(default)]
    pub login: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
// One big variant (the full status) among small ones: these are messages
// that live for a moment, boxing them would buy nothing.
#[allow(clippy::large_enum_variant)]
pub enum Response {
    Ok,
    Status(Status),
    Policy(Policy),
    Error(String),
    /// Ответ на `MoveToTunnel`. Приходит только тому, кто этот запрос
    /// прислал, то есть клиенту, который этот ответ уже знает.
    Moved(Moved),
}

/// Чем кончился перевод соединений в VPN.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Moved {
    /// Оборвано: приложение откроет их заново, уже через VPN.
    pub moved: u32,
    /// Не тронуто: соединение уже закрылось, перестало быть прямым или
    /// процесс больше не тот, — рвать его было бы уже не за что.
    #[serde(default)]
    pub skipped: u32,
    /// Оборвать не удалось — Windows отказала.
    #[serde(default)]
    pub failed: u32,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Event {
    TunnelChanged(TunnelState),
    PolicyChanged(Policy),
    /// Приложение из списка запущено и перехвачено.
    ProcessAttached { pid: u32, target: AppTarget },
    ProcessGone { pid: u32 },
    /// Приложение из списка работает, но запущено мимо лончера, поэтому
    /// в туннель не попадает. UI обязан показать это явно.
    ProcessUnhooked { pid: u32, image: PathBuf },
    /// Изменилось, под какими правилами «приложение и все его потомки»
    /// сейчас есть хоть один процесс. Список полный, а не разница: окну не
    /// надо помнить прошлое, чтобы показать настоящее.
    ///
    /// Приходит только когда правило переходит между «никого» и «кто-то
    /// есть», а не на каждый процесс: браузер заводит и гасит их десятками,
    /// и будить окно ради числа, которого оно не показывает, незачем.
    SupervisedChanged(Vec<AppTarget>),
    /// Свои подключения изменили состояние: список тот же, что в
    /// `Status::vpns`, целиком.
    VpnChanged(Vec<VpnState>),
}

/// Поднятый туннель. Владеет им не vpnsplit, а OpenVPN, поэтому всё, что мы
/// о нём знаем, — какой это интерфейс и какой у него адрес.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TunnelInfo {
    /// Индекс интерфейса для `IP_UNICAST_IF`. Меняется при переподключении.
    pub index: u32,
    pub name: String,
    pub ipv4: Option<Ipv4Addr>,
    /// На интерфейсе туннеля стоят маршруты `0.0.0.0/1` и `128.0.0.0/1`
    /// (`redirect-gateway def1` у OpenVPN или чужая программа). Они точнее
    /// маршрута по умолчанию, поэтому в VPN уходит весь трафик, и раздельное
    /// туннелирование фактически не работает. Пользователь должен это видеть.
    #[serde(default)]
    pub captures_all: bool,
    /// DNS, который сервер VPN назначил этому подключению. Пусто — не
    /// знаем (туннель чужой или сервер DNS не назначил). Лончер передаёт
    /// его hook.dll в `VPNSPLIT_DNS`: многие VPN режут порт 53 к публичным
    /// резолверам, а внутренние имена знает только этот сервер.
    #[serde(default)]
    pub dns: Vec<Ipv4Addr>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum TunnelState {
    Down,
    Up(TunnelInfo),
}

impl TunnelState {
    /// Описание для людей: журнал, `status`, лончер.
    pub fn describe(&self) -> String {
        match self {
            TunnelState::Down => "не поднят".to_owned(),
            TunnelState::Up(info) => {
                let mut text = format!(
                    "«{}», индекс {}, адрес {}",
                    info.name,
                    info.index,
                    info.ipv4.map(|a| a.to_string()).unwrap_or_default()
                );
                if info.captures_all {
                    text.push_str(
                        " — ВНИМАНИЕ: на нём маршруты 0.0.0.0/1 и 128.0.0.0/1, в VPN идёт весь трафик системы",
                    );
                }
                text
            }
        }
    }

    pub fn info(&self) -> Option<&TunnelInfo> {
        match self {
            TunnelState::Up(info) => Some(info),
            TunnelState::Down => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Status {
    pub tunnel: TunnelState,
    pub rules: usize,
    pub attached_processes: usize,
    /// Поднят ли путь B. Ложь означает, что WinDivert не загружен и не стоит ничего.
    pub divert_active: bool,
    /// Что путь B делает прямо сейчас, одной строкой: кого ведёт, сколько
    /// у него потоков и есть ли туннель. `None` — не поднят.
    #[serde(default)]
    pub divert: Option<String>,
    /// Правила «приложение и все его потомки», под которыми прямо сейчас
    /// есть хоть один процесс. Поднятый перехват ещё не значит, что
    /// приложение ведётся: программу могли запустить до правила или до
    /// перезапуска службы, значок-запускатель мог лишь разбудить уже
    /// открытый экземпляр. Именно так исходная утечка с запускателем
    /// осталась незамеченной — окно писало «ведётся» при нуле процессов.
    #[serde(default)]
    pub supervised: Vec<AppTarget>,
    /// Приложения, которым закрыта сеть (кроме локальной) на всё время,
    /// пока служба не работает: постоянные запреты, переживающие службу.
    /// Сюда входят и программы, которых в списке нет по имени, но которые
    /// служба видела под правилами «приложение и все его потомки».
    #[serde(default)]
    pub standing: Vec<PathBuf>,
    /// Программы, которые служба видела под правилом, но которые работают
    /// и сами по себе (`git`, запущенный приложением из списка). Им сеть на
    /// время простоя службы **не** закрывается — и это надо показывать, а
    /// не подразумевать: без службы они ходят домашним интернетом.
    #[serde(default)]
    pub alone: Vec<PathBuf>,
    /// Что процессы каждого правила пути B делали в сети с запуска службы
    /// и сколько из этого уведено в туннель.
    #[serde(default)]
    pub traffic: Vec<RuleTraffic>,
    /// Стоят ли запреты kill-switch: туннеля нет, и приложениям из списка
    /// закрыта сеть. Ложь при опущенном туннеле означает, что защиты нет —
    /// например, движок фильтрации не открылся.
    #[serde(default)]
    pub killswitch: bool,
    /// Свои подключения OpenVPN, в порядке их добавления; первое —
    /// подключение по умолчанию. Пусто — туннель поднимает другая
    /// программа.
    #[serde(default)]
    pub vpns: Vec<VpnState>,
    /// Номер сборки службы; ноль — сборка для разработки. Окно, увидев
    /// службу новее себя, перезапускается: обновление заменило и его файл.
    #[serde(default)]
    pub build: u64,
    /// Почему перехват не поднялся, словами. `None` — он работает или не
    /// нужен.
    #[serde(default)]
    pub divert_error: Option<String>,
    /// Перехват недавно сломался и служба его перезапустила — словами.
    /// `None` — не было (или служба старее этого поля). Без этого перезапуск
    /// был бы виден только в журнале, а приложения из списка в эти
    /// мгновения шли без перехвата.
    #[serde(default)]
    pub divert_restarted: Option<String>,
    /// Что с обновлениями. `None` — служба старее этого поля: настройки
    /// обновлений она не знает, и окно её не предлагает.
    #[serde(default)]
    pub updates: Option<UpdateState>,
    /// Служба знает выбор «блокировать, если не через VPN» у правил
    /// (`AppRule::block_outside`). Ложь — служба старее: она это поле при
    /// сохранении выбросит и будет блокировать по-прежнему, поэтому окно
    /// делает выбор недоступным, а не обещает того, чего не будет.
    #[serde(default)]
    pub per_rule_block: bool,
    /// Служба исполняет правила «всегда напрямую» (`Routing::Direct`): не
    /// берёт такие программы из-под чужих правил. Ложь — служба старее:
    /// правило она сохранит, но Firefox, запущенный приложением из списка,
    /// всё равно уведёт в VPN. Окно тогда такой выбор не предлагает.
    #[serde(default)]
    pub exempt_rules: bool,
    /// Служба исполняет «адреса напрямую» у правил (`AppRule::keep_home`).
    /// Ложь — служба старее: список она при сохранении выбросит и поведёт
    /// эти адреса в VPN, как всё остальное. Окно тогда его не предлагает.
    #[serde(default)]
    pub keep_home: bool,
}

/// Обновления глазами службы — для окна «Настройки…».
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct UpdateState {
    /// Выбор человека в окне: искать обновления самой. По умолчанию — да.
    pub auto: bool,
    /// Администратор выключил обновления файлом `no-update`: тогда их нет
    /// ни сами, ни по просьбе, что бы ни стояло в `auto`.
    #[serde(default)]
    pub locked: bool,
    /// Эта копия вообще обновляется: поставлена установщиком, сборка
    /// выпускная и ключ выпусков вшит. Ложь — настройке нечем управлять.
    #[serde(default)]
    pub supported: bool,
    /// Чем кончилась последняя проверка, одной строкой со временем.
    /// `None` — с запуска службы проверок ещё не было.
    #[serde(default)]
    pub last: Option<String>,
}

impl UpdateState {
    /// Ищет ли служба обновления сама — то, что на деле, а не что выбрано.
    pub fn effective(&self) -> bool {
        self.supported && !self.locked && self.auto
    }
}

/// Сеть одного правила «приложение и все его потомки» глазами службы.
///
/// Смысл — в сравнении `connects` и `led`: первое говорит, сколько
/// соединений наружу процессы правила открыли, второе — сколько из них
/// служба увела в туннель. Разница — соединения, прошедшие мимо неё.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RuleTraffic {
    pub target: AppTarget,
    /// Сколько процессов правила ходило в сеть.
    pub processes: u64,
    /// Соединений TCP наружу по IPv4.
    pub connects: u64,
    /// Из них уведено в туннель.
    pub led: u64,
    /// Прошло через руки службы с домашним адресом и отпущено: процесс в
    /// тот миг ещё не был опознан. Это соединения мимо туннеля.
    #[serde(default)]
    pub past: u64,
    /// Открыто процессами до того, как они попали под правило (правило
    /// добавили при открытом приложении). Идут как шли до перезапуска.
    #[serde(default)]
    pub before: u64,
    /// Соединений по IPv6 — их служба не ведёт.
    pub v6: u64,
    /// Соединений в свою сеть — их не уводят намеренно.
    pub local: u64,
    /// Портов UDP, уведённых в туннель.
    pub udp: u64,
    /// Соединений, отпущенных напрямую, пока VPN приложения не было: так
    /// велит выбор «блокировать, если не через VPN», выключенный у правила.
    /// Это не утечка и не чужой перехват — отдельное число.
    #[serde(default)]
    pub bypass: u64,
    /// Соединений, оставленных напрямую по списку «адреса напрямую» правила
    /// (`AppRule::keep_home`). Тоже не утечка: адреса назвал человек.
    #[serde(default)]
    pub kept: u64,
    /// Сколько соединений приложения идут мимо VPN прямо сейчас: открыты,
    /// пока VPN не было или служба не работала. Их можно перевести в VPN
    /// (`Request::MoveToTunnel`). Служба ищет их, когда VPN приложения
    /// поднимается и когда она сама стартует при работающем приложении, а
    /// закрывшиеся выбрасывает при каждом вопросе о состоянии.
    #[serde(default)]
    pub direct: u32,
    /// Номер находки, к которой относится `direct`. Меняется, когда служба
    /// находит у правила новые прямые соединения; окно спрашивает человека
    /// один раз на номер. Это время находки в миллисекундах, а не счётчик:
    /// счётчик начинался бы с нуля при каждом перезапуске службы, и окно
    /// приняло бы новую находку за уже отвергнутую.
    #[serde(default)]
    pub direct_epoch: u64,
}

impl RuleTraffic {
    /// Соединений наружу, которые служба не увела.
    pub fn missed(&self) -> u64 {
        self.connects.saturating_sub(self.led)
    }

    /// Соединений, начало которых до службы не дошло: ни уведено, ни
    /// отпущено. Их забрала другая программа перехвата, стоящая раньше
    /// службы, либо они не состоялись.
    pub fn unseen(&self) -> u64 {
        self.counts().unseen()
    }

    pub fn describe(&self) -> String {
        describe_counts(&self.counts())
    }

    fn counts(&self) -> Counts {
        Counts {
            connects: self.connects,
            led: self.led,
            past: self.past,
            before: self.before,
            bypass: self.bypass,
            kept: self.kept,
            v6: self.v6,
            local: self.local,
            udp: self.udp,
        }
    }
}

/// Счётчики соединений одного процесса или правила — то, что описывает
/// `describe_counts`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Counts {
    pub connects: u64,
    pub led: u64,
    pub past: u64,
    pub before: u64,
    /// Отпущено напрямую, пока VPN не было, по выбору правила.
    pub bypass: u64,
    /// Оставлено напрямую по списку адресов правила.
    pub kept: u64,
    pub v6: u64,
    pub local: u64,
    pub udp: u64,
}

impl Counts {
    /// Соединений наружу, начала которых служба не видела: ни уведено, ни
    /// отпущено как чужое, ни отпущено напрямую по выбору правила или по
    /// его списку адресов.
    pub fn unseen(&self) -> u64 {
        self.connects
            .saturating_sub(self.led)
            .saturating_sub(self.past)
            .saturating_sub(self.bypass)
            .saturating_sub(self.kept)
    }
}

/// Счётчики соединений одной строкой — одними словами в журнале службы и в
/// `status`.
///
/// Три исхода соединения наружу названы порознь, потому что значат разное.
/// «Уведено» — служба сделала своё дело. «МИМО ТУННЕЛЯ» — утечка, и она
/// написана так, чтобы её нельзя было пропустить глазами. «До службы не
/// дошло» — не утечка и не успех: начало соединения забрал кто-то раньше
/// службы, и ручаться за него она не может. Пока второе и третье были одним
/// числом «не уведено», чужой перехват выглядел утечкой.
///
/// Четвёртое число, `before`, стоит отдельно и в конце: это соединения,
/// открытые до того, как приложение попало под правило. Они не исход
/// работы правила, но человек должен знать, что они есть и что лечатся
/// перезапуском приложения.
pub fn describe_traffic(
    connects: u64,
    led: u64,
    past: u64,
    before: u64,
    v6: u64,
    local: u64,
    udp: u64,
) -> String {
    describe_counts(&Counts { connects, led, past, before, bypass: 0, kept: 0, v6, local, udp })
}

/// То же, что `describe_traffic`, со всеми счётчиками разом — и с пятым
/// исходом: соединениями, отпущенными напрямую по выбору правила, пока VPN
/// не было. Он назван отдельно и спокойно: это не утечка (так велел
/// человек) и не чужой перехват. Без него такие соединения попадали бы в
/// «до службы не дошло», и объяснение при этом числе было бы неправдой.
///
/// Шестой — соединения с адресами из списка «адреса напрямую» правила:
/// по той же причине и теми же спокойными словами.
pub fn describe_counts(counts: &Counts) -> String {
    let Counts { connects, led, past, before, bypass, kept, v6, local, udp } = *counts;
    let unseen = counts.unseen();
    let mut text = format!("соединений наружу {connects}, уведено в туннель {led}");
    if past > 0 {
        text.push_str(&format!(" — МИМО ТУННЕЛЯ {past}"));
    }
    if bypass > 0 {
        text.push_str(&format!(", напрямую без VPN (так выбрано) {bypass}"));
    }
    if kept > 0 {
        text.push_str(&format!(", напрямую по списку адресов {kept}"));
    }
    if unseen > 0 {
        text.push_str(&format!(", до службы не дошло {unseen}"));
    }
    text.push_str(&format!("; по IPv6 {v6}, в свою сеть {local}, портов UDP {udp}"));
    if before > 0 {
        text.push_str(&format!(
            "; открыто до правила {before} — идут как шли, пока приложение не перезапустят"
        ));
    }
    text
}

impl Status {
    pub fn is_up(&self) -> bool {
        matches!(self.tunnel, TunnelState::Up(_))
    }
}

impl Default for Status {
    fn default() -> Self {
        Self {
            tunnel: TunnelState::Down,
            rules: 0,
            attached_processes: 0,
            divert_active: false,
            divert: None,
            supervised: Vec::new(),
            standing: Vec::new(),
            alone: Vec::new(),
            traffic: Vec::new(),
            killswitch: false,
            vpns: Vec::new(),
            build: 0,
            divert_error: None,
            divert_restarted: None,
            updates: None,
            per_rule_block: false,
            exempt_rules: false,
            keep_home: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up() -> TunnelState {
        TunnelState::Up(TunnelInfo {
            index: 8,
            name: "OpenVPN TAP-Windows6".to_owned(),
            ipv4: Some(Ipv4Addr::new(10, 5, 5, 2)),
            captures_all: false,
            dns: Vec::new(),
        })
    }

    #[test]
    fn fresh_status_is_down() {
        let status = Status::default();
        assert!(!status.is_up());
        assert!(status.tunnel.info().is_none());
    }

    #[test]
    fn a_status_from_an_older_service_still_parses() {
        // Окно и служба обновляются не одновременно: состояние без нового
        // поля должно читаться, а не рвать связь.
        let old = r#"{"tunnel":"Down","rules":1,"attached_processes":0,"divert_active":true}"#;
        let status: Status = serde_json::from_str(old).unwrap();
        assert!(status.divert_active);
        assert!(status.supervised.is_empty());
    }

    #[test]
    fn supervised_rules_travel_both_ways() {
        let target = AppTarget::Executable(PathBuf::from(r"C:\Users\k\Desktop\Firefox.exe"));
        let status = Status { supervised: vec![target.clone()], ..Status::default() };
        let text = serde_json::to_string(&status).unwrap();
        assert_eq!(serde_json::from_str::<Status>(&text).unwrap(), status);

        let event = Event::SupervisedChanged(vec![target]);
        let text = serde_json::to_string(&event).unwrap();
        assert!(!text.contains('\n'), "{text}");
        assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), event);
        // Пустой список — тоже сообщение: «больше никого».
        let nobody = Event::SupervisedChanged(Vec::new());
        let text = serde_json::to_string(&nobody).unwrap();
        assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), nobody);
    }

    #[test]
    fn up_state_carries_the_index() {
        let status = Status { tunnel: up(), ..Status::default() };
        assert!(status.is_up());
        assert_eq!(status.tunnel.info().unwrap().index, 8);
    }

    #[test]
    fn messages_fit_on_one_json_line() {
        // Протокол построчный: перевод строки внутри сообщения сломал бы разбор.
        let messages = [
            serde_json::to_string(&Request::GetStatus).unwrap(),
            serde_json::to_string(&Response::Status(Status { tunnel: up(), ..Status::default() })).unwrap(),
            serde_json::to_string(&Event::TunnelChanged(up())).unwrap(),
        ];
        for text in messages {
            assert!(!text.contains('\n'), "{text}");
        }
    }

    #[test]
    fn full_capture_is_called_out() {
        let mut state = up();
        assert!(!state.describe().contains("ВНИМАНИЕ"));
        if let TunnelState::Up(info) = &mut state {
            info.captures_all = true;
        }
        assert!(state.describe().contains("весь трафик"));
    }

    #[test]
    fn old_json_without_flag_still_parses() {
        let text = r#"{"Up":{"index":8,"name":"tap","ipv4":"10.5.5.2"}}"#;
        let state: TunnelState = serde_json::from_str(text).unwrap();
        assert!(!state.info().unwrap().captures_all);
        // Старая служба DNS подключения не присылает — лончер просто не
        // кладёт его в окружение.
        assert!(state.info().unwrap().dns.is_empty());
    }

    #[test]
    fn tunnel_dns_survives_the_pipe() {
        let mut state = up();
        if let TunnelState::Up(info) = &mut state {
            info.dns = vec![Ipv4Addr::new(10, 8, 0, 1)];
        }
        let text = serde_json::to_string(&state).unwrap();
        let back: TunnelState = serde_json::from_str(&text).unwrap();
        assert_eq!(back, state);
    }

    #[test]
    fn the_window_works_without_elevation_and_experiments_do_not() {
        // То, чем пользуется окно программы, — без повышения прав.
        for open in [
            Request::GetStatus,
            Request::GetPolicy,
            Request::SetPolicy(Policy::default()),
            Request::Subscribe,
            Request::SetVpnConfig {
                name: None,
                config: Secret("client".to_owned()),
                key_password: None,
                login: None,
            },
            Request::ClearVpnConfig { name: Some("Работа".to_owned()) },
            Request::CheckUpdate,
            Request::SetAutoUpdate { on: false },
            Request::MoveToTunnel { rule: AppTarget::Package("A_1".to_owned()) },
        ] {
            assert!(!open.privileged(), "{open:?}");
        }
        // Всё, что трогает чужой трафик, — только администратору.
        for closed in [
            Request::ClearVpnConfig { name: None },
            Request::CheckKillswitch(PathBuf::from(r"C:\app.exe")),
            Request::ProbeDivert { seconds: 1 },
            Request::ProbeFlows { seconds: 1 },
            Request::Reroute { target: "1.1.1.1".to_owned(), seconds: 1 },
            Request::PathB { target: "curl".to_owned(), seconds: 1 },
            Request::ProbeDns { seconds: 1 },
            Request::ProbeDnsRace { seconds: 1 },
            Request::CheckNoTunnel { seconds: 1 },
            Request::ProbeUdp { seconds: 1 },
            Request::ProbeFlush { rounds: 1 },
        ] {
            assert!(closed.privileged(), "{closed:?}");
        }
    }

    #[test]
    fn a_leak_and_a_foreign_interceptor_are_not_one_number() {
        // Всё уведено — ни одного тревожного слова.
        let clean = describe_traffic(5, 5, 0, 0, 0, 0, 0);
        assert!(!clean.contains("МИМО") && !clean.contains("не дошло"), "{clean}");
        assert!(!clean.contains("до правила"), "{clean}");
        // Ровно то, что показала живая проверка: двенадцать соединений,
        // одно увели, одиннадцать забрал чужой перехват. Утечки нет, и
        // слова «мимо» быть не должно.
        let taken = describe_traffic(12, 1, 0, 0, 0, 0, 0);
        assert!(taken.contains("до службы не дошло 11"), "{taken}");
        assert!(!taken.contains("МИМО"), "{taken}");
        // А настоящая утечка названа отдельно и не тонет в остальном.
        let leak = describe_traffic(12, 1, 2, 0, 0, 0, 0);
        assert!(leak.contains("МИМО ТУННЕЛЯ 2"), "{leak}");
        assert!(leak.contains("до службы не дошло 9"), "{leak}");
        // Счёт отпущенных может опередить счёт открытых; минуса не бывает.
        assert!(!describe_traffic(1, 0, 3, 0, 0, 0, 0).contains("не дошло"));
    }

    #[test]
    fn what_was_open_before_the_rule_is_told_apart_from_a_leak() {
        // Вторая живая проверка, на ChatGPT: правило добавили при открытом
        // приложении, оно перезапущено, все 45 новых соединений уведены.
        let text = describe_traffic(45, 45, 0, 84, 0, 0, 11);
        assert!(text.contains("открыто до правила 84"), "{text}");
        assert!(!text.contains("МИМО"), "{text}");
    }

    #[test]
    fn connections_let_out_by_choice_are_neither_a_leak_nor_unseen() {
        // Правило без «блокировать»: VPN упал, три соединения ушли напрямую
        // — так выбрал человек. «До службы не дошло» про них было бы
        // неправдой, «МИМО ТУННЕЛЯ» — ложной тревогой.
        let counts = Counts { connects: 5, led: 2, bypass: 3, ..Counts::default() };
        assert_eq!(counts.unseen(), 0);
        let text = describe_counts(&counts);
        assert!(text.contains("напрямую без VPN (так выбрано) 3"), "{text}");
        assert!(!text.contains("не дошло") && !text.contains("МИМО"), "{text}");
        // Прежний вид строки не меняется.
        assert_eq!(
            describe_counts(&Counts { connects: 4, led: 4, ..Counts::default() }),
            describe_traffic(4, 4, 0, 0, 0, 0, 0)
        );
    }

    #[test]
    fn connections_kept_home_by_the_address_list_are_neither_a_leak_nor_unseen() {
        // У правила список «адреса напрямую»: два соединения из семи ушли
        // на такие адреса. Это не утечка и не чужой перехват.
        let counts = Counts { connects: 7, led: 5, kept: 2, ..Counts::default() };
        assert_eq!(counts.unseen(), 0);
        let text = describe_counts(&counts);
        assert!(text.contains("напрямую по списку адресов 2"), "{text}");
        assert!(!text.contains("не дошло") && !text.contains("МИМО"), "{text}");
        // Служба старее: счёта нет и выбора нет — окно список не предложит.
        let old = r#"{"target":{"Package":"A_1"},"processes":1,"connects":3,"led":3,"v6":0,"local":0,"udp":0}"#;
        let rule: RuleTraffic = serde_json::from_str(old).unwrap();
        assert_eq!(rule.kept, 0);
        let status: Status = serde_json::from_str(
            r#"{"tunnel":"Down","rules":0,"attached_processes":0,"divert_active":true}"#,
        )
        .unwrap();
        assert!(!status.keep_home);
        // Новая — туда и обратно.
        let status = Status { traffic: vec![RuleTraffic { kept: 4, ..rule }], keep_home: true, ..Status::default() };
        let back: Status = serde_json::from_str(&serde_json::to_string(&status).unwrap()).unwrap();
        assert_eq!(back, status);
        assert_eq!(back.traffic[0].describe(), "соединений наружу 3, уведено в туннель 3, напрямую по списку адресов 4; по IPv6 0, в свою сеть 0, портов UDP 0");
    }

    #[test]
    fn direct_connections_travel_and_an_older_service_simply_has_none() {
        // Служба старее: ни прямых соединений, ни выбора — окно не спросит
        // о переводе и не предложит галочку.
        let old = r#"{"target":{"Package":"A_1"},"processes":1,"connects":3,"led":3,"v6":0,"local":0,"udp":0}"#;
        let rule: RuleTraffic = serde_json::from_str(old).unwrap();
        assert_eq!((rule.direct, rule.direct_epoch, rule.bypass), (0, 0, 0));
        let status: Status = serde_json::from_str(
            r#"{"tunnel":"Down","rules":0,"attached_processes":0,"divert_active":true}"#,
        )
        .unwrap();
        assert!(!status.per_rule_block);
        // Правил «всегда напрямую» старая служба не исполняет — окно их не
        // предложит.
        assert!(!status.exempt_rules);
        // Новая — туда и обратно, одной строкой.
        let rule = RuleTraffic { direct: 3, direct_epoch: 1_764_500_000_000, bypass: 2, ..rule };
        let status =
            Status { traffic: vec![rule], per_rule_block: true, exempt_rules: true, ..Status::default() };
        let text = serde_json::to_string(&status).unwrap();
        assert!(!text.contains('\n'), "{text}");
        assert_eq!(serde_json::from_str::<Status>(&text).unwrap(), status);
    }

    #[test]
    fn moving_is_a_request_an_older_service_refuses_in_words_the_window_knows() {
        let request = Request::MoveToTunnel { rule: AppTarget::Package("A_1".to_owned()) };
        let text = serde_json::to_string(&request).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        enum OldRequest {
            GetStatus,
            SetAutoUpdate { on: bool },
        }
        let refusal = serde_json::from_str::<OldRequest>(&text).unwrap_err().to_string();
        assert!(refusal.contains("unknown variant"), "{refusal}");
        // Ответ — тоже одной строкой, а недостающее в нём читается нулём.
        let answer = Response::Moved(Moved { moved: 2, skipped: 1, failed: 0 });
        let text = serde_json::to_string(&answer).unwrap();
        assert_eq!(serde_json::from_str::<Response>(&text).unwrap(), answer);
        let bare: Response = serde_json::from_str(r#"{"Moved":{"moved":4}}"#).unwrap();
        assert_eq!(bare, Response::Moved(Moved { moved: 4, ..Moved::default() }));
    }

    #[test]
    fn a_status_from_an_older_service_has_no_leak_count() {
        let old = r#"{"target":{"Package":"A_1"},"processes":1,"connects":3,"led":3,"v6":0,"local":0,"udp":0}"#;
        let rule: RuleTraffic = serde_json::from_str(old).unwrap();
        assert_eq!((rule.past, rule.unseen(), rule.missed()), (0, 0, 0));
    }

    #[test]
    fn a_config_travels_whole_but_is_never_printed() {
        // В канале — обычная строка, со всеми переводами строк внутри.
        let request = Request::SetVpnConfig {
            name: Some("Работа".to_owned()),
            config: Secret("client\n<key>\nS3CRET\n</key>\n".to_owned()),
            key_password: Some(Secret("P4SSW0RD".to_owned())),
            login: Some(Login { user: Secret("US3R".to_owned()), password: Secret("L0G1N".to_owned()) }),
        };
        let text = serde_json::to_string(&request).unwrap();
        assert!(!text.contains('\n'), "{text}");
        assert!(text.contains(r#""config":"client\n<key>\nS3CRET\n</key>\n""#), "{text}");
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
        // А в журнал запрос попадает без содержимого — ни ключа, ни
        // паролей, ни логина; имя подключения — не тайна.
        let printed = format!("{request:?}");
        for secret in ["S3CRET", "P4SSW0RD", "US3R", "L0G1N"] {
            assert!(!printed.contains(secret), "{printed}");
        }
        assert!(printed.contains("байт") && printed.contains("Работа"), "{printed}");
        // Всё, кроме самого конфига, можно не присылать.
        let bare: Request = serde_json::from_str(r#"{"SetVpnConfig":{"config":"client"}}"#).unwrap();
        assert_eq!(
            bare,
            Request::SetVpnConfig {
                name: None,
                config: Secret("client".to_owned()),
                key_password: None,
                login: None,
            }
        );
    }

    #[test]
    fn the_state_of_the_own_connection_is_optional_both_ways() {
        let vpn = VpnState {
            name: "Работа".to_owned(),
            line: "a:1 (udp) — подключено".to_owned(),
            connected: true,
            address: Some(Ipv4Addr::new(10, 8, 0, 6)),
            by_code: true,
            off: false,
            login: true,
        };
        let status = Status { vpns: vec![vpn.clone()], ..Status::default() };
        let text = serde_json::to_string(&status).unwrap();
        assert_eq!(serde_json::from_str::<Status>(&text).unwrap(), status);
        let event = Event::VpnChanged(vec![vpn]);
        let text = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), event);
        let event = Event::VpnChanged(Vec::new());
        let text = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), event);
    }

    #[test]
    fn the_update_setting_survives_services_of_either_age() {
        // Служба старее поля: настройки нет, а остальное читается.
        let old = r#"{"tunnel":"Down","rules":0,"attached_processes":0,"divert_active":false,"build":7}"#;
        let status: Status = serde_json::from_str(old).unwrap();
        assert_eq!((status.build, status.updates), (7, None));
        // Новая — туда и обратно.
        let updates = UpdateState {
            auto: false,
            locked: true,
            supported: true,
            last: Some("28.11 19:49 — выпуска новее нет".to_owned()),
        };
        let status = Status { updates: Some(updates.clone()), ..Status::default() };
        let text = serde_json::to_string(&status).unwrap();
        assert!(!text.contains('\n'), "{text}");
        assert_eq!(serde_json::from_str::<Status>(&text).unwrap(), status);
        // Пришло только главное — остальное по умолчанию.
        let bare: UpdateState = serde_json::from_str(r#"{"auto":true}"#).unwrap();
        assert_eq!(bare, UpdateState { auto: true, locked: false, supported: false, last: None });

        // Окно старее службы: лишнее поле в состоянии ему не помеха.
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OldStatus {
            tunnel: TunnelState,
            build: u64,
        }
        let old: OldStatus = serde_json::from_str(&text).unwrap();
        assert_eq!(old.build, 0);
    }

    #[test]
    fn a_service_older_than_the_request_says_so_in_words_the_window_knows() {
        let request = Request::SetAutoUpdate { on: true };
        let text = serde_json::to_string(&request).unwrap();
        assert_eq!(text, r#"{"SetAutoUpdate":{"on":true}}"#);
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
        // Старая служба такого запроса не знает и отвечает ошибкой разбора;
        // окно узнаёт её по «unknown variant» и пишет «служба старее окна».
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        enum OldRequest {
            GetStatus,
            CheckUpdate,
        }
        let refusal = serde_json::from_str::<OldRequest>(&text).unwrap_err().to_string();
        assert!(refusal.contains("unknown variant"), "{refusal}");
    }

    #[test]
    fn updates_run_by_themselves_only_when_nothing_forbids_them() {
        let state = |auto, locked, supported| UpdateState { auto, locked, supported, last: None };
        assert!(state(true, false, true).effective());
        assert!(!state(false, false, true).effective(), "выключено в окне");
        assert!(!state(true, true, true).effective(), "файл администратора сильнее галочки");
        assert!(!state(true, false, false).effective(), "копия не обновляется вовсе");
    }

    #[test]
    fn event_round_trip() {
        let event = Event::TunnelChanged(up());
        let text = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), event);
    }
}
