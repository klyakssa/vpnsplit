//! Хранение списка приложений и журнал службы.
//!
//! Служба хранит данные в `%ProgramData%\vpnsplit`. Каталог создаётся с
//! защищённым ACL: SYSTEM и администраторы — полный доступ, пользователи —
//! только чтение. Иначе любая программа пользователя могла бы молча
//! дописать себя в список или вычеркнуть оттуда браузер. Каталог, который
//! уже был и открыт посторонним на запись, служба откладывает в сторону и
//! начинает новый (см. `guard_dir`).
//!
//! Консольный режим (`vpnsplit-svc run`) работает от обычного пользователя
//! и в такой каталог писать не может, поэтому у него свой каталог
//! `vpnsplit-data` рядом с исполняемым файлом.
//!
//! Почему не `%LOCALAPPDATA%`: процессы, запущенные из упакованного (MSIX)
//! приложения, видят эту папку через виртуализацию пакета, а запущенные
//! снаружи — настоящую. Два экземпляра консольной службы видели разные
//! файлы политики. Каталог рядом с exe одинаков для всех.

use crate::flows::Remembered;
use std::collections::HashMap;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use vpnsplit_core::Policy;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_SHARING_VIOLATION, GENERIC_READ, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorControl, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SE_DACL_PROTECTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetFileInformationByHandle, MoveFileExW, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    READ_CONTROL,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

/// P — защищённый (без наследования от родителя), OICI — права переходят
/// на файлы и подкаталоги. FA — полный доступ, FR — чтение. BU — пользователи.
/// Тот же дескриптор ставит каталогу установщик (`vpnsplit-setup`, `note`),
/// если заводит его первым.
const DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)";

/// Предел журнала службы. Больше — он уходит в `service.log.1` (прежний
/// `.1` пропадает), и пишется новый. Строки пишутся и на запросы обычных
/// пользователей, так что без предела журнал рос бы, пока не кончится диск.
/// Если отложить не дают, больше двух пределов он всё равно не растёт (см.
/// `Journal`).
const LOG_LIMIT: u64 = 5 * 1024 * 1024;

/// Сколько строк одного рода, которые может вызвать любой пользователь
/// (отказы, правки списка, ошибки канала), попадает в журнал за
/// `USER_LINES_EVERY`. Остальные считаются, и следующая строка говорит, о
/// скольких промолчали (см. `Store::log_limited`).
const USER_LINES_BURST: u32 = 5;
const USER_LINES_EVERY: Duration = Duration::from_secs(60);

/// Копии `Store` делят один журнал — именно поэтому он под `Arc`. С
/// отдельным у каждой копии строки в файле перемешивались бы.
#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
    echo: bool,
    /// Каталог защищён ACL: писать в него могут только SYSTEM и
    /// администраторы. От этого зависит, можно ли верить файлу-разрешению
    /// из него (см. `diagnostics_open`).
    protected: bool,
    /// Файлы с ключами создаются со своими правами (см. `save_secret`). В
    /// службе — всегда.
    private: bool,
    journal: Arc<Journal>,
    /// Частота строк, которые вызывает пользователь, — по роду строки.
    /// Замок последний: под ним ничего не берётся и в журнал не пишется.
    noise: Arc<Mutex<HashMap<&'static str, Hush>>>,
}

/// Файл, которым администратор разрешает проверки и опыты всем вошедшим
/// пользователям. Содержимое не важно, важно существование.
const DIAGNOSTICS_FILE: &str = "diagnostics.allow";

impl Store {
    pub fn for_service() -> Result<Self, String> {
        let base = std::env::var_os("ProgramData").ok_or("не задана переменная ProgramData")?;
        let dir = PathBuf::from(base).join("vpnsplit");
        // Каталогу, которому верить нельзя, служба не доверяет и не
        // работает в нём вовсе: `guard_dir` либо даёт свой каталог, либо
        // ошибку, и тогда служба не запускается.
        let guard = guard_dir(&dir)?;
        let store = Store::new(dir, false, true, true);
        if let Guard::Moved { aside, carried, owner_trusted } = guard {
            let taken = match (owner_trusted, carried.is_empty()) {
                (true, false) => {
                    format!("перенесены файлы, которые писали сама служба или администратор: {}", carried.join(", "))
                }
                (true, true) => "переносить из него нечего".to_owned(),
                (false, _) => "из него не взято ничего: его завёл посторонний, и содержимому верить \
                               нельзя — список приложений и подключения, если были, придётся задать заново"
                    .to_owned(),
            };
            store.log(&format!(
                "каталог данных был открыт посторонним на запись (его завёл не SYSTEM и не \
                 администратор, права у него были от ProgramData, или на его месте была ссылка или \
                 файл): он целиком отложен в {} и заменён новым, с правильными правами; {taken}. \
                 Отложенный каталог службе больше не нужен, его можно удалить",
                aside.display()
            ));
        }
        Ok(store)
    }

    /// Разрешил ли администратор проверки и опыты всем вошедшим
    /// пользователям.
    ///
    /// По умолчанию — нет: команды, которые перехватывают пакеты или
    /// отрезают приложения от сети, принимаются только от процесса с
    /// повышенными правами. Но на машине, где программу разрабатывают и
    /// проверяют, это означало бы запускать каждый замер из окна
    /// администратора. Поэтому есть явный выключатель — файл в каталоге
    /// данных. Создать его может только администратор (каталог защищён),
    /// то есть само разрешение и есть решение администратора, принятое
    /// один раз и видимое глазами.
    ///
    /// Спрашивается при каждом запросе, а не при старте: убрал файл —
    /// разрешение кончилось сразу, без перезапуска службы.
    ///
    /// В консольном режиме каталог лежит рядом с исполняемым файлом и
    /// доступен на запись кому угодно, поэтому файлу оттуда веры нет.
    pub fn diagnostics_open(&self) -> bool {
        self.protected && self.dir.join(DIAGNOSTICS_FILE).exists()
    }

    pub fn for_console() -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| format!("не удалось определить свой путь: {e}"))?;
        let dir = exe.with_file_name("vpnsplit-data");
        std::fs::create_dir_all(&dir).map_err(|e| format!("не удалось создать {}: {e}", dir.display()))?;
        Ok(Store::new(dir, true, false, false))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Хранилище в готовом каталоге, без особых прав и без вывода на
    /// экран: для разовой работы от имени самого пользователя (проверка
    /// конфига из консоли) и для тестов.
    pub fn scratch(dir: PathBuf) -> Self {
        Store::new(dir, false, false, false)
    }

    fn new(dir: PathBuf, echo: bool, protected: bool, private: bool) -> Self {
        Store {
            journal: Arc::new(Journal::new(dir.clone(), private)),
            dir,
            echo,
            protected,
            private,
            noise: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn policy_path(&self) -> PathBuf {
        self.dir.join("policy.json")
    }

    /// Нет файла — пустая политика. Битый файл откладывается в сторону, а
    /// не затирается: пользователь сможет его посмотреть.
    pub fn load(&self) -> Policy {
        let path = self.policy_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Policy::default(),
            Err(e) => {
                self.log(&format!("не удалось прочитать {}: {e}", path.display()));
                return Policy::default();
            }
        };
        match serde_json::from_str(&text) {
            Ok(policy) => policy,
            Err(e) => {
                match set_aside(&path) {
                    Ok(aside) => self.log(&format!("битый {}: {e}; отложен в {}", path.display(), aside.display())),
                    Err(why) => self.log(&format!("битый {}: {e}; отложить не удалось ({why})", path.display())),
                }
                Policy::default()
            }
        }
    }

    /// Запись через временный файл и переименование: при сбое посреди
    /// записи старая политика остаётся целой.
    pub fn save(&self, policy: &Policy) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(policy).map_err(std::io::Error::other)?;
        replace_file(&self.policy_path(), text.as_bytes(), false)
    }

    fn family_path(&self) -> PathBuf {
        self.dir.join(FAMILY_FILE)
    }

    /// Записывает, кто был под присмотром пути B в момент остановки службы.
    ///
    /// Пустой список файл не оставляет: «никого» и «записи нет» при старте
    /// значат одно и то же, а лишний файл в каталоге данных — лишний
    /// вопрос.
    pub fn save_family(&self, members: &[Remembered]) -> std::io::Result<()> {
        let path = self.family_path();
        if members.is_empty() {
            return match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        replace_file(&path, family_to_json(members).as_bytes(), false)
    }

    /// Читает запись и **сразу удаляет её**: она верна только для того
    /// запуска, который идёт следом за остановкой. Оставь мы файл, служба
    /// после падения подняла бы запись недельной давности — безвредно
    /// (время создания не сошлось бы), но незачем.
    ///
    /// Битая или непонятная запись — то же, что её отсутствие: вернуть
    /// под присмотр некого, и программы покажут «не ведётся».
    pub fn take_family(&self) -> Vec<Remembered> {
        let path = self.family_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(e) => {
                self.log(&format!("не удалось прочитать {}: {e}", path.display()));
                return Vec::new();
            }
        };
        let _ = std::fs::remove_file(&path);
        match family_from_json(&text) {
            Some(members) => members,
            None => {
                self.log(&format!("запись {} не разобрана и отброшена", path.display()));
                Vec::new()
            }
        }
    }

    fn learned_path(&self) -> PathBuf {
        self.dir.join(LEARNED_FILE)
    }

    /// Какие программы служба видела под правилами пути B: имя правила →
    /// пути к образам. В отличие от записи о процессах, это знание не
    /// одноразовое: оно нужно при каждом старте, чтобы запреты на время
    /// простоя стояли и на тех программах, которых сейчас нет в памяти.
    ///
    /// Нет файла или он битый — пусто: запреты останутся только на самих
    /// целях правил, а остальное служба узнает заново.
    ///
    /// Когда образ видели под правилом в последний раз, лежит отдельно, в
    /// `learned-seen.json` (см. `LEARNED_SEEN_FILE`). Нет этого файла, он
    /// битый или в нём нет образа — образ считается виденным сегодня: срок
    /// давности для него начинается заново, а не истекает разом.
    pub fn load_learned(&self) -> Learned {
        let path = self.learned_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Learned::new(),
            Err(e) => {
                self.log(&format!("не удалось прочитать {}: {e}", path.display()));
                return Learned::new();
            }
        };
        learned_from_json(&text, &self.load_learned_seen(), today()).unwrap_or_else(|| {
            self.log(&format!("{} не разобран; программы под правилами узнаются заново", path.display()));
            Learned::new()
        })
    }

    fn learned_seen_path(&self) -> PathBuf {
        self.dir.join(LEARNED_SEEN_FILE)
    }

    fn load_learned_seen(&self) -> LearnedSeen {
        let path = self.learned_seen_path();
        // Свои записи кладут дни после программ, и файл дней не старше
        // файла программ. Старше — значит, `learned.json` после нас писала
        // прежняя сборка (служба откатывалась): дни у неё не шли, и после
        // долгого отката все программы разом оказались бы просроченными.
        let modified = |path: &Path| std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if let (Some(programs), Some(days)) = (modified(&self.learned_path()), modified(&path)) {
            if programs > days {
                self.log(&format!(
                    "{} старше списка программ (его писала прежняя сборка); срок давности \
                     выученных программ начинается заново",
                    path.display()
                ));
                return LearnedSeen::new();
            }
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LearnedSeen::new(),
            Err(e) => {
                self.log(&format!("не удалось прочитать {}: {e}", path.display()));
                return LearnedSeen::new();
            }
        };
        seen_from_json(&text).unwrap_or_else(|| {
            self.log(&format!(
                "{} не разобран; срок давности выученных программ начинается заново",
                path.display()
            ));
            LearnedSeen::new()
        })
    }

    /// Пишет оба файла: сами программы — в прежнем виде, дни — рядом.
    pub fn save_learned(&self, learned: &Learned) -> std::io::Result<()> {
        replace_file(&self.learned_path(), learned_to_json(learned).as_bytes(), false)?;
        replace_file(&self.learned_seen_path(), seen_to_json(learned).as_bytes(), false)
    }

    fn alone_path(&self) -> PathBuf {
        self.dir.join(ALONE_FILE)
    }

    /// Программы, которые служба видела и под правилом, и запущенными сами
    /// по себе. Помнить это между запусками нужно затем же, зачем и
    /// виденные программы: иначе после перезапуска службы `git`, запущенный
    /// приложением из списка, снова получил бы запрет — до первого своего
    /// самостоятельного запуска, которого при остановленной службе уже
    /// никто не заметит.
    ///
    /// Нет файла или он битый — пусто: узнается заново.
    pub fn load_alone(&self) -> Alone {
        let path = self.alone_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Alone::new(),
            Err(e) => {
                self.log(&format!("не удалось прочитать {}: {e}", path.display()));
                return Alone::new();
            }
        };
        alone_from_json(&text).unwrap_or_else(|| {
            self.log(&format!("{} не разобран; узнается заново", path.display()));
            Alone::new()
        })
    }

    pub fn save_alone(&self, alone: &Alone) -> std::io::Result<()> {
        replace_file(&self.alone_path(), alone_to_json(alone).as_bytes(), false)
    }

    /// Записывает файл, который нельзя читать пользователям: конфиг своего
    /// подключения с закрытым ключом.
    ///
    /// Каталог данных открыт пользователям на чтение — так задумано, в нём
    /// журнал. Поэтому у такого файла свои права, без наследования: SYSTEM
    /// и администраторы. Права ставятся при создании, а не после: файл,
    /// который хоть миг пролежал открытым, уже могли прочесть.
    ///
    /// В консольном режиме каталог лежит рядом с программой и принадлежит
    /// тому, кто её запустил, — там файл обычный: закрыть его от самого
    /// владельца значило бы не дать службе его прочесть.
    pub fn save_secret(&self, name: &str, text: &str) -> std::io::Result<()> {
        // Переименование права не меняет: они у файла свои, не от каталога.
        replace_file(&self.dir.join(name), text.as_bytes(), self.private)
    }

    /// Записывает обычный файл каталога данных целиком — через временный
    /// файл и переименование, как и всё остальное здесь.
    pub fn save_text(&self, name: &str, text: &str) -> std::io::Result<()> {
        replace_file(&self.dir.join(name), text.as_bytes(), false)
    }

    /// Текст файла из каталога данных; `None` — файла нет или он не
    /// читается (о втором — строка в журнале).
    pub fn load_text(&self, name: &str) -> Option<String> {
        let path = self.dir.join(name);
        match std::fs::read_to_string(&path) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                self.log(&format!("не удалось прочитать {}: {e}", path.display()));
                None
            }
        }
    }

    /// Убирает остатки записей, оборванных падением службы или сбоем
    /// питания: временные файлы каталога данных, кроме своих.
    ///
    /// Имена временных файлов у каждой записи свои (`temp_beside`), и
    /// остаток оборванной записи следующая запись уже не перепишет — а
    /// среди них бывают и `vpn-N.pass`, `.auth`, `.once` с паролем или
    /// одноразовым кодом. Зовётся при старте службы, когда канал уже занят
    /// ею: другого экземпляра, чья запись могла бы идти прямо сейчас, нет.
    /// Свои (с номером этого процесса) не трогаются: их запись может ещё
    /// идти.
    pub fn sweep_leftovers(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else { return };
        let own = std::process::id();
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            // Только обычные файлы: ссылку или каталог с таким именем
            // служба не заводила, и не ей их убирать.
            if !is_leftover(&name, own) || !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            match std::fs::remove_file(entry.path()) {
                Ok(()) => removed.push(name),
                Err(e) => self.log(&format!("остаток оборванной записи {name} не убран: {e}")),
            }
        }
        if !removed.is_empty() {
            removed.sort();
            self.log(&format!("убраны остатки оборванных записей: {}", removed.join(", ")));
        }
    }

    /// Убирает файл из каталога данных. Нет файла — не ошибка.
    pub fn remove(&self, name: &str) -> std::io::Result<()> {
        match std::fs::remove_file(self.dir.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    pub fn log(&self, message: &str) {
        let line = stamped(message);
        if self.echo {
            eprint!("{line}");
        }
        self.journal.write(&line);
    }

    /// Строка, которую может вызвать любой пользователь: отказ в запросе,
    /// правка списка, ошибка канала. Таких одного рода (`topic`) — не
    /// больше `USER_LINES_BURST` за `USER_LINES_EVERY`; о промолчанных
    /// говорит следующая сказанная. Иначе пользователь без прав, повторяя
    /// запрос в цикле, вытеснял бы из журнала всё остальное.
    ///
    /// Текст собирается, только если строка пойдёт в журнал.
    pub fn log_limited(&self, topic: &'static str, message: impl FnOnce() -> String) {
        let allowed = self
            .noise
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(topic)
            .or_insert_with(|| Hush::new(USER_LINES_BURST, USER_LINES_EVERY))
            .allow(Instant::now());
        if let Some(unsaid) = allowed {
            self.log(&format!("{}{}", message(), unsaid_note(unsaid)));
        }
    }
}

/// Строка журнала: время и текст.
fn stamped(message: &str) -> String {
    format!("{}  {message}\n", clock())
}

/// Местное время — так, как оно стоит в начале строки журнала.
fn clock() -> String {
    let t = unsafe {
        let mut t = std::mem::zeroed();
        GetLocalTime(&mut t);
        t
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    )
}

/// Ограничитель частоты строк журнала: не больше `burst` строк за `every`,
/// о промолчанных — числом в следующей сказанной.
///
/// Окно открывает первая строка после тишины, и принятые строки его не
/// сдвигают: цикл «отказ — успех — отказ» не начинает счёт заново.
#[derive(Debug)]
pub struct Hush {
    burst: u32,
    every: Duration,
    since: Option<Instant>,
    said: u32,
    unsaid: usize,
}

impl Hush {
    pub const fn new(burst: u32, every: Duration) -> Self {
        Hush { burst, every, since: None, said: 0, unsaid: 0 }
    }

    /// Сказать ли строку сейчас. `Some(n)` — сказать, а до неё промолчали
    /// о `n` таких же; `None` — промолчать (она посчитана).
    pub fn allow(&mut self, now: Instant) -> Option<usize> {
        let expired = match self.since {
            None => true,
            Some(since) => now.saturating_duration_since(since) >= self.every,
        };
        if expired {
            self.since = Some(now);
            self.said = 0;
        }
        if self.said >= self.burst {
            self.unsaid += 1;
            return None;
        }
        self.said += 1;
        Some(std::mem::take(&mut self.unsaid))
    }
}

/// Хвост строки о промолчанных: пусто, если не молчали.
pub fn unsaid_note(unsaid: usize) -> String {
    if unsaid == 0 {
        String::new()
    } else {
        format!(" (и ещё {unsaid} таких строк с прошлой записи не записано)")
    }
}

const LOG_FILE: &str = "service.log";
const LOG_ASIDE: &str = "service.log.1";

/// Запасной журнал: сюда идут строки, пока в `service.log` писать не дают
/// (см. `Journal`). Права у него свои, как у файлов с ключами: SYSTEM и
/// администраторы. Пользователь его не откроет — а значит, и не запрёт.
const LOG_SPARE: &str = "service-spare.log";

/// Отложить журнал в `.1` не удалось — следующая попытка, когда он
/// дорастёт ещё на столько: пробовать на каждой строке незачем.
const LOG_RETRY_STEP: u64 = 256 * 1024;

/// Смещение «в конец файла» для `seek_write`: Windows понимает его как
/// дозапись, и строки двух писателей не затирают друг друга.
const APPEND: u64 = u64::MAX;

/// Сколько строки ждут дела журнала в отдельном потоке (открыть файл,
/// отложить его в `.1`), считая от начала дела. Обычно оно кончается за
/// доли миллисекунды, и строка ложится уже в новый файл. Зависло — строки
/// идут дальше без него (см. `Journal`).
const CHORE_PATIENCE: Duration = Duration::from_millis(500);

/// Журнал не открылся — следующая попытка не раньше чем через столько.
const REOPEN_EVERY: Duration = Duration::from_secs(10);

/// Журнал службы.
///
/// **Файл служба держит открытым** всё время работы, а не открывает на
/// каждую строку. Каталог открыт пользователям на чтение, и раньше любой
/// из них мог «ослепить» службу: открыть журнал, не разрешив другим
/// запись, — и каждое следующее открытие службой не удавалось. Теперь
/// ручка службы с правом записи уже открыта, и такой читатель не откроет
/// файл сам: Windows не даёт запретить запись тому, кто уже пишет. Читать
/// журнал можно, разрешая другим запись (так делают Блокнот, `type`,
/// `Get-Content`). Ручка не бросается и при ошибке записи: ошибку может
/// вызвать и пользователь (запереть файл, забить диск), а в промежутке без
/// ручки он открыл бы журнал, не разрешив запись, и заглушил бы службу
/// снова.
///
/// **Помешать писать в открытый файл всё же можно**: читатель вправе
/// запереть его целиком (`LockFileEx`), и тогда каждая запись не удаётся.
/// Так же — читатель, открывший файл раньше службы (между её остановкой и
/// запуском) и не давший ей открыть его. Тогда строки идут в запасной
/// журнал `LOG_SPARE`, закрытый от пользователей, а первая строка, легшая
/// снова в `service.log`, говорит, с какого времени, почему и сколько их
/// там. Промолчать служба так уже не может, но читатель без прав
/// администратора тех строк не увидит.
///
/// **Отложить в `.1` можно помешать**, открыв журнал или `.1` без права
/// удаления для других. Тогда журнал растёт до двух пределов, и с них
/// старая половина убирается на месте (`Pages::trim`): больше `2 × limit`
/// он не бывает, а последние строки остаются.
///
/// **Под замком журнала — только своя ручка**: запись, размер, обрезка.
/// Всё, что открывает файлы по имени (открыть журнал, отложить его в
/// `.1`), идёт в отдельном потоке (`Chore`): такой вызов может ждать
/// чужого — читатель, взявший на файл oplock, вправе не отвечать на его
/// снятие, — и ждал бы тогда весь журнал, а с ним каждый поток службы,
/// пишущий строку. Начатое дело строки ждут не дольше `CHORE_PATIENCE`;
/// пока оно не кончилось, нового не начинается, и журнал живёт без него.
struct Journal {
    dir: PathBuf,
    pages: Mutex<Pages>,
    /// Будит строки, ждущие конца дела (`Journal::await_chore`).
    settled: Condvar,
}

/// Что журнал знает о своих файлах — под замком `Journal::pages`.
struct Pages {
    file: Option<std::fs::File>,
    limit: u64,
    /// Отложить журнал в `.1` не удалось: следующая попытка, когда он
    /// дорастёт до этого размера. 0 — неудач не было.
    retry_at: u64,
    /// О том, что отложить не дают, уже сказано — до первой удачи.
    stuck: bool,
    /// Обрезать файл не удалось (его отобразил в память читатель): строки
    /// пишутся с этого места поверх старых.
    overwrite_at: Option<u64>,
    /// Когда начато дело в отдельном потоке, если оно идёт.
    chore: Option<Instant>,
    /// Журнал не открылся: почему и когда пробовать снова.
    unopened: Option<(String, Instant)>,
    /// Строки идут в запасной журнал (см. `Diverted`).
    diverted: Option<Diverted>,
    spare: Option<std::fs::File>,
    /// Запасной журнал — со своими правами (в службе).
    private: bool,
}

/// Строки идут в запасной журнал: с какого времени, почему не в основной и
/// сколько их легло туда или пропало совсем.
struct Diverted {
    since: String,
    why: String,
    spared: usize,
    lost: usize,
}

impl Diverted {
    fn note(&self, private: bool) -> String {
        let mut note = format!(
            "с {} строки сюда не ложились — {}; записано в {LOG_SPARE}: {}",
            self.since, self.why, self.spared
        );
        if private && self.spared > 0 {
            note.push_str(" (его читают только администраторы)");
        }
        if self.lost > 0 {
            note.push_str(&format!("; потеряно: {}", self.lost));
        }
        note
    }
}

/// Итог попытки отложить журнал в `.1`: удалась — новая ручка (или ошибка
/// её открытия); нет — ошибка и держат ли открытым сам `.1`.
type Moved = Result<std::io::Result<std::fs::File>, (std::io::Error, bool)>;

/// Дело журнала в отдельном потоке (см. `Journal`).
#[derive(Clone, Copy, Debug)]
enum Chore {
    Open,
    MoveAside { size: u64 },
}

impl Journal {
    fn new(dir: PathBuf, private: bool) -> Self {
        Journal { dir, pages: Mutex::new(Pages::new(private)), settled: Condvar::new() }
    }

    fn lock(&self) -> MutexGuard<'_, Pages> {
        self.pages.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write(self: &Arc<Self>, line: &str) {
        let mut pages = self.lock();
        // Не больше двух дел на строку: открыть журнал и сразу отложить его.
        for _ in 0..2 {
            pages = self.await_chore(pages);
            if pages.chore.is_some() {
                break;
            }
            let Some(chore) = pages.due(Instant::now()) else { break };
            drop(pages);
            let journal = Arc::clone(self);
            let started = std::thread::Builder::new().spawn(move || journal.run(chore)).is_ok();
            pages = self.lock();
            if !started {
                pages.not_started(chore);
                break;
            }
        }
        pages = self.await_chore(pages);
        pages.write(&self.dir, line);
    }

    /// Подождать идущее дело — но не дольше `CHORE_PATIENCE` от его начала.
    fn await_chore<'a>(&self, pages: MutexGuard<'a, Pages>) -> MutexGuard<'a, Pages> {
        let Some(since) = pages.chore else { return pages };
        let left = CHORE_PATIENCE.saturating_sub(since.elapsed());
        if left.is_zero() {
            return pages;
        }
        match self.settled.wait_timeout_while(pages, left, |pages| pages.chore == Some(since)) {
            Ok((pages, _)) => pages,
            Err(e) => e.into_inner().0,
        }
    }

    /// Тело потока дела: файлы по имени — без замка, итог — под ним.
    fn run(&self, chore: Chore) {
        let path = self.dir.join(LOG_FILE);
        match chore {
            Chore::Open => {
                let opened = open_journal(&path);
                let mut pages = self.lock();
                pages.opened(opened, REOPEN_EVERY);
                pages.chore = None;
            }
            Chore::MoveAside { size } => {
                let aside = self.dir.join(LOG_ASIDE);
                // Своя ручка переименованию не мешает (она разрешает
                // удаление) и после него смотрит на `.1`. Новый журнал
                // заводит сама служба, и между переименованием и открытием
                // его не займёт никто: создавать файлы в каталоге
                // пользователи не могут. Переименование заменяет прежний `.1`.
                let moved = match std::fs::rename(&path, &aside) {
                    Ok(()) => Ok(open_journal(&path)),
                    Err(e) => Err((e, held_open(&aside))),
                };
                let mut pages = self.lock();
                pages.moved(&self.dir, size, moved);
                pages.chore = None;
            }
        }
        self.settled.notify_all();
    }
}

impl Pages {
    fn new(private: bool) -> Self {
        Pages {
            file: None,
            limit: LOG_LIMIT,
            retry_at: 0,
            stuck: false,
            overwrite_at: None,
            chore: None,
            unopened: None,
            diverted: None,
            spare: None,
            private,
        }
    }

    fn size(&self) -> u64 {
        match (self.overwrite_at, &self.file) {
            (Some(at), _) => at,
            (None, Some(file)) => file.metadata().map(|meta| meta.len()).unwrap_or(0),
            (None, None) => 0,
        }
    }

    /// Следующая попытка отложить журнал — но не позже двух пределов: там
    /// старое убирается на месте.
    fn next_try(&self, size: u64) -> u64 {
        size.saturating_add(LOG_RETRY_STEP).min(self.limit.saturating_mul(2))
    }

    /// Какое дело пора начать; начатое отмечается здесь же.
    fn due(&mut self, now: Instant) -> Option<Chore> {
        if self.chore.is_some() {
            return None;
        }
        let chore = match &self.file {
            None if self.unopened.as_ref().is_some_and(|(_, at)| now < *at) => return None,
            None => Chore::Open,
            Some(_) => {
                let size = self.size();
                if size < self.limit || size < self.retry_at {
                    return None;
                }
                Chore::MoveAside { size }
            }
        };
        self.chore = Some(now);
        Some(chore)
    }

    /// Поток для дела не завёлся — попробовать позже, как после неудачи.
    fn not_started(&mut self, chore: Chore) {
        self.chore = None;
        match chore {
            Chore::Open => {
                self.unopened =
                    Some(("не завёлся поток, открывающий журнал".to_owned(), Instant::now() + REOPEN_EVERY))
            }
            Chore::MoveAside { size } => self.retry_at = self.next_try(size),
        }
    }

    /// Итог открытия; не открылся — следующая попытка через `again`.
    fn opened(&mut self, opened: std::io::Result<std::fs::File>, again: Duration) {
        match opened {
            Ok(file) => {
                self.file = Some(file);
                self.unopened = None;
                self.retry_at = 0;
                self.overwrite_at = None;
            }
            Err(e) => self.unopened = Some((format!("журнал не открылся: {e}"), Instant::now() + again)),
        }
    }

    /// Итог попытки отложить журнал в `.1` (см. `Moved`).
    fn moved(&mut self, dir: &Path, size: u64, moved: Moved) {
        match moved {
            Ok(fresh) => {
                // Писали поверх старых строк — хвост старых в `.1` лишний.
                // Не обрежется (отображение ещё живо) — не беда.
                if let (Some(at), Some(file)) = (self.overwrite_at, &self.file) {
                    let _ = file.set_len(at);
                }
                self.file = None;
                self.stuck = false;
                // Не открылся новый — пробовать сразу со следующей строки:
                // старый уже отложен, и ждать тут нечего.
                self.opened(fresh, Duration::ZERO);
            }
            Err((e, aside_held)) => {
                self.retry_at = self.next_try(size);
                if !self.stuck {
                    self.stuck = true;
                    let whom = if aside_held { LOG_ASIDE } else { LOG_FILE };
                    let note = format!(
                        "журнал не отложен в {LOG_ASIDE}: {e}. {whom} держит открытым другая программа, \
                         не разрешив удаление; пишу дальше, а с {} КБ старые строки буду убирать на месте",
                        self.limit.saturating_mul(2) / 1024
                    );
                    self.write(dir, &stamped(&note));
                }
            }
        }
    }

    fn write(&mut self, dir: &Path, line: &str) {
        let mut body = String::new();
        if self.file.is_some() {
            let size = self.size();
            if size >= self.limit.saturating_mul(2) {
                body.push_str(&stamped(&self.trim(size)));
            }
        }
        body.push_str(line);
        let mut text = String::new();
        if let (Some(diverted), Some(_)) = (&self.diverted, &self.file) {
            text.push_str(&stamped(&diverted.note(self.private)));
        }
        text.push_str(&body);
        let outcome = match &self.file {
            Some(file) => write_all_at(file, text.as_bytes(), self.overwrite_at.unwrap_or(APPEND))
                .map_err(|e| format!("запись не удалась: {e}")),
            None => Err(self
                .unopened
                .as_ref()
                .map_or_else(|| "журнал ещё открывается".to_owned(), |(why, _)| why.clone())),
        };
        match outcome {
            Ok(()) => {
                if let Some(at) = &mut self.overwrite_at {
                    *at += text.len() as u64;
                }
                self.diverted = None;
            }
            Err(why) => self.divert(dir, &body, why),
        }
    }

    /// В основной журнал не пишется — строки в запасной.
    fn divert(&mut self, dir: &Path, body: &str, why: String) {
        let lines = body.matches('\n').count().max(1);
        let mut text = String::new();
        if self.diverted.is_none() {
            text.push_str(&stamped(&format!("в {LOG_FILE} не пишется — {why}; строки идут сюда")));
        }
        text.push_str(body);
        let spared = self.spare_put(dir, &text).is_ok();
        let diverted = self.diverted.get_or_insert_with(|| Diverted { since: clock(), why, spared: 0, lost: 0 });
        if spared {
            diverted.spared += lines;
        } else {
            diverted.lost += lines;
        }
    }

    fn spare_put(&mut self, dir: &Path, text: &str) -> std::io::Result<()> {
        if self.spare.is_none() {
            self.spare = Some(open_spare(&dir.join(LOG_SPARE), self.private)?);
        }
        let Some(spare) = &self.spare else { return Ok(()) };
        // Предел и у запасного: дорос — начинается заново.
        if spare.metadata().is_ok_and(|meta| meta.len() >= self.limit) {
            spare.set_len(0)?;
            let note = stamped("запасной журнал дорос до предела и начат заново");
            write_all_at(spare, note.as_bytes(), APPEND)?;
        }
        write_all_at(spare, text.as_bytes(), APPEND)
    }

    /// Журнал дорос до двух пределов, а отложить его не дают: убрать
    /// старую половину на месте — SYSTEM пишет в файл, даже если
    /// переименовать его нельзя. Свои же строки читаются своей ручкой: по
    /// имени файл здесь не открывается (см. `Journal`). Ответ — строка об
    /// этом.
    fn trim(&mut self, size: u64) -> String {
        let Some(file) = &self.file else { return String::new() };
        let keep = self.limit.min(size);
        let mut tail = vec![0u8; keep as usize];
        let (kept, unread) = match read_exact_at(file, &mut tail, size - keep) {
            // С начала строки: первая в куске, скорее всего, разрезана.
            Ok(()) => {
                let start = tail.iter().position(|&b| b == b'\n').map_or(0, |at| at + 1);
                (&tail[start..], String::new())
            }
            Err(e) => (&tail[..0], format!("; последние строки не прочитались ({e}) и тоже убраны")),
        };
        let cut = match file.set_len(0) {
            Ok(()) => {
                self.overwrite_at = None;
                String::new()
            }
            Err(e) => {
                // Обрезать нельзя (файл отображён в память у читателя) —
                // пишем поверх с начала: размер так тоже не растёт.
                self.overwrite_at = Some(0);
                format!("; обрезать файл не вышло ({e}), строки идут поверх старых с начала")
            }
        };
        let kept_len = kept.len() as u64;
        let _ = write_all_at(file, kept, self.overwrite_at.unwrap_or(APPEND));
        if let Some(at) = &mut self.overwrite_at {
            *at = kept_len;
        }
        self.retry_at = self.next_try(kept_len);
        format!(
            "журнал дорос до {} КБ, а отложить его в {LOG_ASIDE} не дают: старые {} КБ убраны на месте, \
             последние {} КБ оставлены{unread}{cut}",
            self.limit.saturating_mul(2) / 1024,
            (size - kept_len) / 1024,
            kept_len / 1024
        )
    }
}

/// Записать всё по смещению (`APPEND` — в конец файла).
fn write_all_at(file: &std::fs::File, mut bytes: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !bytes.is_empty() {
        let written = file.seek_write(bytes, offset)?;
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
        if offset != APPEND {
            offset += written as u64;
        }
    }
    Ok(())
}

/// Прочитать ровно `buf.len()` байт с места `offset`.
fn read_exact_at(file: &std::fs::File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let read = file.seek_read(buf, offset)?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut std::mem::take(&mut buf)[read..];
        offset += read as u64;
    }
    Ok(())
}

/// Открывает журнал службы — на всё время работы. Другим разрешено всё:
/// читать, дописывать (это только SYSTEM и администраторам — так велит
/// ACL каталога) и удалять. Последнее нужно самой службе: переименовать
/// журнал, не закрывая своей ручки. Читать своей ручкой нужно для обрезки
/// на месте (`Pages::trim`).
fn open_journal(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    open_checked(path, options, false)
}

/// Открывает запасной журнал (`LOG_SPARE`). В службе — только свой: с
/// защищёнными правами `SECRET_SDDL` и владельцем SYSTEM или
/// администраторами; иной убирается и заводится заново. Читать его, пока
/// служба пишет, могут администраторы; пользователи не открывают вовсе.
fn open_spare(path: &Path, private: bool) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).share_mode(FILE_SHARE_READ);
    if !private {
        options.create(true);
        return open_checked(path, options, false);
    }
    match create_private_shared(path, FILE_SHARE_READ) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        created => return created,
    }
    // Остался с прошлого раза.
    let file = open_checked(path, options, false)?;
    if owner_and_protection(file.as_raw_handle() as HANDLE) == Some((true, true)) {
        return Ok(file);
    }
    drop(file);
    std::fs::remove_file(path)?;
    create_private_shared(path, FILE_SHARE_READ)
}

/// Держит ли кто-то `path` открытым, не разрешив удаление: тогда его не
/// заменить переименованием. Нет файла — не держит.
fn held_open(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .err()
        .and_then(|e| e.raw_os_error())
        == Some(ERROR_SHARING_VIOLATION as i32)
}

/// Имя временного файла рядом с `path`, своё у каждой записи.
///
/// Раньше оно было постоянным (`policy.json.tmp`, а у файлов подключения и
/// вовсе одно на всех — `vpn-1.tmp`), и две одновременные записи из разных
/// потоков писали в один файл: содержимое перемешивалось, а второе
/// переименование не находило файла. Номер процесса и счётчик делают имя
/// своим у каждой записи; окончание `.tmp` оставлено — по нему остатки не
/// переносятся в новый каталог данных (см. `worth_carrying`).
fn temp_beside(path: &Path) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().map(|name| name.to_os_string()).unwrap_or_default();
    name.push(format!(".{}.{serial}.tmp", std::process::id()));
    path.with_file_name(name)
}

/// Остаток ли это оборванной записи: временный файл (`.tmp`), кроме тех,
/// что `temp_beside` назвала номером процесса `own`. Старые постоянные
/// имена (`policy.json.tmp`, `vpn-1.tmp`) — тоже остатки.
fn is_leftover(name: &str, own: u32) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".tmp") else { return false };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let pid = stem
        .rsplit_once('.')
        .filter(|(_, serial)| digits(serial))
        .and_then(|(rest, _)| rest.rsplit_once('.'))
        .filter(|(_, pid)| digits(pid))
        .and_then(|(_, pid)| pid.parse::<u32>().ok());
    pid != Some(own)
}

/// Заменяет файл целиком: пишет новый временный файл, сбрасывает его на
/// диск и переименовывает на место. При сбое посреди записи прежний файл
/// остаётся целым, а временный убирается.
///
/// Временный файл создаётся только новым: чужой с тем же именем — остаток
/// упавшего процесса с тем же номером — не открывается (у него могут быть
/// не те права), а берётся следующее имя. `private` — файл сразу с правами
/// `SECRET_SDDL`.
///
/// Сброс на диск до переименования нужен затем, что после сбоя питания
/// переименование могло бы оказаться на диске раньше содержимого, и на
/// месте списка приложений остался бы пустой файл.
fn replace_file(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    let mut attempts = 0;
    let (tmp, mut file) = loop {
        let tmp = temp_beside(path);
        let created = if private {
            create_private(&tmp)
        } else {
            std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)
        };
        match created {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => attempts += 1,
            Err(e) => return Err(e),
        }
    };
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let outcome = written.and_then(|()| std::fs::rename(&tmp, path));
    if outcome.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    outcome
}

/// Открывает журнал на запись: дописывать (`truncate == false`) или с
/// начала. Не идёт по ссылкам: служба пишет от SYSTEM, и журнал, который
/// кто-то подменил символической ссылкой, точкой соединения или жёсткой
/// ссылкой на чужой файл, привёл бы её запись в системный файл. Такой
/// журнал не открывается вовсе.
pub fn open_log(path: &Path, truncate: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    // Без усечения при открытии: усекать можно только после проверки, что
    // это наш файл, а не ссылка.
    options.create(true);
    if truncate {
        options.write(true);
    } else {
        options.append(true);
    }
    open_checked(path, options, truncate)
}

/// Открывает файл, не идя по ссылкам, и отказывается от ссылок (см.
/// `open_log`). `truncate` — после проверки начать файл с нуля.
fn open_checked(path: &Path, mut options: std::fs::OpenOptions, truncate: bool) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = options.open(path)?;
    let info = file_info(file.as_raw_handle() as HANDLE).ok_or_else(std::io::Error::last_os_error)?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
        || info.nNumberOfLinks > 1
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} — ссылка, а не обычный файл; писать в него не стану", path.display()),
        ));
    }
    if truncate {
        file.set_len(0)?;
    }
    Ok(file)
}

fn file_info(handle: HANDLE) -> Option<BY_HANDLE_FILE_INFORMATION> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    (unsafe { GetFileInformationByHandle(handle, &mut info) } != 0).then_some(info)
}

/// Кто был под присмотром пути B на момент остановки службы.
///
/// Верить этому файлу можно ровно настолько, насколько защищён каталог: в
/// службе писать в него могут только SYSTEM и администраторы. Но и
/// подложенная запись немногого стоит: она может назвать только правило,
/// которое уже есть в списке, а список и так правит любой вошедший
/// пользователь.
const FAMILY_FILE: &str = "family.json";

fn family_to_json(members: &[Remembered]) -> String {
    let list: Vec<serde_json::Value> = members
        .iter()
        .map(|m| serde_json::json!({ "pid": m.pid, "created": m.created, "rule": m.rule }))
        .collect();
    serde_json::Value::Array(list).to_string()
}

/// `None` — это не наша запись. Частично годной записи не бывает: если в
/// ней есть хоть одна непонятная строка, неизвестно, чему в ней верить.
fn family_from_json(text: &str) -> Option<Vec<Remembered>> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    value
        .as_array()?
        .iter()
        .map(|item| {
            Some(Remembered {
                pid: u32::try_from(item.get("pid")?.as_u64()?).ok()?,
                created: item.get("created")?.as_u64()?,
                rule: item.get("rule")?.as_str()?.to_owned(),
            })
        })
        .collect()
}

/// Программы, виденные под правилами пути B: имя правила → образы. Ключ
/// образа — путь со сложенным регистром, значение — путь как он есть и
/// когда его видели под правилом в последний раз.
pub type Learned = std::collections::BTreeMap<String, std::collections::BTreeMap<String, LearnedImage>>;

/// Образ, виденный под правилом.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedImage {
    pub path: PathBuf,
    /// День (с 1 января 1970 года по UTC), когда образ видели под правилом
    /// в последний раз. По нему забываются те, кого давно нет: см.
    /// `forget_stale`.
    pub last_seen: u32,
}

impl LearnedImage {
    pub fn new(path: PathBuf, last_seen: u32) -> Self {
        LearnedImage { path, last_seen }
    }
}

/// Сколько дней помнить образ, не виденный под правилом. Пересобранная или
/// обновлённая программа с хешем или версией в пути (`build-script-build`
/// cargo, `Code\<хеш>\`, `app-1.0.x\`) оставляла бы старый путь навсегда: к
/// 28.11.2026 у одного правила `Code.exe` набралось 492 образа, 300 из них
/// уже без файла. Месяц — с запасом на отпуск: забытая программа, если она
/// жива, выучится снова при первом же запуске под правилом. Цена: до этого
/// запуска при остановленной службе она ходит домашним интернетом.
pub const FORGET_AFTER_DAYS: u32 = 30;

/// Сегодняшний день — номер дня с 1 января 1970 года по UTC. Часы до
/// этой даты — день 0: сроки тогда просто не истекают раньше времени.
pub fn today() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| u32::try_from(since.as_secs() / 86_400).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

/// Забывает образы, которых под правилом не видели дольше
/// `FORGET_AFTER_DAYS`, и опустевшие правила. Возвращает, сколько образов
/// забыто. День в будущем (часы перевели назад) — не повод забывать.
pub fn forget_stale(learned: &mut Learned, today: u32) -> usize {
    let mut forgotten = 0;
    for images in learned.values_mut() {
        let before = images.len();
        images.retain(|_, image| today.saturating_sub(image.last_seen) <= FORGET_AFTER_DAYS);
        forgotten += before - images.len();
    }
    learned.retain(|_, images| !images.is_empty());
    forgotten
}

/// Забывает образы, файла которых больше нет (`exists` отвечает `false`),
/// и опустевшие правила. Возвращает, сколько образов забыто.
///
/// Запрет на время простоя на несуществующий файл WFP всё равно не ставит,
/// а каждый пересмотр запретов спотыкался бы о такую запись заново.
/// Программа, которую переустановят по тому же пути, выучится снова при
/// первом запуске под правилом.
pub fn prune_missing(learned: &mut Learned, exists: impl Fn(&Path) -> bool) -> usize {
    let mut forgotten = 0;
    for images in learned.values_mut() {
        let before = images.len();
        images.retain(|_, image| exists(&image.path));
        forgotten += before - images.len();
    }
    learned.retain(|_, images| !images.is_empty());
    forgotten
}

/// Забывает образы `images` (ключи — пути со сложенным регистром) под
/// всеми правилами и опустевшие правила. Возвращает забытое: правило и
/// путь, по порядку правил и путей.
///
/// Для правил «всегда напрямую»: Firefox, однажды запущенный из-под
/// Claude, выучен под его правилом, и без этого на время простоя службы
/// ему закрывалась бы сеть — хотя теперь человек прямо сказал, что ходить
/// ему напрямую.
pub fn forget_images(learned: &mut Learned, images: &std::collections::HashSet<String>) -> Vec<(String, PathBuf)> {
    let mut forgotten = Vec::new();
    if images.is_empty() {
        return forgotten;
    }
    for (rule, known) in learned.iter_mut() {
        known.retain(|key, image| {
            let keep = !images.contains(key);
            if !keep {
                forgotten.push((rule.clone(), image.path.clone()));
            }
            keep
        });
    }
    learned.retain(|_, known| !known.is_empty());
    forgotten
}

/// Отмечает образы, которые прямо сейчас работают под своими правилами
/// (`alive` — правило и путь к образу), как виденные сегодня. Возвращает,
/// изменился ли хоть один день.
///
/// Движок сообщает о программе, когда принимает её процесс под присмотр;
/// программа, которая работает под правилом без перезапуска дольше срока
/// давности, иначе забылась бы, хотя никуда не делась.
pub fn mark_seen(learned: &mut Learned, alive: &[(String, PathBuf)], today: u32) -> bool {
    let mut touched = false;
    for (rule, path) in alive {
        let key = path.to_string_lossy().to_lowercase();
        if let Some(image) = learned.get_mut(rule).and_then(|images| images.get_mut(&key)) {
            if image.last_seen < today {
                image.last_seen = today;
                touched = true;
            }
        }
    }
    touched
}

const LEARNED_FILE: &str = "learned.json";

/// Дни «видели под правилом»: путь к образу со сложенным регистром → день.
///
/// Отдельным файлом, а не в `learned.json`: если новая служба не
/// поднимется, установщик вернёт прежнюю сборку, а та нового вида
/// `learned.json` не разберёт — сочтёт битым, останется без запретов на
/// время простоя у всех выученных программ и перепишет файл пустым. Лишний
/// файл рядом прежней сборке не мешает, а дни, которых в нём не окажется
/// после такого отката, просто начнутся заново.
const LEARNED_SEEN_FILE: &str = "learned-seen.json";

type LearnedSeen = std::collections::BTreeMap<String, u32>;

/// Запись — `{ "правило": ["путь", ...] }`, тот же вид, что у прежних сборок.
fn learned_to_json(learned: &Learned) -> String {
    let mut object = serde_json::Map::new();
    for (rule, images) in learned {
        let list: Vec<serde_json::Value> = images
            .values()
            .map(|image| serde_json::Value::String(image.path.to_string_lossy().into_owned()))
            .collect();
        object.insert(rule.clone(), serde_json::Value::Array(list));
    }
    serde_json::Value::Object(object).to_string()
}

/// `None` — это не наша запись: хоть один непонятный элемент — и
/// неизвестно, чему в ней верить. День образа берётся из `seen`, а кого
/// там нет — тот виден `today`.
fn learned_from_json(text: &str, seen: &LearnedSeen, today: u32) -> Option<Learned> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let mut learned = Learned::new();
    for (rule, list) in value.as_object()? {
        let images = learned.entry(rule.clone()).or_default();
        for item in list.as_array()? {
            let path = PathBuf::from(item.as_str()?);
            let key = path.to_string_lossy().to_lowercase();
            let last_seen = seen.get(&key).copied().unwrap_or(today);
            images.insert(key, LearnedImage::new(path, last_seen));
        }
    }
    Some(learned)
}

/// Запись — `{ "путь со сложенным регистром": день }`. Образ под двумя
/// правилами — одна строка, с самым поздним днём.
fn seen_to_json(learned: &Learned) -> String {
    let mut seen = LearnedSeen::new();
    for (key, image) in learned.values().flatten() {
        let day = seen.entry(key.clone()).or_insert(image.last_seen);
        *day = (*day).max(image.last_seen);
    }
    let object: serde_json::Map<String, serde_json::Value> =
        seen.into_iter().map(|(key, day)| (key, serde_json::Value::from(day))).collect();
    serde_json::Value::Object(object).to_string()
}

fn seen_from_json(text: &str) -> Option<LearnedSeen> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    value
        .as_object()?
        .iter()
        .map(|(key, day)| Some((key.clone(), u32::try_from(day.as_u64()?).ok()?)))
        .collect()
}

/// Программы, которые запускаются и сами по себе, не только под правилом:
/// путь со сложенным регистром → путь как он есть. Сеть на время простоя
/// службы им не закрывается.
pub type Alone = std::collections::BTreeMap<String, PathBuf>;

const ALONE_FILE: &str = "alone.json";

fn alone_to_json(alone: &Alone) -> String {
    let list: Vec<serde_json::Value> = alone
        .values()
        .map(|path| serde_json::Value::String(path.to_string_lossy().into_owned()))
        .collect();
    serde_json::Value::Array(list).to_string()
}

fn alone_from_json(text: &str) -> Option<Alone> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let mut alone = Alone::new();
    for item in value.as_array()? {
        let path = PathBuf::from(item.as_str()?);
        alone.insert(path.to_string_lossy().to_lowercase(), path);
    }
    Some(alone)
}

/// Стоит ли запоминать программу, чтобы закрывать ей сеть на время простоя
/// службы.
///
/// Это первый из двух отсевов, по месту. Второй — по поведению: программа,
/// которую видели запущенной и вне правил (`Alone`), тоже не запоминается,
/// где бы она ни лежала. Каталогом Windows общие инструменты не кончаются:
/// приложение из Store запускало `git` и `wsl` из `Program Files`, и запрет
/// оставил бы их без сети у всех.
///
/// Запрет ставится на образ, а не на процесс: он коснётся **каждого**
/// запуска этой программы на машине, а не только тех, что шли под
/// правилом. Для браузера, запущенного значком, это то, что нужно. Для
/// `cmd.exe`, `powershell.exe` или `curl.exe`, которые приложение из
/// списка запустило по своим делам, — нет: без сети остались бы все
/// командные окна и сценарии машины. Поэтому программы из каталога Windows
/// не запоминаются. Цена названа честно: такие потомки на время простоя
/// службы остаются с домашним интернетом.
///
/// Не запоминаются и образы-однодневки: из временных каталогов
/// (`temp_roots` — свои `%TEMP%`/`%TMP%` службы и `%SystemRoot%\Temp`, и
/// `...\AppData\Local\Temp\...` любого пользователя) и сценарии сборки cargo
/// (`...\target\<профиль>\build\<пакет>-<хеш>\build-script-*.exe`) и его
/// тестовые сборки (`...\target\<профиль>\deps\<имя>-<хеш>.exe`). Запрет на
/// такой путь бесполезен — в следующий раз путь будет другим, — а запись о
/// нём остаётся: к 28.11.2026 у одного правила `Code.exe` из 492 выученных
/// образов 292 лежали в `Temp`, 51 — в `target`. Цена та же: такие потомки
/// на время простоя службы остаются с домашним интернетом.
///
/// И не запоминаются программы, запущенные с сетевого пути: запрет на них
/// служба не ставит — для этого ей пришлось бы открыть файл на чужом
/// сервере от имени системы (см. `vpnsplit_net::netpath`). Здесь только
/// проверка по строке: сюда приходят из потоков перехвата, ждать нельзя.
pub fn worth_remembering(image: &Path, system_root: &Path, temp_roots: &[PathBuf]) -> bool {
    if vpnsplit_net::netpath::is_network(image) {
        return false;
    }
    let parts = folded_parts(image);
    if within(&parts, &folded_parts(system_root)) {
        return false;
    }
    if temp_roots.iter().any(|root| within(&parts, &folded_parts(root))) {
        return false;
    }
    // Временный каталог любого пользователя: служба не знает, чей профиль
    // где, и `%TEMP%` у неё свой, системный.
    let folders = parts.len().saturating_sub(1);
    if parts[..folders].windows(3).any(|w| w == ["appdata", "local", "temp"]) {
        return false;
    }
    !is_build_script(&parts) && !is_test_build(&parts)
}

/// Тестовая сборка cargo: `…\target\<профиль>\deps\<имя>-<хеш>.exe`, где хеш
/// — 16 шестнадцатеричных знаков. `cargo test` собирает такую программу на
/// каждую правку с новым хешем в имени и запускает; под правилом на
/// терминал или среду разработки каждая выучивалась бы заново, и список
/// рос без предела. Части пути — тем же разбором, что у `is_build_script`:
/// `deps` — каталог прямо над файлом, `target` — где-то выше.
fn is_test_build(parts: &[String]) -> bool {
    let Some((name, folders)) = parts.split_last() else { return false };
    let Some((parent, above)) = folders.split_last() else { return false };
    if parent != "deps" || !above.iter().any(|part| part == "target") {
        return false;
    }
    let Some(stem) = name.strip_suffix(".exe") else { return false };
    stem.rsplit_once('-')
        .is_some_and(|(crate_name, hash)| {
            !crate_name.is_empty() && hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// Сколько программ помнить под одним правилом и всего (см. `room_for`).
/// У браузера их две-три за всю жизнь правила, у терминала — десятки; сотни
/// значат, что учится что-то пересобираемое, и каждый пересмотр запретов
/// ставил бы на них фильтры.
pub const LEARNED_PER_RULE: usize = 256;
pub const LEARNED_TOTAL: usize = 1024;

/// Почему новую программу не запомнить.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// Под этим правилом их уже `LEARNED_PER_RULE`.
    Rule,
    /// Всего их уже `LEARNED_TOTAL`.
    Total,
}

/// Есть ли место для ещё одной программы под правилом `rule`. Уже
/// известные места не занимают — их здесь не спрашивают.
pub fn room_for(learned: &Learned, rule: &str) -> Result<(), Full> {
    if learned.get(rule).is_some_and(|images| images.len() >= LEARNED_PER_RULE) {
        return Err(Full::Rule);
    }
    if learned.values().map(|images| images.len()).sum::<usize>() >= LEARNED_TOTAL {
        return Err(Full::Total);
    }
    Ok(())
}

/// Сценарий сборки cargo: имя `build-script-*`, а выше по пути — каталог
/// `target` и где-то под ним `build`. Сравниваются части пути целиком: имя
/// вроде `attempt` или `rebuild` за `target` или `build` не сойдёт.
fn is_build_script(parts: &[String]) -> bool {
    let Some((name, folders)) = parts.split_last() else { return false };
    if !name.starts_with("build-script-") {
        return false;
    }
    folders
        .iter()
        .position(|part| part == "target")
        .is_some_and(|target| folders[target + 1..].iter().any(|part| part == "build"))
}

/// Временные каталоги, программы из которых не запоминаются (см.
/// `worth_remembering`): `%TEMP%` и `%TMP%` самой службы и
/// `%SystemRoot%\Temp`. Считается один раз при старте службы, как и
/// каталог Windows. Неполные пути отбрасываются: относительный `%TEMP%`
/// считался бы от текущего каталога службы, а это не временный каталог.
pub fn temp_roots(system_root: &Path) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = ["TEMP", "TMP"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain([system_root.join("Temp")])
        .filter(|root| root.is_absolute())
        .collect();
    let mut seen = std::collections::HashSet::new();
    roots.retain(|root| seen.insert(folded_parts(root)));
    roots
}

/// Части пути со сложенным регистром: буква диска (или `\\сервер\общая`),
/// корень, имена каталогов и файла. Части `.` и `..` не трогаются: пути
/// образов приходят от Windows полными.
fn folded_parts(path: &Path) -> Vec<String> {
    path.components().map(|part| part.as_os_str().to_string_lossy().to_lowercase()).collect()
}

/// Лежит ли путь с частями `parts` внутри каталога с частями `dir`. Каталог
/// без единого имени (пустой или голый `C:\`) — не каталог: иначе пустая
/// переменная окружения закрыла бы весь диск.
fn within(parts: &[String], dir: &[String]) -> bool {
    let named = dir.iter().any(|part| part != "\\" && !part.ends_with(':'));
    named && parts.len() > dir.len() && parts.starts_with(dir)
}

/// Права файла с ключами: SYSTEM и администраторы, и ничего от каталога
/// (P), где пользователям разрешено чтение.
const SECRET_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Создаёт новый файл сразу с правами `SECRET_SDDL`. Существующий файл не
/// открывает: у того права уже есть, и они могут быть не те.
fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    create_private_shared(path, 0)
}

/// То же, что `create_private`, но другим, кому права позволяют (SYSTEM и
/// администраторам), открывать файл разрешено с `share`.
fn create_private_shared(path: &Path, share: u32) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL};

    let sddl: Vec<u16> = std::ffi::OsStr::new(SECRET_SDDL).encode_wide().chain([0]).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            share,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    // Ошибку взять до LocalFree: тот вправе её затереть.
    let error = std::io::Error::last_os_error();
    unsafe { LocalFree(descriptor as _) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(error);
    }
    Ok(unsafe { std::fs::File::from_raw_handle(handle as _) })
}

/// Что нашлось на месте каталога данных.
#[derive(Debug, PartialEq, Eq)]
enum Guard {
    /// Создан только что, сразу с нашими правами.
    Created,
    /// Уже был, его завёл SYSTEM или администратор, и права у него свои,
    /// не унаследованные от ProgramData. Права не трогаем: возможно,
    /// администратор настроил их сам.
    Trusted,
    /// Было что-то другое: каталог, который завёл посторонний или который
    /// унаследовал права ProgramData (где файлы создают и обычные
    /// пользователи), ссылка или файл. Оно целиком отложено в `aside`, а на
    /// его месте создан новый каталог с нашими правами. `carried` — что
    /// перенесено из отложенного (см. `carry`).
    Moved { aside: PathBuf, carried: Vec<String>, owner_trusted: bool },
}

/// Дескриптор безопасности из строки SDDL; освобождается сам.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn parse(sddl: &str) -> Result<Self, String> {
        let text: Vec<u16> = std::ffi::OsStr::new(sddl).encode_wide().chain([0]).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!("не удалось собрать ACL (код {})", unsafe { GetLastError() }));
        }
        Ok(Descriptor(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as _) };
    }
}

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// Файл или каталог как он есть: ссылка открывается сама, а не то, на что
/// она указывает.
fn open_entry(path: &Path, access: u32) -> Option<Owned> {
    let handle = unsafe {
        CreateFileW(
            wide_path(path).as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    (handle != INVALID_HANDLE_VALUE).then_some(Owned(handle))
}

/// Владелец — SYSTEM или администраторы; и защищены ли права от
/// наследования. `None` — права не прочитались.
fn owner_and_protection(handle: HANDLE) -> Option<(bool, bool)> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let code = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return None;
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    let protected = unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } != 0
        && control & SE_DACL_PROTECTED != 0;
    let admins = !owner.is_null()
        && unsafe {
            IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
        };
    unsafe { LocalFree(descriptor as _) };
    Some((admins, protected))
}

fn owned_by_admins(handle: HANDLE) -> bool {
    owner_and_protection(handle).is_some_and(|(admins, _)| admins)
}

/// Каталог данных с правами, которым можно верить.
///
/// Новый каталог создаётся сразу с нашими правами. С уже существующим
/// сложнее: в ProgramData обычные пользователи вправе заводить подкаталоги,
/// и кто-то мог создать `vpnsplit` до установки, чтобы потом писать в него
/// вместе со службой: подложить `diagnostics.allow` или политику, подменить
/// конфиг OpenVPN между проверкой и запуском, превратить каталог в ссылку,
/// по которой служба от SYSTEM запишет свой файл куда угодно.
///
/// Чинить такой каталог на месте нельзя. Его права можно сменить, но
/// ручка, открытая хозяином раньше, сохраняет прежний доступ; а обход
/// содержимого по именам идёт туда, куда в этот миг ведёт имя каталога.
/// Поэтому чужое целиком **откладывается в сторону** переименованием — оно
/// не идёт по ссылкам и не требует прав на сам каталог: SYSTEM может
/// удалять и переименовывать в ProgramData что угодно. На освободившемся
/// месте создаётся новый каталог, сразу с нашими правами, и обходить
/// содержимое прежнего на месте не нужно вовсе.
///
/// Не вышло отложить — служба не запускается: работать в каталоге, где
/// хозяйничает посторонний, хуже, чем не работать.
fn guard_dir(dir: &Path) -> Result<Guard, String> {
    if create_fresh(dir)? {
        return Ok(Guard::Created);
    }
    if trusted_dir(dir) {
        return Ok(Guard::Trusted);
    }
    let aside = move_aside(dir)?;
    if !create_fresh(dir)? {
        // Имя заняли снова, пока каталог переезжал: так бывает только
        // нарочно.
        return Err(format!(
            "{} занят снова сразу после того, как прежний отложен в {}; служба в нём работать не станет",
            dir.display(),
            aside.display()
        ));
    }
    let (owner_trusted, carried) = carry(&aside, dir, owned_by_admins);
    Ok(Guard::Moved { aside, carried, owner_trusted })
}

/// `Ok(true)` — каталог создан нами, с нашими правами; `Ok(false)` — на
/// этом месте уже что-то есть.
fn create_fresh(dir: &Path) -> Result<bool, String> {
    let descriptor = Descriptor::parse(DATA_DIR_SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let created = unsafe { CreateDirectoryW(wide_path(dir).as_ptr(), &attributes) };
    let code = unsafe { GetLastError() };
    if created != 0 {
        return Ok(true);
    }
    if code != ERROR_ALREADY_EXISTS {
        return Err(format!("не удалось создать {} (код {code})", dir.display()));
    }
    Ok(false)
}

/// Настоящий каталог (не ссылка), владелец — SYSTEM или администраторы, и
/// права не унаследованы. Всё, что не открылось или не прочиталось, —
/// не наш каталог.
fn trusted_dir(dir: &Path) -> bool {
    let Some(handle) = open_entry(dir, READ_CONTROL) else { return false };
    let Some(info) = file_info(handle.0) else { return false };
    info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        && owner_and_protection(handle.0) == Some((true, true))
}

/// Переименовывает то, что лежит на месте каталога, в `<имя>.old-<время>`
/// рядом. Переименование берёт саму запись каталога, будь то ссылка или
/// файл, и никуда по ней не идёт.
///
/// Каталог, внутри которого кто-то держит открытый файл, Windows не
/// переименует. Поэтому несколько попыток: журнал мог читать человек.
fn move_aside(dir: &Path) -> Result<PathBuf, String> {
    let t = unsafe {
        let mut t = std::mem::zeroed();
        GetLocalTime(&mut t);
        t
    };
    let base = dir.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let stamp = format!(
        "{base}.old-{:04}{:02}{:02}-{:02}{:02}{:02}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    );
    let source = wide_path(dir);
    let mut last = 0;
    for attempt in 0..5 {
        for n in 0..100 {
            let name = if n == 0 { stamp.clone() } else { format!("{stamp}-{n}") };
            let aside = dir.with_file_name(name);
            if unsafe { MoveFileExW(source.as_ptr(), wide_path(&aside).as_ptr(), 0) } != 0 {
                return Ok(aside);
            }
            last = unsafe { GetLastError() };
            if last != ERROR_ALREADY_EXISTS && last != ERROR_FILE_EXISTS {
                break;
            }
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    Err(format!(
        "каталог данных {} завёл не SYSTEM и не администратор (или права у него от ProgramData, или \
         на его месте ссылка), а отложить его в сторону не удалось (код {last}). В таком каталоге \
         служба работать не станет. Закрой программы, которые держат в нём файлы, или удали его \
         от имени администратора, и запусти службу снова",
        dir.display()
    ))
}

/// Сколько файлов и какого размера переносится из отложенного каталога.
/// Свои файлы службы — это килобайты; предел — от мусора, подложенного
/// нарочно.
const CARRY_FILES: usize = 512;
const CARRY_SIZE: u64 = 4 * 1024 * 1024;

/// Переносит из отложенного каталога то, что писали сама служба или
/// администратор, — чтобы обновление с прежней версии, где каталог
/// наследовал права ProgramData, не теряло список приложений и
/// подключения. Возвращает, вышло ли поверить отложенному, и что
/// перенесено.
///
/// Верить можно, только если **сам каталог** завели SYSTEM или
/// администраторы: в таком обычный пользователь только добавляет свои
/// файлы — и они его, — а файлы службы ему не по правам. Каталог, который
/// завёл посторонний, мог и права на файлы службы раздать какие угодно —
/// оттуда не берётся ничего. Из своего каталога берутся только обычные
/// файлы (не ссылки, не каталоги, с одним именем), чей владелец SYSTEM или
/// администраторы. Журналы и остатки записи не переносятся: журналы
/// начнутся заново, с правами нового каталога.
///
/// Содержимое читается по открытой ручке и пишется в новый каталог заново,
/// с правами только для SYSTEM и администраторов (`create_private`):
/// среди файлов есть ключи, а служба потом всё равно перепишет их сама.
fn carry(from: &Path, to: &Path, trusted_owner: fn(HANDLE) -> bool) -> (bool, Vec<String>) {
    use std::io::Read;
    use std::os::windows::io::FromRawHandle;

    let mut carried = Vec::new();
    let trusted = open_entry(from, READ_CONTROL).is_some_and(|handle| {
        file_info(handle.0).is_some_and(|info| {
            info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        }) && trusted_owner(handle.0)
    });
    if !trusted {
        return (false, carried);
    }
    let Ok(entries) = std::fs::read_dir(from) else { return (true, carried) };
    for entry in entries.take(CARRY_FILES) {
        let Ok(entry) = entry else { continue };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
        if !worth_carrying(&name) {
            continue;
        }
        let Some(handle) = open_entry(&from.join(&name), GENERIC_READ) else { continue };
        let ordinary = file_info(handle.0).is_some_and(|info| {
            info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) == 0
                && info.nNumberOfLinks == 1
                && ((info.nFileSizeHigh as u64) << 32 | info.nFileSizeLow as u64) <= CARRY_SIZE
        });
        if !ordinary || !trusted_owner(handle.0) {
            continue;
        }
        let file = unsafe { std::fs::File::from_raw_handle(handle.0 as _) };
        std::mem::forget(handle);
        let mut bytes = Vec::new();
        if file.take(CARRY_SIZE + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > CARRY_SIZE {
            continue;
        }
        let written = create_private(&to.join(&name)).and_then(|mut out| out.write_all(&bytes));
        if written.is_ok() {
            carried.push(name);
        } else {
            let _ = std::fs::remove_file(to.join(&name));
        }
    }
    carried.sort();
    (true, carried)
}

/// Откладывает испорченный файл рядом, под именем `<имя>.broken`, а если
/// такое уже есть — `<имя>.2.broken` и дальше. `rename` молча лёг бы
/// поверх прежней отложенной копии, а она могла быть единственной записью
/// о том, что в ней было. Окончание `.broken` держится ради
/// `worth_carrying`. Нет самого файла — `NotFound`.
pub fn set_aside(path: &Path) -> std::io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| std::io::Error::other("у пути нет имени файла"))?;
    for n in 1..=100u32 {
        let mut candidate = name.to_os_string();
        if n > 1 {
            candidate.push(format!(".{n}"));
        }
        candidate.push(".broken");
        let aside = path.with_file_name(candidate);
        // Занятым считается и имя, о котором не удалось узнать: лучше
        // следующий номер, чем риск лечь поверх.
        match aside.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return std::fs::rename(path, &aside).map(|()| aside);
            }
            _ => continue,
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "отложенных копий уже сотня"))
}

/// Журналы и остатки записи не переносятся.
fn worth_carrying(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let log = lower.ends_with(".log")
        || lower.rsplit_once(".log.").is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    !(log || lower.ends_with(".tmp") || lower.ends_with(".broken"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(pid: u32, created: u64, rule: &str) -> Remembered {
        Remembered { pid, created, rule: rule.to_owned() }
    }

    /// Свой каталог на каждый тест: они идут одновременно.
    fn scratch(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("vpnsplit-store-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Store::new(dir, false, false, false)
    }

    #[test]
    fn the_record_survives_the_trip_to_text_and_back() {
        // Время создания — большое число: 22.11.2026 в единицах FILETIME
        // не помещается в 53 бита без потерь, если где-то по дороге оно
        // побывает дробным.
        let members = [
            record(18752, 134_082_018_170_000_001, r"exe:c:\users\klyaksa\desktop\firefox.exe"),
            record(4, u64::MAX, "pkg:some.package_8wekyb3d8bbwe"),
        ];
        let text = family_to_json(&members);
        assert_eq!(family_from_json(&text).as_deref(), Some(&members[..]));
    }

    #[test]
    fn a_record_that_is_not_ours_is_refused_whole() {
        assert_eq!(family_from_json("не json"), None);
        assert_eq!(family_from_json(r#"{"pid":1}"#), None);
        // Одна негодная строка — негодна вся запись.
        let mixed = r#"[{"pid":1,"created":2,"rule":"a"},{"pid":"два","created":2,"rule":"a"}]"#;
        assert_eq!(family_from_json(mixed), None);
        // Номер процесса больше, чем бывает.
        assert_eq!(family_from_json(r#"[{"pid":4294967296,"created":2,"rule":"a"}]"#), None);
        assert_eq!(family_from_json(r#"[{"pid":1,"created":-2,"rule":"a"}]"#), None);
        // А пустая запись — это запись: никого.
        assert_eq!(family_from_json("[]"), Some(Vec::new()));
    }

    #[test]
    fn system_tools_are_not_remembered_and_real_programs_are() {
        let root = Path::new(r"C:\Windows");
        let worth = |image: &str| worth_remembering(Path::new(image), root, &[]);
        // Потомки-инструменты: запрет на них задел бы всю машину.
        assert!(!worth(r"C:\Windows\System32\cmd.exe"));
        assert!(!worth(r"c:\windows\system32\CURL.EXE"));
        assert!(!worth(r"C:\WINDOWS\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"));
        // Настоящие программы — запоминаются.
        assert!(worth(r"C:\Program Files\Mozilla Firefox\firefox.exe"));
        assert!(worth(r"C:\Users\k\Desktop\Firefox.exe"));
        // Каталог, который только начинается так же, — не каталог Windows.
        assert!(worth(r"C:\WindowsApps\tool.exe"));
        assert!(worth(r"C:\Windows.old\System32\cmd.exe"));
        // Косая на конце в переменной окружения ничего не меняет.
        assert!(!worth_remembering(Path::new(r"C:\Windows\explorer.exe"), Path::new(r"C:\Windows\"), &[]));
        // Пустой каталог Windows — не «весь диск».
        assert!(worth_remembering(Path::new(r"C:\Program Files\a.exe"), Path::new(""), &[]));
    }

    #[test]
    fn programs_from_other_computers_are_not_remembered() {
        let root = Path::new(r"C:\Windows");
        let worth = |image: &str| worth_remembering(Path::new(image), root, &[]);
        assert!(!worth(r"\\server\share\app.exe"));
        assert!(!worth(r"\\?\UNC\server\share\app.exe"));
        assert!(!worth(r"\\server@SSL@443\DavWWWRoot\app.exe"));
        assert!(worth(r"\\?\D:\Games\game.exe"));
    }

    #[test]
    fn programs_from_temporary_folders_are_not_remembered() {
        let root = Path::new(r"C:\Windows");
        let temps = [PathBuf::from(r"D:\Tmp\svc"), PathBuf::from(r"C:\Windows\Temp")];
        let worth = |image: &str| worth_remembering(Path::new(image), root, &temps);
        // Временные каталоги службы и Windows.
        assert!(!worth(r"D:\TMP\svc\setup-1234\setup.exe"));
        assert!(!worth(r"C:\Windows\Temp\x\installer.exe"));
        // Временный каталог любого пользователя — по частям пути.
        assert!(!worth(r"C:\Users\k\AppData\Local\Temp\vscode-1a2b\tool.exe"));
        assert!(!worth(r"E:\Profiles\Другой\appdata\LOCAL\temp\a.exe"));
        // Похожее, но не то: часть пути только содержит «temp» или идёт не
        // под `AppData\Local`; соседний с временным каталог.
        assert!(worth(r"C:\Users\k\AppData\Local\Templates\app.exe"));
        assert!(worth(r"C:\Users\k\AppData\Roaming\Temp\app.exe"));
        assert!(worth(r"C:\Users\k\attempt\temp.exe"));
        assert!(worth(r"D:\Tmp\svc-old\app.exe"));
        // Голый корень диска в `%TEMP%` не закрывает весь диск.
        assert!(worth_remembering(Path::new(r"D:\Games\game.exe"), root, &[PathBuf::from(r"D:\")]));
    }

    #[test]
    fn cargo_build_scripts_are_not_remembered() {
        let root = Path::new(r"C:\Windows");
        let worth = |image: &str| worth_remembering(Path::new(image), root, &[]);
        assert!(!worth(r"G:\src\vpnsplit\target\debug\build\serde-0a1b2c\build-script-build.exe"));
        assert!(!worth(
            r"G:\src\x\TARGET\x86_64-pc-windows-msvc\release\Build\ring-9f\Build-Script-Main.exe"
        ));
        // Сама собранная программа — настоящая, её запоминаем.
        assert!(worth(r"G:\src\vpnsplit\target\debug\vpnsplit-svc.exe"));
        // Имя то же, но не под `target\...\build`.
        assert!(worth(r"G:\src\x\build\build-script-build.exe"));
        assert!(worth(r"G:\src\x\target\debug\build-script-build.exe"));
        // `build` раньше `target` — не каталог сборки cargo.
        assert!(worth(r"G:\build\x\target\build-script-build.exe"));
        // Части пути сравниваются целиком.
        assert!(worth(r"G:\targets\debug\rebuild\build-script-build.exe"));
        assert!(worth(r"G:\src\x\target\debug\build\a-1\my-build-script-build.exe"));
    }

    #[test]
    fn cargo_test_builds_are_not_remembered() {
        let root = Path::new(r"C:\Windows");
        let worth = |image: &str| worth_remembering(Path::new(image), root, &[]);
        assert!(!worth(r"G:\src\vpnsplit\target\debug\deps\vpnsplit_svc-0123456789abcdef.exe"));
        assert!(!worth(r"G:\src\x\TARGET\x86_64-pc-windows-msvc\Release\Deps\my-tool-FEDCBA9876543210.EXE"));
        // Сама программа и похожие имена — настоящие.
        assert!(worth(r"G:\src\vpnsplit\target\debug\vpnsplit-svc.exe"));
        assert!(worth(r"G:\src\x\target\debug\deps\tool.exe"));
        // Хеш не той длины или не шестнадцатеричный.
        assert!(worth(r"G:\src\x\target\debug\deps\tool-0123.exe"));
        assert!(worth(r"G:\src\x\target\debug\deps\tool-0123456789abcdeg.exe"));
        assert!(worth(r"G:\src\x\target\debug\deps\-0123456789abcdef.exe"));
        // `deps` не прямо над файлом или без `target` выше.
        assert!(worth(r"G:\src\x\target\debug\deps\sub\tool-0123456789abcdef.exe"));
        assert!(worth(r"G:\src\x\debug\deps\tool-0123456789abcdef.exe"));
        assert!(worth(r"G:\src\x\target\debug\depsx\tool-0123456789abcdef.exe"));
    }

    #[test]
    fn learned_programs_are_capped_per_rule_and_in_total() {
        let image = |n: usize| LearnedImage::new(PathBuf::from(format!(r"C:\p\{n}.exe")), 1);
        let mut learned = Learned::new();
        assert_eq!(room_for(&learned, "a"), Ok(()));
        let rule: std::collections::BTreeMap<String, LearnedImage> =
            (0..LEARNED_PER_RULE).map(|n| (format!("{n}"), image(n))).collect();
        learned.insert("a".to_owned(), rule);
        assert_eq!(room_for(&learned, "a"), Err(Full::Rule));
        assert_eq!(room_for(&learned, "b"), Ok(()));
        for at in 1..LEARNED_TOTAL / LEARNED_PER_RULE {
            let rule = (0..LEARNED_PER_RULE).map(|n| (format!("{n}"), image(n))).collect();
            learned.insert(format!("r{at}"), rule);
        }
        assert_eq!(room_for(&learned, "b"), Err(Full::Total));
    }

    #[test]
    fn temporary_roots_are_absolute_and_include_windows_temp() {
        let roots = temp_roots(Path::new(r"C:\Windows"));
        assert!(roots.contains(&PathBuf::from(r"C:\Windows\Temp")), "{roots:?}");
        assert!(roots.iter().all(|root| root.is_absolute()), "{roots:?}");
    }

    fn image(path: &str, last_seen: u32) -> (String, LearnedImage) {
        (path.to_lowercase(), LearnedImage::new(PathBuf::from(path), last_seen))
    }

    #[test]
    fn programs_without_a_file_are_forgotten() {
        let mut learned = Learned::new();
        learned.insert("a".to_owned(), [image(r"C:\a\live.exe", 1), image(r"C:\a\gone.exe", 1)].into());
        learned.insert("b".to_owned(), [image(r"C:\b\gone.exe", 1)].into());
        let alive = |path: &Path| path.to_string_lossy().contains("live");
        assert_eq!(prune_missing(&mut learned, alive), 2);
        // Опустевшее правило забыто целиком.
        assert_eq!(learned.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(learned["a"].keys().collect::<Vec<_>>(), [r"c:\a\live.exe"]);
        // Второй проход забывать уже нечего.
        assert_eq!(prune_missing(&mut learned, alive), 0);
    }

    #[test]
    fn a_program_that_always_goes_direct_is_forgotten_under_every_rule() {
        let firefox = r"C:\Program Files\Mozilla Firefox\firefox.exe";
        let mut learned = Learned::new();
        learned.insert("pkg:claude_1".to_owned(), [image(firefox, 1), image(r"C:\a\node.exe", 1)].into());
        learned.insert("exe:c:\\code.exe".to_owned(), [image(firefox, 1)].into());
        let exempt: std::collections::HashSet<String> = [firefox.to_lowercase()].into();
        let forgotten = forget_images(&mut learned, &exempt);
        assert_eq!(
            forgotten,
            vec![
                ("exe:c:\\code.exe".to_owned(), PathBuf::from(firefox)),
                ("pkg:claude_1".to_owned(), PathBuf::from(firefox)),
            ]
        );
        // Правило без Firefox опустело и забыто; соседи Firefox остались.
        assert_eq!(learned.keys().collect::<Vec<_>>(), ["pkg:claude_1"]);
        assert_eq!(learned["pkg:claude_1"].keys().collect::<Vec<_>>(), [r"c:\a\node.exe"]);
        assert!(forget_images(&mut learned, &exempt).is_empty());
        assert!(forget_images(&mut learned, &Default::default()).is_empty());
    }

    #[test]
    fn programs_not_seen_for_a_month_are_forgotten() {
        let today = 20_000;
        let mut learned = Learned::new();
        learned.insert(
            "a".to_owned(),
            [
                image(r"C:\fresh.exe", today),
                image(r"C:\edge.exe", today - FORGET_AFTER_DAYS),
                image(r"C:\old.exe", today - FORGET_AFTER_DAYS - 1),
                // День из будущего: часы перевели назад — не забываем.
                image(r"C:\future.exe", today + 5),
            ]
            .into(),
        );
        learned.insert("b".to_owned(), [image(r"C:\ancient.exe", 0)].into());
        assert_eq!(forget_stale(&mut learned, today), 2);
        assert_eq!(learned.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(
            learned["a"].keys().collect::<Vec<_>>(),
            [r"c:\edge.exe", r"c:\fresh.exe", r"c:\future.exe"]
        );
        assert_eq!(forget_stale(&mut learned, today), 0);
    }

    #[test]
    fn today_is_a_plausible_day() {
        // 1 января 2025 года — день 20089.
        assert!(today() > 20_089);
    }

    #[test]
    fn learned_programs_survive_the_trip_to_text_and_back() {
        let mut learned = Learned::new();
        let firefox = PathBuf::from(r"C:\Program Files\Mozilla Firefox\firefox.exe");
        learned
            .entry("exe:c:\\users\\k\\desktop\\firefox.exe".to_owned())
            .or_default()
            .insert(firefox.to_string_lossy().to_lowercase(), LearnedImage::new(firefox.clone(), 20_420));
        let text = learned_to_json(&learned);
        let seen = seen_from_json(&seen_to_json(&learned)).unwrap();
        // День хранится рядом, и при чтении сегодняшний его не подменяет.
        assert_eq!(learned_from_json(&text, &seen, 99_999), Some(learned));
        assert_eq!(seen, LearnedSeen::from([(firefox.to_string_lossy().to_lowercase(), 20_420)]));
        // Сам список — в прежнем виде, только пути: его читает и прежняя
        // сборка, если служба откатится.
        assert_eq!(
            text,
            r#"{"exe:c:\\users\\k\\desktop\\firefox.exe":["C:\\Program Files\\Mozilla Firefox\\firefox.exe"]}"#
        );
        assert_eq!(learned_from_json("[]", &seen, 1), None);
        assert_eq!(learned_from_json(r#"{"правило":"не список"}"#, &seen, 1), None);
        assert_eq!(learned_from_json(r#"{"правило":[1]}"#, &seen, 1), None);
        assert_eq!(learned_from_json(r#"{"правило":[{"path":"C:\\a.exe"}]}"#, &seen, 1), None);
        // Чужая запись дней — не наша целиком.
        assert_eq!(seen_from_json("[]"), None);
        assert_eq!(seen_from_json(r#"{"c:\\a.exe":-1}"#), None);
        assert_eq!(seen_from_json(r#"{"c:\\a.exe":4294967296}"#), None);
        assert_eq!(seen_from_json(r#"{"c:\\a.exe":"вчера"}"#), None);
    }

    #[test]
    fn a_program_without_a_recorded_day_is_seen_today() {
        // Так пишут и прежние сборки: образ — просто строка пути.
        let text = r#"{"exe:c:\\code\\code.exe":["C:\\Code\\Code.exe","C:\\Git\\git.exe"]}"#;
        // Дней нет вовсе: файла не было.
        let learned = learned_from_json(text, &LearnedSeen::new(), 20_420).unwrap();
        let images = &learned["exe:c:\\code\\code.exe"];
        assert_eq!(images[r"c:\code\code.exe"], LearnedImage::new(PathBuf::from(r"C:\Code\Code.exe"), 20_420));
        assert_eq!(images[r"c:\git\git.exe"].last_seen, 20_420);
        // День есть только у одного: второй — сегодня.
        let seen = LearnedSeen::from([(r"c:\code\code.exe".to_owned(), 7)]);
        let learned = learned_from_json(text, &seen, 9).unwrap();
        let images = &learned["exe:c:\\code\\code.exe"];
        assert_eq!(images[r"c:\code\code.exe"].last_seen, 7);
        assert_eq!(images[r"c:\git\git.exe"].last_seen, 9);
    }

    #[test]
    fn a_program_under_two_rules_keeps_its_latest_day() {
        let mut learned = Learned::new();
        learned.insert("a".to_owned(), [image(r"C:\git.exe", 5)].into());
        learned.insert("b".to_owned(), [image(r"C:\Git.exe", 8)].into());
        assert_eq!(seen_from_json(&seen_to_json(&learned)), Some(LearnedSeen::from([(r"c:\git.exe".to_owned(), 8)])));
    }

    #[test]
    fn programs_running_under_their_rule_are_seen_today() {
        let mut learned = Learned::new();
        learned.insert("a".to_owned(), [image(r"C:\a.exe", 3), image(r"C:\b.exe", 3)].into());
        learned.insert("b".to_owned(), [image(r"C:\c.exe", 3)].into());
        let alive = [
            ("a".to_owned(), PathBuf::from(r"C:\A.EXE")),
            // Под другим правилом образ не выучен — и не отмечается.
            ("a".to_owned(), PathBuf::from(r"C:\c.exe")),
            ("нет".to_owned(), PathBuf::from(r"C:\b.exe")),
        ];
        assert!(mark_seen(&mut learned, &alive, 10));
        assert_eq!(learned["a"][r"c:\a.exe"].last_seen, 10);
        assert_eq!(learned["a"][r"c:\b.exe"].last_seen, 3);
        assert_eq!(learned["b"][r"c:\c.exe"].last_seen, 3);
        // Второй раз за день менять нечего.
        assert!(!mark_seen(&mut learned, &alive, 10));
    }

    #[test]
    fn programs_that_run_on_their_own_are_kept_between_starts() {
        let store = scratch("alone");
        assert!(store.load_alone().is_empty());
        let mut alone = Alone::new();
        let git = PathBuf::from(r"C:\Program Files\Git\cmd\git.exe");
        alone.insert(git.to_string_lossy().to_lowercase(), git.clone());
        store.save_alone(&alone).unwrap();
        assert_eq!(store.load_alone(), alone);
        // Ключ — со сложенным регистром, значение — как было.
        assert_eq!(store.load_alone().get(r"c:\program files\git\cmd\git.exe"), Some(&git));
        // Чужое и битое — пусто, а не половина.
        assert_eq!(alone_from_json(r#"{"a":1}"#), None);
        assert_eq!(alone_from_json(r#"["a", 1]"#), None);
        std::fs::write(store.alone_path(), "мусор").unwrap();
        assert!(store.load_alone().is_empty());
    }

    #[test]
    fn learned_programs_are_kept_between_starts() {
        let store = scratch("learned");
        assert!(store.load_learned().is_empty());
        let mut learned = Learned::new();
        learned
            .entry("правило".to_owned())
            .or_default()
            .insert("c:\\a.exe".to_owned(), LearnedImage::new(PathBuf::from(r"C:\a.exe"), 20_420));
        store.save_learned(&learned).unwrap();
        assert!(store.learned_seen_path().exists());
        // В отличие от записи о процессах, читается сколько угодно раз.
        assert_eq!(store.load_learned(), learned);
        assert_eq!(store.load_learned(), learned);
        // Дней нет или они битые — программы те же, виденные сегодня.
        std::fs::write(store.learned_seen_path(), "мусор").unwrap();
        let reread = store.load_learned();
        assert_eq!(reread["правило"]["c:\\a.exe"].path, PathBuf::from(r"C:\a.exe"));
        assert_eq!(reread["правило"]["c:\\a.exe"].last_seen, today());
        std::fs::remove_file(store.learned_seen_path()).unwrap();
        assert_eq!(store.load_learned()["правило"]["c:\\a.exe"].last_seen, today());
        std::fs::write(store.learned_path(), "мусор").unwrap();
        assert!(store.load_learned().is_empty());
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn days_older_than_the_list_of_programs_are_not_trusted() {
        // Служба откатывалась: прежняя сборка переписала `learned.json`, а
        // дни остались от нас — давние.
        let store = scratch("learned-rollback");
        let mut learned = Learned::new();
        learned.insert("правило".to_owned(), [image(r"C:\a.exe", 5)].into());
        store.save_learned(&learned).unwrap();
        assert_eq!(store.load_learned()["правило"]["c:\\a.exe"].last_seen, 5);
        let days = std::fs::metadata(store.learned_seen_path()).unwrap().modified().unwrap();
        std::fs::write(store.learned_path(), r#"{"правило":["C:\\a.exe","C:\\b.exe"]}"#).unwrap();
        std::fs::File::options()
            .write(true)
            .open(store.learned_path())
            .unwrap()
            .set_modified(days + std::time::Duration::from_secs(60))
            .unwrap();
        let reread = store.load_learned();
        assert_eq!(reread["правило"]["c:\\a.exe"].last_seen, today());
        assert_eq!(reread["правило"]["c:\\b.exe"].last_seen, today());
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn a_secret_file_is_written_replaced_and_removed() {
        let store = scratch("secret");
        assert_eq!(store.load_text("vpn.ovpn"), None);
        store.save_secret("vpn.ovpn", "первый").unwrap();
        // Остаток прошлой неудачной записи новой не мешает.
        std::fs::write(store.dir().join("vpn.tmp"), "мусор").unwrap();
        store.save_secret("vpn.ovpn", "второй").unwrap();
        assert_eq!(store.load_text("vpn.ovpn").as_deref(), Some("второй"));
        // Своих временных файлов запись после себя не оставляет.
        let leftovers: Vec<String> = std::fs::read_dir(store.dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp") && name != "vpn.tmp")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        store.remove("vpn.ovpn").unwrap();
        store.remove("vpn.ovpn").unwrap();
        assert_eq!(store.load_text("vpn.ovpn"), None);
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn the_service_log_moves_aside_when_it_grows_too_big() {
        let store = scratch("rotate");
        let log = store.dir().join("service.log");
        std::fs::write(&log, vec![b'x'; LOG_LIMIT as usize]).unwrap();
        store.log("строка после предела");
        let old = std::fs::metadata(store.dir().join("service.log.1")).unwrap();
        assert_eq!(old.len(), LOG_LIMIT);
        let fresh = std::fs::read_to_string(&log).unwrap();
        assert!(fresh.contains("строка после предела") && fresh.len() < 200, "{fresh}");
        // Следующий переезд заменяет прежний `.1`, а не копит их. Журнал у
        // службы открыт, но дописать в него администратору это не мешает.
        std::fs::write(&log, vec![b'y'; LOG_LIMIT as usize]).unwrap();
        store.log("ещё");
        assert_eq!(std::fs::read(store.dir().join("service.log.1")).unwrap()[0], b'y');
        let fresh = std::fs::read_to_string(&log).unwrap();
        assert!(fresh.ends_with("ещё\n") && fresh.len() < 200, "{fresh}");
        let dir = store.dir().to_owned();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Открыть журнал, как открыл бы его посторонний читатель: только на
    /// чтение и с теми разрешениями для других, что в `share`.
    fn reader(path: &Path, share: u32) -> std::io::Result<std::fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).share_mode(share).open(path)
    }

    #[test]
    fn a_reader_cannot_silence_the_service_log() {
        let store = scratch("silence");
        let log = store.dir().join("service.log");
        store.log("первая");
        // Читатель, который не разрешает другим запись: раньше он глушил
        // все следующие строки. Теперь он сам не откроет файл — служба уже
        // пишет.
        let jammer = reader(&log, FILE_SHARE_READ);
        assert_eq!(jammer.as_ref().err().and_then(|e| e.raw_os_error()), Some(32), "{jammer:?}");
        // Обычный читатель открывает и не мешает.
        let polite = reader(&log, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).unwrap();
        store.log("вторая");
        drop(polite);
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("первая") && text.contains("вторая"), "{text}");
        let dir = store.dir().to_owned();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_log_that_cannot_move_aside_drops_its_oldest_half_in_place() {
        let store = scratch("stuck");
        store.journal.lock().limit = 1000;
        let log = store.dir().join("service.log");
        store.log("начало");
        // Читатель не разрешает удаление: отложить журнал нельзя.
        let holder = reader(&log, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();
        for n in 0..200 {
            store.log(&format!("строка {n:03} {}", "x".repeat(70)));
            // Больше двух пределов (и строки сверху) журнал не растёт.
            assert!(std::fs::metadata(&log).unwrap().len() < 2000 + 400);
        }
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("убраны на месте"), "{text}");
        // Убрана только старая половина: последние строки на месте.
        assert!(text.contains("строка 199") && text.contains("строка 195"), "{text}");
        assert!(!text.contains("начало"), "{text}");
        // Кто мешает, назван; о неудаче сказано не на каждой строке.
        let failures = text.matches("журнал не отложен").count();
        assert!(failures <= 1, "{text}");

        // Читатель ушёл — журнал снова откладывается как обычно.
        drop(holder);
        for _ in 0..30 {
            store.log(&"x".repeat(80));
        }
        assert!(std::fs::metadata(&log).unwrap().len() < 1000 + 200);
        assert!(!std::fs::read_to_string(&log).unwrap().contains("убраны на месте"));
        let dir = store.dir().to_owned();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_held_aside_file_is_named_and_the_log_keeps_its_last_lines() {
        let store = scratch("held-aside");
        store.journal.lock().limit = 1000;
        let aside = store.dir().join("service.log.1");
        std::fs::write(&aside, "старый .1\n").unwrap();
        // Держат `.1`, не разрешив удаление: заменить его переименованием
        // нельзя.
        let holder = reader(&aside, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();
        for n in 0..15 {
            store.log(&format!("строка {n:02} {}", "x".repeat(80)));
        }
        let text = std::fs::read_to_string(store.dir().join("service.log")).unwrap();
        assert!(text.contains("service.log.1 держит открытым другая программа"), "{text}");
        assert!(text.contains("строка 14"), "{text}");
        drop(holder);
        assert_eq!(std::fs::read_to_string(&aside).unwrap(), "старый .1\n");
        let dir = store.dir().to_owned();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_locked_log_sends_lines_to_the_spare_and_says_so_afterwards() {
        let store = scratch("locked");
        let log = store.dir().join("service.log");
        let spare = store.dir().join(LOG_SPARE);
        store.log("до замка");
        // Читатель запирает весь файл: каждая запись службы не удаётся.
        let locker = reader(&log, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).unwrap();
        locker.lock().unwrap();
        store.log("под замком 1");
        store.log("под замком 2");
        // Ручка службы осталась при ней: заглушить журнал, пока он заперт,
        // читатель без права записи для других тоже не может.
        let jammer = reader(&log, FILE_SHARE_READ);
        assert_eq!(jammer.as_ref().err().and_then(|e| e.raw_os_error()), Some(32), "{jammer:?}");
        drop(locker);
        store.log("после замка");
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("до замка") && text.contains("после замка"), "{text}");
        assert!(!text.contains("под замком"), "{text}");
        assert!(text.contains(&format!("записано в {LOG_SPARE}: 2")), "{text}");
        let spared = std::fs::read_to_string(&spare).unwrap();
        assert!(spared.contains("под замком 1") && spared.contains("под замком 2"), "{spared}");
        // О запасном сказано один раз, дальше — как обычно.
        store.log("ещё");
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(text.matches(LOG_SPARE).count(), 1, "{text}");
        let dir = store.dir().to_owned();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_stuck_chore_does_not_hold_up_the_log() {
        let store = scratch("stuck-chore");
        let spare = store.dir().join(LOG_SPARE);
        // Как будто открытие журнала зависло давно: ждать его строки уже не
        // должны, а нового дела, пока не кончилось это, не начинается.
        let long_ago = Instant::now().checked_sub(CHORE_PATIENCE * 2).unwrap();
        store.journal.lock().chore = Some(long_ago);
        let started = Instant::now();
        store.log("пока журнал не открыт");
        assert!(started.elapsed() < CHORE_PATIENCE, "{:?}", started.elapsed());
        let spared = std::fs::read_to_string(&spare).unwrap();
        assert!(spared.contains("пока журнал не открыт"), "{spared}");
        // Дело кончилось — журнал открывается, и первая же строка в нём
        // говорит о запасном.
        store.journal.lock().chore = None;
        store.log("журнал открыт");
        let text = std::fs::read_to_string(store.dir().join("service.log")).unwrap();
        assert!(text.contains("журнал открыт") && text.contains(LOG_SPARE), "{text}");
        let dir = store.dir().to_owned();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn hush_lets_a_burst_through_and_counts_the_rest() {
        let start = Instant::now();
        let every = Duration::from_secs(60);
        let mut hush = Hush::new(2, every);
        assert_eq!(hush.allow(start), Some(0));
        assert_eq!(hush.allow(start), Some(0));
        for _ in 0..7 {
            assert_eq!(hush.allow(start + Duration::from_secs(30)), None);
        }
        // Срок прошёл — первая же строка говорит о промолчанных.
        assert_eq!(hush.allow(start + every), Some(7));
        assert_eq!(hush.allow(start + every), Some(0));
        assert_eq!(hush.allow(start + every), None);
        assert_eq!(hush.allow(start + every * 3), Some(1));
        assert_eq!(unsaid_note(0), "");
        assert!(unsaid_note(7).contains('7'));
    }

    #[test]
    fn limited_lines_do_not_flood_the_log() {
        let store = scratch("limited");
        for n in 0..50 {
            store.log_limited("тест", || format!("отказ {n}"));
        }
        // Другой род строк считается отдельно.
        store.log_limited("другое", || "другая строка".to_owned());
        let text = std::fs::read_to_string(store.dir().join("service.log")).unwrap();
        assert_eq!(text.matches("отказ ").count(), USER_LINES_BURST as usize, "{text}");
        assert!(text.contains("другая строка"), "{text}");
        let dir = store.dir().to_owned();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_log_is_not_written_through_a_link() {
        let store = scratch("links");
        let victim = store.dir().join("victim.txt");
        std::fs::write(&victim, "чужой файл").unwrap();
        let log = store.dir().join("openvpn-1.log");
        std::fs::hard_link(&victim, &log).unwrap();
        assert!(open_log(&log, true).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "чужой файл");

        // Обычный журнал открывается, а с усечением начинается с нуля.
        let own = store.dir().join("verify.log");
        std::fs::write(&own, "прошлый запуск").unwrap();
        let mut file = open_log(&own, true).unwrap();
        file.write_all(b"new").unwrap();
        drop(file);
        assert_eq!(std::fs::read_to_string(&own).unwrap(), "new");
        let mut file = open_log(&own, false).unwrap();
        file.write_all(b"+").unwrap();
        drop(file);
        assert_eq!(std::fs::read_to_string(&own).unwrap(), "new+");
        let _ = std::fs::remove_dir_all(store.dir());
    }

    fn junction(link: &Path, target: &Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .is_ok_and(|out| out.status.success())
    }

    #[test]
    fn a_fresh_data_dir_is_made_with_our_rights_and_a_foreign_one_is_moved_aside() {
        let base = std::env::temp_dir().join(format!("vpnsplit-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = base.join("vpnsplit");
        assert_eq!(guard_dir(&dir), Ok(Guard::Created));
        // Второй раз каталог уже есть. Тест работает не от SYSTEM: каталог
        // принадлежит ему самому, а владельцем SYSTEM его сделать нельзя.
        // Значит, либо каталогу верят (повышенный процесс — его владелец
        // группа администраторов), либо он отложен, и на его месте новый.
        match guard_dir(&dir).unwrap() {
            Guard::Trusted => {}
            Guard::Moved { aside, carried, owner_trusted } => {
                assert!(!owner_trusted && carried.is_empty(), "{carried:?}");
                assert!(aside.is_dir() && dir.is_dir(), "{}", aside.display());
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_link_or_a_file_in_place_of_the_data_dir_is_moved_aside_and_its_target_left_alone() {
        let base = std::env::temp_dir().join(format!("vpnsplit-guard-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let target = base.join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.txt"), "x").unwrap();

        // Файл на месте каталога — не повод службе не запускаться.
        let file = base.join("plain");
        std::fs::write(&file, "не каталог").unwrap();
        let Guard::Moved { aside, carried, owner_trusted } = guard_dir(&file).unwrap() else { panic!() };
        assert!(!owner_trusted && carried.is_empty());
        assert_eq!(std::fs::read_to_string(&aside).unwrap(), "не каталог");
        assert!(std::fs::symlink_metadata(&file).unwrap().is_dir());

        let dir = base.join("vpnsplit");
        if !junction(&dir, &target) {
            eprintln!("mklink /J не сработал — проверка ссылки пропущена");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let guard = guard_dir(&dir).unwrap();
        let Guard::Moved { aside, carried, owner_trusted } = guard else { panic!("{guard:?}") };
        // Отложена сама ссылка; через неё ничего не взято и не тронуто.
        assert!(!owner_trusted && carried.is_empty());
        let meta = std::fs::symlink_metadata(&dir).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        assert!(target.join("keep.txt").exists());
        assert!(aside.join("keep.txt").exists(), "отложена ссылка, а не то, на что она указывает");
        let _ = std::fs::remove_dir(&aside);
        assert!(target.join("keep.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn only_ordinary_files_of_trusted_owners_are_carried_over_and_links_are_never_followed() {
        let base = std::env::temp_dir().join(format!("vpnsplit-carry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("system.dat"), "важное").unwrap();
        let from = base.join("old");
        std::fs::create_dir_all(from.join("update")).unwrap();
        std::fs::write(from.join("update").join("setup.exe"), "подложено").unwrap();
        std::fs::write(from.join("policy.json"), "политика").unwrap();
        std::fs::write(from.join(DIAGNOSTICS_FILE), "").unwrap();
        for leftover in ["service.log", "service.log.1", "openvpn-1.log", "policy.json.tmp", "policy.json.broken"] {
            std::fs::write(from.join(leftover), "x").unwrap();
        }
        std::fs::hard_link(outside.join("system.dat"), from.join("vpns.json")).unwrap();
        let linked = junction(&from.join("logs"), &outside);

        // Владелец проверяется отдельно: тест не может завести файл от
        // имени SYSTEM, поэтому «верим всем» и «не верим никому».
        let to = base.join("new");
        std::fs::create_dir_all(&to).unwrap();
        let (trusted, carried) = carry(&from, &to, |_| true);
        assert!(trusted);
        assert_eq!(carried, [DIAGNOSTICS_FILE, "policy.json"], "linked: {linked}");
        // Перенесённое закрыто от обычных пользователей, а тест работает
        // обычно не от администратора: тогда сверяется хотя бы размер.
        match std::fs::read_to_string(to.join("policy.json")) {
            Ok(text) => assert_eq!(text, "политика"),
            Err(_) => assert_eq!(std::fs::metadata(to.join("policy.json")).unwrap().len(), "политика".len() as u64),
        }
        assert!(!to.join("vpns.json").exists() && !to.join("update").exists() && !to.join("logs").exists());
        // То, на что указывали ссылки, цело.
        assert_eq!(std::fs::read_to_string(outside.join("system.dat")).unwrap(), "важное");

        let none = base.join("none");
        std::fs::create_dir_all(&none).unwrap();
        assert_eq!(carry(&from, &none, |_| false), (false, Vec::new()));
        assert_eq!(std::fs::read_dir(&none).unwrap().count(), 0);
        if linked {
            let _ = std::fs::remove_dir(from.join("logs"));
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn logs_and_leftovers_are_not_worth_carrying() {
        for name in ["policy.json", "vpn-3.ovpn", "vpn-3.pass", "no-update", "learned.json", "learned-seen.json", "service.logic"] {
            assert!(worth_carrying(name), "{name}");
        }
        for name in ["service.log", "SERVICE.LOG.1", "openvpn-2.log", "openvpn-2.prev.log", "setup.log", "vpn-1.tmp", "policy.json.broken"] {
            assert!(!worth_carrying(name), "{name}");
        }
    }

    #[test]
    fn simultaneous_writes_of_one_file_do_not_mix_and_all_succeed() {
        // Раньше у всех записей одного файла был общий временный файл: две
        // одновременные перемешивали содержимое, и одна падала на
        // переименовании. Теперь каждая пишет своё и целиком.
        let store = scratch("simultaneous");
        let texts: Vec<String> = (0..8).map(|n| n.to_string().repeat(64 * 1024)).collect();
        std::thread::scope(|scope| {
            for text in &texts {
                let store = &store;
                scope.spawn(move || {
                    for _ in 0..10 {
                        store.save_secret("vpn-1.once", text).unwrap();
                        store.save_text("vpns.json", text).unwrap();
                    }
                });
            }
        });
        for name in ["vpn-1.once", "vpns.json"] {
            let found = store.load_text(name).unwrap();
            assert!(texts.contains(&found), "{name}: содержимое перемешалось");
        }
        let leftovers = std::fs::read_dir(store.dir())
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn only_foreign_and_old_temporary_files_count_as_leftovers() {
        let own = 4242;
        for name in ["vpn-1.pass.17.3.tmp", "policy.json.1.0.TMP", "policy.json.tmp", "vpn-1.tmp", "x.4242.tmp"] {
            assert!(is_leftover(name, own), "{name}");
        }
        for name in ["vpn-1.pass.4242.3.tmp", "policy.json", "vpn-1.pass", "service.log", "tmp", "a.tmp.bak"] {
            assert!(!is_leftover(name, own), "{name}");
        }
        // Имя, которое даёт `temp_beside` этому процессу, — своё.
        let mine = temp_beside(Path::new(r"C:\data\vpn-1.once"));
        assert!(!is_leftover(&mine.file_name().unwrap().to_string_lossy(), std::process::id()));
    }

    #[test]
    fn the_sweep_removes_leftovers_and_keeps_everything_else() {
        let store = scratch("sweep");
        let own = temp_beside(&store.dir().join("vpn-1.once"));
        let own_name = own.file_name().unwrap().to_string_lossy().into_owned();
        for name in ["vpn-1.pass.1.0.tmp", "vpn-1.tmp", "policy.json", "vpn-1.pass", own_name.as_str()] {
            std::fs::write(store.dir().join(name), "x").unwrap();
        }
        std::fs::create_dir(store.dir().join("dir.1.0.tmp")).unwrap();
        store.sweep_leftovers();
        let mut left: Vec<String> = std::fs::read_dir(store.dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != "service.log")
            .collect();
        left.sort();
        let mut expected = vec!["dir.1.0.tmp".to_owned(), own_name, "policy.json".to_owned(), "vpn-1.pass".to_owned()];
        expected.sort();
        assert_eq!(left, expected);
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn a_temporary_name_is_new_each_time_and_still_ends_in_tmp() {
        let path = Path::new(r"C:\data\policy.json");
        let (a, b) = (temp_beside(path), temp_beside(path));
        assert_ne!(a, b);
        assert_eq!(a.parent(), path.parent());
        let name = a.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("policy.json.") && name.ends_with(".tmp"), "{name}");
        assert!(!worth_carrying(&name));
    }

    #[test]
    fn a_private_file_is_closed_to_ordinary_users_from_its_first_moment() {
        // Сами права проверяет Windows; здесь — что файл создаётся именно
        // новым и что описание прав она принимает. От обычного пользователя
        // такой файл после создания уже не прочесть — это и есть признак.
        let store = scratch("private");
        let path = store.dir().join("key.tmp");
        let mut file = create_private(&path).expect("описание прав принято, файл создан");
        file.write_all(b"x").unwrap();
        drop(file);
        // Второй раз тот же файл не создаётся: открыть существующий — значит
        // унаследовать чужие права.
        assert!(create_private(&path).is_err());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn the_record_is_read_once_and_then_gone() {
        let store = scratch("once");
        let members = [record(100, 5, "значок")];
        store.save_family(&members).unwrap();
        assert_eq!(store.take_family(), members);
        // Второй раз читать нечего: запись верна для одного запуска.
        assert!(store.take_family().is_empty());
        assert!(!store.family_path().exists());
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn saving_nobody_leaves_no_file_and_clears_an_old_one() {
        let store = scratch("nobody");
        store.save_family(&[record(100, 5, "значок")]).unwrap();
        store.save_family(&[]).unwrap();
        assert!(!store.family_path().exists());
        // И удалять нечего — тоже не ошибка.
        store.save_family(&[]).unwrap();
        assert!(store.take_family().is_empty());
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn a_broken_record_is_dropped_not_kept_for_next_time() {
        let store = scratch("broken");
        std::fs::write(store.family_path(), "мусор").unwrap();
        assert!(store.take_family().is_empty());
        assert!(!store.family_path().exists());
        let _ = std::fs::remove_dir_all(store.dir());
    }

    #[test]
    fn a_second_broken_copy_does_not_overwrite_the_first() {
        let store = scratch("aside");
        let path = store.dir().join("vpns.json");
        std::fs::write(&path, "первый").unwrap();
        assert_eq!(set_aside(&path).unwrap(), store.dir().join("vpns.json.broken"));
        std::fs::write(&path, "второй").unwrap();
        assert_eq!(set_aside(&path).unwrap(), store.dir().join("vpns.json.2.broken"));
        assert_eq!(std::fs::read_to_string(store.dir().join("vpns.json.broken")).unwrap(), "первый");
        assert_eq!(std::fs::read_to_string(store.dir().join("vpns.json.2.broken")).unwrap(), "второй");
        assert!(!worth_carrying("vpns.json.2.broken"));
        assert_eq!(set_aside(&path).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        let _ = std::fs::remove_dir_all(store.dir());
    }
}
